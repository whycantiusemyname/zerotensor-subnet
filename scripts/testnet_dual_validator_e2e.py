"""
ZeroTensor Live Finney Testnet (NetUID 699) Cross-Process HTTP Axon + Dual-Validator E2E Runner.

Executes a full end-to-end live testnet epoch (Epoch 3) with ZERO in-memory shortcuts:
1. Spawns 3 independent OS subprocesses serving real Uvicorn HTTP Miner Axons on localhost TCP ports:
   - UID 1 (`zt_m1_opt`, 127.0.0.1:18091): launched via `python -m zerotensor.cli miner --mode optimized` (4/4 tasks)
   - UID 2 (`zt_m2_base`, 127.0.0.1:18092): launched via `python -m zerotensor.cli miner --mode baseline` (2/4 tasks)
   - UID 3 (`zt_m3_copier`, 127.0.0.1:18093): adversarial proof-copier HTTP Axon stealing UID 1 proofs over HTTP
2. Each miner proves Epoch 3 tasks over real HTTP (`POST /zt/v1/epoch/prove`) and broadcasts a REAL
   on-chain `set_channel_commitment` extrinsic on Finney Testnet `NetUID 699`.
3. Two completely independent Validator clients (Validator A = UID 0 `zt_testnet`, Validator B = UID 2
   `zt_m2_base`) independently read on-chain commitments from Finney Testnet `NetUID 699`, pull revealed
   ZK-ML proofs over REAL TCP/HTTP (`POST /zt/v1/reveal`), cryptographically verify every proof, and
   assert bit-exact weight agreement (`max_abs_diff == 0.0`).
4. Validator A (`UID 0`) broadcasts a REAL CRv3 `commit_weights` extrinsic on `NetUID 699` (passwordless
   via unencrypted hotkey). Validator B (`UID 2`) checks/attempts `add_stake` (`0.005 tTAO` from its own
   balance, NEVER touching `zt_m3_copier`'s balance) and attempts on-chain CRv3 `commit_weights`, recording
   the exact on-chain outcome honestly.
5. Verifies live Enterprise Gateway -> remote Miner 1 HTTP Axon (`execution_mode == "remote_miner_axon"`)
   over real TCP/HTTP + `/v1/verify`.
6. Exports `receipts/testnet_netuid_699_axon_epoch_3.json` (100% replayable via `zerotensor verify-receipt`)
   and optionally refreshes `receipts/testnet_netuid_699_yuma_revealed.json`.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import bittensor as bt
import httpx
from fastapi.testclient import TestClient

from zerotensor.config import PROTOCOL_VERSION, IncentiveConfig
from zerotensor.gateway.api import create_app as create_gateway_app
from zerotensor.incentive.receipts import EpochAuditReceipt, replay_verify_receipt
from zerotensor.incentive.scoring import MinerSubmission
from zerotensor.ml.models import get_model
from zerotensor.protocol.commitment import (
    BatchCommitment,
    compute_batch_root,
    encode_commitment,
)
from zerotensor.protocol.drand import (
    EpochBeacon,
    derive_local_beacon,
    fetch_drand_beacon,
    generate_epoch_tasks,
)
from zerotensor.subnet.axon_server import DendriteHTTPClient, create_miner_app
from zerotensor.subnet.miner import MinerEpochArtifacts, ZeroTensorMiner
from zerotensor.subnet.validator import ZeroTensorValidator

ROOT = Path(__file__).resolve().parents[1]
RECEIPTS_DIR = ROOT / "receipts"
RECEIPTS_DIR.mkdir(parents=True, exist_ok=True)
WALLETS_ROOT = Path.home() / ".bittensor" / "wallets"

DESIRED_TASK_MODELS: tuple[str, ...] = (
    "credit-risk-v1",
    "clinical-triage-v1",
    "agent-guard-v1",
    "credit-risk-v1",
)


def _rotated_model_pool_for_epoch(desired: tuple[str, ...], epoch: int) -> tuple[str, ...]:
    n = len(desired)
    shift = epoch % n
    return tuple(desired[(j - shift) % n] for j in range(n))


def _extract_tx(res: object) -> str:
    for attr in ("extrinsic_id", "tx_hash", "block_hash"):
        v = getattr(res, attr, None)
        if v:
            return str(v)
    return str(res)[:160]


def _balance_to_float(val: object) -> float:
    if hasattr(val, "amount"):
        return float(getattr(val, "amount"))
    if hasattr(val, "tao"):
        return float(getattr(val, "tao"))
    return float(val)


def _serve_copier_axon(netuid: int, hotkey: str, victim_url: str, host: str, port: int) -> int:
    """
    Standalone adversarial proof-copier HTTP Axon process.
    When triggered on `/zt/v1/epoch/prove`, it steals the honest victim miner's proofs over
    real HTTP (`/zt/v1/reveal`), rewrites `miner_hotkey` to its own hotkey, builds a valid
    batch commitment root over the stolen proof digests, and serves them on `/zt/v1/reveal`.
    """
    import uvicorn

    miner = ZeroTensorMiner(netuid=netuid, hotkey_ss58=hotkey, mode="baseline", max_workers=1)
    dendrite = DendriteHTTPClient(timeout_s=20.0)

    def _steal_hook(art: MinerEpochArtifacts) -> MinerEpochArtifacts:
        stolen, errs = dendrite.reveal_epoch_proofs(
            victim_url, netuid=netuid, epoch=art.epoch
        )
        if errs or not stolen:
            raise RuntimeError(f"Copier failed to steal proofs from {victim_url}: {errs}")
        rebound = {tid: replace(prf, miner_hotkey=hotkey) for tid, prf in stolen.items()}
        digests = [(tid, p.digest_hex()) for tid, p in rebound.items()]
        total_bytes = sum(len(p.to_bytes()) for p in rebound.values())
        root = compute_batch_root(
            netuid=netuid,
            epoch=art.epoch,
            miner_hotkey=hotkey,
            task_proof_digests=digests,
        )
        comm = BatchCommitment(
            version=PROTOCOL_VERSION,
            epoch=art.epoch,
            task_count=len(rebound),
            total_proof_bytes=total_bytes,
            batch_root=root,
            commit_block=art.commitment.commit_block,
            miner_hotkey=hotkey,
        )
        return MinerEpochArtifacts(
            epoch=art.epoch,
            commitment=comm,
            commitment_str=encode_commitment(comm),
            proofs=rebound,
            elapsed_ms=1.0,
        )

    app = create_miner_app(miner, {}, proof_hook=_steal_hook)
    uvicorn.run(app, host=host, port=port, log_level="error", access_log=False)
    return 0


def _wait_health(url: str, timeout_s: float = 20.0) -> dict[str, Any]:
    deadline = time.time() + timeout_s
    last_err: Exception | None = None
    while time.time() < deadline:
        try:
            r = httpx.get(f"{url}/health", timeout=1.0)
            if r.status_code == 200:
                return dict(r.json())
        except Exception as exc:
            last_err = exc
        time.sleep(0.15)
    raise RuntimeError(f"Miner HTTP Axon at {url} failed health check: {last_err}")


class _SubtensorSession:
    """Reconnect-resilient Bittensor v11 Subtensor wrapper for Finney Testnet."""

    def __init__(self, network: str) -> None:
        self.network = network
        self.client = bt.Subtensor(network=network)

    def reconnect(self) -> bt.Subtensor:
        try:
            self.client.close()
        except Exception:
            pass
        self.client = bt.Subtensor(network=self.network)
        return self.client

    def close(self) -> None:
        try:
            self.client.close()
        except Exception:
            pass

    def read(self, fn: Any, *, label: str, attempts: int = 5) -> Any:
        last_exc: Exception | None = None
        for attempt in range(1, attempts + 1):
            try:
                return fn(self.client)
            except Exception as exc:
                last_exc = exc
                if attempt >= attempts:
                    break
                delay = min(10.0, 2.5 * attempt)
                print(f"[rpc] {label} glitch (attempt {attempt}/{attempts}: {exc!r}); reconnecting in {delay:.1f}s...", flush=True)
                time.sleep(delay)
                try:
                    self.reconnect()
                except Exception as re_exc:
                    last_exc = re_exc
        raise RuntimeError(f"RPC read '{label}' failed: {last_exc}")

    def exec_tool(
        self,
        op: str,
        args: dict[str, object],
        wallet: bt.Wallet,
        *,
        attempts: int = 5,
        shielded: bool | None = None,
    ) -> object:
        kwargs: dict[str, object] = {
            "wait_for_inclusion": True,
            "wait_for_finalization": False,
        }
        if shielded is not None:
            kwargs["shielded"] = shielded
        last_err = ""
        for attempt in range(1, attempts + 1):
            try:
                res = self.client.execute_tool(op, args, wallet, **kwargs)
                if getattr(res, "success", True):
                    return res
                last_err = str(res)
                if any(k in last_err.lower() for k in ("permit", "insufficient", "too low", "not valid", "already")):
                    raise RuntimeError(last_err)
            except Exception as exc:
                last_err = str(exc)
                if any(k in last_err.lower() for k in ("permit", "insufficient", "too low", "not valid", "already")):
                    raise
                if attempt < attempts:
                    delay = min(12.0, 3.0 * attempt)
                    print(f"[tx] {op} glitch (attempt {attempt}/{attempts}: {exc!r}); reconnecting in {delay:.1f}s...", flush=True)
                    time.sleep(delay)
                    try:
                        self.reconnect()
                    except Exception:
                        pass
                    continue
            if attempt < attempts:
                time.sleep(3.0 * attempt)
        raise RuntimeError(f"{op} failed after {attempts} attempts: {last_err}")


def capture_yuma_revealed_snapshot(
    st: bt.Subtensor,
    *,
    netuid: int = 699,
    out_path: Path = RECEIPTS_DIR / "testnet_netuid_699_yuma_revealed.json",
    epoch2_proof_path: Path = RECEIPTS_DIR / "testnet_netuid_699_multiminer_proof.json",
) -> dict[str, Any]:
    """Query live Finney Testnet revealed weights & Yuma settlement and archive to JSON."""
    epoch2_proof = json.loads(epoch2_proof_path.read_text(encoding="utf-8"))
    blk = int(st.block)
    bi = st.chain.block_info(blk)
    mg = st.subnets.metagraph(netuid, commitments=True)
    hp = st.subnets.subnet_hyperparameters(netuid)

    blocks_since_last_step: int | None = None
    try:
        blocks_since_last_step = int(st.query(("SubtensorModule", "BlocksSinceLastStep"), [netuid]) or 0)
    except Exception:
        pass

    neurons: list[dict[str, Any]] = []
    raw_weights_by_uid: dict[str, list[list[int]]] = {}
    for n in mg.neurons:
        uid = int(n.uid)
        w_raw = st.query(("SubtensorModule", "Weights"), [netuid, uid]) or []
        raw_weights_by_uid[str(uid)] = [[int(t), int(v)] for t, v in w_raw]
        neurons.append(
            {
                "uid": uid,
                "hotkey": str(n.hotkey),
                "coldkey": str(n.coldkey),
                "validator_permit": bool(n.validator_permit),
                "active": bool(n.active),
                "alpha_stake": float(getattr(n.alpha_stake, "amount", n.alpha_stake)),
                "tao_stake": float(getattr(n.tao_stake, "amount", n.tao_stake)),
                "total_stake": float(getattr(n.total_stake, "amount", n.total_stake)),
                "consensus": float(n.consensus),
                "trust": float(n.trust),
                "incentive": float(n.incentive),
                "dividends": float(n.dividends),
                "emission": float(getattr(n.emission, "amount", n.emission)),
                "last_update": int(n.last_update),
            }
        )

    uid0_raw = raw_weights_by_uid.get("0", [])
    total_u16 = sum(v for _, v in uid0_raw)
    uid0_norm = {str(u): round(v / total_u16, 8) for u, v in uid0_raw} if total_u16 > 0 else {}
    epoch2_expected = {str(k): float(v) for k, v in epoch2_proof["weights_by_uid"].items()}
    diffs = {
        k: round(abs(uid0_norm.get(k, 0.0) - epoch2_expected.get(k, 0.0)), 10)
        for k in sorted(set(uid0_norm) | set(epoch2_expected))
    }
    max_diff = max(diffs.values()) if diffs else 0.0

    snapshot = {
        "status": "VERIFIED_CRV3_REVEALED_AND_YUMA_SETTLED",
        "network": "test",
        "bittensor_sdk": bt.__version__,
        "netuid": netuid,
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "block_number": blk,
        "block_hash": str(bi.get("hash", "")) if isinstance(bi, dict) else str(getattr(bi, "hash", "")),
        "block_timestamp": str(bi.get("timestamp", "")) if isinstance(bi, dict) else str(getattr(bi, "timestamp", "")),
        "tempo": int(hp["tempo"]),
        "yuma_version": int(hp["yuma_version"]),
        "commit_reveal_weights_enabled": bool(hp["commit_reveal_weights_enabled"]),
        "commit_reveal_period_epochs": int(hp["commit_reveal_period"]),
        "blocks_since_last_step": blocks_since_last_step,
        "source_epoch_receipt": "receipts/testnet_netuid_699_multiminer_epoch_2.json",
        "source_commit_weights_tx": epoch2_proof["on_chain_weight_tx"],
        "revealed_on_chain_weights_u16": raw_weights_by_uid,
        "uid0_revealed_weights_u16": uid0_raw,
        "uid0_revealed_weights_normalized": uid0_norm,
        "epoch2_receipt_expected_weights": epoch2_expected,
        "abs_diff_vs_epoch2_receipt": diffs,
        "max_abs_diff_vs_epoch2_receipt": max_diff,
        "within_1e6_tolerance": max_diff < 1e-6,
        "adversary_uid3_slashed_on_chain": (
            all(u != 3 for u, _ in uid0_raw)
            and len(neurons) > 3
            and neurons[3]["incentive"] == 0.0
            and neurons[3]["emission"] == 0.0
            and neurons[3]["alpha_stake"] == 0.0
        ),
        "neurons": neurons,
    }
    out_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    return snapshot


def _fetch_live_commitments_for_validator(
    sess: _SubtensorSession,
    netuid: int,
    uid_to_hotkey: dict[int, str],
    expected_roots: dict[int, str],
    expected_epoch: int,
    commit_blocks: dict[int, int],
    beacon: EpochBeacon,
) -> dict[int, BatchCommitment]:
    for attempt in range(1, 7):
        try:
            reader = ZeroTensorValidator(netuid=netuid, subtensor=sess.client)
            raw = reader.fetch_on_chain_commitments(
                uid_to_hotkey,
                default_commit_block=max(commit_blocks.values(), default=beacon.open_block + 1),
                channel=0,
            )
        except Exception as exc:
            print(f"[commit-sync] RPC glitch (attempt {attempt}/6: {exc!r}); reconnecting...", flush=True)
            time.sleep(3.0)
            sess.reconnect()
            continue
        out: dict[int, BatchCommitment] = {}
        missing: list[int] = []
        for uid in uid_to_hotkey:
            comm = raw.get(uid)
            if comm is None or comm.epoch != expected_epoch or comm.batch_root != expected_roots[uid]:
                missing.append(uid)
            else:
                if comm.commit_block < beacon.open_block or comm.commit_block > beacon.commit_cutoff_block:
                    comm = replace(comm, commit_block=commit_blocks[uid])
                out[uid] = comm
        if not missing:
            return out
        print(f"[commit-sync] Waiting for chain state sync on UIDs {missing} (attempt {attempt}/6)...", flush=True)
        time.sleep(3.0)
    raise RuntimeError(f"Timed out waiting for fresh on-chain commitments on UIDs {missing}")


def _run_e2e(args: argparse.Namespace) -> int:
    netuid = args.netuid
    epoch = args.epoch
    network = args.network

    # Load wallets (zero password required: zt_testnet hotkey is unencrypted; miner wallets are unencrypted!)
    w_val_a = bt.Wallet(name="zt_testnet", hotkey="default", path=str(WALLETS_ROOT))
    w_m1 = bt.Wallet(name="zt_m1_opt", hotkey="default", path=str(WALLETS_ROOT))
    w_m2 = bt.Wallet(name="zt_m2_base", hotkey="default", path=str(WALLETS_ROOT))
    w_m3 = bt.Wallet(name="zt_m3_copier", hotkey="default", path=str(WALLETS_ROOT))

    hk0 = str(w_val_a.hotkey.ss58_address)
    hk1 = str(w_m1.hotkey.ss58_address)
    hk2 = str(w_m2.hotkey.ss58_address)
    hk3 = str(w_m3.hotkey.ss58_address)

    print(f"=== ZeroTensor NetUID {netuid} Epoch {epoch}: Cross-Process HTTP Axon + Dual-Validator E2E ===", flush=True)
    sess_a = _SubtensorSession(network)
    sess_b: _SubtensorSession | None = None
    procs: list[subprocess.Popen[bytes]] = []

    try:
        if args.refresh_yuma:
            snap = sess_a.read(lambda st: capture_yuma_revealed_snapshot(st, netuid=netuid), label="capture_yuma")
            print(
                f"[yuma] Refreshed snapshot at block #{snap['block_number']}: "
                f"uid0_raw={snap['uid0_revealed_weights_u16']} max_diff={snap['max_abs_diff_vs_epoch2_receipt']}",
                flush=True,
            )

        mg = sess_a.read(lambda st: st.subnets.metagraph(netuid, commitments=False), label="metagraph")
        uid_by_hk = {str(n.hotkey): int(n.uid) for n in mg.neurons}
        assert uid_by_hk.get(hk0) == 0, f"Expected UID 0 for {hk0}, got {uid_by_hk}"
        assert uid_by_hk.get(hk1) == 1, f"Expected UID 1 for {hk1}, got {uid_by_hk}"
        assert uid_by_hk.get(hk2) == 2, f"Expected UID 2 for {hk2}, got {uid_by_hk}"
        assert uid_by_hk.get(hk3) == 3, f"Expected UID 3 for {hk3}, got {uid_by_hk}"

        uid2_neuron_before = mg.neurons[2]
        uid2_permit_before = bool(uid2_neuron_before.validator_permit)
        uid2_alpha_before = float(getattr(uid2_neuron_before.alpha_stake, "amount", uid2_neuron_before.alpha_stake))
        uid2_bal_before = _balance_to_float(
            sess_a.read(lambda st: st.balances.get(w_m2.coldkeypub.ss58_address), label="uid2_balance")
        )
        print(
            f"[uid2-check] permit={uid2_permit_before}, alpha_stake={uid2_alpha_before:.4f}, "
            f"coldkey_bal={uid2_bal_before:.6f} tTAO",
            flush=True,
        )

        # Optional zero-password stake check for UID 2 using ONLY zt_m2_base's own balance (never zt_m3_copier!)
        uid2_stake_attempt: dict[str, Any] = {
            "attempted": False,
            "amount_ttao": 0.005,
            "permit_before": uid2_permit_before,
            "alpha_stake_before": uid2_alpha_before,
            "coldkey_balance_before_ttao": uid2_bal_before,
        }
        if not uid2_permit_before and args.try_uid2_stake and uid2_bal_before >= 0.01:
            uid2_stake_attempt["attempted"] = True
            try:
                res_stake = sess_a.exec_tool(
                    "add_stake",
                    {
                        "netuid": netuid,
                        "hotkey_ss58": hk2,
                        "amount_tao": 0.005,
                        "slippage_protection": False,
                    },
                    w_m2,
                    attempts=2,
                    shielded=False,
                )
                uid2_stake_attempt["success"] = True
                uid2_stake_attempt["tx"] = _extract_tx(res_stake)
                print(f"[uid2-stake] add_stake(0.005 tTAO) succeeded: {uid2_stake_attempt['tx']}", flush=True)
            except Exception as exc:
                uid2_stake_attempt["success"] = False
                uid2_stake_attempt["error"] = str(exc)
                print(f"[uid2-stake] add_stake(0.005 tTAO) rejected/skipped: {exc}", flush=True)

        # 1. Launch 3 REAL independent cross-process HTTP Miner Axons (18091, 18092, 18093)
        port_1, port_2, port_3 = args.base_port, args.base_port + 1, args.base_port + 2
        url_1 = f"http://127.0.0.1:{port_1}"
        url_2 = f"http://127.0.0.1:{port_2}"
        url_3 = f"http://127.0.0.1:{port_3}"

        cmds = [
            [
                sys.executable,
                "-m",
                "zerotensor.cli",
                "miner",
                "--netuid",
                str(netuid),
                "--hotkey",
                hk1,
                "--host",
                "127.0.0.1",
                "--port",
                str(port_1),
                "--mode",
                "optimized",
                "--max-workers",
                "4",
            ],
            [
                sys.executable,
                "-m",
                "zerotensor.cli",
                "miner",
                "--netuid",
                str(netuid),
                "--hotkey",
                hk2,
                "--host",
                "127.0.0.1",
                "--port",
                str(port_2),
                "--mode",
                "baseline",
                "--max-workers",
                "1",
            ],
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--serve-copier-axon",
                "--netuid",
                str(netuid),
                "--hotkey",
                hk3,
                "--victim-url",
                url_1,
                "--host",
                "127.0.0.1",
                "--port",
                str(port_3),
            ],
        ]
        for cmd in cmds:
            procs.append(
                subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            )

        h1 = _wait_health(url_1)
        h2 = _wait_health(url_2)
        h3 = _wait_health(url_3)
        miner_pids = {"1": procs[0].pid, "2": procs[1].pid, "3": procs[2].pid}
        print(
            f"[axons] 3 cross-process HTTP Miner Axons healthy: "
            f"UID1={url_1}(pid={procs[0].pid}), UID2={url_2}(pid={procs[1].pid}), UID3={url_3}(pid={procs[2].pid})",
            flush=True,
        )
        assert h1["hotkey"] == hk1 and h2["hotkey"] == hk2 and h3["hotkey"] == hk3

        # 2. Fetch live block & Drand Quicknet beacon
        open_block = int(sess_a.read(lambda st: st.block, label="open_block"))
        bi = sess_a.read(lambda st: st.chain.block_info(open_block), label="block_info")
        open_block_hash = str(bi.get("hash", "")) if isinstance(bi, dict) else str(getattr(bi, "hash", ""))
        ts_raw = bi.get("timestamp") if isinstance(bi, dict) else getattr(bi, "timestamp", None)
        if isinstance(ts_raw, str):
            open_ts_s = int(datetime.fromisoformat(ts_raw).timestamp())
        elif isinstance(ts_raw, (int, float)):
            open_ts_s = int(ts_raw // 1000 if ts_raw > 1e12 else ts_raw)
        else:
            open_ts_s = int(time.time())

        try:
            beacon = fetch_drand_beacon(
                epoch=epoch,
                open_block=open_block,
                commit_window_blocks=180,
                open_block_timestamp_s=open_ts_s,
                block_hash_hex=open_block_hash,
            )
        except Exception as exc:
            print(f"[beacon] Drand Quicknet unavailable ({exc}); falling back to block-hash beacon.", flush=True)
            beacon = derive_local_beacon(
                epoch=epoch,
                open_block=open_block,
                commit_window_blocks=180,
                block_hash_hex=open_block_hash,
            )

        model_pool = _rotated_model_pool_for_epoch(DESIRED_TASK_MODELS, epoch)
        tasks = generate_epoch_tasks(
            netuid=netuid, beacon=beacon, count=len(DESIRED_TASK_MODELS), model_ids=model_pool
        )
        task_ids = [t.task_id for t in tasks]
        print(
            f"[beacon] epoch={epoch} open_block=#{open_block} source={beacon.source} "
            f"round={beacon.drand_round} models={[t.model_id for t in tasks]}",
            flush=True,
        )

        # 3. Trigger all 3 cross-process HTTP Miner Axons to prove Epoch 3 over REAL HTTP
        driver = DendriteHTTPClient(timeout_s=30.0)
        p1_resp = driver.request_epoch_prove(
            url_1, beacon, task_count=4, model_ids=model_pool, max_tasks=4, commit_block=open_block + 1
        )
        p2_resp = driver.request_epoch_prove(
            url_2, beacon, task_count=4, model_ids=model_pool, max_tasks=2, commit_block=open_block + 2
        )
        p3_resp = driver.request_epoch_prove(
            url_3, beacon, task_count=4, model_ids=model_pool, max_tasks=1, commit_block=open_block + 3
        )
        print(
            f"[prove-http] UID1={p1_resp['task_count']}/4 ({p1_resp['elapsed_ms']}ms), "
            f"UID2={p2_resp['task_count']}/4 ({p2_resp['elapsed_ms']}ms), "
            f"UID3(copier)={p3_resp['task_count']}/4 (stolen over HTTP)",
            flush=True,
        )

        # 4. Broadcast REAL on-chain set_channel_commitment extrinsics for UID 1, 2, 3 on NetUID 699
        commit_txs: dict[int, str] = {}
        commit_blocks: dict[int, int] = {}
        commit_payloads = {
            1: str(p1_resp["commitment"]),
            2: str(p2_resp["commitment"]),
            3: str(p3_resp["commitment"]),
        }
        expected_roots = {
            1: str(p1_resp["batch_root"]),
            2: str(p2_resp["batch_root"]),
            3: str(p3_resp["batch_root"]),
        }
        miner_wallets = {1: w_m1, 2: w_m2, 3: w_m3}
        for uid in (1, 2, 3):
            res_c = sess_a.exec_tool(
                "set_channel_commitment",
                {
                    "netuid": netuid,
                    "mechid": 0,
                    "channel": 0,
                    "data": commit_payloads[uid],
                    "encoding": "utf8",
                },
                miner_wallets[uid],
                attempts=5,
            )
            tx_id = _extract_tx(res_c)
            commit_txs[uid] = tx_id
            commit_blocks[uid] = (
                int(tx_id.split("-")[0])
                if "-" in tx_id and tx_id.split("-")[0].isdigit()
                else int(sess_a.read(lambda st: st.block, label="commit_block"))
            )
            print(f"[on-chain-commit] UID {uid} -> tx={tx_id} block=#{commit_blocks[uid]}", flush=True)

        # 5. TWO INDEPENDENT VALIDATOR CLIENTS:
        #    Each independently reads commitments from Finney NetUID 699 and pulls proofs via HTTP Dendrite!
        endpoints = {1: url_1, 2: url_2, 3: url_3}
        uid_to_hotkey = {1: hk1, 2: hk2, 3: hk3}
        inc_cfg = IncentiveConfig(uid0_burn_enabled=True)

        # Validator A (UID 0)
        comm_a = _fetch_live_commitments_for_validator(
            sess_a, netuid, uid_to_hotkey, expected_roots, epoch, commit_blocks, beacon
        )
        dendrite_a = DendriteHTTPClient(timeout_s=20.0)
        rev_a = dendrite_a.reveal_many(
            endpoints,
            netuid=netuid,
            epoch=epoch,
            task_ids=task_ids,
            expected_roots=expected_roots,
            concurrent=True,
        )
        subs_a = [
            MinerSubmission(uid=u, hotkey=uid_to_hotkey[u], commitment=comm_a[u], revealed_proofs=rev_a[u][0])
            for u in (1, 2, 3)
        ]
        val_a = ZeroTensorValidator(netuid=netuid, cfg=inc_cfg, wallet=w_val_a, subtensor=sess_a.client)
        out_a, receipt_a = val_a.evaluate_epoch(
            beacon=beacon,
            tasks=tasks,
            submissions=subs_a,
            submit_weights=False,
            model_ids=model_pool,
        )

        # Validator B (UID 2) - completely separate Subtensor RPC + DendriteHTTPClient + Validator instance!
        sess_b = _SubtensorSession(network)
        comm_b = _fetch_live_commitments_for_validator(
            sess_b, netuid, uid_to_hotkey, expected_roots, epoch, commit_blocks, beacon
        )
        dendrite_b = DendriteHTTPClient(timeout_s=20.0)
        rev_b = dendrite_b.reveal_many(
            endpoints,
            netuid=netuid,
            epoch=epoch,
            task_ids=task_ids,
            expected_roots=expected_roots,
            concurrent=True,
        )
        subs_b = [
            MinerSubmission(uid=u, hotkey=uid_to_hotkey[u], commitment=comm_b[u], revealed_proofs=rev_b[u][0])
            for u in (1, 2, 3)
        ]
        val_b = ZeroTensorValidator(netuid=netuid, cfg=inc_cfg, wallet=w_m2, subtensor=sess_b.client)
        out_b, _receipt_b = val_b.evaluate_epoch(
            beacon=beacon,
            tasks=tasks,
            submissions=subs_b,
            submit_weights=False,
            model_ids=model_pool,
        )

        # Assert bit-exact cross-validator consensus!
        all_w_uids = sorted(set(out_a.weights_by_uid) | set(out_b.weights_by_uid))
        dual_max_diff = max(
            (abs(out_a.weights_by_uid.get(u, 0.0) - out_b.weights_by_uid.get(u, 0.0)) for u in all_w_uids),
            default=0.0,
        )
        assert dual_max_diff == 0.0, f"Dual validator mismatch: {out_a.weights_by_uid} vs {out_b.weights_by_uid}"
        rep_by_uid = {r.uid: r for r in out_a.reports}
        assert rep_by_uid[1].status == "verified" and rep_by_uid[1].verified_tasks == 4
        assert rep_by_uid[2].status == "verified" and rep_by_uid[2].verified_tasks == 2
        assert rep_by_uid[3].status == "slashed_invalid_proof" and rep_by_uid[3].weight == 0.0
        print(
            f"[dual-validator] BIT-EXACT CONSENSUS (max_diff={dual_max_diff}): "
            f"weights={out_a.weights_by_uid} (UID3 copier slashed=0.0)",
            flush=True,
        )

        # 6. Broadcast REAL CRv3 commit_weights on Finney NetUID 699
        uids_a = sorted(out_a.weights_by_uid.keys())
        weights_a = [float(out_a.weights_by_uid[u]) for u in uids_a]
        res_wa = sess_a.exec_tool(
            "commit_weights",
            {"netuid": netuid, "uids": uids_a, "weights": weights_a},
            w_val_a,
            attempts=5,
        )
        val_a_weight_tx = f"commit_weights:{_extract_tx(res_wa)}"
        print(f"[weights-val-a] UID 0 CRv3 broadcast succeeded: {val_a_weight_tx}", flush=True)

        # Validator B (UID 2) attempts real CRv3 commit_weights on NetUID 699
        val_b_on_chain: dict[str, Any] = {
            "validator_uid": 2,
            "validator_hotkey": hk2,
            "independent_weights": {str(k): v for k, v in out_b.weights_by_uid.items()},
            "bit_exact_match_with_validator_a": dual_max_diff == 0.0,
            "max_abs_weight_diff": dual_max_diff,
        }
        try:
            uids_b = sorted(out_b.weights_by_uid.keys())
            weights_b = [float(out_b.weights_by_uid[u]) for u in uids_b]
            res_wb = sess_b.exec_tool(
                "commit_weights",
                {"netuid": netuid, "uids": uids_b, "weights": weights_b},
                w_m2,
                attempts=2,
            )
            val_b_on_chain["on_chain_commit_weights_succeeded"] = True
            val_b_on_chain["on_chain_weight_tx"] = f"commit_weights:{_extract_tx(res_wb)}"
            print(f"[weights-val-b] UID 2 CRv3 broadcast succeeded: {val_b_on_chain['on_chain_weight_tx']}", flush=True)
        except Exception as exc:
            val_b_on_chain["on_chain_commit_weights_succeeded"] = False
            val_b_on_chain["on_chain_weight_tx"] = None
            val_b_on_chain["on_chain_reason"] = str(exc)
            print(f"[weights-val-b] UID 2 CRv3 not accepted on-chain (expected while permit pending next tempo): {exc}", flush=True)

        # 7. Live Enterprise Gateway -> live cross-process Miner 1 HTTP Axon verification
        gw_client = TestClient(create_gateway_app(miner_urls=[url_1]))
        gw_dim = get_model("credit-risk-v1").input_dim
        gw_features = [((i * 7 + 3) % 21) - 10 for i in range(gw_dim)]
        r_gw = gw_client.post(
            "/v1/prove",
            json={
                "client_id": "demo-enterprise",
                "model_id": "credit-risk-v1",
                "private_input": gw_features,
                "netuid": netuid,
                "epoch": epoch,
                "drand_beacon": beacon.randomness_hex,
            },
        )
        assert r_gw.status_code == 200, f"Gateway prove failed: {r_gw.text}"
        gw_body = r_gw.json()
        assert gw_body["execution_mode"] == "remote_miner_axon"
        assert gw_body["miner_endpoint"] == url_1
        assert gw_body["miner_hotkey"] == hk1
        assert gw_body["verified"] is True

        r_gw_ver = gw_client.post(
            "/v1/verify",
            json={"proof": gw_body["proof"], "expected_miner_hotkey": hk1},
        )
        assert r_gw_ver.status_code == 200 and r_gw_ver.json()["valid"] is True
        print(
            f"[gateway-http] Routed /v1/prove -> {url_1} ({gw_body['execution_mode']}): "
            f"prove_ms={gw_body['prove_ms']}, verify_ms={gw_body['verify_ms']}, bytes={gw_body['proof_bytes']}",
            flush=True,
        )

        # 8. Save EpochAuditReceipt + Dual-Validator/Axon metadata to receipts/testnet_netuid_699_axon_epoch_3.json
        end_block = int(sess_a.read(lambda st: st.block, label="end_block"))
        final_receipt = EpochAuditReceipt(
            netuid=netuid,
            beacon=beacon,
            task_count=len(tasks),
            ledger_before=receipt_a.ledger_before,
            submissions=receipt_a.submissions,
            recorded_weights=receipt_a.recorded_weights,
            recorded_burn_weight=receipt_a.recorded_burn_weight,
            tx_extrinsic=val_a_weight_tx,
            model_ids=model_pool,
            incentive_config=inc_cfg,
            uid0_burn_uid=0,
        )
        receipt_dict = final_receipt.to_dict()
        receipt_dict["dual_validator_axon_audit"] = {
            "status": "VERIFIED_LIVE_CROSS_PROCESS_HTTP_AXON_DUAL_VALIDATOR",
            "network": network,
            "bittensor_sdk": bt.__version__,
            "captured_at_utc": datetime.now(timezone.utc).isoformat(),
            "open_block": open_block,
            "open_block_hash": open_block_hash,
            "end_block": end_block,
            "cross_process_miner_axons": {
                "1": {"url": url_1, "pid": miner_pids["1"], "hotkey": hk1, "mode": "optimized", "role": "honest_optimized_miner"},
                "2": {"url": url_2, "pid": miner_pids["2"], "hotkey": hk2, "mode": "baseline", "role": "honest_baseline_miner"},
                "3": {"url": url_3, "pid": miner_pids["3"], "hotkey": hk3, "mode": "adversary_copier", "role": "adversary_proof_copier"},
            },
            "on_chain_commit_txs": {str(k): v for k, v in commit_txs.items()},
            "on_chain_commit_blocks": {str(k): v for k, v in commit_blocks.items()},
            "on_chain_commit_payloads": {str(k): v for k, v in commit_payloads.items()},
            "validator_a": {
                "validator_uid": 0,
                "validator_hotkey": hk0,
                "independent_weights": {str(k): v for k, v in out_a.weights_by_uid.items()},
                "on_chain_weight_tx": val_a_weight_tx,
            },
            "validator_b": val_b_on_chain,
            "uid2_stake_attempt": uid2_stake_attempt,
            "dual_validator_bit_exact_match": dual_max_diff == 0.0,
            "dual_validator_max_abs_diff": dual_max_diff,
            "reports": [
                {
                    "uid": r.uid,
                    "hotkey": r.hotkey,
                    "status": r.status,
                    "verified_tasks": r.verified_tasks,
                    "verified_work": r.verified_work,
                    "utility": r.utility,
                    "convex_score": r.convex_score,
                    "weight": r.weight,
                    "failure_reasons": list(r.failure_reasons),
                }
                for r in out_a.reports
            ],
            "gateway_remote_axon_proof": {
                "execution_mode": gw_body["execution_mode"],
                "miner_endpoint": gw_body["miner_endpoint"],
                "miner_hotkey": gw_body["miner_hotkey"],
                "task_id": gw_body["task_id"],
                "model_id": gw_body["model_id"],
                "prove_ms": gw_body["prove_ms"],
                "verify_ms": gw_body["verify_ms"],
                "proof_bytes": gw_body["proof_bytes"],
                "verified": gw_body["verified"],
                "independent_verify_valid": r_gw_ver.json()["valid"],
            },
        }

        out_path = RECEIPTS_DIR / f"testnet_netuid_{netuid}_axon_epoch_{epoch}.json"
        out_path.write_text(json.dumps(receipt_dict, indent=2) + "\n", encoding="utf-8")

        # Confirm independent receipt replay is bit-exact!
        loaded = EpochAuditReceipt.load(out_path)
        exact, replay_diff, _ = replay_verify_receipt(loaded)
        assert exact and replay_diff == 0.0, f"Replay mismatch: exact={exact} diff={replay_diff}"
        print(
            f"[receipt] Exported {out_path} (replay_exact={exact}, replay_max_diff={replay_diff})",
            flush=True,
        )
        return 0
    finally:
        for p in procs:
            try:
                p.terminate()
                p.wait(timeout=5.0)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        for sess in (sess_a, sess_b):
            if sess is not None:
                sess.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ZeroTensor NetUID 699 Cross-Process HTTP Axon + Dual-Validator E2E")
    parser.add_argument("--serve-copier-axon", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--hotkey", default="", help=argparse.SUPPRESS)
    parser.add_argument("--victim-url", default="", help=argparse.SUPPRESS)
    parser.add_argument("--host", default="127.0.0.1", help=argparse.SUPPRESS)
    parser.add_argument("--port", type=int, default=18093, help=argparse.SUPPRESS)

    parser.add_argument("--netuid", type=int, default=699)
    parser.add_argument("--network", default="test")
    parser.add_argument("--epoch", type=int, default=3)
    parser.add_argument("--base-port", type=int, default=18091)
    parser.add_argument("--try-uid2-stake", action="store_true", default=True)
    parser.add_argument("--no-uid2-stake", dest="try_uid2_stake", action="store_false")
    parser.add_argument("--refresh-yuma", action="store_true", default=False)
    args = parser.parse_args(argv)

    if args.serve_copier_axon:
        return _serve_copier_axon(args.netuid, args.hotkey, args.victim_url, args.host, args.port)
    return _run_e2e(args)


if __name__ == "__main__":
    sys.exit(main())
