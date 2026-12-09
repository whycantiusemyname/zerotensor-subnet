"""
ZeroTensor End-to-End Localnet Verification Script (Bittensor v11.3.8 + Docker `subtensor-localnet:devnet`).

Proves the complete real Bittensor on-chain lifecycle against `ws://127.0.0.1:9944`:
1. Connects to live `ghcr.io/raofoundation/subtensor-localnet:devnet`.
2. Creates ephemeral localnet dev wallets strictly inside `/tmp/zt_localnet_wallets_*` (NEVER in git!).
3. Funds wallets from `//Alice`, registers a brand-new subnet (`register_subnet`), sets on-chain
   identity `"ZeroTensor"`, activates emission (`start_call`), enables `yuma3_enabled` +
   `commit_reveal_weights_enabled`, and registers 5 distinct neurons:
   - UID 0: Validator / Subnet Owner / Automatic Burn Target (`//Alice`)
   - UID 1: Honest Optimized Miner (4 ZK-ML tasks)
   - UID 2: Honest Baseline Miner (2 ZK-ML tasks)
   - UID 3: Adversarial Proof Copier (steals UID 1's proofs)
   - UID 4: Adversarial Forged-Logit Miner (flips +1 on logit 0)
4. All 4 miners publish REAL on-chain channel commitments (`set_channel_commitment`) on localnet!
5. Validator reads those exact commitments BACK from Subtensor chain state, runs 100% deterministic
   cryptographic verification of every proof, slashes UID 3 & UID 4 to 0.0000, submits on-chain
   weights (`commit_weights` / `set_weights`), exports `receipts/localnet_e2e_epoch_1.json`,
   and runs standalone `replay_verify_receipt` proving **0.00000000** weight mismatch!
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from dataclasses import replace
from pathlib import Path

import bittensor as bt

from zerotensor.config import IncentiveConfig
from zerotensor.incentive.receipts import replay_verify_receipt
from zerotensor.incentive.scoring import MinerSubmission
from zerotensor.protocol.commitment import (
    BatchCommitment,
    compute_batch_root,
    decode_commitment,
    encode_commitment,
)
from zerotensor.protocol.drand import derive_local_beacon, generate_epoch_tasks
from zerotensor.subnet.miner import ZeroTensorMiner
from zerotensor.subnet.validator import ZeroTensorValidator

ROOT = Path(__file__).resolve().parents[1]
RECEIPTS_DIR = ROOT / "receipts"
RECEIPTS_DIR.mkdir(parents=True, exist_ok=True)


def _create_wallet(base_dir: str, name: str, uri: str | None = None) -> bt.Wallet:
    w = bt.Wallet(name=name, hotkey="default", path=base_dir)
    if uri is not None:
        kp = bt.sp_core.Keypair.create_from_uri(uri)
        w._set_coldkey(kp, encrypt=False, overwrite=True, save_coldkey_to_env=False, coldkey_password=None)
        w._set_coldkeypub(kp, overwrite=True)
        w._set_hotkey(kp, encrypt=False, overwrite=True, save_hotkey_to_env=False, hotkey_password=None)
        w._set_hotkeypub(kp, overwrite=True)
    else:
        w.create_new_coldkey(use_password=False, overwrite=True, suppress=True)
        w.create_new_hotkey(use_password=False, overwrite=True, suppress=True)
    return w


def _wait_for_node(endpoint: str, timeout_s: float = 60.0) -> bt.Subtensor:
    t0 = time.time()
    last_err: Exception | None = None
    while time.time() - t0 < timeout_s:
        try:
            st = bt.Subtensor(network=endpoint)
            blk = st.block
            if blk >= 1:
                return st
        except Exception as exc:
            last_err = exc
        time.sleep(1.0)
    raise RuntimeError(f"Localnet node {endpoint} did not come up within {timeout_s}s: {last_err}")


def _extract_receipt_str(res: object) -> str:
    for attr in ("extrinsic_id", "tx_hash", "block_hash"):
        v = getattr(res, attr, None)
        if v:
            return str(v)
    return str(res)[:160]


def _exec_retry(
    subtensor: bt.Subtensor,
    op: str,
    args: dict[str, object],
    wallet: bt.Wallet,
    attempts: int = 5,
    shielded: bool | None = None,
) -> object:
    """Execute a Bittensor v11 tool with retry on fast-blocks era/finalization lag."""
    last_err: str = ""
    kwargs: dict[str, object] = {"wait_for_inclusion": True, "wait_for_finalization": False}
    if shielded is not None:
        kwargs["shielded"] = shielded
    for i in range(attempts):
        try:
            res = subtensor.execute_tool(op, args, wallet, **kwargs)
            if getattr(res, "success", True):
                return res
            last_err = str(res)
            time.sleep(1.0 * (i + 1))
        except Exception as exc:
            last_err = str(exc)
            time.sleep(1.0 * (i + 1))
    raise RuntimeError(f"{op} failed after {attempts} attempts: {last_err}")


def main() -> int:
    endpoint = sys.argv[1] if len(sys.argv) > 1 else "ws://127.0.0.1:9944"
    print(f"[ZeroTensor Localnet E2E] Connecting to {endpoint} ...", flush=True)
    subtensor = _wait_for_node(endpoint)
    start_info = subtensor.block_info()
    print(
        f"[ZeroTensor Localnet E2E] Connected! block={start_info.number} hash={start_info.hash[:18]}...",
        flush=True,
    )

    with tempfile.TemporaryDirectory(prefix="zt_localnet_wallets_") as wdir:
        alice = _create_wallet(wdir, "alice", uri="//Alice")
        miner_opt_w = _create_wallet(wdir, "miner_opt")
        miner_base_w = _create_wallet(wdir, "miner_base")
        atk_copier_w = _create_wallet(wdir, "atk_copier")
        atk_forger_w = _create_wallet(wdir, "atk_forger")

        # 1. Fund wallets from //Alice
        print("[ZeroTensor Localnet E2E] Funding 4 miner wallets from //Alice ...", flush=True)
        for label, w in [
            ("miner_opt", miner_opt_w),
            ("miner_base", miner_base_w),
            ("atk_copier", atk_copier_w),
            ("atk_forger", atk_forger_w),
        ]:
            res = subtensor.execute_tool(
                "transfer",
                {"dest_ss58": w.coldkeypub.ss58_address, "amount_tao": 50.0},
                alice,
            )
            print(f"  Funded {label} ({w.coldkeypub.ss58_address[:10]}...): {_extract_receipt_str(res)}", flush=True)

        # 2. Register a brand-new ZeroTensor subnet
        before_netuids = {s.netuid for s in subtensor.subnets.subnets()}
        reg_res = subtensor.execute_tool("register_subnet", {}, alice)
        after_netuids = {s.netuid for s in subtensor.subnets.subnets()}
        created = sorted(after_netuids - before_netuids)
        netuid = created[-1] if created else max(after_netuids)
        print(
            f"[ZeroTensor Localnet E2E] Registered ZeroTensor subnet netuid={netuid}: {_extract_receipt_str(reg_res)}",
            flush=True,
        )

        # Set on-chain identity + hyperparameters + start_call
        try:
            id_res = subtensor.execute_tool(
                "set_subnet_identity",
                {
                    "netuid": netuid,
                    "subnet_name": "ZeroTensor",
                    "description": "Verifiable Zero-Knowledge ML Inference Subnet (secp256k1 Pedersen + Libra ZK-Sumcheck)",
                },
                alice,
            )
            print(f"  set_subnet_identity: {_extract_receipt_str(id_res)}", flush=True)
        except Exception as exc:
            print(f"  set_subnet_identity note: {exc}", flush=True)

        for hp_name, hp_val in [
            ("min_allowed_weights", 1),
            ("commit_reveal_weights_enabled", True),
            ("yuma3_enabled", True),
        ]:
            try:
                hp_res = subtensor.execute_tool(
                    "set_hyperparameter",
                    {"netuid": netuid, "name": hp_name, "value": hp_val},
                    alice,
                )
                print(f"  set_hyperparameter({hp_name}={hp_val}): {_extract_receipt_str(hp_res)}", flush=True)
            except Exception as exc:
                print(f"  set_hyperparameter({hp_name}) note: {exc}", flush=True)

        try:
            sc_res = subtensor.execute_tool("start_call", {"netuid": netuid}, alice)
            print(f"  start_call(netuid={netuid}): {_extract_receipt_str(sc_res)}", flush=True)
        except Exception as exc:
            print(f"  start_call note: {exc}", flush=True)

        # 3. Register all 4 miners (Alice is already UID 0 as subnet owner)
        for label, w in [
            ("miner_opt", miner_opt_w),
            ("miner_base", miner_base_w),
            ("atk_copier", atk_copier_w),
            ("atk_forger", atk_forger_w),
        ]:
            r = _exec_retry(subtensor, "burned_register", {"netuid": netuid}, w, shielded=False)
            print(f"  burned_register {label}: {_extract_receipt_str(r)}", flush=True)
            time.sleep(0.5)

        # Stake Alice on netuid to ensure validator permit
        try:
            stk = _exec_retry(
                subtensor,
                "add_stake",
                {
                    "hotkey_ss58": alice.hotkey.ss58_address,
                    "netuid": netuid,
                    "amount_tao": 50.0,
                    "slippage_protection": False,
                },
                alice,
            )
            print(f"  add_stake validator (Alice): {_extract_receipt_str(stk)}", flush=True)
        except Exception as exc:
            print(f"  add_stake note: {exc}", flush=True)

        mg = subtensor.subnets.metagraph(netuid)
        hk_to_uid = {n.hotkey: int(n.uid) for n in mg.neurons}
        print(
            f"[ZeroTensor Localnet E2E] Metagraph netuid={netuid}: n={len(hk_to_uid)}, uids={sorted(hk_to_uid.values())}",
            flush=True,
        )

        # 4. Derive epoch beacon pinned to live Subtensor block hash
        open_info = subtensor.block_info()
        open_block = open_info.number
        beacon = derive_local_beacon(
            epoch=1,
            open_block=open_block,
            commit_window_blocks=300,
            block_hash_hex=open_info.hash,
        )
        tasks = generate_epoch_tasks(netuid=netuid, beacon=beacon, count=4, model_ids=("credit-risk-v1",))

        # 5. Miners generate REAL ZK-ML proofs
        m_opt = ZeroTensorMiner(
            netuid=netuid,
            hotkey_ss58=miner_opt_w.hotkey.ss58_address,
            mode="optimized",
            wallet=miner_opt_w,
            subtensor=subtensor,
        )
        m_base = ZeroTensorMiner(
            netuid=netuid,
            hotkey_ss58=miner_base_w.hotkey.ss58_address,
            mode="baseline",
            wallet=miner_base_w,
            subtensor=subtensor,
        )
        m_forger = ZeroTensorMiner(
            netuid=netuid,
            hotkey_ss58=atk_forger_w.hotkey.ss58_address,
            mode="optimized",
            wallet=atk_forger_w,
            subtensor=subtensor,
        )

        art_opt = m_opt.prove_epoch_tasks(beacon, tasks, max_tasks=4, commit_block=open_block + 5)
        art_base = m_base.prove_epoch_tasks(beacon, tasks, max_tasks=2, commit_block=open_block + 15)
        art_forger_raw = m_forger.prove_epoch_tasks(beacon, tasks, max_tasks=2, commit_block=open_block + 8)

        # Build adversarial Proof Copier payload (steals miner_opt's proofs & rewrites hotkey)
        copied_proofs = {
            tid: replace(p, miner_hotkey=atk_copier_w.hotkey.ss58_address)
            for tid, p in art_opt.proofs.items()
        }
        copier_comm = BatchCommitment(
            version="zt1",
            epoch=1,
            task_count=len(copied_proofs),
            total_proof_bytes=sum(len(p.to_bytes()) for p in copied_proofs.values()),
            batch_root=compute_batch_root(
                netuid=netuid,
                epoch=1,
                miner_hotkey=atk_copier_w.hotkey.ss58_address,
                task_proof_digests=[(t, p.digest_hex()) for t, p in copied_proofs.items()],
            ),
            commit_block=open_block + 10,
            miner_hotkey=atk_copier_w.hotkey.ss58_address,
        )

        # Build adversarial Forged Logit payload (+1 tamper on logit 0)
        forged_proofs = dict(art_forger_raw.proofs)
        tid0 = next(iter(forged_proofs))
        p0 = forged_proofs[tid0]
        forged_proofs[tid0] = replace(
            p0, output_logits=[p0.output_logits[0] + 1] + list(p0.output_logits[1:])
        )
        forger_comm = BatchCommitment(
            version="zt1",
            epoch=1,
            task_count=len(forged_proofs),
            total_proof_bytes=sum(len(p.to_bytes()) for p in forged_proofs.values()),
            batch_root=compute_batch_root(
                netuid=netuid,
                epoch=1,
                miner_hotkey=atk_forger_w.hotkey.ss58_address,
                task_proof_digests=[(t, p.digest_hex()) for t, p in forged_proofs.items()],
            ),
            commit_block=open_block + 8,
            miner_hotkey=atk_forger_w.hotkey.ss58_address,
        )

        # Publish ALL 4 miners' commitments ON-CHAIN via v11 set_channel_commitment!
        commit_txs: dict[int, str] = {}
        commit_blocks: dict[int, int] = {}
        for label, w, c_str in [
            ("miner_opt", miner_opt_w, art_opt.commitment_str),
            ("miner_base", miner_base_w, art_base.commitment_str),
            ("atk_copier", atk_copier_w, encode_commitment(copier_comm)),
            ("atk_forger", atk_forger_w, encode_commitment(forger_comm)),
        ]:
            uid = hk_to_uid[w.hotkey.ss58_address]
            c_res = _exec_retry(
                subtensor,
                "set_channel_commitment",
                {"netuid": netuid, "mechid": 0, "channel": 0, "data": c_str, "encoding": "utf8"},
                w,
            )
            cb = subtensor.block
            commit_blocks[uid] = cb
            commit_txs[uid] = _extract_receipt_str(c_res)
            print(
                f"  on-chain set_channel_commitment uid={uid} ({label}): block={cb} payload='{c_str}' tx={commit_txs[uid]}",
                flush=True,
            )

        # 6. Validator reads commitments BACK from Subtensor chain state & verifies all proofs!
        cfg = IncentiveConfig(gamma=2.0, baseline_floor=0.5, commit_window_blocks=300)
        validator = ZeroTensorValidator(
            netuid=netuid,
            cfg=cfg,
            wallet=alice,
            subtensor=subtensor,
            uid0_burn_uid=hk_to_uid[alice.hotkey.ss58_address],
        )

        uid_to_hotkey = {
            hk_to_uid[miner_opt_w.hotkey.ss58_address]: miner_opt_w.hotkey.ss58_address,
            hk_to_uid[miner_base_w.hotkey.ss58_address]: miner_base_w.hotkey.ss58_address,
            hk_to_uid[atk_copier_w.hotkey.ss58_address]: atk_copier_w.hotkey.ss58_address,
            hk_to_uid[atk_forger_w.hotkey.ss58_address]: atk_forger_w.hotkey.ss58_address,
        }
        uid_to_proofs = {
            hk_to_uid[miner_opt_w.hotkey.ss58_address]: art_opt.proofs,
            hk_to_uid[miner_base_w.hotkey.ss58_address]: art_base.proofs,
            hk_to_uid[atk_copier_w.hotkey.ss58_address]: copied_proofs,
            hk_to_uid[atk_forger_w.hotkey.ss58_address]: forged_proofs,
        }

        fetched_commits = validator.fetch_on_chain_commitments(
            uid_to_hotkey, default_commit_block=open_block + 10, channel=0
        )
        submissions: list[MinerSubmission] = []
        for uid, hk in uid_to_hotkey.items():
            comm = fetched_commits[uid]
            assert comm is not None, f"On-chain commitment missing for uid={uid}"
            # Pin exact observed commit block if channel_commitment didn't return block number
            if comm.commit_block == open_block + 10:
                comm = replace(comm, commit_block=commit_blocks[uid])
            submissions.append(
                MinerSubmission(uid=uid, hotkey=hk, commitment=comm, revealed_proofs=uid_to_proofs[uid])
            )

        receipt_file = RECEIPTS_DIR / "localnet_e2e_epoch_1.json"
        output, receipt = validator.evaluate_epoch(
            beacon=beacon,
            tasks=tasks,
            submissions=submissions,
            receipt_path=receipt_file,
            submit_weights=True,
            wait_for_inclusion=True,
            model_ids=("credit-risk-v1",),
        )

        # 7. Independent third-party bit-exact receipt replay verification!
        exact_match, max_diff, _ = replay_verify_receipt(receipt, cfg=cfg)
        assert exact_match and max_diff == 0.0, f"Receipt replay mismatch: {max_diff}"

        uid_opt = hk_to_uid[miner_opt_w.hotkey.ss58_address]
        uid_base = hk_to_uid[miner_base_w.hotkey.ss58_address]
        uid_copier = hk_to_uid[atk_copier_w.hotkey.ss58_address]
        uid_forger = hk_to_uid[atk_forger_w.hotkey.ss58_address]

        assert output.weights_by_uid.get(uid_copier, 0.0) == 0.0
        assert output.weights_by_uid.get(uid_forger, 0.0) == 0.0
        assert output.weights_by_uid.get(uid_opt, 0.0) > output.weights_by_uid.get(uid_base, 0.0) > 0.0

        end_block = subtensor.block
        cr_enabled = bool(subtensor.subnets.commit_reveal_enabled(netuid))
        proof_summary = {
            "status": "PASSED",
            "bittensor_sdk": bt.__version__,
            "endpoint": endpoint,
            "netuid": netuid,
            "commit_reveal_weights_enabled": cr_enabled,
            "start_block": start_info.number,
            "open_block": open_block,
            "end_block": end_block,
            "beacon_hex": beacon.randomness_hex,
            "weights_by_uid": output.weights_by_uid,
            "uid_roles": {
                str(hk_to_uid[alice.hotkey.ss58_address]): "validator_owner_uid0_burn",
                str(uid_opt): "honest_optimized_miner",
                str(uid_base): "honest_baseline_miner",
                str(uid_copier): "adversary_proof_copier",
                str(uid_forger): "adversary_forged_logit",
            },
            "on_chain_commit_txs": {str(k): v for k, v in commit_txs.items()},
            "reports": [
                {
                    "uid": r.uid,
                    "status": r.status,
                    "verified_tasks": r.verified_tasks,
                    "utility": r.utility,
                    "weight": r.weight,
                    "failure_reasons": list(r.failure_reasons),
                }
                for r in output.reports
            ],
            "on_chain_weight_tx": receipt.tx_extrinsic,
            "receipt_path": str(receipt_file),
            "receipt_replay_exact_match": exact_match,
            "receipt_replay_max_diff": max_diff,
        }
        (RECEIPTS_DIR / "localnet_e2e_proof.json").write_text(
            json.dumps(proof_summary, indent=2), encoding="utf-8"
        )
        print("\n=== ZEROTENSOR LOCALNET E2E PROOF ===")
        print(json.dumps(proof_summary, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
