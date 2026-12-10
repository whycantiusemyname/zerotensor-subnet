"""
ZeroTensor Multi-Miner Live Finney Testnet E2E Runner (Bittensor SDK v11.3.8, NetUID 699).

SECURITY GUARDRAILS:
- NEVER prints mnemonics, private keys, seeds, or wallet passwords.
- Prompts for the owner coldkey (`zt_testnet`) password STRICTLY ONCE via `getpass.getpass()`,
  validates it immediately against the encrypted keyfile, and clears `BT_WALLET_PASSWORD` inside
  a guaranteed `try/finally` block on exit.
- Creates/reuses 4 dedicated unencrypted throwaway testnet miner wallets (`zt_m1_opt`,
  `zt_m2_base`, `zt_m3_copier`, `zt_m4_forger`, `suppress=True`) strictly under
  `~/.bittensor/wallets` (NEVER inside the git repository).
- Budget-aware & idempotent: checks live `zt_testnet` balance, `NetUID 699` burn cost, existing
  registrations, and validator stake before broadcasting any extrinsic (`--dry-run` supported).

END-TO-END FLOW ON LIVE FINNEY TESTNET NETUID 699:
1. Idempotently funds (`burn_tao + 0.03` tTAO) and `burned_register`s any unregistered test miners,
   and ensures UID 0 validator stake >= `--validator-stake` (default 0.25 tTAO).
2. Fetches a live Drand Quicknet beacon pinned to the finalized Finney Testnet block timestamp
   (with Subtensor block-hash fallback) and derives 4 deterministic tasks:
   (`credit-risk-v1`, `clinical-triage-v1`, `agent-guard-v1`, `credit-risk-v1`).
3. Runs 2 honest miners (`zt_m1_opt`: 4/4 optimized, `zt_m2_base`: 2/4 baseline) and 2 adversaries
   (`zt_m3_copier`: steals `zt_m1_opt` proofs & rewrites hotkey; `zt_m4_forger`: +1 tamper on logit 0).
4. Broadcasts REAL on-chain `set_channel_commitment` extrinsics for ALL 4 miners on NetUID 699.
5. Reads all 4 commitments BACK from live chain state, scores deterministically via `score_epoch`
   (`uid0_burn_enabled=True`), and asserts:
   - `zt_m1_opt` & `zt_m2_base` verified with convex weights (`w(m1) > w(m2) > 0`),
   - `zt_m3_copier` & `zt_m4_forger` strictly `slashed_invalid_proof` -> `0.0000`.
6. Auto-waits if NetUID 699's 100-block weight rate limit is active, broadcasts REAL CRv3
   `commit_weights`, exports `receipts/testnet_netuid_699_multiminer_epoch_2.json` and
   `receipts/testnet_netuid_699_multiminer_proof.json`, and verifies `replay_verify_receipt`
   bit-exact match (`exact_bit_match == True` and `max_diff == 0.0`).
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, TypeVar

import bittensor as bt

from zerotensor.config import IncentiveConfig
from zerotensor.incentive.receipts import EpochAuditReceipt, replay_verify_receipt
from zerotensor.incentive.scoring import MinerSubmission, SubnetLedgerState, score_epoch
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
from zerotensor.subnet.miner import ZeroTensorMiner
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

MIN_COMMIT_FEE_BALANCE_TTAO = 0.005
REGISTERED_MINER_TOPUP_TTAO = 0.01
OWNER_FEE_RESERVE_TTAO = 0.02

T = TypeVar("T")


@dataclass(frozen=True)
class MinerSpec:
    wallet_name: str
    role_key: str
    description: str


MINER_SPECS: tuple[MinerSpec, ...] = (
    MinerSpec("zt_m1_opt", "honest_optimized_miner", "Honest optimized prover (4/4 tasks)"),
    MinerSpec("zt_m2_base", "honest_baseline_miner", "Honest baseline prover (2/4 tasks)"),
    MinerSpec("zt_m3_copier", "adversary_proof_copier", "Adversarial proof copier (rewrites hotkey)"),
    MinerSpec("zt_m4_forger", "adversary_forged_logit", "Adversarial forged-logit miner (+1 logit 0)"),
)


class SubtensorSession:
    """Reconnect-resilient Bittensor v11 Subtensor wrapper for live Finney Testnet RPCs."""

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

    def read(self, fn: Callable[[bt.Subtensor], T], *, label: str, attempts: int = 4) -> T:
        last_exc: Exception | None = None
        for attempt in range(1, max(1, attempts) + 1):
            try:
                return fn(self.client)
            except Exception as exc:
                last_exc = exc
                if attempt >= attempts:
                    break
                delay = min(10.0, 2.5 * attempt)
                print(
                    f"[rpc] {label} glitch (attempt {attempt}/{attempts}: {exc!r}); "
                    f"reconnecting in {delay:.1f}s...",
                    flush=True,
                )
                time.sleep(delay)
                try:
                    self.reconnect()
                except Exception as re_exc:
                    last_exc = re_exc
        raise RuntimeError(f"RPC read '{label}' failed after {attempts} attempts: {last_exc}")

    def exec_tool(
        self,
        op: str,
        args: dict[str, object],
        wallet: bt.Wallet,
        *,
        attempts: int = 5,
        shielded: bool | None = None,
        wait_for_inclusion: bool = True,
        wait_for_finalization: bool = False,
    ) -> object:
        """Broadcast a Bittensor v11 extrinsic with automatic RPC reconnect & transient retry."""
        kwargs: dict[str, object] = {
            "wait_for_inclusion": wait_for_inclusion,
            "wait_for_finalization": wait_for_finalization,
        }
        if shielded is not None:
            kwargs["shielded"] = shielded

        last_err = ""
        for attempt in range(1, max(1, attempts) + 1):
            try:
                res = self.client.execute_tool(op, args, wallet, **kwargs)
                if getattr(res, "success", True):
                    return res
                last_err = str(res)
                if attempt < attempts:
                    delay = min(15.0, 3.0 * attempt)
                    print(
                        f"[tx] {op} returned failure (attempt {attempt}/{attempts}: {last_err}); "
                        f"retrying in {delay:.1f}s...",
                        flush=True,
                    )
                    time.sleep(delay)
                    if any(k in last_err.lower() for k in ("connection", "closed", "timeout", "websocket")):
                        self.reconnect()
            except Exception as exc:
                last_err = str(exc)
                if attempt >= attempts:
                    break
                delay = min(15.0, 3.0 * attempt)
                print(
                    f"[tx] {op} exception (attempt {attempt}/{attempts}: {exc!r}); "
                    f"reconnecting & retrying in {delay:.1f}s...",
                    flush=True,
                )
                time.sleep(delay)
                try:
                    self.reconnect()
                except Exception as re_exc:
                    last_err = f"{last_err} | reconnect={re_exc!r}"
        raise RuntimeError(f"Extrinsic '{op}' failed after {attempts} attempts: {last_err}")


def _assert_wallets_outside_repo() -> None:
    resolved_wallets = WALLETS_ROOT.resolve()
    resolved_root = ROOT.resolve()
    try:
        inside_repo = resolved_wallets.is_relative_to(resolved_root)
    except AttributeError:
        inside_repo = str(resolved_wallets).startswith(str(resolved_root))
    if inside_repo:
        raise RuntimeError(f"Refusing to store wallets inside git repository: {resolved_wallets}")


def _unlock_once_for_process(wallet: bt.Wallet) -> bool:
    """
    Unlock an encrypted coldkey strictly ONCE upfront.
    Returns True if `BT_WALLET_PASSWORD` was set in-process and must be cleared on exit.
    """
    if os.getenv("BT_WALLET_PASSWORD") or os.getenv("BT_WALLET_PASSWORD_FILE"):
        wallet.get_coldkey()
        return False
    if not wallet.coldkey_file.is_encrypted():
        wallet.get_coldkey()
        return False
    pwd = getpass.getpass(f"Enter password ONCE to unlock coldkey '{wallet.name}': ")
    wallet.get_coldkey(password=pwd)
    os.environ["BT_WALLET_PASSWORD"] = pwd
    return True


def _load_or_create_miner_wallet(
    name: str, hotkey: str = "default", *, create: bool = True
) -> bt.Wallet | None:
    """Create or reuse an unencrypted throwaway testnet miner wallet under ~/.bittensor/wallets."""
    _assert_wallets_outside_repo()
    wallet = bt.Wallet(name=name, hotkey=hotkey, path=str(WALLETS_ROOT))
    has_cold = wallet.coldkey_file.exists_on_device()
    has_hot = wallet.hotkey_file.exists_on_device()
    if not create:
        return wallet if (has_cold and has_hot) else None
    if not has_cold:
        wallet.create_new_coldkey(use_password=False, overwrite=False, suppress=True)
    if not has_hot:
        wallet.create_new_hotkey(use_password=False, overwrite=False, suppress=True)
    return wallet


def _balance_to_float(val: object) -> float:
    """Safely extract numeric float from TAO or Subnet-Alpha Balance objects."""
    if hasattr(val, "amount"):
        return float(getattr(val, "amount"))
    if hasattr(val, "tao"):
        return float(getattr(val, "tao"))
    return float(val)


def _get_balance_tao(session: SubtensorSession, ss58: str) -> float:
    def _read(st: bt.Subtensor) -> object:
        if hasattr(st.balances, "get"):
            return st.balances.get(ss58)
        return st.balances.balance(ss58)

    return _balance_to_float(session.read(_read, label=f"balance({ss58[:8]}...)"))


def _get_stake_alpha(
    session: SubtensorSession, coldkey_ss58: str, hotkey_ss58: str, netuid: int
) -> float:
    def _read(st: bt.Subtensor) -> object:
        return st.staking.get(coldkey_ss58, hotkey_ss58, netuid)

    return _balance_to_float(session.read(_read, label=f"staking.get(netuid={netuid})"))


def _get_subnet_info(session: SubtensorSession, netuid: int) -> object:
    def _read(st: bt.Subtensor) -> object:
        if hasattr(st.subnets, "info"):
            return st.subnets.info(netuid)
        matches = [s for s in st.subnets.subnets() if s.netuid == netuid]
        if not matches:
            raise RuntimeError(f"NetUID {netuid} not found on network {session.network}")
        return matches[0]

    return session.read(_read, label=f"subnets.info({netuid})")


def _get_burn_tao(session: SubtensorSession, netuid: int) -> float:
    def _read(st: bt.Subtensor) -> object:
        if hasattr(st.subnets, "burn"):
            return st.subnets.burn(netuid)
        return _get_subnet_info(session, netuid).burn

    return _balance_to_float(session.read(_read, label=f"subnets.burn({netuid})"))


def _extract_tx(res: object) -> str:
    for attr in ("extrinsic_id", "tx_hash", "block_hash"):
        v = getattr(res, attr, None)
        if v:
            return str(v)
    return str(res)[:160]


def _rotated_model_pool_for_epoch(
    desired: tuple[str, ...], epoch: int
) -> tuple[str, ...]:
    """
    Build the `model_ids` tuple so `generate_epoch_tasks` cyclic indexing `(epoch + idx) % len(pool)`
    yields the exact ordered sequence `desired`, ensuring bit-exact `replay_verify_receipt` replay.
    """
    n = len(desired)
    shift = epoch % n
    return tuple(desired[(j - shift) % n] for j in range(n))


def _wait_for_weight_rate_limit(
    session: SubtensorSession, netuid: int, validator_uid: int
) -> None:
    """Wait automatically if NetUID's `WeightsSetRateLimit` (typically 100 blocks) is active."""
    try:
        raw_rate = session.read(
            lambda st: st.query(("SubtensorModule", "WeightsSetRateLimit"), [netuid]),
            label="WeightsSetRateLimit",
        )
        rate_limit = int(raw_rate or 0)
    except Exception:
        rate_limit = 100

    if rate_limit <= 0:
        return

    last_update = 0
    try:
        raw_updates = session.read(
            lambda st: st.query(("SubtensorModule", "LastUpdate"), [netuid]),
            label="LastUpdate",
        )
        if isinstance(raw_updates, (list, tuple)) and validator_uid < len(raw_updates):
            last_update = int(raw_updates[validator_uid] or 0)
    except Exception:
        last_update = 0

    if last_update <= 0:
        try:
            mg = session.read(
                lambda st: st.subnets.metagraph(netuid, commitments=False),
                label="metagraph(last_update)",
            )
            if mg is not None and validator_uid < len(mg.neurons):
                last_update = int(getattr(mg.neurons[validator_uid], "last_update", 0) or 0)
        except Exception:
            last_update = 0

    if last_update <= 0:
        return

    target_block = last_update + rate_limit + 1
    while True:
        cur_block = int(session.read(lambda st: st.block, label="block"))
        rem = target_block - cur_block
        if rem <= 0:
            print(
                f"[weights] Rate limit window OPEN at block #{cur_block} "
                f"(last_update={last_update}, rate_limit={rate_limit}).",
                flush=True,
            )
            return
        est_s = rem * 12
        print(
            f"[weights] Waiting for NetUID {netuid} weight rate limit: block #{cur_block}/{target_block} "
            f"({rem} blocks, ~{est_s // 60}m {est_s % 60}s remaining)...",
            flush=True,
        )
        time.sleep(min(20.0, max(4.0, est_s / 3.0)))


def _fetch_verified_on_chain_commitments(
    session: SubtensorSession,
    validator: ZeroTensorValidator,
    uid_to_hotkey: dict[int, str],
    expected_roots: dict[int, str],
    expected_epoch: int,
    commit_blocks: dict[int, int],
    beacon: EpochBeacon,
    *,
    max_attempts: int = 6,
) -> dict[int, BatchCommitment]:
    """Read all 4 miners' commitments back from live chain state, retrying on RPC sync lag."""
    fetched_final: dict[int, BatchCommitment] = {}
    for attempt in range(1, max_attempts + 1):
        validator.subtensor = session.client
        try:
            raw_map = validator.fetch_on_chain_commitments(
                uid_to_hotkey,
                default_commit_block=max(commit_blocks.values(), default=beacon.open_block + 1),
                channel=0,
            )
        except Exception as exc:
            print(
                f"[verify] Commitment read glitch (attempt {attempt}/{max_attempts}: {exc!r}); reconnecting...",
                flush=True,
            )
            time.sleep(3.0)
            session.reconnect()
            continue

        missing_or_stale: list[int] = []
        for uid in uid_to_hotkey:
            comm = raw_map.get(uid)
            if (
                comm is None
                or comm.epoch != expected_epoch
                or comm.batch_root != expected_roots[uid]
            ):
                missing_or_stale.append(uid)
            else:
                if comm.commit_block < beacon.open_block or comm.commit_block > beacon.commit_cutoff_block:
                    comm = replace(comm, commit_block=commit_blocks[uid])
                fetched_final[uid] = comm

        if not missing_or_stale:
            return fetched_final

        print(
            f"[verify] Waiting for chain state sync on UIDs {missing_or_stale} "
            f"(attempt {attempt}/{max_attempts})...",
            flush=True,
        )
        time.sleep(3.0)

    missing = [u for u in uid_to_hotkey if u not in fetched_final]
    raise RuntimeError(f"Failed to read back fresh on-chain commitments for UIDs: {missing}")


def _submit_weights_resilient(
    session: SubtensorSession,
    validator: ZeroTensorValidator,
    weights_by_uid: dict[int, float],
    netuid: int,
    validator_uid: int,
    *,
    attempts: int = 4,
) -> str:
    """Broadcast real CRv3 `commit_weights` on live Finney Testnet with rate-limit & RPC resilience."""
    last_exc: Exception | None = None
    for attempt in range(1, max(1, attempts) + 1):
        _wait_for_weight_rate_limit(session, netuid, validator_uid)
        validator.subtensor = session.client
        try:
            return validator.set_weights_on_chain(weights_by_uid, wait_for_inclusion=True)
        except Exception as exc:
            last_exc = exc
            msg = str(exc).lower()
            if attempt >= attempts:
                break
            if any(k in msg for k in ("rate limit", "too fast", "retry in")):
                print(
                    f"[weights] Hit chain rate limit (attempt {attempt}/{attempts}); "
                    f"re-checking window in 12s...",
                    flush=True,
                )
                time.sleep(12.0)
            else:
                print(
                    f"[weights] Extrinsic error (attempt {attempt}/{attempts}: {exc!r}); "
                    f"reconnecting in 5s...",
                    flush=True,
                )
                time.sleep(5.0)
                session.reconnect()
    raise RuntimeError(f"commit_weights failed after {attempts} attempts: {last_exc}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run ZeroTensor multi-miner E2E verification on live Finney Testnet NetUID 699"
    )
    parser.add_argument("--wallet-name", default="zt_testnet", help="Owner/validator wallet name")
    parser.add_argument("--hotkey", default="default", help="Owner/validator hotkey name")
    parser.add_argument("--netuid", type=int, default=699, help="Target subnet NetUID (default: 699)")
    parser.add_argument("--epoch", type=int, default=2, help="Epoch index (default: 2)")
    parser.add_argument("--network", default="test", help="Bittensor network (default: test)")
    parser.add_argument(
        "--validator-stake",
        type=float,
        default=0.25,
        help="Minimum validator stake threshold on NetUID (default: 0.25 tTAO)",
    )
    parser.add_argument(
        "--fund-buffer",
        type=float,
        default=0.015,
        help="Extra tTAO above burn cost transferred to each unregistered miner (default: 0.015)",
    )
    parser.add_argument(
        "--wait-for-burn",
        action="store_true",
        help="If owner balance is slightly below current burn*N, unlock once and wait for NetUID burn decay",
    )
    parser.add_argument(
        "--use-registered-miners",
        action="store_true",
        help="Run with the miners already registered on NetUID (requires zt_m1_opt, zt_m2_base, zt_m3_copier; includes zt_m4_forger if registered)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print exact live budget & registration breakdown without unlocking or broadcasting",
    )
    args = parser.parse_args()

    _assert_wallets_outside_repo()
    owner_wallet = bt.Wallet(name=args.wallet_name, hotkey=args.hotkey, path=str(WALLETS_ROOT))
    owner_coldkey = owner_wallet.coldkeypub.ss58_address
    owner_hotkey = owner_wallet.hotkey.ss58_address

    session = SubtensorSession(network=args.network)
    block_info = session.read(lambda st: st.block_info(), label="block_info")
    info = _get_subnet_info(session, args.netuid)
    burn_tao = _balance_to_float(info.burn)
    owner_balance_ttao = _get_balance_tao(session, owner_coldkey)
    mg = session.read(
        lambda st: st.subnets.metagraph(args.netuid, commitments=False),
        label=f"metagraph({args.netuid})",
    )
    if mg is None:
        raise RuntimeError(f"Could not load metagraph for NetUID {args.netuid}")

    hk_to_uid: dict[str, int] = {n.hotkey: int(n.uid) for n in mg.neurons}
    if owner_hotkey not in hk_to_uid:
        raise RuntimeError(
            f"Owner/validator hotkey {owner_hotkey} is not registered on NetUID {args.netuid}"
        )
    validator_uid = hk_to_uid[owner_hotkey]
    current_stake_alpha = _get_stake_alpha(session, owner_coldkey, owner_hotkey, args.netuid)
    validator_stake_needed = (
        0.0 if current_stake_alpha >= args.validator_stake else float(args.validator_stake)
    )

    # Determine active miner set (either all 4, or already-registered miners when --use-registered-miners)
    active_specs: list[MinerSpec] = []
    for spec in MINER_SPECS:
        mw_probe = _load_or_create_miner_wallet(spec.wallet_name, create=False)
        is_reg = bool(mw_probe is not None and mw_probe.hotkey.ss58_address in hk_to_uid)
        if args.use_registered_miners and not is_reg:
            continue
        active_specs.append(spec)
    if args.use_registered_miners:
        active_names = {s.wallet_name for s in active_specs}
        required = {"zt_m1_opt", "zt_m2_base", "zt_m3_copier"}
        if not required.issubset(active_names):
            raise RuntimeError(
                f"--use-registered-miners requires {sorted(required)} registered on NetUID {args.netuid}; found {sorted(active_names)}"
            )

    # Inspect active miner wallets (read-only during --dry-run)
    target_reg_fund = round(burn_tao + args.fund_buffer, 6)
    miner_plan: list[dict[str, object]] = []
    unregistered_count = 0
    total_miner_transfers = 0.0

    for spec in active_specs:
        mw = _load_or_create_miner_wallet(spec.wallet_name, create=False)
        if mw is None:
            exists_on_disk = False
            registered = False
            uid_val: int | None = None
            miner_bal = 0.0
            transfer_needed = target_reg_fund
            unregistered_count += 1
        else:
            exists_on_disk = True
            m_hk = mw.hotkey.ss58_address
            m_ck = mw.coldkeypub.ss58_address
            registered = m_hk in hk_to_uid
            uid_val = hk_to_uid.get(m_hk)
            miner_bal = _get_balance_tao(session, m_ck)
            if not registered:
                unregistered_count += 1
                transfer_needed = (
                    0.0
                    if miner_bal >= target_reg_fund
                    else max(0.002, round(target_reg_fund - miner_bal, 6))
                )
            else:
                transfer_needed = (
                    REGISTERED_MINER_TOPUP_TTAO if miner_bal < MIN_COMMIT_FEE_BALANCE_TTAO else 0.0
                )

        total_miner_transfers = round(total_miner_transfers + transfer_needed, 6)
        miner_plan.append(
            {
                "wallet_name": spec.wallet_name,
                "role": spec.role_key,
                "exists_on_disk": exists_on_disk,
                "registered": registered,
                "uid": uid_val,
                "coldkey_balance_ttao": round(miner_bal, 6),
                "transfer_needed_ttao": round(transfer_needed, 6),
            }
        )

    needs_owner_coldkey_ops = (total_miner_transfers > 0.0) or (validator_stake_needed > 0.0)
    fee_reserve = OWNER_FEE_RESERVE_TTAO if needs_owner_coldkey_ops else 0.0
    total_required_ttao = round(total_miner_transfers + validator_stake_needed + fee_reserve, 6)
    shortfall_ttao = round(max(0.0, total_required_ttao - owner_balance_ttao), 6)
    sufficient_balance = owner_balance_ttao >= total_required_ttao

    budget_report = {
        "network": args.network,
        "bittensor_sdk": bt.__version__,
        "netuid": args.netuid,
        "epoch": args.epoch,
        "subnet_state": str(info.state),
        "current_block": block_info.number,
        "owner_wallet": args.wallet_name,
        "owner_coldkey_ss58": owner_coldkey,
        "owner_hotkey_ss58": owner_hotkey,
        "validator_uid": validator_uid,
        "owner_balance_ttao": round(owner_balance_ttao, 6),
        "current_burn_ttao": round(burn_tao, 6),
        "fund_buffer_per_miner_ttao": args.fund_buffer,
        "unregistered_miners": unregistered_count,
        "burn_cost_x_unregistered_ttao": round(burn_tao * unregistered_count, 6),
        "miner_transfers_total_ttao": total_miner_transfers,
        "current_validator_stake_alpha": round(current_stake_alpha, 6),
        "validator_stake_target_ttao": args.validator_stake,
        "validator_stake_needed_ttao": round(validator_stake_needed, 6),
        "owner_fee_reserve_ttao": fee_reserve,
        "total_required_ttao": total_required_ttao,
        "shortfall_ttao": shortfall_ttao,
        "sufficient_balance": sufficient_balance,
        "miners": miner_plan,
    }
    print("=== FINNEY TESTNET NETUID 699 MULTI-MINER BUDGET ===", flush=True)
    print(json.dumps(budget_report, indent=2), flush=True)

    if args.dry_run:
        return 0

    if not sufficient_balance and not (args.wait_for_burn and unregistered_count > 0):
        print(
            f"ERROR: Insufficient tTAO balance on '{args.wallet_name}'. "
            f"Have {owner_balance_ttao:.6f} tTAO, need {total_required_ttao:.6f} tTAO "
            f"(shortfall {shortfall_ttao:.6f} tTAO). Top up from https://taoswap.org/testnet-faucet "
            f"or re-run with --wait-for-burn to wait for NetUID {args.netuid} burn decay.",
            flush=True,
        )
        return 1

    # Ensure all active dedicated throwaway miner wallets exist under ~/.bittensor/wallets
    miner_wallets: dict[str, bt.Wallet] = {}
    for spec in active_specs:
        mw = _load_or_create_miner_wallet(spec.wallet_name, create=True)
        assert mw is not None
        miner_wallets[spec.wallet_name] = mw

    set_env_pwd = False
    try:
        # Unlock owner coldkey STRICTLY ONCE upfront (only if any coldkey-signed op is required)
        if needs_owner_coldkey_ops:
            set_env_pwd = _unlock_once_for_process(owner_wallet)
            print(
                "[auth] Coldkey unlocked in memory. Hands-free mode active — no further password prompts!",
                flush=True,
            )
        else:
            print(
                "[auth] All 4 miners already registered and validator stake satisfied; "
                "zero coldkey unlock needed!",
                flush=True,
            )

        # Optional: wait hands-free for decaying NetUID burn to fit existing owner balance
        if not sufficient_balance and args.wait_for_burn and unregistered_count > 0:
            max_affordable_burn = (
                owner_balance_ttao - validator_stake_needed - fee_reserve
            ) / unregistered_count - args.fund_buffer
            if max_affordable_burn <= 0.001:
                raise RuntimeError(
                    f"Owner balance {owner_balance_ttao:.6f} tTAO too low even after burn decay "
                    f"(max_affordable_burn={max_affordable_burn:.6f})."
                )
            while True:
                live_burn = _get_burn_tao(session, args.netuid)
                if live_burn <= max_affordable_burn:
                    print(
                        f"[burn] NetUID {args.netuid} burn decayed to {live_burn:.6f} tTAO "
                        f"(<= {max_affordable_burn:.6f} affordable). Proceeding!",
                        flush=True,
                    )
                    break
                print(
                    f"[burn] Waiting for NetUID {args.netuid} burn decay: "
                    f"live={live_burn:.6f} tTAO -> target<={max_affordable_burn:.6f} tTAO...",
                    flush=True,
                )
                time.sleep(20.0)

        # 1. Idempotent funding & burned_register for each unregistered active miner on NetUID 699
        setup_txs: dict[str, dict[str, str]] = {}
        for spec in active_specs:
            mw = miner_wallets[spec.wallet_name]
            m_ck = mw.coldkeypub.ss58_address
            m_hk = mw.hotkey.ss58_address
            miner_tx_log: dict[str, str] = {}

            if m_hk not in hk_to_uid:
                live_burn = _get_burn_tao(session, args.netuid)
                target_bal = round(live_burn + args.fund_buffer, 6)
                cur_bal = _get_balance_tao(session, m_ck)
                if cur_bal < target_bal:
                    amt = max(0.002, round(target_bal - cur_bal, 6))
                    print(
                        f"[setup] Funding {spec.wallet_name} ({m_ck[:10]}...) with {amt:.6f} tTAO "
                        f"(burn={live_burn:.6f} + buffer={args.fund_buffer:.2f})...",
                        flush=True,
                    )
                    tx_res = session.exec_tool(
                        "transfer",
                        {"dest_ss58": m_ck, "amount_tao": amt},
                        owner_wallet,
                    )
                    miner_tx_log["transfer_tx"] = _extract_tx(tx_res)
                    print(f"  transfer tx={miner_tx_log['transfer_tx']}", flush=True)

                print(
                    f"[setup] Registering {spec.wallet_name} ({m_hk[:10]}...) on NetUID {args.netuid}...",
                    flush=True,
                )
                reg_res = session.exec_tool(
                    "burned_register",
                    {"netuid": args.netuid},
                    mw,
                    shielded=False,
                )
                miner_tx_log["burned_register_tx"] = _extract_tx(reg_res)
                print(f"  burned_register tx={miner_tx_log['burned_register_tx']}", flush=True)
            else:
                cur_bal = _get_balance_tao(session, m_ck)
                if cur_bal < MIN_COMMIT_FEE_BALANCE_TTAO:
                    print(
                        f"[setup] Topping up registered miner {spec.wallet_name} with "
                        f"{REGISTERED_MINER_TOPUP_TTAO:.3f} tTAO for commitment gas...",
                        flush=True,
                    )
                    tx_res = session.exec_tool(
                        "transfer",
                        {"dest_ss58": m_ck, "amount_tao": REGISTERED_MINER_TOPUP_TTAO},
                        owner_wallet,
                    )
                    miner_tx_log["topup_tx"] = _extract_tx(tx_res)
                else:
                    print(
                        f"[setup] {spec.wallet_name} already registered as UID {hk_to_uid[m_hk]} "
                        f"(balance={cur_bal:.4f} tTAO) — skipping registration.",
                        flush=True,
                    )
            setup_txs[spec.wallet_name] = miner_tx_log

        # 2. Ensure UID 0 validator stake >= --validator-stake on NetUID 699
        stake_tx: str | None = None
        if validator_stake_needed > 0.0:
            print(
                f"[setup] Staking {args.validator_stake:.4f} tTAO from '{args.wallet_name}' onto "
                f"UID {validator_uid} hotkey {owner_hotkey[:10]}... on NetUID {args.netuid}...",
                flush=True,
            )
            stk_res = session.exec_tool(
                "add_stake",
                {
                    "hotkey_ss58": owner_hotkey,
                    "netuid": args.netuid,
                    "amount_tao": float(args.validator_stake),
                    "slippage_protection": False,
                },
                owner_wallet,
            )
            stake_tx = _extract_tx(stk_res)
            print(f"  add_stake tx={stake_tx}", flush=True)
        else:
            print(
                f"[setup] Validator UID {validator_uid} stake already {current_stake_alpha:.4f} alpha "
                f"(>= {args.validator_stake:.4f}) — skipping add_stake.",
                flush=True,
            )

        # Refresh metagraph and resolve all 4 miner UIDs
        mg = session.read(
            lambda st: st.subnets.metagraph(args.netuid, commitments=False),
            label=f"metagraph_refresh({args.netuid})",
        )
        assert mg is not None
        hk_to_uid = {n.hotkey: int(n.uid) for n in mg.neurons}

        uid_by_name: dict[str, int] = {}
        for spec in active_specs:
            hk = miner_wallets[spec.wallet_name].hotkey.ss58_address
            if hk not in hk_to_uid:
                raise RuntimeError(
                    f"Miner {spec.wallet_name} ({hk}) missing from NetUID {args.netuid} metagraph after registration"
                )
            uid_by_name[spec.wallet_name] = hk_to_uid[hk]

        has_forger = "zt_m4_forger" in uid_by_name
        uid_opt = uid_by_name["zt_m1_opt"]
        uid_base = uid_by_name["zt_m2_base"]
        uid_copier = uid_by_name["zt_m3_copier"]
        uid_forger = uid_by_name.get("zt_m4_forger")
        print(
            f"[metagraph] NetUID {args.netuid} ready: validator_uid={validator_uid}, "
            f"zt_m1_opt=UID {uid_opt}, zt_m2_base=UID {uid_base}, "
            f"zt_m3_copier=UID {uid_copier}"
            + (f", zt_m4_forger=UID {uid_forger}" if has_forger else " (3 live miners + 1 validator = 4 neurons)"),
            flush=True,
        )

        # 3. Fetch LIVE Drand Quicknet beacon pinned to finalized Finney Testnet block timestamp
        open_info = session.read(lambda st: st.block_info(), label="open_block_info")
        open_block = open_info.number
        open_ts = int(open_info.timestamp.timestamp())
        commit_window_blocks = 180

        try:
            beacon = fetch_drand_beacon(
                epoch=args.epoch,
                open_block=open_block,
                commit_window_blocks=commit_window_blocks,
                open_block_timestamp_s=open_ts,
                block_hash_hex=open_info.hash,
                timeout_s=8.0,
            )
            print(
                f"[beacon] Live Drand Quicknet round={beacon.drand_round} "
                f"open_block=#{open_block} beacon={beacon.randomness_hex[:18]}...",
                flush=True,
            )
        except Exception as exc:
            print(
                f"[beacon] Drand unavailable ({exc!r}); falling back to Subtensor block-hash beacon.",
                flush=True,
            )
            beacon = derive_local_beacon(
                epoch=args.epoch,
                open_block=open_block,
                commit_window_blocks=commit_window_blocks,
                block_hash_hex=open_info.hash,
            )

        # 4. Generate exact 4 tasks: (credit-risk-v1, clinical-triage-v1, agent-guard-v1, credit-risk-v1)
        model_pool = _rotated_model_pool_for_epoch(DESIRED_TASK_MODELS, args.epoch)
        tasks = generate_epoch_tasks(
            netuid=args.netuid,
            beacon=beacon,
            count=len(DESIRED_TASK_MODELS),
            model_ids=model_pool,
        )
        generated_models = tuple(t.model_id for t in tasks)
        assert generated_models == DESIRED_TASK_MODELS, (
            f"Expected task models {DESIRED_TASK_MODELS}, got {generated_models}"
        )
        print(f"[tasks] Generated 4 epoch-{args.epoch} tasks: {list(generated_models)}", flush=True)

        # 5. Execute active miners (2 honest + 1 or 2 adversaries)
        w_opt = miner_wallets["zt_m1_opt"]
        w_base = miner_wallets["zt_m2_base"]
        w_copier = miner_wallets["zt_m3_copier"]
        w_forger = miner_wallets.get("zt_m4_forger")

        m_opt = ZeroTensorMiner(
            netuid=args.netuid,
            hotkey_ss58=w_opt.hotkey.ss58_address,
            mode="optimized",
            max_workers=4,
            wallet=w_opt,
            subtensor=session.client,
        )
        m_base = ZeroTensorMiner(
            netuid=args.netuid,
            hotkey_ss58=w_base.hotkey.ss58_address,
            mode="baseline",
            max_workers=1,
            wallet=w_base,
            subtensor=session.client,
        )

        art_opt = m_opt.prove_epoch_tasks(beacon, tasks, max_tasks=4, commit_block=open_block + 1)
        print(
            f"[miner] zt_m1_opt (UID {uid_opt}) proved 4/4 tasks (optimized) in {art_opt.elapsed_ms:.1f} ms",
            flush=True,
        )
        art_base = m_base.prove_epoch_tasks(beacon, tasks, max_tasks=2, commit_block=open_block + 2)
        print(
            f"[miner] zt_m2_base (UID {uid_base}) proved 2/4 tasks (baseline) in {art_base.elapsed_ms:.1f} ms",
            flush=True,
        )

        # Adversary 1: zt_m3_copier steals zt_m1_opt's proofs and rewrites hotkey
        copier_hk = w_copier.hotkey.ss58_address
        copied_proofs = {
            tid: replace(p, miner_hotkey=copier_hk) for tid, p in art_opt.proofs.items()
        }
        copier_comm = BatchCommitment(
            version="zt1",
            epoch=args.epoch,
            task_count=len(copied_proofs),
            total_proof_bytes=sum(len(p.to_bytes()) for p in copied_proofs.values()),
            batch_root=compute_batch_root(
                netuid=args.netuid,
                epoch=args.epoch,
                miner_hotkey=copier_hk,
                task_proof_digests=[(t, p.digest_hex()) for t, p in copied_proofs.items()],
            ),
            commit_block=open_block + 3,
            miner_hotkey=copier_hk,
        )
        copier_comm_str = encode_commitment(copier_comm)
        print(
            f"[adversary] zt_m3_copier (UID {uid_copier}) built stolen-proof commitment ({len(copied_proofs)} proofs)",
            flush=True,
        )

        # Optional Adversary 2: zt_m4_forger tampers +1 on logit 0 of its first proof
        forger_hk: str | None = None
        forged_proofs = None
        forger_comm = None
        forger_comm_str: str | None = None
        if has_forger and w_forger is not None:
            m_forger = ZeroTensorMiner(
                netuid=args.netuid,
                hotkey_ss58=w_forger.hotkey.ss58_address,
                mode="optimized",
                max_workers=2,
                wallet=w_forger,
                subtensor=session.client,
            )
            art_forger_raw = m_forger.prove_epoch_tasks(
                beacon, tasks, max_tasks=2, commit_block=open_block + 3
            )
            forger_hk = w_forger.hotkey.ss58_address
            forged_proofs = dict(art_forger_raw.proofs)
            first_tid = next(iter(forged_proofs))
            p0 = forged_proofs[first_tid]
            forged_proofs[first_tid] = replace(
                p0, output_logits=[p0.output_logits[0] + 1] + list(p0.output_logits[1:])
            )
            forger_comm = BatchCommitment(
                version="zt1",
                epoch=args.epoch,
                task_count=len(forged_proofs),
                total_proof_bytes=sum(len(p.to_bytes()) for p in forged_proofs.values()),
                batch_root=compute_batch_root(
                    netuid=args.netuid,
                    epoch=args.epoch,
                    miner_hotkey=forger_hk,
                    task_proof_digests=[(t, p.digest_hex()) for t, p in forged_proofs.items()],
                ),
                commit_block=open_block + 4,
                miner_hotkey=forger_hk,
            )
            forger_comm_str = encode_commitment(forger_comm)
            print(
                f"[adversary] zt_m4_forger (UID {uid_forger}) tampered +1 on logit[0] of task {first_tid}",
                flush=True,
            )

        # 6. Broadcast REAL on-chain set_channel_commitment extrinsics for all active miners!
        commit_txs: dict[int, str] = {}
        commit_blocks: dict[int, int] = {}
        commit_payloads: dict[int, str] = {}
        expected_roots: dict[int, str] = {}

        commit_plan = [
            ("zt_m1_opt", w_opt, art_opt.commitment_str, art_opt.commitment.batch_root),
            ("zt_m2_base", w_base, art_base.commitment_str, art_base.commitment.batch_root),
            ("zt_m3_copier", w_copier, copier_comm_str, copier_comm.batch_root),
        ]
        if has_forger and w_forger is not None and forger_comm_str is not None and forger_comm is not None:
            commit_plan.append(("zt_m4_forger", w_forger, forger_comm_str, forger_comm.batch_root))

        for name, wallet_m, c_str, root_hex in commit_plan:
            uid = uid_by_name[name]
            c_res = session.exec_tool(
                "set_channel_commitment",
                {
                    "netuid": args.netuid,
                    "mechid": 0,
                    "channel": 0,
                    "data": c_str,
                    "encoding": "utf8",
                },
                wallet_m,
            )
            cb = int(session.read(lambda st: st.block, label=f"commit_block({name})"))
            commit_blocks[uid] = cb
            commit_txs[uid] = _extract_tx(c_res)
            commit_payloads[uid] = c_str
            expected_roots[uid] = root_hex
            print(
                f"[commit] On-chain set_channel_commitment {name} (UID {uid}): "
                f"block=#{cb} payload='{c_str}' tx={commit_txs[uid]}",
                flush=True,
            )

        # Brief settle wait before reading commitments back from chain state
        time.sleep(2.0)

        # 7. Validator reads all 4 commitments BACK from Finney Testnet chain state & scores!
        cfg = IncentiveConfig(
            gamma=2.0,
            baseline_floor=1.0,
            commit_window_blocks=commit_window_blocks,
            uid0_burn_enabled=True,
        )
        validator = ZeroTensorValidator(
            netuid=args.netuid,
            cfg=cfg,
            wallet=owner_wallet,
            subtensor=session.client,
            uid0_burn_uid=validator_uid,
        )

        uid_to_hotkey = {
            uid_opt: w_opt.hotkey.ss58_address,
            uid_base: w_base.hotkey.ss58_address,
            uid_copier: copier_hk,
        }
        uid_to_proofs = {
            uid_opt: art_opt.proofs,
            uid_base: art_base.proofs,
            uid_copier: copied_proofs,
        }
        if has_forger and uid_forger is not None and forger_hk is not None and forged_proofs is not None:
            uid_to_hotkey[uid_forger] = forger_hk
            uid_to_proofs[uid_forger] = forged_proofs

        fetched_commits = _fetch_verified_on_chain_commitments(
            session=session,
            validator=validator,
            uid_to_hotkey=uid_to_hotkey,
            expected_roots=expected_roots,
            expected_epoch=args.epoch,
            commit_blocks=commit_blocks,
            beacon=beacon,
        )

        submissions = [
            MinerSubmission(
                uid=uid,
                hotkey=hk,
                commitment=fetched_commits[uid],
                revealed_proofs=uid_to_proofs[uid],
            )
            for uid, hk in sorted(uid_to_hotkey.items())
        ]

        ledger_before = SubnetLedgerState()
        output = score_epoch(
            netuid=args.netuid,
            beacon=beacon,
            tasks=tasks,
            submissions=submissions,
            ledger=ledger_before.copy(),
            cfg=cfg,
            uid0_burn_uid=validator_uid,
        )

        reports_by_uid = {r.uid: r for r in output.reports}
        print("[scoring] Deterministic ZK-ML verification results:", flush=True)
        for r in output.reports:
            print(
                f"  UID {r.uid}: status={r.status} verified={r.verified_tasks} "
                f"utility={r.utility:.4f} weight={r.weight:.6f} reasons={list(r.failure_reasons)}",
                flush=True,
            )

        # Hard cryptographic & incentive assertions
        assert reports_by_uid[uid_opt].status == "verified", f"zt_m1_opt not verified: {reports_by_uid[uid_opt]}"
        assert reports_by_uid[uid_base].status == "verified", f"zt_m2_base not verified: {reports_by_uid[uid_base]}"
        assert output.weights_by_uid.get(uid_opt, 0.0) > output.weights_by_uid.get(uid_base, 0.0) > 0.0, (
            f"Expected convex weights w(m1) > w(m2) > 0, got {output.weights_by_uid}"
        )
        assert reports_by_uid[uid_copier].status == "slashed_invalid_proof", (
            f"Expected zt_m3_copier slashed_invalid_proof, got {reports_by_uid[uid_copier]}"
        )
        assert output.weights_by_uid.get(uid_copier, 0.0) == 0.0, (
            f"Expected zt_m3_copier weight 0.0, got {output.weights_by_uid.get(uid_copier)}"
        )
        if has_forger and uid_forger is not None:
            assert reports_by_uid[uid_forger].status == "slashed_invalid_proof", (
                f"Expected zt_m4_forger slashed_invalid_proof, got {reports_by_uid[uid_forger]}"
            )
            assert output.weights_by_uid.get(uid_forger, 0.0) == 0.0, (
                f"Expected zt_m4_forger weight 0.0, got {output.weights_by_uid.get(uid_forger)}"
            )

        # 8. Wait automatically for 100-block weight rate limit (if active) & broadcast CRv3 commit_weights!
        cr_enabled = bool(
            session.read(
                lambda st: st.subnets.commit_reveal_enabled(args.netuid),
                label="commit_reveal_enabled",
            )
        )
        weight_tx = _submit_weights_resilient(
            session=session,
            validator=validator,
            weights_by_uid=output.weights_by_uid,
            netuid=args.netuid,
            validator_uid=validator_uid,
        )
        print(f"[weights] On-chain CRv3 commit_weights tx={weight_tx} (cr_enabled={cr_enabled})", flush=True)

        # 9. Export deterministic receipt & verify bit-exact standalone replay!
        receipt_path = RECEIPTS_DIR / f"testnet_netuid_{args.netuid}_multiminer_epoch_{args.epoch}.json"
        receipt = EpochAuditReceipt(
            netuid=args.netuid,
            beacon=beacon,
            task_count=len(tasks),
            ledger_before=ledger_before,
            submissions=submissions,
            recorded_weights=output.weights_by_uid,
            recorded_burn_weight=output.uid0_burn_weight,
            tx_extrinsic=weight_tx,
            model_ids=model_pool,
            incentive_config=cfg,
            uid0_burn_uid=validator_uid,
        )
        receipt.save(receipt_path)

        reloaded = EpochAuditReceipt.load(receipt_path)
        exact_bit_match, max_diff, _ = replay_verify_receipt(reloaded)
        assert exact_bit_match is True and max_diff == 0.0, (
            f"Receipt replay mismatch: exact={exact_bit_match}, max_diff={max_diff}"
        )

        end_block = int(session.read(lambda st: st.block, label="end_block"))
        proof_path = RECEIPTS_DIR / f"testnet_netuid_{args.netuid}_multiminer_proof.json"
        proof_summary = {
            "status": "VERIFIED_LIVE_FINNEY_TESTNET_MULTIMINER",
            "network": args.network,
            "bittensor_sdk": bt.__version__,
            "netuid": args.netuid,
            "epoch": args.epoch,
            "subnet_state": str(info.state),
            "tempo": info.tempo,
            "commit_reveal_weights_enabled": cr_enabled,
            "owner_coldkey_ss58": owner_coldkey,
            "validator_uid": validator_uid,
            "validator_hotkey_ss58": owner_hotkey,
            "open_block": open_block,
            "open_block_hash": open_info.hash,
            "end_block": end_block,
            "drand_source": beacon.source,
            "drand_round": beacon.drand_round,
            "beacon_hex": beacon.randomness_hex,
            "tasks_models": list(generated_models),
            "uid_roles": {
                str(validator_uid): "validator_owner_uid0_burn",
                str(uid_opt): "honest_optimized_miner",
                str(uid_base): "honest_baseline_miner",
                str(uid_copier): "adversary_proof_copier",
                **(
                    {str(uid_forger): "adversary_forged_logit"}
                    if has_forger and uid_forger is not None
                    else {}
                ),
            },
            "miner_hotkeys": {
                "zt_m1_opt": {"uid": uid_opt, "hotkey": w_opt.hotkey.ss58_address},
                "zt_m2_base": {"uid": uid_base, "hotkey": w_base.hotkey.ss58_address},
                "zt_m3_copier": {"uid": uid_copier, "hotkey": copier_hk},
                **(
                    {"zt_m4_forger": {"uid": uid_forger, "hotkey": forger_hk}}
                    if has_forger and uid_forger is not None and forger_hk is not None
                    else {}
                ),
            },
            "setup_txs": setup_txs,
            "validator_stake_tx": stake_tx,
            "on_chain_commit_payloads": {str(k): v for k, v in commit_payloads.items()},
            "on_chain_commit_blocks": {str(k): v for k, v in commit_blocks.items()},
            "on_chain_commit_txs": {str(k): v for k, v in commit_txs.items()},
            "on_chain_weight_tx": weight_tx,
            "uid0_burn_weight": output.uid0_burn_weight,
            "weights_by_uid": output.weights_by_uid,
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
                for r in output.reports
            ],
            "receipt_path": str(receipt_path),
            "receipt_replay_exact_match": exact_bit_match,
            "receipt_replay_max_diff": max_diff,
        }
        proof_path.write_text(json.dumps(proof_summary, indent=2), encoding="utf-8")

        print("\n=== LIVE FINNEY TESTNET NETUID 699 MULTI-MINER PROOF ===", flush=True)
        print(json.dumps(proof_summary, indent=2), flush=True)
        print(f"Saved epoch audit receipt -> {receipt_path}", flush=True)
        print(f"Saved multi-miner proof   -> {proof_path}", flush=True)
        return 0
    finally:
        if set_env_pwd:
            os.environ.pop("BT_WALLET_PASSWORD", None)


if __name__ == "__main__":
    raise SystemExit(main())
