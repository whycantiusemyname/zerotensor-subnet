"""
ZeroTensor Safe Bittensor Finney Testnet Deployment Script (Bittensor SDK v11.3.8).

SECURITY GUARDRAILS:
- NEVER prints mnemonics, private keys, seeds, or wallet passwords.
- Prompts for coldkey password STRICTLY ONCE via `getpass.getpass()`, validates it immediately
  against the encrypted keyfile, holds it in-process only inside `try/finally` (wiped on exit),
  so waiting for `NetworkRateLimit` and broadcasting all 5 setup extrinsics requires ZERO
  additional password prompts!
- Verifies balance >= subnet lock cost before broadcasting any extrinsic.
- Auto-waits for Finney Testnet's global `NetworkRateLimit` window and retries cleanly if
  another builder claims the exact same block.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import time
from pathlib import Path

import bittensor as bt

ROOT = Path(__file__).resolve().parents[1]
RECEIPTS_DIR = ROOT / "receipts"
RECEIPTS_DIR.mkdir(parents=True, exist_ok=True)


def _unlock_once_for_process(wallet: bt.Wallet) -> bool:
    """
    Unlock an encrypted coldkey strictly ONCE upfront.
    Returns True if `BT_WALLET_PASSWORD` was set in-process and must be cleared on exit.
    """
    if os.getenv("BT_WALLET_PASSWORD") or os.getenv("BT_WALLET_PASSWORD_FILE"):
        wallet.get_coldkey()
        return False
    # If keyfile is unencrypted, get_coldkey(password=None) succeeds without prompt
    if not wallet.coldkey_file.is_encrypted():
        wallet.get_coldkey()
        return False
    pwd = getpass.getpass(f"Enter password ONCE to unlock coldkey '{wallet.name}': ")
    # Fail fast right now if password is wrong (before waiting for registration window!)
    wallet.get_coldkey(password=pwd)
    os.environ["BT_WALLET_PASSWORD"] = pwd
    return True


def _get_window_target_block(subtensor: bt.Subtensor) -> int | None:
    try:
        rate = int(subtensor.query(("SubtensorModule", "NetworkRateLimit")) or 0)
        subnets = subtensor.subnets.subnets()
        if rate <= 0 or not subnets:
            return None
        last_netuid = max(s.netuid for s in subnets)
        mg = subtensor.subnets.metagraph(last_netuid, commitments=False)
        reg_at = int(getattr(mg, "network_registered_at", 0) or 0)
        return reg_at + rate + 1
    except Exception:
        return None


def _wait_for_registration_window(subtensor: bt.Subtensor, network: str) -> bt.Subtensor:
    """Wait until Finney Testnet's global NetworkRateLimit window opens, auto-reconnecting on WS drops."""
    target_block = _get_window_target_block(subtensor)
    if target_block is None:
        return subtensor
    while True:
        try:
            cur = subtensor.block
        except Exception as exc:
            print(f"[window] RPC glitch ({exc!r}), reconnecting in 5s...", flush=True)
            time.sleep(5.0)
            try:
                subtensor = bt.Subtensor(network=network)
            except Exception as re_exc:
                print(f"[window] Reconnect failed ({re_exc!r}), retrying in 5s...", flush=True)
            continue
        rem = target_block - cur
        if rem <= 0:
            print(f"[window] Registration window OPEN at block #{cur}!", flush=True)
            return subtensor
        est_s = rem * 12
        print(
            f"[window] Waiting for global NetworkRateLimit: block #{cur}/{target_block} "
            f"({rem} blocks, ~{est_s // 60}m {est_s % 60}s remaining)...",
            flush=True,
        )
        time.sleep(min(15.0, max(3.0, est_s / 3.0)))


def main() -> int:
    parser = argparse.ArgumentParser(description="Deploy ZeroTensor to Bittensor Finney Testnet")
    parser.add_argument("--wallet-name", required=True, help="Bittensor coldkey wallet name (must hold tTAO)")
    parser.add_argument("--hotkey", default="default", help="Hotkey name")
    parser.add_argument("--network", default="test", help="Bittensor network (default: test)")
    parser.add_argument("--github-url", default="", help="Public GitHub repository URL for subnet identity")
    parser.add_argument("--dry-run", action="store_true", help="Check balance and lock_cost without broadcasting")
    parser.add_argument("--max-attempts", type=int, default=3, help="Retry attempts if another user snipes the block")
    args = parser.parse_args()

    wallet = bt.Wallet(name=args.wallet_name, hotkey=args.hotkey)
    subtensor = bt.Subtensor(network=args.network)

    coldkey_pub = wallet.coldkeypub.ss58_address
    balance = subtensor.balances.balance(coldkey_pub)
    lock_cost = subtensor.subnets.subnet_registration_cost()
    block_info = subtensor.block_info()
    target_block = _get_window_target_block(subtensor)

    bal_tao = float(getattr(balance, "tao", balance))
    lock_tao = float(getattr(lock_cost, "tao", lock_cost))
    rem_blocks = max(0, (target_block - block_info.number)) if target_block else 0

    status = {
        "network": args.network,
        "bittensor_sdk": bt.__version__,
        "current_block": block_info.number,
        "coldkey_ss58": coldkey_pub,
        "balance_ttao": bal_tao,
        "subnet_lock_cost_ttao": lock_tao,
        "sufficient_balance": bal_tao > lock_tao + 0.5,
        "window_blocks_remaining": rem_blocks,
        "window_est_minutes": round(rem_blocks * 12 / 60, 1),
    }
    print(json.dumps(status, indent=2), flush=True)
    if args.dry_run:
        return 0
    if not status["sufficient_balance"]:
        print("ERROR: Insufficient tTAO balance. Claim tTAO from https://taoswap.org/testnet-faucet first.")
        return 1

    set_env_pwd = False
    try:
        # Unlock strictly ONCE upfront — verified immediately, zero second prompts!
        set_env_pwd = _unlock_once_for_process(wallet)
        print("[auth] Coldkey unlocked in memory. Hands-free mode active — no further password prompts!", flush=True)

        matched_netuid: int | None = None
        for attempt in range(1, max(1, args.max_attempts) + 1):
            subtensor = _wait_for_registration_window(subtensor, args.network)
            try:
                before = {s.netuid for s in subtensor.subnets.subnets()}
                print(f"[register] Attempt {attempt}/{args.max_attempts}: broadcasting register_subnet...", flush=True)
                reg_res = subtensor.execute_tool("register_subnet", {}, wallet)
            except Exception as exc:
                print(f"[register] Transient RPC error ({exc!r}), reconnecting & retrying in 5s...", flush=True)
                time.sleep(5.0)
                subtensor = bt.Subtensor(network=args.network)
                continue
            if not getattr(reg_res, "success", True):
                msg = str(reg_res)
                if "rate limit" in msg.lower():
                    print(f"[register] Rate-limited (another builder claimed slot). Waiting for next window...", flush=True)
                    time.sleep(12.0)
                    continue
                print(f"ERROR: register_subnet failed: {msg}")
                return 2

            after = {s.netuid for s in subtensor.subnets.subnets()}
            created = sorted(after - before)
            for cand in reversed(created):
                try:
                    mg = subtensor.subnets.metagraph(cand, commitments=False)
                    if mg is not None and getattr(mg, "owner_coldkey", None) == coldkey_pub:
                        matched_netuid = cand
                        break
                except Exception:
                    continue
            if matched_netuid is None and created:
                matched_netuid = created[-1]
            if matched_netuid is not None:
                break

        if matched_netuid is None:
            print("ERROR: Failed to register an owned subnet after retries.")
            return 2

        netuid = matched_netuid
        reg_block = subtensor.block
        print(f"SUCCESS: Registered ZeroTensor on {args.network} -> NetUID {netuid} at block {reg_block}", flush=True)

        id_args: dict[str, object] = {
            "netuid": netuid,
            "subnet_name": "ZeroTensor",
            "description": "Verifiable Zero-Knowledge ML Inference Subnet (secp256k1 Pedersen + Libra ZK-Sumcheck)",
        }
        if args.github_url:
            id_args["github_repo"] = args.github_url
        try:
            id_res = subtensor.execute_tool("set_subnet_identity", id_args, wallet)
            print(f"set_subnet_identity: {getattr(id_res, 'extrinsic_id', id_res)}", flush=True)
        except Exception as exc:
            print(f"set_subnet_identity note: {exc}", flush=True)

        for hp_name, hp_val in [
            ("commit_reveal_weights_enabled", True),
            ("yuma3_enabled", True),
        ]:
            try:
                hp_res = subtensor.execute_tool(
                    "set_hyperparameter", {"netuid": netuid, "name": hp_name, "value": hp_val}, wallet
                )
                print(f"set_hyperparameter({hp_name}={hp_val}): {getattr(hp_res, 'extrinsic_id', hp_res)}", flush=True)
            except Exception as exc:
                print(f"set_hyperparameter({hp_name}) note: {exc}", flush=True)

        try:
            sc_res = subtensor.execute_tool("start_call", {"netuid": netuid}, wallet)
            print(f"start_call: {getattr(sc_res, 'extrinsic_id', sc_res)}", flush=True)
        except Exception as exc:
            print(f"start_call note: {exc}", flush=True)

        proof = {
            "project": "ZeroTensor",
            "network": args.network,
            "netuid": netuid,
            "registered_block": reg_block,
            "owner_coldkey_ss58": coldkey_pub,
            "github_url": args.github_url,
        }
        out_path = RECEIPTS_DIR / f"testnet_netuid_{netuid}_proof.json"
        out_path.write_text(json.dumps(proof, indent=2), encoding="utf-8")
        print(f"Saved testnet proof -> {out_path}", flush=True)
        return 0
    finally:
        if set_env_pwd:
            os.environ.pop("BT_WALLET_PASSWORD", None)


if __name__ == "__main__":
    raise SystemExit(main())
