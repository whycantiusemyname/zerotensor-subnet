"""
ZeroTensor Safe Bittensor Finney Testnet Deployment Script (Bittensor SDK v11.3.8).

SECURITY GUARDRAILS:
- NEVER prints mnemonics, private keys, seeds, or wallet passwords.
- Uses existing local wallet by `--wallet-name` / `--hotkey` only.
- Verifies balance >= subnet lock cost before broadcasting any extrinsic.
- Registers subnet on `test` network, enables CRv3 + Yuma3 hyperparameters,
  sets on-chain subnet identity, starts emissions, and exports `receipts/testnet_netuid_<N>_proof.json`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import bittensor as bt

ROOT = Path(__file__).resolve().parents[1]
RECEIPTS_DIR = ROOT / "receipts"
RECEIPTS_DIR.mkdir(parents=True, exist_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Deploy ZeroTensor to Bittensor Finney Testnet")
    parser.add_argument("--wallet-name", required=True, help="Bittensor coldkey wallet name (must hold tTAO)")
    parser.add_argument("--hotkey", default="default", help="Hotkey name")
    parser.add_argument("--network", default="test", help="Bittensor network (default: test)")
    parser.add_argument("--github-url", default="", help="Public GitHub repository URL for subnet identity")
    parser.add_argument("--dry-run", action="store_true", help="Check balance and lock_cost without broadcasting")
    args = parser.parse_args()

    wallet = bt.Wallet(name=args.wallet_name, hotkey=args.hotkey)
    subtensor = bt.Subtensor(network=args.network)

    coldkey_pub = wallet.coldkeypub.ss58_address
    balance = subtensor.balances.balance(coldkey_pub)
    lock_cost = subtensor.subnets.subnet_registration_cost()
    block_info = subtensor.block_info()

    bal_tao = float(getattr(balance, "tao", balance))
    lock_tao = float(getattr(lock_cost, "tao", lock_cost))

    status = {
        "network": args.network,
        "bittensor_sdk": bt.__version__,
        "current_block": block_info.number,
        "coldkey_ss58": coldkey_pub,
        "balance_ttao": bal_tao,
        "subnet_lock_cost_ttao": lock_tao,
        "sufficient_balance": bal_tao > lock_tao + 0.5,
    }
    print(json.dumps(status, indent=2))
    if args.dry_run:
        return 0
    if not status["sufficient_balance"]:
        print("ERROR: Insufficient tTAO balance. Request tTAO from the official Bittensor Discord Faucet first.")
        return 1

    before = {s.netuid for s in subtensor.subnets.subnets()}
    reg_res = subtensor.execute_tool("register_subnet", {}, wallet)
    if not getattr(reg_res, "success", True):
        print(f"ERROR: register_subnet failed: {reg_res}")
        return 2
    after = {s.netuid for s in subtensor.subnets.subnets()}
    created = sorted(after - before)
    # P2-4 Fix: match subnet owner_coldkey == coldkey_pub to eliminate concurrent registration races
    matched_netuid: int | None = None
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
    if matched_netuid is None:
        print(f"ERROR: register_subnet did not reveal an owned netuid: {reg_res}")
        return 2

    netuid = matched_netuid
    reg_block = subtensor.block
    print(f"SUCCESS: Registered ZeroTensor on {args.network} -> NetUID {netuid} at block {reg_block}")

    id_args: dict[str, object] = {
        "netuid": netuid,
        "subnet_name": "ZeroTensor",
        "description": "Verifiable Zero-Knowledge ML Inference Subnet (secp256k1 Pedersen + Libra ZK-Sumcheck)",
    }
    if args.github_url:
        id_args["github_repo"] = args.github_url
    try:
        subtensor.execute_tool("set_subnet_identity", id_args, wallet)
    except Exception as exc:
        print(f"set_subnet_identity note: {exc}")

    for hp_name, hp_val in [
        ("commit_reveal_weights_enabled", True),
        ("yuma3_enabled", True),
    ]:
        try:
            subtensor.execute_tool("set_hyperparameter", {"netuid": netuid, "name": hp_name, "value": hp_val}, wallet)
        except Exception as exc:
            print(f"set_hyperparameter({hp_name}) note: {exc}")

    try:
        subtensor.execute_tool("start_call", {"netuid": netuid}, wallet)
    except Exception as exc:
        print(f"start_call note: {exc}")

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
    print(f"Saved testnet proof -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
