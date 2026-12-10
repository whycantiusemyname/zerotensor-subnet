"""
ZeroTensor Subtensor EVM Deployment, Precompile Verification & Epoch Audit Receipt Anchor
(Bittensor Subtensor EVM Testnet — Chain ID 945, RPC https://test.chain.opentensor.ai).

SECURITY GUARDRAILS:
- Stores the dedicated testnet EVM deployer private key strictly OUTSIDE the git repository
  at `~/.bittensor/wallets/zt_evm_deployer.json` with 0600 permissions.
- NEVER logs, prints, or writes private keys, seeds, or secrets into any repository file or
  proof JSON.
- Automatically derives the official Bittensor Hashed Mirror SS58 address
  (`ss58(blake2b_256(b"evm:" + h160_bytes), prefix=42)`), cross-checks it against
  `bittensor.evm.h160_to_ss58`, and funds gas from unencrypted testnet miner wallets while
  strictly preserving >= 0.0055 tTAO on every miner wallet.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import socket
import time
from pathlib import Path
from typing import Any

import urllib3.util.connection as urllib3_cn

# Prefer IPv4 on WSL2 to avoid IPv6 TLS handshake stalls against Subtensor EVM RPC.
urllib3_cn.allowed_gai_family = lambda: socket.AF_INET

import bittensor as bt
import solcx
from eth_account import Account
from web3 import Web3

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "contracts" / "ZeroTensorHub.sol"
RECEIPTS_DIR = ROOT / "receipts"
PROOF_OUTPUT_PATH = RECEIPTS_DIR / "subtensor_evm_chain945_proof.json"
EPOCH_1_RECEIPT_PATH = RECEIPTS_DIR / "testnet_netuid_699_epoch_1.json"
EPOCH_2_RECEIPT_PATH = RECEIPTS_DIR / "testnet_netuid_699_multiminer_epoch_2.json"

WALLETS_ROOT = Path.home() / ".bittensor" / "wallets"
EVM_DEPLOYER_KEYFILE = WALLETS_ROOT / "zt_evm_deployer.json"

CHAIN_ID_TESTNET = 945
DEFAULT_RPC_URL = "https://test.chain.opentensor.ai"
DEFAULT_NETUID = 699
SOLC_VERSION = "0.8.24"

IMETAGRAPH_PRECOMPILE = "0x0000000000000000000000000000000000000802"
IALPHA_PRECOMPILE = "0x0000000000000000000000000000000000000808"

FUNDING_MINER_WALLETS = ("zt_m3_copier", "zt_m2_base", "zt_m1_opt")
MINER_RESERVE_FLOOR_TTAO = 0.0058


def assert_path_outside_repo(path: Path) -> None:
    resolved_target = path.resolve()
    resolved_repo = ROOT.resolve()
    try:
        inside = resolved_target.is_relative_to(resolved_repo)
    except AttributeError:
        inside = str(resolved_target).startswith(str(resolved_repo))
    if inside:
        raise RuntimeError(f"Refusing to store key material inside git repository: {resolved_target}")


def derive_ss58_mirror(h160_address: str) -> str:
    """Compute official Bittensor H160 -> SS58 hashed mirror and verify against bittensor.evm."""
    checksum = Web3.to_checksum_address(h160_address)
    h160_bytes = bytes.fromhex(checksum[2:])
    if len(h160_bytes) != 20:
        raise ValueError(f"Expected 20-byte H160 address, got {len(h160_bytes)} bytes")
    digest = hashlib.blake2b(b"evm:" + h160_bytes, digest_size=32).digest()
    from scalecodec.utils.ss58 import ss58_encode

    computed = ss58_encode(digest, ss58_format=42)
    sdk_mirror = bt.evm.h160_to_ss58(checksum)
    if computed != sdk_mirror:
        raise RuntimeError(f"Mirror derivation mismatch: manual={computed} vs sdk={sdk_mirror}")
    return computed


def load_or_create_deployer(keyfile: Path = EVM_DEPLOYER_KEYFILE) -> tuple[str, str]:
    """Load or create a dedicated testnet EVM deployer keypair strictly outside the repo."""
    assert_path_outside_repo(keyfile)
    keyfile.parent.mkdir(parents=True, exist_ok=True)
    if keyfile.exists():
        data = json.loads(keyfile.read_text(encoding="utf-8"))
        acct = Account.from_key(data["private_key"])
        return Web3.to_checksum_address(acct.address), acct.key.hex()

    acct = Account.create()
    payload = {
        "purpose": "zerotensor-subtensor-evm-testnet-chain945-deployer",
        "address": Web3.to_checksum_address(acct.address),
        "ss58_mirror": derive_ss58_mirror(acct.address),
        "private_key": "0x" + acct.key.hex(),
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    keyfile.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(keyfile, 0o600)
    except OSError:
        pass
    return Web3.to_checksum_address(acct.address), acct.key.hex()


def compile_contract(
    contract_path: Path = CONTRACT_PATH,
    *,
    solc_version: str = SOLC_VERSION,
    optimizer_runs: int = 1,
) -> dict[str, Any]:
    """Compile ZeroTensorHub.sol with solc 0.8.24 (Paris EVM) and return ABI + bytecodes."""
    installed = [str(v) for v in solcx.get_installed_solc_versions()]
    if solc_version not in installed:
        solcx.install_solc(solc_version)
    solcx.set_solc_version(solc_version)

    source = contract_path.read_text(encoding="utf-8")
    compiled = solcx.compile_standard(
        {
            "language": "Solidity",
            "sources": {contract_path.name: {"content": source}},
            "settings": {
                "optimizer": {"enabled": True, "runs": optimizer_runs},
                "evmVersion": "paris",
                "outputSelection": {
                    "*": {
                        "*": [
                            "abi",
                            "evm.bytecode.object",
                            "evm.deployedBytecode.object",
                        ]
                    }
                },
            },
        }
    )

    errors = [e for e in compiled.get("errors", []) if e.get("severity") == "error"]
    if errors:
        raise RuntimeError(f"Solidity compilation failed: {errors}")

    contract_data = compiled["contracts"][contract_path.name]["ZeroTensorHub"]
    abi = contract_data["abi"]
    bytecode = contract_data["evm"]["bytecode"]["object"]
    deployed_bytecode = contract_data["evm"]["deployedBytecode"]["object"]
    canonical_abi = json.dumps(abi, sort_keys=True, separators=(",", ":")).encode("utf-8")

    return {
        "contract_name": "ZeroTensorHub",
        "solc_version": solc_version,
        "abi": abi,
        "bytecode": bytecode,
        "deployed_bytecode": deployed_bytecode,
        "abi_sha256": hashlib.sha256(canonical_abi).hexdigest(),
        "bytecode_sha256": hashlib.sha256(bytes.fromhex(deployed_bytecode)).hexdigest(),
    }


def _balance_to_float(val: object) -> float:
    if hasattr(val, "amount"):
        return float(getattr(val, "amount"))
    if hasattr(val, "tao"):
        return float(getattr(val, "tao"))
    return float(val)


def _extract_tx_id(res: object) -> str:
    for attr in ("extrinsic_id", "tx_hash", "block_hash"):
        v = getattr(res, attr, None)
        if v:
            return str(v)
    return str(res)[:160]


def ensure_evm_gas_balance(
    w3: Web3,
    deployer_h160: str,
    deployer_ss58_mirror: str,
    target_ttao: float,
    *,
    network: str = "test",
) -> list[dict[str, Any]]:
    """Top up deployer H160 balance via Substrate transfer to its SS58 mirror if needed."""
    transfers: list[dict[str, Any]] = []
    bal_wei = w3.eth.get_balance(deployer_h160)
    bal_ttao = bal_wei / 1e18
    print(
        f"[evm] Deployer {deployer_h160} (mirror {deployer_ss58_mirror}) "
        f"current balance = {bal_ttao:.6f} tTAO (target >= {target_ttao:.6f} tTAO)",
        flush=True,
    )
    if bal_ttao >= target_ttao:
        return transfers

    needed = round(target_ttao - bal_ttao + 0.001, 6)
    subtensor = bt.Subtensor(network=network)
    try:
        for wname in FUNDING_MINER_WALLETS:
            if needed <= 0.0001:
                break
            wallet = bt.Wallet(name=wname, hotkey="default", path=str(WALLETS_ROOT))
            if not wallet.coldkey_file.exists_on_device() or wallet.coldkey_file.is_encrypted():
                continue
            ck = wallet.coldkeypub.ss58_address
            m_bal = _balance_to_float(subtensor.balances.get(ck))
            # Leave at least MINER_RESERVE_FLOOR_TTAO + tx fee headroom on each miner wallet
            available = round(m_bal - MINER_RESERVE_FLOOR_TTAO - 0.0003, 6)
            if available <= 0.001:
                print(
                    f"[fund] Skipping {wname} (bal={m_bal:.6f} tTAO, reserve={MINER_RESERVE_FLOOR_TTAO})",
                    flush=True,
                )
                continue
            send_amt = round(min(needed, available), 6)
            print(
                f"[fund] Transferring {send_amt:.6f} tTAO from {wname} ({ck[:10]}...) "
                f"-> EVM mirror {deployer_ss58_mirror[:10]}...",
                flush=True,
            )
            res = subtensor.execute_tool(
                "transfer",
                {"dest_ss58": deployer_ss58_mirror, "amount_tao": send_amt},
                wallet,
                wait_for_inclusion=True,
                wait_for_finalization=False,
            )
            if not getattr(res, "success", True):
                raise RuntimeError(f"Substrate transfer from {wname} failed: {res}")
            tx_ref = _extract_tx_id(res)
            rem_bal = _balance_to_float(subtensor.balances.get(ck))
            transfers.append(
                {
                    "from_wallet": wname,
                    "from_coldkey": ck,
                    "to_ss58_mirror": deployer_ss58_mirror,
                    "amount_ttao": send_amt,
                    "remaining_miner_balance_ttao": round(rem_bal, 9),
                    "extrinsic_ref": tx_ref,
                }
            )
            needed = round(needed - send_amt, 6)
            print(
                f"[fund] Included {tx_ref} | {wname} remaining balance = {rem_bal:.6f} tTAO",
                flush=True,
            )
    finally:
        try:
            subtensor.close()
        except Exception:
            pass

    # Wait for EVM eth_getBalance to reflect mirror credit on Chain 945
    deadline = time.time() + 45.0
    while time.time() < deadline:
        new_bal_wei = w3.eth.get_balance(deployer_h160)
        new_bal_ttao = new_bal_wei / 1e18
        if new_bal_ttao >= target_ttao - 0.0005:
            print(
                f"[evm] Verified Chain 945 eth_getBalance({deployer_h160}) = {new_bal_ttao:.6f} tTAO",
                flush=True,
            )
            return transfers
        time.sleep(2.0)

    final_ttao = w3.eth.get_balance(deployer_h160) / 1e18
    if final_ttao < target_ttao - 0.002:
        raise RuntimeError(
            f"Deployer EVM balance ({final_ttao:.6f} tTAO) still below target ({target_ttao:.6f} tTAO)"
        )
    return transfers


def wait_receipt_polite(
    w3: Web3,
    tx_hash_hex: str,
    *,
    label: str,
    timeout: float = 150.0,
    poll_interval: float = 3.0,
) -> dict[str, Any]:
    """Poll eth_getTransactionReceipt politely (3s interval + 429 backoff) to avoid public RPC rate limits."""
    deadline = time.time() + timeout
    backoff = poll_interval
    while time.time() < deadline:
        try:
            rcpt = w3.eth.get_transaction_receipt(tx_hash_hex)
            if rcpt is not None:
                return dict(rcpt)
            backoff = poll_interval
        except Exception as exc:
            msg = str(exc)
            if "429" in msg or "Too Many Requests" in msg:
                backoff = min(15.0, backoff * 1.5)
                print(f"[rpc] 429 rate-limit while waiting for {label}; backing off {backoff:.1f}s...", flush=True)
            elif "not found" not in msg.lower():
                print(f"[rpc] transient error waiting for {label}: {exc!r}", flush=True)
        time.sleep(backoff)
    raise TimeoutError(f"Timed out waiting for receipt of {label} ({tx_hash_hex})")


def send_signed_tx(
    w3: Web3,
    tx_dict: dict[str, Any],
    private_key_hex: str,
    *,
    label: str,
    gas_multiplier: float = 1.25,
) -> tuple[str, dict[str, Any]]:
    """Estimate gas, sign locally, broadcast to Chain 945, and await confirmed receipt."""
    sender = Web3.to_checksum_address(tx_dict["from"])
    nonce = w3.eth.get_transaction_count(sender, "pending")
    gas_price = w3.eth.gas_price

    est_params = {k: v for k, v in tx_dict.items() if k in ("from", "to", "data", "value")}
    est_gas = w3.eth.estimate_gas(est_params)
    gas_limit = int(est_gas * gas_multiplier) + 15_000

    full_tx = {
        **tx_dict,
        "nonce": nonce,
        "chainId": w3.eth.chain_id,
        "gas": gas_limit,
        "gasPrice": gas_price,
    }
    signed = Account.sign_transaction(full_tx, private_key_hex)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    tx_hash_hex = "0x" + tx_hash.hex().removeprefix("0x")
    print(
        f"[tx] Broadcast {label}: {tx_hash_hex} (est_gas={est_gas}, limit={gas_limit}, gasPrice={gas_price})",
        flush=True,
    )
    receipt = wait_receipt_polite(w3, tx_hash_hex, label=label)
    if receipt["status"] != 1:
        raise RuntimeError(f"Transaction '{label}' reverted: {tx_hash_hex} receipt={dict(receipt)}")
    print(
        f"[tx] Confirmed {label} in block #{receipt['blockNumber']} | gasUsed={receipt['gasUsed']}",
        flush=True,
    )
    return tx_hash_hex, dict(receipt)


def _hex32(val: str) -> bytes:
    clean = val.lower().removeprefix("0x")
    if len(clean) != 64:
        raise ValueError(f"Expected 32-byte hex string (64 chars), got len={len(clean)}: {val}")
    return bytes.fromhex(clean)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compile, deploy ZeroTensorHub on Subtensor EVM Testnet (Chain 945), verify precompiles, and anchor receipts."
    )
    parser.add_argument("--rpc-url", default=DEFAULT_RPC_URL)
    parser.add_argument("--netuid", type=int, default=DEFAULT_NETUID)
    parser.add_argument("--network", default="test", help="Bittensor Substrate network for funding mirror")
    parser.add_argument("--settlement-fee-wei", type=int, default=1_000_000_000_000_000)  # 0.001 tTAO
    parser.add_argument("--contract-address", default="", help="Optional already-deployed contract address")
    parser.add_argument("--deploy-tx", default="", help="Existing deploy tx hash when resuming")
    parser.add_argument("--anchor1-tx", default="", help="Existing Epoch 1 anchor tx hash when resuming")
    parser.add_argument("--anchor2-tx", default="", help="Existing Epoch 2 anchor tx hash when resuming")
    parser.add_argument("--deposit-tx", default="", help="Existing depositCredits tx hash when resuming")
    args = parser.parse_args()

    # 1. Compile contract
    compiled = compile_contract(CONTRACT_PATH)
    abi = compiled["abi"]
    bytecode = compiled["bytecode"]
    print(
        f"[solc] Compiled {compiled['contract_name']} (solc {compiled['solc_version']}): "
        f"{len(bytecode)//2} init bytes, {len(compiled['deployed_bytecode'])//2} runtime bytes",
        flush=True,
    )

    # 2. Connect to Subtensor EVM Testnet (Chain ID 945)
    w3 = Web3(Web3.HTTPProvider(args.rpc_url, request_kwargs={"timeout": 30}))
    if not w3.is_connected():
        raise RuntimeError(f"Failed to connect to Subtensor EVM RPC at {args.rpc_url}")
    chain_id = w3.eth.chain_id
    if chain_id != CHAIN_ID_TESTNET:
        raise RuntimeError(f"Unexpected EVM chain_id={chain_id}; expected {CHAIN_ID_TESTNET}")
    print(
        f"[evm] Connected to {args.rpc_url} | chain_id={chain_id} | block=#{w3.eth.block_number} | gasPrice={w3.eth.gas_price}",
        flush=True,
    )

    # 3. Load/create deployer outside repo & compute official SS58 mirror
    deployer_h160, deployer_pk = load_or_create_deployer()
    deployer_ss58_mirror = derive_ss58_mirror(deployer_h160)

    # 4. Deploy ZeroTensorHub(699) on Chain 945 (or resume existing deployment)
    if args.contract_address:
        contract_address = Web3.to_checksum_address(args.contract_address)
        funding_transfers: list[dict[str, Any]] = []
        if args.deploy_tx:
            d_rcpt = wait_receipt_polite(w3, args.deploy_tx, label="existing deploy tx")
            deploy_tx_hash = args.deploy_tx
            deploy_block = int(d_rcpt["blockNumber"])
            deploy_gas_used = int(d_rcpt["gasUsed"])
        else:
            deploy_tx_hash = ""
            deploy_block = 0
            deploy_gas_used = 0
    else:
        factory = w3.eth.contract(abi=abi, bytecode=bytecode)
        deploy_data = factory.constructor(args.netuid).build_transaction(
            {"from": deployer_h160, "gas": 5_000_000, "gasPrice": w3.eth.gas_price}
        )["data"]
        est_deploy_gas = w3.eth.estimate_gas({"from": deployer_h160, "data": deploy_data})
        gas_price = w3.eth.gas_price
        est_deploy_ttao = (est_deploy_gas * 1.30 * gas_price) / 1e18
        target_budget_ttao = round(est_deploy_ttao + 0.0095, 5)
        print(
            f"[evm] Estimated deploy gas={est_deploy_gas} (~{est_deploy_ttao:.5f} tTAO) -> "
            f"total budget target={target_budget_ttao:.5f} tTAO",
            flush=True,
        )
        funding_transfers = ensure_evm_gas_balance(
            w3, deployer_h160, deployer_ss58_mirror, target_budget_ttao, network=args.network
        )
        deploy_tx_hash, deploy_receipt = send_signed_tx(
            w3,
            {"from": deployer_h160, "data": deploy_data},
            deployer_pk,
            label=f"deploy ZeroTensorHub({args.netuid})",
            gas_multiplier=1.20,
        )
        contract_address = Web3.to_checksum_address(deploy_receipt["contractAddress"])
        deploy_block = int(deploy_receipt["blockNumber"])
        deploy_gas_used = int(deploy_receipt["gasUsed"])

    onchain_code = w3.eth.get_code(contract_address)
    if len(onchain_code) == 0:
        raise RuntimeError(f"No deployed bytecode found at {contract_address}")
    print(
        f"[evm] ZeroTensorHub live at {contract_address} ({len(onchain_code)} runtime bytes)",
        flush=True,
    )

    hub = w3.eth.contract(address=contract_address, abi=abi)

    # 5. Live Bittensor Precompile verification through ZeroTensorHub!
    live_uid_count = int(hub.functions.getLiveSubnetUidCount(args.netuid).call())
    print(f"[precompile] ZeroTensorHub.getLiveSubnetUidCount({args.netuid}) = {live_uid_count}", flush=True)
    if live_uid_count != 4:
        raise RuntimeError(f"Expected live NetUID {args.netuid} UID count == 4, got {live_uid_count}")

    live_neurons: list[dict[str, Any]] = []
    for uid in range(live_uid_count):
        hk_bytes, is_active, is_val, stake_rao, incentive = hub.functions.getLiveNeuronSnapshot(
            args.netuid, uid
        ).call()
        hk_direct = hub.functions.getLiveNeuronHotkey(args.netuid, uid).call()
        assert hk_bytes == hk_direct
        hk_ss58 = bt.evm.pubkey_to_ss58(hk_bytes)
        live_neurons.append(
            {
                "uid": uid,
                "hotkey_bytes32": "0x" + hk_bytes.hex(),
                "hotkey_ss58": hk_ss58,
                "is_active": bool(is_active),
                "is_validator": bool(is_val),
                "stake_rao": int(stake_rao),
                "incentive": int(incentive),
            }
        )
    alpha_price, tao_in_pool_rao = hub.functions.getLiveSubnetAlphaState(args.netuid).call()
    print(
        f"[precompile] ZeroTensorHub.getLiveSubnetAlphaState({args.netuid}): "
        f"alphaPrice={alpha_price}, taoInPoolRao={tao_in_pool_rao}",
        flush=True,
    )

    # 6. Load Epoch 1 & Epoch 2 audit receipts and anchor BOTH on Chain 945 (idempotent)
    ep1 = json.loads(EPOCH_1_RECEIPT_PATH.read_text(encoding="utf-8"))
    ep2 = json.loads(EPOCH_2_RECEIPT_PATH.read_text(encoding="utf-8"))

    ep1_hash_bytes = _hex32(ep1["receipt_sha256"])
    ep1_drand_bytes = _hex32(ep1["beacon"]["randomness_hex"])
    ep1_burn_bps = int(round(float(ep1.get("recorded_burn_weight", 0.0)) * 10000))
    ep1_extrinsic = str(ep1["tx_extrinsic"])

    if bool(hub.functions.verifyReceiptHash(699, 1, ep1_hash_bytes).call()) and args.anchor1_tx:
        anchor_ep1_tx = args.anchor1_tx
        anchor_ep1_rcpt = wait_receipt_polite(w3, anchor_ep1_tx, label="existing anchor epoch 1")
        print(f"[tx] Epoch 1 already anchored in block #{anchor_ep1_rcpt['blockNumber']}: {anchor_ep1_tx}", flush=True)
    else:
        ep1_tx_data = hub.functions.anchorEpochReceipt(
            int(ep1["netuid"]),
            int(ep1["beacon"]["epoch"]),
            ep1_hash_bytes,
            ep1_drand_bytes,
            1,  # verifiedMiners (Epoch 1 genesis UID 0)
            0,  # slashedMiners
            ep1_burn_bps,
            ep1_extrinsic,
        ).build_transaction({"from": deployer_h160, "gas": 500_000, "gasPrice": w3.eth.gas_price})["data"]

        anchor_ep1_tx, anchor_ep1_rcpt = send_signed_tx(
            w3,
            {"from": deployer_h160, "to": contract_address, "data": ep1_tx_data},
            deployer_pk,
            label="anchorEpochReceipt(netuid=699, epoch=1)",
        )

    ep2_hash_bytes = _hex32(ep2["receipt_sha256"])
    ep2_drand_bytes = _hex32(ep2["beacon"]["randomness_hex"])
    ep2_burn_bps = int(round(float(ep2.get("recorded_burn_weight", 0.0)) * 10000))
    ep2_extrinsic = str(ep2["tx_extrinsic"])

    if bool(hub.functions.verifyReceiptHash(699, 2, ep2_hash_bytes).call()) and args.anchor2_tx:
        anchor_ep2_tx = args.anchor2_tx
        anchor_ep2_rcpt = wait_receipt_polite(w3, anchor_ep2_tx, label="existing anchor epoch 2")
        print(f"[tx] Epoch 2 already anchored in block #{anchor_ep2_rcpt['blockNumber']}: {anchor_ep2_tx}", flush=True)
    else:
        ep2_tx_data = hub.functions.anchorEpochReceipt(
            int(ep2["netuid"]),
            int(ep2["beacon"]["epoch"]),
            ep2_hash_bytes,
            ep2_drand_bytes,
            2,  # verifiedMiners (UID 1 optimized + UID 2 baseline)
            1,  # slashedMiners (UID 3 proof copier slashed)
            ep2_burn_bps,
            ep2_extrinsic,
        ).build_transaction({"from": deployer_h160, "gas": 500_000, "gasPrice": w3.eth.gas_price})["data"]

        anchor_ep2_tx, anchor_ep2_rcpt = send_signed_tx(
            w3,
            {"from": deployer_h160, "to": contract_address, "data": ep2_tx_data},
            deployer_pk,
            label="anchorEpochReceipt(netuid=699, epoch=2)",
        )

    # Verify both anchored hashes on-chain + verify tamper rejection
    verified_1 = bool(hub.functions.verifyReceiptHash(699, 1, ep1_hash_bytes).call())
    verified_2 = bool(hub.functions.verifyReceiptHash(699, 2, ep2_hash_bytes).call())
    tampered_hash = bytes([ep2_hash_bytes[0] ^ 0xFF]) + ep2_hash_bytes[1:]
    tampered_ok = bool(hub.functions.verifyReceiptHash(699, 2, tampered_hash).call())
    if not (verified_1 and verified_2 and not tampered_ok):
        raise RuntimeError(
            f"On-chain receipt verification check failed: v1={verified_1}, v2={verified_2}, tampered={tampered_ok}"
        )
    ep1_anchor_state = hub.functions.epochAnchors(699, 1).call()
    ep2_anchor_state = hub.functions.epochAnchors(699, 2).call()
    print(
        f"[verify] verifyReceiptHash(699,1)={verified_1} (liveUidsAtAnchor={ep1_anchor_state[5]}) | "
        f"verifyReceiptHash(699,2)={verified_2} (liveUidsAtAnchor={ep2_anchor_state[5]}) | "
        f"tampered_rejected={not tampered_ok}",
        flush=True,
    )

    # 7. Deposit enterprise proof credits (0.001 tTAO) and settle a real ZK-ML proof job (80/15/5 split)
    fee_wei = int(args.settlement_fee_wei)
    current_credits = int(hub.functions.clientCreditsWei(deployer_h160).call())
    if args.deposit_tx and current_credits >= fee_wei:
        deposit_tx = args.deposit_tx
        deposit_rcpt = wait_receipt_polite(w3, deposit_tx, label="existing depositCredits")
        print(
            f"[tx] depositCredits already confirmed in block #{deposit_rcpt['blockNumber']}: "
            f"{deposit_tx} (credits={current_credits} wei)",
            flush=True,
        )
    else:
        deposit_data = hub.functions.depositCredits().build_transaction(
            {"from": deployer_h160, "value": fee_wei, "gas": 200_000, "gasPrice": w3.eth.gas_price}
        )["data"]
        deposit_tx, deposit_rcpt = send_signed_tx(
            w3,
            {"from": deployer_h160, "to": contract_address, "data": deposit_data, "value": fee_wei},
            deployer_pk,
            label=f"depositCredits(value={fee_wei} wei)",
        )

    job_id_bytes = hashlib.sha256(
        f"zt-enterprise-job|netuid:{args.netuid}|epoch:2|credit-risk-v1|{ep2['receipt_sha256']}".encode("utf-8")
    ).digest()
    proof_digest_bytes = ep2_hash_bytes
    model_id = "credit-risk-v1"

    settle_data = hub.functions.settleProofJob(
        job_id_bytes,
        model_id,
        proof_digest_bytes,
        args.netuid,
        fee_wei,
    ).build_transaction({"from": deployer_h160, "gas": 400_000, "gasPrice": w3.eth.gas_price})["data"]
    settlement_tx, settlement_rcpt = send_signed_tx(
        w3,
        {"from": deployer_h160, "to": contract_address, "data": settle_data},
        deployer_pk,
        label="settleProofJob(credit-risk-v1, 80/15/5 Alpha-Burn)",
    )

    # Read back settlement ledger state directly from Chain 945
    burn_wei, sla_wei, maint_wei, total_settled_wei, total_jobs, active_escrow_wei = (
        hub.functions.getSettlementSummary().call()
    )
    expected_burn = (fee_wei * 8000) // 10000
    expected_sla = (fee_wei * 1500) // 10000
    expected_maint = fee_wei - expected_burn - expected_sla
    assert int(burn_wei) == expected_burn, f"burn mismatch: {burn_wei} != {expected_burn}"
    assert int(sla_wei) == expected_sla, f"sla mismatch: {sla_wei} != {expected_sla}"
    assert int(maint_wei) == expected_maint, f"maint mismatch: {maint_wei} != {expected_maint}"
    assert int(total_jobs) == 1
    assert int(active_escrow_wei) == 0
    print(
        f"[settle] Verified 80/15/5 ledger on Chain 945: "
        f"alphaBurn={burn_wei} wei (80%), minerSla={sla_wei} wei (15%), maint={maint_wei} wei (5%)",
        flush=True,
    )

    remaining_evm_balance_wei = int(w3.eth.get_balance(deployer_h160))

    # 8. Export public verifiable proof JSON (ZERO private keys!)
    proof_doc = {
        "network": "bittensor-subtensor-evm-testnet",
        "chain_id": CHAIN_ID_TESTNET,
        "rpc_url": args.rpc_url,
        "netuid": args.netuid,
        "contract_name": compiled["contract_name"],
        "solc_version": compiled["solc_version"],
        "evm_version": "paris",
        "contract_address": contract_address,
        "deployer_h160": deployer_h160,
        "deployer_ss58_mirror": deployer_ss58_mirror,
        "deployer_remaining_balance_wei": remaining_evm_balance_wei,
        "deploy_tx_hash": deploy_tx_hash,
        "deploy_block": deploy_block,
        "deploy_gas_used": deploy_gas_used,
        "funding_transfers": funding_transfers,
        "precompiles_verified": {
            "IMetagraph": IMETAGRAPH_PRECOMPILE,
            "IAlpha": IALPHA_PRECOMPILE,
        },
        "live_precompile_uid_count_699": live_uid_count,
        "live_precompile_neurons_699": live_neurons,
        "live_precompile_alpha_state_699": {
            "alpha_price": int(alpha_price),
            "tao_in_pool_rao": int(tao_in_pool_rao),
        },
        "anchor_epoch_1_tx": anchor_ep1_tx,
        "anchor_epoch_1_block": int(anchor_ep1_rcpt["blockNumber"]),
        "anchor_epoch_1_gas_used": int(anchor_ep1_rcpt["gasUsed"]),
        "anchor_epoch_1_receipt_sha256": "0x" + ep1_hash_bytes.hex(),
        "anchor_epoch_1_drand_beacon": "0x" + ep1_drand_bytes.hex(),
        "anchor_epoch_1_crv3_extrinsic": ep1_extrinsic,
        "anchor_epoch_1_live_uids_at_anchor": int(ep1_anchor_state[5]),
        "anchor_epoch_2_tx": anchor_ep2_tx,
        "anchor_epoch_2_block": int(anchor_ep2_rcpt["blockNumber"]),
        "anchor_epoch_2_gas_used": int(anchor_ep2_rcpt["gasUsed"]),
        "anchor_epoch_2_receipt_sha256": "0x" + ep2_hash_bytes.hex(),
        "anchor_epoch_2_drand_beacon": "0x" + ep2_drand_bytes.hex(),
        "anchor_epoch_2_crv3_extrinsic": ep2_extrinsic,
        "anchor_epoch_2_verified_miners": 2,
        "anchor_epoch_2_slashed_miners": 1,
        "anchor_epoch_2_live_uids_at_anchor": int(ep2_anchor_state[5]),
        "verified_receipt_1_onchain": verified_1,
        "verified_receipt_2_onchain": verified_2,
        "tampered_receipt_rejected_onchain": not tampered_ok,
        "deposit_credits_tx": deposit_tx,
        "deposit_credits_block": int(deposit_rcpt["blockNumber"]),
        "settlement_tx": settlement_tx,
        "settlement_block": int(settlement_rcpt["blockNumber"]),
        "settlement_gas_used": int(settlement_rcpt["gasUsed"]),
        "settlement_job_id": "0x" + job_id_bytes.hex(),
        "settlement_model_id": model_id,
        "settlement_proof_digest": "0x" + proof_digest_bytes.hex(),
        "settlement_fee_wei": fee_wei,
        "settlement_split_wei": {
            "alpha_burn_80pct": int(burn_wei),
            "miner_sla_15pct": int(sla_wei),
            "protocol_maint_5pct": int(maint_wei),
            "total_settled_wei": int(total_settled_wei),
            "total_jobs_settled": int(total_jobs),
            "active_escrow_wei": int(active_escrow_wei),
        },
        "abi_sha256": compiled["abi_sha256"],
        "onchain_runtime_bytecode_sha256": hashlib.sha256(bytes(onchain_code)).hexdigest(),
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
    }

    PROOF_OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    PROOF_OUTPUT_PATH.write_text(json.dumps(proof_doc, indent=2) + "\n", encoding="utf-8")
    print(f"[done] Exported verifiable Subtensor EVM proof -> {PROOF_OUTPUT_PATH}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
