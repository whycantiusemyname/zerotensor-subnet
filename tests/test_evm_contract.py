"""
Tests for ZeroTensor Subtensor EVM Smart Contract (`contracts/ZeroTensorHub.sol`),
compilation/ABI completeness, Chain ID 945 proof JSON integrity, receipt hash cross-checks,
80/15/5 Alpha-Burn settlement math, and strict zero-private-key leakage guarantees.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "contracts" / "ZeroTensorHub.sol"
DEPLOY_SCRIPT_PATH = ROOT / "scripts" / "evm_deploy_and_anchor.py"
PROOF_PATH = ROOT / "receipts" / "subtensor_evm_chain945_proof.json"
EPOCH_1_PATH = ROOT / "receipts" / "testnet_netuid_699_epoch_1.json"
EPOCH_2_PATH = ROOT / "receipts" / "testnet_netuid_699_multiminer_epoch_2.json"

REQUIRED_FUNCTIONS = {
    "getLiveSubnetUidCount",
    "getLiveNeuronHotkey",
    "getLiveNeuronSnapshot",
    "getLiveSubnetAlphaState",
    "anchorEpochReceipt",
    "verifyReceiptHash",
    "depositCredits",
    "withdrawUnusedCredits",
    "settleProofJob",
    "settleProofJobFor",
    "getSettlementSummary",
    "withdrawAccruedSettlement",
    "transferOwnership",
    "alphaBurnAccruedWei",
    "minerSlaTipsWei",
    "protocolMaintenanceWei",
    "clientCreditsWei",
    "epochAnchors",
    "settledJobs",
}

REQUIRED_EVENTS = {
    "EpochReceiptAnchored",
    "CreditsDeposited",
    "CreditsWithdrawn",
    "ProofJobSettled",
    "SettlementBridged",
    "OwnershipTransferred",
}

HEX_TX_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
HEX_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
HEX_BYTES32_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")


def test_contract_source_precompiles_and_security_guards() -> None:
    assert CONTRACT_PATH.exists(), "contracts/ZeroTensorHub.sol must exist"
    src = CONTRACT_PATH.read_text(encoding="utf-8")
    assert "pragma solidity ^0.8.24;" in src
    assert "0x0000000000000000000000000000000000000802" in src
    assert "0x0000000000000000000000000000000000000808" in src
    assert "interface IMetagraph" in src
    assert "interface IAlpha" in src
    assert "ALPHA_BURN_BPS = 8000" in src
    assert "MINER_SLA_BPS = 1500" in src
    assert "PROTOCOL_MAINT_BPS = 500" in src
    assert "modifier nonReentrant()" in src
    assert "modifier onlyOwner()" in src
    assert "selfdestruct" not in src
    assert "tx.origin" not in src


def test_contract_compiles_with_solc_and_abi_complete() -> None:
    solcx = pytest.importorskip("solcx", reason="py-solc-x not installed in CI environment")
    installed = [str(v) for v in solcx.get_installed_solc_versions()]
    if "0.8.24" not in installed:
        pytest.skip("solc 0.8.24 binary not installed in this environment")
    solcx.set_solc_version("0.8.24")

    source = CONTRACT_PATH.read_text(encoding="utf-8")
    compiled = solcx.compile_standard(
        {
            "language": "Solidity",
            "sources": {"ZeroTensorHub.sol": {"content": source}},
            "settings": {
                "optimizer": {"enabled": True, "runs": 1},
                "evmVersion": "paris",
                "outputSelection": {
                    "*": {"*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"]}
                },
            },
        }
    )
    errors = [e for e in compiled.get("errors", []) if e.get("severity") == "error"]
    assert not errors, f"Solidity compilation errors: {errors}"

    contract = compiled["contracts"]["ZeroTensorHub.sol"]["ZeroTensorHub"]
    abi = contract["abi"]
    bytecode = contract["evm"]["bytecode"]["object"]
    deployed = contract["evm"]["deployedBytecode"]["object"]

    assert len(bytecode) > 1000
    assert len(deployed) > 1000

    fn_names = {entry["name"] for entry in abi if entry.get("type") == "function"}
    ev_names = {entry["name"] for entry in abi if entry.get("type") == "event"}

    missing_fns = REQUIRED_FUNCTIONS - fn_names
    missing_evs = REQUIRED_EVENTS - ev_names
    assert not missing_fns, f"Missing ABI functions: {missing_fns}"
    assert not missing_evs, f"Missing ABI events: {missing_evs}"

    # Verify ABI hash matches exported Chain 945 proof JSON
    if PROOF_PATH.exists():
        proof = json.loads(PROOF_PATH.read_text(encoding="utf-8"))
        canonical_abi = json.dumps(abi, sort_keys=True, separators=(",", ":")).encode("utf-8")
        assert proof["abi_sha256"] == hashlib.sha256(canonical_abi).hexdigest()


def test_chain945_proof_json_structure_and_receipt_cross_checks() -> None:
    assert PROOF_PATH.exists(), "receipts/subtensor_evm_chain945_proof.json must exist"
    proof = json.loads(PROOF_PATH.read_text(encoding="utf-8"))

    assert proof["chain_id"] == 945
    assert proof["netuid"] == 699
    assert proof["rpc_url"] == "https://test.chain.opentensor.ai"
    assert proof["contract_name"] == "ZeroTensorHub"
    assert proof["solc_version"] == "0.8.24"

    assert HEX_ADDR_RE.match(proof["contract_address"])
    assert HEX_ADDR_RE.match(proof["deployer_h160"])
    assert proof["deployer_ss58_mirror"].startswith("5")
    assert HEX_TX_RE.match(proof["deploy_tx_hash"])
    assert HEX_TX_RE.match(proof["anchor_epoch_1_tx"])
    assert HEX_TX_RE.match(proof["anchor_epoch_2_tx"])
    assert HEX_TX_RE.match(proof["deposit_credits_tx"])
    assert HEX_TX_RE.match(proof["settlement_tx"])

    # Live Subtensor EVM precompile verification
    assert proof["precompiles_verified"]["IMetagraph"] == "0x0000000000000000000000000000000000000802"
    assert proof["precompiles_verified"]["IAlpha"] == "0x0000000000000000000000000000000000000808"
    assert proof["live_precompile_uid_count_699"] == 4
    assert len(proof["live_precompile_neurons_699"]) == 4
    assert proof["live_precompile_neurons_699"][0]["is_validator"] is True

    # Cross-check anchored hashes against actual Finney Testnet Epoch 1 & Epoch 2 receipts
    ep1 = json.loads(EPOCH_1_PATH.read_text(encoding="utf-8"))
    ep2 = json.loads(EPOCH_2_PATH.read_text(encoding="utf-8"))

    assert proof["anchor_epoch_1_receipt_sha256"] == "0x" + ep1["receipt_sha256"]
    assert proof["anchor_epoch_1_drand_beacon"] == "0x" + ep1["beacon"]["randomness_hex"]
    assert proof["anchor_epoch_1_crv3_extrinsic"] == ep1["tx_extrinsic"] == "commit_weights:8626230-0006"

    assert proof["anchor_epoch_2_receipt_sha256"] == "0x" + ep2["receipt_sha256"]
    assert proof["anchor_epoch_2_drand_beacon"] == "0x" + ep2["beacon"]["randomness_hex"]
    assert proof["anchor_epoch_2_crv3_extrinsic"] == ep2["tx_extrinsic"] == "commit_weights:8626581-0008"
    assert proof["anchor_epoch_2_verified_miners"] == 2
    assert proof["anchor_epoch_2_slashed_miners"] == 1

    assert proof["verified_receipt_1_onchain"] is True
    assert proof["verified_receipt_2_onchain"] is True
    assert proof["tampered_receipt_rejected_onchain"] is True

    # Verify exact 80/15/5 Alpha-Burn settlement accounting
    fee = proof["settlement_fee_wei"]
    split = proof["settlement_split_wei"]
    assert fee > 0
    assert split["alpha_burn_80pct"] == (fee * 8000) // 10000
    assert split["miner_sla_15pct"] == (fee * 1500) // 10000
    assert split["protocol_maint_5pct"] == fee - split["alpha_burn_80pct"] - split["miner_sla_15pct"]
    assert split["alpha_burn_80pct"] + split["miner_sla_15pct"] + split["protocol_maint_5pct"] == fee
    assert split["total_settled_wei"] == fee
    assert split["total_jobs_settled"] == 1
    assert split["active_escrow_wei"] == 0


def test_zero_private_key_leakage_across_evm_artifacts() -> None:
    forbidden_keys = {"private_key", "privateKey", "mnemonic", "secretPhrase", "secretSeed", "secret_key"}
    proof_text = PROOF_PATH.read_text(encoding="utf-8")
    proof = json.loads(proof_text)

    def _walk_keys(obj: object) -> set[str]:
        found: set[str] = set()
        if isinstance(obj, dict):
            for k, v in obj.items():
                found.add(str(k))
                found.update(_walk_keys(v))
        elif isinstance(obj, list):
            for item in obj:
                found.update(_walk_keys(item))
        return found

    keys_in_proof = _walk_keys(proof)
    leaked = forbidden_keys & keys_in_proof
    assert not leaked, f"Forbidden secret keys found in proof JSON: {leaked}"

    for phrase in ("private_key", "mnemonic", "BEGIN PRIVATE KEY", "secretSeed"):
        assert phrase not in proof_text, f"Secret token '{phrase}' leaked into proof JSON"

    # Also ensure no deployer keyfile exists inside the git repository
    assert not (ROOT / "zt_evm_deployer.json").exists()
    assert not list(ROOT.rglob("*evm_deployer*.json"))

    # Verify deploy script enforces outside-repo storage
    script_text = DEPLOY_SCRIPT_PATH.read_text(encoding="utf-8")
    assert "assert_path_outside_repo" in script_text
