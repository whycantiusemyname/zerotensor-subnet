"""Offline replay must distinguish exact matches from small discrepancies."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from zerotensor.incentive.receipts import EpochAuditReceipt, replay_verify_receipt

RECEIPTS = Path(__file__).resolve().parents[1] / "receipts"
EPOCH3 = RECEIPTS / "testnet_netuid_699_axon_epoch_3.json"


def test_receipt_integrity_and_supplement(tmp_path):
    data = json.loads(EPOCH3.read_text())
    path = tmp_path / "receipt.json"
    data["netuid"] += 1
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="receipt_sha256"):
        EpochAuditReceipt.load(path)
    data["netuid"] -= 1
    data["dual_validator_axon_audit"]["validator_b"]["independent_weights"]["1"] = 0
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="validator_b"):
        EpochAuditReceipt.load(path)


def test_exact_means_no_tolerance():
    r = EpochAuditReceipt.load(EPOCH3)
    changed = dict(r.recorded_weights)
    changed[1] += 1e-8
    exact, diff, _ = replay_verify_receipt(replace(r, recorded_weights=changed))
    assert not exact and 0 < diff < 1e-7


def test_dual_reveal_matches_both_commit_blocks_and_weight_ratios():
    snap = json.loads((RECEIPTS / "testnet_netuid_699_epoch3_reveal.json").read_text())
    r = json.loads(EPOCH3.read_text())
    assert snap["netuid"] == r["netuid"] == 699 and snap["NetworksAdded"]
    for key in ("validator_a", "validator_b"):
        client = r["dual_validator_axon_audit"][key]
        neuron = snap["neurons"][client["validator_uid"]]
        assert neuron["uid"] == client["validator_uid"]
        assert neuron["last_update"] == int(client["on_chain_weight_tx"].split(":")[1].split("-")[0])
        weights = dict(neuron["weights"])
        assert weights == {1: 65535, 2: 2918}
        for uid, value in weights.items():
            assert abs(value / sum(weights.values()) - r["recorded_weights"][str(uid)]) < 1 / 65535
