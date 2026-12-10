"""Tests for ZeroTensor anti-gaming incentive math, Sybil-proofness, slashing, UID 0 burn, and receipt replay."""

from __future__ import annotations

from dataclasses import replace

from zerotensor.config import IncentiveConfig
from zerotensor.incentive.receipts import EpochAuditReceipt, replay_verify_receipt
from zerotensor.incentive.scoring import MinerSubmission, SubnetLedgerState, score_epoch
from zerotensor.protocol.drand import derive_local_beacon, generate_epoch_tasks
from zerotensor.subnet.miner import ZeroTensorMiner


def _make_epoch(epoch: int = 1, task_count: int = 4):
    beacon = derive_local_beacon(
        epoch=epoch,
        open_block=100 * epoch,
        commit_window_blocks=100,
        block_hash_hex=f"{epoch:064x}",
    )
    tasks = generate_epoch_tasks(netuid=1, beacon=beacon, count=task_count, model_ids=("credit-risk-v1",))
    return beacon, tasks


def test_sybil_splitting_strictly_reduces_reward() -> None:
    """
    Splitting 1 miner's hardware (4 tasks) across 2 or 4 Sybil hotkeys MUST strictly
    reduce total attacker reward compared to running 1 honest hotkey!
    """
    beacon, tasks = _make_epoch(epoch=1, task_count=4)
    cfg = IncentiveConfig(
        gamma=2.0,
        baseline_floor=round(0.8 * tasks[0].complexity_weight, 4),
        uid0_burn_enabled=False,
    )

    # Reference honest competitor proves 2 tasks
    competitor = ZeroTensorMiner(netuid=1, hotkey_ss58="5Competitor", mode="optimized")
    comp_art = competitor.prove_epoch_tasks(beacon, tasks, max_tasks=2, commit_block=beacon.open_block + 20)
    comp_sub = MinerSubmission(uid=1, hotkey=competitor.hotkey_ss58, commitment=comp_art.commitment, revealed_proofs=comp_art.proofs)

    # Scenario A: Honest Whale puts all 4 tasks on 1 hotkey
    whale = ZeroTensorMiner(netuid=1, hotkey_ss58="5WhaleSingle", mode="optimized")
    whale_art = whale.prove_epoch_tasks(beacon, tasks, max_tasks=4, commit_block=beacon.open_block + 20)
    whale_sub = MinerSubmission(uid=2, hotkey=whale.hotkey_ss58, commitment=whale_art.commitment, revealed_proofs=whale_art.proofs)
    out_single = score_epoch(netuid=1, beacon=beacon, tasks=tasks, submissions=[comp_sub, whale_sub], ledger=SubnetLedgerState(), cfg=cfg)
    single_reward = out_single.weights_by_uid.get(2, 0.0)

    # Scenario B: Sybil splits the exact same 4 tasks across 4 hotkeys (1 task each)
    sybil_subs = [comp_sub]
    for s_idx in range(4):
        m = ZeroTensorMiner(netuid=1, hotkey_ss58=f"5Sybil_{s_idx}", mode="optimized")
        art = m.prove_epoch_tasks(beacon, [tasks[s_idx]], max_tasks=1, commit_block=beacon.open_block + 20)
        sybil_subs.append(MinerSubmission(uid=10 + s_idx, hotkey=m.hotkey_ss58, commitment=art.commitment, revealed_proofs=art.proofs))

    out_sybil = score_epoch(netuid=1, beacon=beacon, tasks=tasks, submissions=sybil_subs, ledger=SubnetLedgerState(), cfg=cfg)
    sybil_total = sum(out_sybil.weights_by_uid.get(10 + s_idx, 0.0) for s_idx in range(4))

    assert single_reward > 0.70
    assert sybil_total < single_reward * 0.25, f"Sybil should collapse! single={single_reward}, sybil={sybil_total}"


def test_proof_copier_and_forger_slashed_with_persisted_cooldown() -> None:
    beacon, tasks = _make_epoch(epoch=1, task_count=3)
    cfg = IncentiveConfig(gamma=2.0, baseline_floor=0.5, slash_cooldown_epochs=2)
    ledger = SubnetLedgerState()

    honest = ZeroTensorMiner(netuid=1, hotkey_ss58="5HonestMiner", mode="optimized")
    h_art = honest.prove_epoch_tasks(beacon, tasks, max_tasks=3, commit_block=beacon.open_block + 10)
    h_sub = MinerSubmission(uid=1, hotkey=honest.hotkey_ss58, commitment=h_art.commitment, revealed_proofs=h_art.proofs)

    # Attacker 1: Proof Copier steals honest proofs & re-commits under own hotkey
    from zerotensor.protocol.commitment import BatchCommitment, compute_batch_root
    copied_proofs = {tid: replace(p, miner_hotkey="5Copier") for tid, p in h_art.proofs.items()}
    c_digests = [(tid, p.digest_hex()) for tid, p in copied_proofs.items()]
    c_bytes = sum(len(p.to_bytes()) for p in copied_proofs.values())
    c_comm = BatchCommitment(
        version="zt1",
        epoch=1,
        task_count=len(copied_proofs),
        total_proof_bytes=c_bytes,
        batch_root=compute_batch_root(netuid=1, epoch=1, miner_hotkey="5Copier", task_proof_digests=c_digests),
        commit_block=beacon.open_block + 12,
        miner_hotkey="5Copier",
    )
    copier_sub = MinerSubmission(uid=2, hotkey="5Copier", commitment=c_comm, revealed_proofs=copied_proofs)

    # Attacker 2: Selective non-revealer (commits 3 tasks, reveals only 1)
    nr_sub = MinerSubmission(
        uid=3,
        hotkey="5NonRevealer",
        commitment=replace(h_art.commitment, miner_hotkey="5NonRevealer"),
        revealed_proofs=dict(list(h_art.proofs.items())[:1]),
    )

    out1 = score_epoch(netuid=1, beacon=beacon, tasks=tasks, submissions=[h_sub, copier_sub, nr_sub], ledger=ledger, cfg=cfg)
    assert out1.weights_by_uid.get(1, 0.0) == 1.0
    assert out1.weights_by_uid.get(2, 0.0) == 0.0
    assert out1.weights_by_uid.get(3, 0.0) == 0.0
    assert ledger.is_in_cooldown("5Copier", 2)
    assert ledger.is_in_cooldown("5Copier", 3)
    assert not ledger.is_in_cooldown("5Copier", 4)
    assert ledger.is_in_cooldown("5NonRevealer", 2)


def test_uid0_burn_on_stagnation_and_receipt_replay_exact(tmp_path) -> None:
    cfg = IncentiveConfig(gamma=2.0, baseline_floor=0.5, uid0_burn_enabled=True, stagnation_burn_floor=0.20)
    ledger = SubnetLedgerState()

    # Epoch 1: Nobody submits -> 100% burn to UID 0
    b1, t1 = _make_epoch(epoch=1, task_count=2)
    out1 = score_epoch(netuid=1, beacon=b1, tasks=t1, submissions=[], ledger=ledger, cfg=cfg)
    assert out1.uid0_burn_weight == 1.0
    assert out1.weights_by_uid == {0: 1.0}

    # Epoch 2: Honest miner establishes champion
    b2, t2 = _make_epoch(epoch=2, task_count=3)
    m = ZeroTensorMiner(netuid=1, hotkey_ss58="5ChampMiner", mode="optimized")
    art2 = m.prove_epoch_tasks(b2, t2, max_tasks=3, commit_block=b2.open_block + 5)
    sub2 = MinerSubmission(uid=1, hotkey=m.hotkey_ss58, commitment=art2.commitment, revealed_proofs=art2.proofs)
    ledger_before_2 = ledger.copy()
    out2 = score_epoch(netuid=1, beacon=b2, tasks=t2, submissions=[sub2], ledger=ledger, cfg=cfg)
    assert out2.uid0_burn_weight == 0.0
    assert out2.weights_by_uid[1] == 1.0

    # Epoch 3: Miner degrades (only 1 task vs champion 3 tasks) -> automatic stagnation burn to UID 0!
    b3, t3 = _make_epoch(epoch=3, task_count=3)
    art3 = m.prove_epoch_tasks(b3, t3, max_tasks=1, commit_block=b3.open_block + 50)
    sub3 = MinerSubmission(uid=1, hotkey=m.hotkey_ss58, commitment=art3.commitment, revealed_proofs=art3.proofs)
    out3 = score_epoch(netuid=1, beacon=b3, tasks=t3, submissions=[sub3], ledger=ledger, cfg=cfg)
    assert out3.stagnant_epoch is True
    assert out3.uid0_burn_weight >= 0.50

    # Bit-exact receipt replay verification
    receipt = EpochAuditReceipt(
        netuid=1,
        beacon=b2,
        task_count=len(t2),
        ledger_before=ledger_before_2,
        submissions=[sub2],
        recorded_weights=out2.weights_by_uid,
        recorded_burn_weight=out2.uid0_burn_weight,
        tx_extrinsic="localnet-0xabc",
        model_ids=("credit-risk-v1",),
    )
    saved = receipt.save(tmp_path / "epoch2.json")
    loaded = EpochAuditReceipt.load(saved)
    exact, max_diff, _ = replay_verify_receipt(loaded, cfg=cfg)
    assert exact is True
    assert max_diff == 0.0
