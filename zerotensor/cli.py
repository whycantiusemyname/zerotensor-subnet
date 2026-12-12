"""Unified ZeroTensor CLI (`zerotensor demo | benchmark | verify-receipt | gateway | miner | validator`)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from typing import Any

from zerotensor.incentive.receipts import EpochAuditReceipt, replay_verify_receipt
from zerotensor.incentive.scoring import MinerSubmission
from zerotensor.ml.models import get_model, list_models
from zerotensor.ml.prover import ProofContext, commit_private_input, prove_inference, verify_inference
from zerotensor.protocol.commitment import BatchCommitment, decode_commitment
from zerotensor.protocol.drand import derive_local_beacon, generate_epoch_tasks
from zerotensor.subnet.axon_server import DendriteHTTPClient, create_miner_app
from zerotensor.subnet.miner import ZeroTensorMiner
from zerotensor.subnet.validator import ZeroTensorValidator


def _cmd_demo(args: argparse.Namespace) -> int:
    model = get_model(args.model)
    x_priv = [((i * 7 + 3) % 21) - 10 for i in range(model.input_dim)]
    c_x, r_x = commit_private_input(x_priv)
    ctx = ProofContext(
        netuid=args.netuid,
        epoch=1,
        drand_beacon="a1" * 32,
        task_id="demo-task-00",
        miner_hotkey="5DemoHonestMinerHotkeyZeroTensor",
        model_id=model.model_id,
    )
    t0 = time.perf_counter()
    proof = prove_inference(
        model, x_priv, ctx, x_commitments_hex=c_x, x_blindings=r_x, mode=args.mode
    )
    prove_ms = (time.perf_counter() - t0) * 1000.0
    ver = verify_inference(proof, ctx, expected_c_x_hex=c_x)

    # Demonstrate hotkey binding (proof copier attack fails immediately!)
    copier_ctx = ProofContext(
        netuid=ctx.netuid,
        epoch=ctx.epoch,
        drand_beacon=ctx.drand_beacon,
        task_id=ctx.task_id,
        miner_hotkey="5AdversaryProofCopierHotkey",
        model_id=ctx.model_id,
    )
    copier_ver = verify_inference(proof, copier_ctx, expected_c_x_hex=c_x)

    print(
        json.dumps(
            {
                "model_id": model.model_id,
                "domain": model.domain,
                "dims": [model.input_dim, model.hidden_dim, model.output_dim],
                "mac_complexity": model.mac_complexity,
                "prove_ms": round(prove_ms, 2),
                "verify_ms": round(ver.verify_ms, 2),
                "proof_bytes": ver.proof_bytes,
                "honest_verified": ver.valid,
                "predicted_label": ver.predicted_label,
                "proof_copier_verified": copier_ver.valid,
                "proof_copier_reason": copier_ver.reason,
            },
            indent=2,
        )
    )
    return 0 if (ver.valid and not copier_ver.valid) else 1


def _cmd_benchmark(_args: argparse.Namespace) -> int:
    rows = []
    for model in list_models():
        x_priv = [((i * 5 + 1) % 19) - 9 for i in range(model.input_dim)]
        c_x, r_x = commit_private_input(x_priv)
        ctx = ProofContext(
            netuid=1,
            epoch=1,
            drand_beacon="b2" * 32,
            task_id=f"bench-{model.model_id}",
            miner_hotkey="5BenchmarkMinerHotkey",
            model_id=model.model_id,
        )
        t0 = time.perf_counter()
        _p_base = prove_inference(
            model, x_priv, ctx, x_commitments_hex=c_x, x_blindings=r_x, mode="baseline"
        )
        base_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        p_opt = prove_inference(
            model, x_priv, ctx, x_commitments_hex=c_x, x_blindings=r_x, mode="optimized"
        )
        opt_ms = (time.perf_counter() - t1) * 1000.0

        ver = verify_inference(p_opt, ctx, expected_c_x_hex=c_x)
        assert ver.valid
        rows.append(
            {
                "model_id": model.model_id,
                "dims": f"{model.input_dim}->{model.hidden_dim}->{model.output_dim}",
                "mac_gates": model.mac_complexity,
                "baseline_prove_ms": round(base_ms, 2),
                "optimized_prove_ms": round(opt_ms, 2),
                "verify_ms": round(ver.verify_ms, 2),
                "proof_bytes": ver.proof_bytes,
                "speedup_vs_baseline": round(base_ms / max(0.01, opt_ms), 2),
            }
        )
    print(json.dumps(rows, indent=2))
    return 0


def _cmd_verify_receipt(args: argparse.Namespace) -> int:
    try:
        receipt = EpochAuditReceipt.load(args.receipt_path)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    exact, max_diff, out = replay_verify_receipt(receipt)
    print(
        json.dumps(
            {
                "receipt": args.receipt_path,
                "netuid": receipt.netuid,
                "epoch": receipt.beacon.epoch,
                "scope": "offline core checksum and score replay, no chain lookup",
                "exact_bit_match": exact,
                "max_abs_weight_diff": max_diff,
                "recorded_weights": receipt.recorded_weights,
                "recomputed_weights": out.weights_by_uid,
                "uid0_burn_weight": out.uid0_burn_weight,
                "tx_extrinsic": receipt.tx_extrinsic,
            },
            indent=2,
        )
    )
    return 0 if exact else 2


def _cmd_gateway(args: argparse.Namespace) -> int:
    import uvicorn

    from zerotensor.gateway.api import create_app

    miner_urls = [u.strip() for u in (args.miner_urls or "").split(",") if u.strip()]
    app = create_app(
        miner_urls=miner_urls if miner_urls else None,
        evm_hub_address=args.evm_hub_address,
    )
    uvicorn.run(app, host=args.host, port=args.port, reload=False)
    return 0


def _resolve_miner_hotkey(args: argparse.Namespace) -> str:
    if args.hotkey:
        return str(args.hotkey)
    if args.wallet_name:
        import bittensor as bt

        wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey)
        return str(wallet.hotkey.ss58_address)
    return f"5ZeroTensorMinerNet{args.netuid}Port{args.port}"


def _cmd_miner(args: argparse.Namespace) -> int:
    """Launch a real Uvicorn HTTP Axon server for a ZeroTensor miner."""
    import uvicorn

    hotkey = _resolve_miner_hotkey(args)
    miner = ZeroTensorMiner(
        netuid=args.netuid,
        hotkey_ss58=hotkey,
        mode=args.mode,
        max_workers=args.max_workers,
    )
    epoch_store: dict[int, Any] = {}
    app = create_miner_app(miner, epoch_store)
    print(
        json.dumps(
            {
                "event": "miner_axon_starting",
                "netuid": args.netuid,
                "hotkey": hotkey,
                "mode": args.mode,
                "host": args.host,
                "port": args.port,
            }
        ),
        flush=True,
    )
    uvicorn.run(app, host=args.host, port=args.port, reload=False)
    return 0


def _parse_miner_url_entries(raw: str) -> dict[int, str]:
    """Parse `--miner-urls` accepting either `url1,url2` or `1=url1,2=url2`."""
    mapping: dict[int, str] = {}
    next_uid = 1
    for item in raw.split(","):
        entry = item.strip()
        if not entry:
            continue
        if "=" in entry and not entry.startswith("http://") and not entry.startswith("https://"):
            uid_s, url = entry.split("=", 1)
            uid = int(uid_s.strip())
            mapping[uid] = url.strip().rstrip("/")
        else:
            while next_uid in mapping:
                next_uid += 1
            mapping[next_uid] = entry.rstrip("/")
            next_uid += 1
    return mapping


def _cmd_validator(args: argparse.Namespace) -> int:
    """Run a real HTTP Dendrite validator pass: query Miner Axons, verify proofs, score deterministically."""
    endpoints = _parse_miner_url_entries(args.miner_urls)
    if not endpoints:
        print(json.dumps({"error": "No miner URLs provided via --miner-urls"}), file=sys.stderr)
        return 2

    dendrite = DendriteHTTPClient(timeout_s=args.timeout)
    uid_to_hotkey: dict[int, str] = {}
    health_meta: dict[int, dict[str, Any]] = {}
    for uid, url in sorted(endpoints.items()):
        info = dendrite.health(url)
        health_meta[uid] = info
        uid_to_hotkey[uid] = str(info["hotkey"])

    block_hash_seed = (
        args.drand_beacon
        if args.drand_beacon
        else hashlib.sha256(f"zt-cli-{args.netuid}-{args.epoch}-{args.open_block}".encode()).hexdigest()
    )
    beacon = derive_local_beacon(
        epoch=args.epoch,
        open_block=args.open_block,
        commit_window_blocks=args.commit_window,
        block_hash_hex=block_hash_seed,
    )
    model_ids = (
        tuple(m.strip() for m in args.model_ids.split(",") if m.strip())
        if args.model_ids
        else None
    )
    tasks = generate_epoch_tasks(
        netuid=args.netuid,
        beacon=beacon,
        count=args.task_count,
        model_ids=model_ids,
    )
    task_ids = [t.task_id for t in tasks]

    commitments: dict[int, BatchCommitment | None] = {}
    if args.trigger_prove:
        for idx, (uid, url) in enumerate(sorted(endpoints.items())):
            res = dendrite.request_epoch_prove(
                url,
                beacon,
                task_count=args.task_count,
                model_ids=model_ids,
                commit_block=beacon.open_block + 1 + idx,
            )
            commitments[uid] = decode_commitment(
                str(res["commitment"]),
                commit_block=int(res["commit_block"]),
                miner_hotkey=uid_to_hotkey[uid],
            )
    elif args.network:
        import bittensor as bt

        st = bt.Subtensor(network=args.network)
        try:
            v_reader = ZeroTensorValidator(netuid=args.netuid, subtensor=st)
            commitments = v_reader.fetch_on_chain_commitments(
                uid_to_hotkey,
                default_commit_block=beacon.open_block + 1,
            )
        finally:
            try:
                st.close()
            except Exception:
                pass
    else:
        for uid, url in sorted(endpoints.items()):
            # Read commitment advertised in /zt/v1/reveal when running standalone without Subtensor
            with_health = dendrite.reveal_epoch_proofs(
                url, netuid=args.netuid, epoch=args.epoch, task_ids=[]
            )
            _ = with_health
            import httpx

            r = httpx.post(
                f"{url}/zt/v1/reveal",
                json={"netuid": args.netuid, "epoch": args.epoch, "task_ids": []},
                timeout=args.timeout,
            )
            r.raise_for_status()
            raw_comm = r.json().get("commitment")
            commitments[uid] = (
                decode_commitment(
                    str(raw_comm),
                    commit_block=beacon.open_block + 1,
                    miner_hotkey=uid_to_hotkey[uid],
                )
                if raw_comm
                else None
            )

    expected_roots = {
        uid: comm.batch_root for uid, comm in commitments.items() if comm is not None
    }
    revealed_map = dendrite.reveal_many(
        endpoints,
        netuid=args.netuid,
        epoch=args.epoch,
        task_ids=task_ids,
        expected_roots=expected_roots,
        concurrent=True,
    )

    submissions: list[MinerSubmission] = []
    transport_errors: dict[str, list[str]] = {}
    for uid in sorted(endpoints.keys()):
        proofs, errs = revealed_map.get(uid, ({}, ["missing_reveal_response"]))
        if errs:
            transport_errors[str(uid)] = errs
        submissions.append(
            MinerSubmission(
                uid=uid,
                hotkey=uid_to_hotkey[uid],
                commitment=commitments.get(uid),
                revealed_proofs=proofs,
            )
        )

    validator = ZeroTensorValidator(netuid=args.netuid)
    output, _receipt = validator.evaluate_epoch(
        beacon=beacon,
        tasks=tasks,
        submissions=submissions,
        receipt_path=args.receipt_out,
        submit_weights=False,
        model_ids=model_ids,
    )

    print(
        json.dumps(
            {
                "netuid": args.netuid,
                "epoch": args.epoch,
                "beacon_hex": beacon.randomness_hex,
                "miner_endpoints": {str(k): v for k, v in sorted(endpoints.items())},
                "weights_by_uid": {str(k): v for k, v in output.weights_by_uid.items()},
                "uid0_burn_weight": output.uid0_burn_weight,
                "transport_errors": transport_errors,
                "reports": [
                    {
                        "uid": r.uid,
                        "hotkey": r.hotkey,
                        "status": r.status,
                        "verified_tasks": r.verified_tasks,
                        "verified_work": r.verified_work,
                        "utility": r.utility,
                        "weight": r.weight,
                        "failure_reasons": list(r.failure_reasons),
                    }
                    for r in output.reports
                ],
                "receipt_out": args.receipt_out,
            },
            indent=2,
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="zerotensor", description="ZeroTensor ZK-ML Subnet CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_demo = sub.add_parser("demo", help="Run live ZK-ML proving, verification & proof-copier defense demo")
    p_demo.add_argument("--model", default="credit-risk-v1")
    p_demo.add_argument("--mode", default="optimized", choices=["baseline", "optimized"])
    p_demo.add_argument("--netuid", type=int, default=1)
    p_demo.set_defaults(func=_cmd_demo)

    p_bench = sub.add_parser("benchmark", help="Benchmark all 3 quantized ML workloads")
    p_bench.set_defaults(func=_cmd_benchmark)

    p_ver = sub.add_parser("verify-receipt", help="Independently replay and verify an epoch audit receipt")
    p_ver.add_argument("receipt_path", help="Path to EpochAuditReceipt JSON file")
    p_ver.set_defaults(func=_cmd_verify_receipt)

    p_gw = sub.add_parser("gateway", help="Run the FastAPI Enterprise Alpha-Burn Gateway")
    p_gw.add_argument("--host", default="127.0.0.1")
    p_gw.add_argument("--port", type=int, default=8080)
    p_gw.add_argument(
        "--miner-urls",
        default=None,
        help="Optional comma-separated remote Miner HTTP Axon URLs (e.g. http://127.0.0.1:8091)",
    )
    p_gw.add_argument("--evm-hub-address", default=None, help="Optional Subtensor EVM hub address")
    p_gw.set_defaults(func=_cmd_gateway)

    p_miner = sub.add_parser("miner", help="Run a ZeroTensor HTTP Axon Miner daemon")
    p_miner.add_argument("--netuid", type=int, default=699)
    p_miner.add_argument("--hotkey", default=None, help="Miner SS58 hotkey (overrides --wallet-name)")
    p_miner.add_argument("--wallet-name", default=None, help="Optional Bittensor wallet name")
    p_miner.add_argument("--wallet-hotkey", default="default", help="Bittensor wallet hotkey name")
    p_miner.add_argument("--host", default="127.0.0.1")
    p_miner.add_argument("--port", type=int, default=8091)
    p_miner.add_argument("--mode", default="optimized", choices=["baseline", "optimized"])
    p_miner.add_argument("--max-workers", type=int, default=4)
    p_miner.set_defaults(func=_cmd_miner)

    p_val = sub.add_parser(
        "validator", help="Query Miner HTTP Axons, verify ZK-ML proofs, and compute deterministic weights"
    )
    p_val.add_argument("--netuid", type=int, default=699)
    p_val.add_argument(
        "--miner-urls",
        required=True,
        help="Comma-separated Miner HTTP Axon URLs (e.g. http://127.0.0.1:8091,http://127.0.0.1:8092 or 1=http://...)",
    )
    p_val.add_argument("--epoch", type=int, default=1)
    p_val.add_argument("--open-block", type=int, default=100)
    p_val.add_argument("--commit-window", type=int, default=180)
    p_val.add_argument("--task-count", type=int, default=4)
    p_val.add_argument("--model-ids", default=None, help="Optional comma-separated model pool override")
    p_val.add_argument("--drand-beacon", default=None, help="Optional hex seed for deterministic epoch beacon")
    p_val.add_argument("--network", default=None, help="Optional Bittensor network to read on-chain commitments")
    p_val.add_argument(
        "--trigger-prove",
        action="store_true",
        help="Trigger POST /zt/v1/epoch/prove on each miner before pulling /zt/v1/reveal",
    )
    p_val.add_argument("--receipt-out", default=None, help="Optional path to export EpochAuditReceipt JSON")
    p_val.add_argument("--timeout", type=float, default=15.0)
    p_val.set_defaults(func=_cmd_validator)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
