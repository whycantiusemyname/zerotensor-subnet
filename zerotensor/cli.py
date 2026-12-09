"""Unified ZeroTensor CLI (`zerotensor demo | benchmark | verify-receipt | gateway`)."""

from __future__ import annotations

import argparse
import json
import sys
import time

from zerotensor.incentive.receipts import EpochAuditReceipt, replay_verify_receipt
from zerotensor.ml.models import get_model, list_models
from zerotensor.ml.prover import ProofContext, commit_private_input, prove_inference, verify_inference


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
        p_base = prove_inference(model, x_priv, ctx, x_commitments_hex=c_x, x_blindings=r_x, mode="baseline")
        base_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        p_opt = prove_inference(model, x_priv, ctx, x_commitments_hex=c_x, x_blindings=r_x, mode="optimized")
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
    receipt = EpochAuditReceipt.load(args.receipt_path)
    exact, max_diff, out = replay_verify_receipt(receipt)
    print(
        json.dumps(
            {
                "receipt": args.receipt_path,
                "netuid": receipt.netuid,
                "epoch": receipt.beacon.epoch,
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

    uvicorn.run("zerotensor.gateway.api:app", host=args.host, port=args.port, reload=False)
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
    p_gw.set_defaults(func=_cmd_gateway)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
