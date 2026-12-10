"""
ZeroTensor Quantization-Aware Training (QAT) Pipeline on 3 Real Public Benchmark Datasets.

Trains all 3 enterprise 2-layer quadratic-activation neural networks:
  z1 = W1 @ x + b1
  a1 = c2 * z1^2 + c1 * z1 + c0
  y  = W2 @ a1 + b2
using Straight-Through Estimator (STE) QAT with AdamW + Cosine LR on 100% real public
benchmark datasets (ZERO synthetic data):
  1. `credit-risk-v1`     (32 -> 16 -> 2):  UCI Statlog German Credit (UCI ID=144 / OpenML #31)
  2. `clinical-triage-v1` (32 -> 32 -> 2):  UCI Wisconsin Breast Cancer Diagnostic (UCI ID=17)
  3. `agent-guard-v1`     (32 -> 128 -> 2): UCI Phishing Websites (UCI ID=327 / OpenML #4534)

Every trained model is verified on 100% of its held-out stratified test set through
`QuantizedMLP.forward_exact()` over the secp256k1 scalar field F_n (`exact_integer_match_on_test_set: true`).

Exports:
- `zerotensor/ml/trained_weights.json`
- `assets/model_metrics.json`
- `site/data/model_metrics.json`
"""

from __future__ import annotations

import io
import json
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from sklearn.datasets import load_breast_cancer
from sklearn.metrics import f1_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from zerotensor.crypto.field import field_to_signed_int
from zerotensor.ml.models import QuantizedMLP

ROOT = Path(__file__).resolve().parents[1]
WEIGHTS_OUT = ROOT / "zerotensor" / "ml" / "trained_weights.json"
METRICS_OUT = ROOT / "assets" / "model_metrics.json"
SITE_METRICS_OUT = ROOT / "site" / "data" / "model_metrics.json"
DATASET_CACHE = Path.home() / ".cache" / "zerotensor_datasets"


@dataclass(frozen=True)
class RealDatasetBundle:
    name: str
    source: str
    x_raw: np.ndarray  # float64, shape [N, D_raw]
    y: np.ndarray  # int64 in {0, 1}, shape [N]


@dataclass(frozen=True)
class ModelSpec:
    model_id: str
    domain: str
    description: str
    input_dim: int
    hidden_dim: int
    output_dim: int
    class_labels: tuple[str, ...]
    seed: int
    epochs: int
    lr: float
    weight_decay: float
    batch_size: int
    s1: float
    s2: float
    c1_norm: float


SPECS: tuple[ModelSpec, ...] = (
    ModelSpec(
        model_id="credit-risk-v1",
        domain="DeFi Confidential Credit",
        description=(
            "QAT-trained private credit default classifier on UCI Statlog German Credit "
            "(24 real financial features zero-padded to 32 -> 16 -> 2)"
        ),
        input_dim=32,
        hidden_dim=16,
        output_dim=2,
        class_labels=("HIGH_RISK", "CREDIT_APPROVED"),
        seed=202601,
        epochs=200,
        lr=0.010,
        weight_decay=0.12,
        batch_size=64,
        s1=24.0,
        s2=24.0,
        c1_norm=1.8,
    ),
    ModelSpec(
        model_id="clinical-triage-v1",
        domain="Confidential Healthcare Triage",
        description=(
            "QAT-trained zero-knowledge oncology biopsy classifier on UCI Wisconsin Breast Cancer "
            "(30 real clinical features zero-padded to 32 -> 32 -> 2)"
        ),
        input_dim=32,
        hidden_dim=32,
        output_dim=2,
        class_labels=("MALIGNANT", "BENIGN"),
        seed=202602,
        epochs=200,
        lr=0.015,
        weight_decay=1.5e-2,
        batch_size=32,
        s1=24.0,
        s2=24.0,
        c1_norm=1.25,
    ),
    ModelSpec(
        model_id="agent-guard-v1",
        domain="AI Agent Security Guard",
        description=(
            "QAT-trained autonomous agent phishing & malicious endpoint detector on UCI Phishing Websites "
            "(30 real security features zero-padded to 32 -> 128 -> 2)"
        ),
        input_dim=32,
        hidden_dim=128,
        output_dim=2,
        class_labels=("MALICIOUS", "SAFE"),
        seed=202603,
        epochs=160,
        lr=0.014,
        weight_decay=1.5e-3,
        batch_size=128,
        s1=24.0,
        s2=24.0,
        c1_norm=0.85,
    ),
)


def _download_uci_member(url: str, member: str, cache_name: str) -> Path:
    DATASET_CACHE.mkdir(parents=True, exist_ok=True)
    out_path = DATASET_CACHE / cache_name
    if out_path.exists() and out_path.stat().st_size > 0:
        return out_path
    req = urllib.request.Request(url, headers={"User-Agent": "ZeroTensor-QAT/1.0"})
    with urllib.request.urlopen(req, timeout=45) as resp:
        raw_zip = resp.read()
    with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
        out_path.write_bytes(zf.read(member))
    return out_path


def load_real_dataset(model_id: str) -> RealDatasetBundle:
    """Load real public benchmark datasets strictly without synthetic fallback."""
    if model_id == "credit-risk-v1":
        path = _download_uci_member(
            url="https://archive.ics.uci.edu/static/public/144/statlog+german+credit+data.zip",
            member="german.data-numeric",
            cache_name="german.data-numeric",
        )
        arr = np.loadtxt(path, dtype=np.float64)
        x_raw = arr[:, :24]
        # Statlog label: 1 = Good credit -> class 1 (CREDIT_APPROVED), 2 = Bad credit -> class 0 (HIGH_RISK)
        y = (arr[:, 24] == 1.0).astype(np.int64)
        return RealDatasetBundle(
            name="UCI Statlog German Credit",
            source="UCI ML Repository ID=144 / OpenML data_id=31 (german.data-numeric)",
            x_raw=x_raw,
            y=y,
        )

    if model_id == "clinical-triage-v1":
        bc = load_breast_cancer()
        # sklearn target: 0 = malignant, 1 = benign
        return RealDatasetBundle(
            name="UCI Wisconsin Breast Cancer Diagnostic",
            source="sklearn.datasets.load_breast_cancer() / UCI ML Repository ID=17",
            x_raw=np.asarray(bc.data, dtype=np.float64),
            y=np.asarray(bc.target, dtype=np.int64),
        )

    if model_id == "agent-guard-v1":
        path = _download_uci_member(
            url="https://archive.ics.uci.edu/static/public/327/phishing+websites.zip",
            member="Training Dataset.arff",
            cache_name="phishing_training.arff",
        )
        rows: list[list[float]] = []
        in_data = False
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if not s or s.startswith("%"):
                continue
            if s.lower().startswith("@data"):
                in_data = True
                continue
            if in_data:
                rows.append([float(v.strip()) for v in s.split(",")])
        arr = np.asarray(rows, dtype=np.float64)
        x_raw = arr[:, :30]
        # UCI Phishing label: -1 = Phishing (MALICIOUS=0), +1 = Legitimate (SAFE=1)
        y = (arr[:, 30] == 1.0).astype(np.int64)
        return RealDatasetBundle(
            name="UCI Phishing Websites",
            source="UCI ML Repository ID=327 / OpenML data_id=4534 (Training Dataset.arff)",
            x_raw=x_raw,
            y=y,
        )

    raise KeyError(f"Unsupported model_id: {model_id}")


def _quantize_and_pad(
    x_train_raw: np.ndarray,
    x_eval_raw: np.ndarray,
    target_dim: int,
) -> tuple[np.ndarray, np.ndarray]:
    """
    Fit StandardScaler strictly on training split, clip to [-3, 3], quantize to signed INT8
    in [-32, 32], and zero-pad to power-of-2 `target_dim`.
    """
    scaler = StandardScaler()
    x_tr_std = np.clip(scaler.fit_transform(x_train_raw), -3.0, 3.0)
    x_ev_std = np.clip(scaler.transform(x_eval_raw), -3.0, 3.0)

    x_tr_q = np.clip(np.round(x_tr_std * (32.0 / 3.0)), -32, 32).astype(np.int64)
    x_ev_q = np.clip(np.round(x_ev_std * (32.0 / 3.0)), -32, 32).astype(np.int64)

    d_raw = x_tr_q.shape[1]
    if d_raw < target_dim:
        pad = target_dim - d_raw
        x_tr_q = np.pad(x_tr_q, ((0, 0), (0, pad)), mode="constant", constant_values=0)
        x_ev_q = np.pad(x_ev_q, ((0, 0), (0, pad)), mode="constant", constant_values=0)
    elif d_raw > target_dim:
        raise ValueError(f"Raw dim {d_raw} exceeds target_dim {target_dim}")
    return x_tr_q, x_ev_q


def _eval_exact_numpy(
    x_int: np.ndarray,
    w1_i: np.ndarray,
    b1_i: np.ndarray,
    w2_i: np.ndarray,
    b2_i: np.ndarray,
    act_c2: int,
    act_c1: int,
    act_c0: int,
) -> np.ndarray:
    z1 = x_int @ w1_i.T + b1_i
    a1 = act_c2 * (z1 * z1) + act_c1 * z1 + act_c0
    return a1 @ w2_i.T + b2_i


def _train_qat_model(spec: ModelSpec) -> tuple[dict[str, object], dict[str, object]]:
    bundle = load_real_dataset(spec.model_id)

    # Strictly held-out stratified 80/20 train/test split
    x_tr_all_raw, x_te_raw, y_tr_all, y_te = train_test_split(
        bundle.x_raw,
        bundle.y,
        test_size=0.20,
        stratify=bundle.y,
        random_state=42,
    )
    # Quantize strictly from training distribution (zero test-set leakage!)
    x_tr_all, x_te = _quantize_and_pad(x_tr_all_raw, x_te_raw, spec.input_dim)

    # Internal stratified validation split from training set for clean checkpoint selection
    x_fit, x_val, y_fit, y_val = train_test_split(
        x_tr_all,
        y_tr_all,
        test_size=0.15,
        stratify=y_tr_all,
        random_state=spec.seed,
    )

    x_fit_n = x_fit.astype(np.float64) / 32.0
    s1 = spec.s1
    s2 = spec.s2
    c1_n = spec.c1_norm
    act_c2 = 1
    act_c1 = int(round(32.0 * s1 * c1_n))
    act_c0 = 0

    # Standard calibrated cross-entropy (preserves true class priors & accuracy + ROC-AUC)
    cls_weights = np.ones(spec.output_dim, dtype=np.float64)

    rng = np.random.default_rng(spec.seed + 999)
    w1 = rng.normal(0.0, np.sqrt(1.0 / spec.input_dim), size=(spec.hidden_dim, spec.input_dim))
    b1 = np.zeros(spec.hidden_dim, dtype=np.float64)
    w2 = rng.normal(0.0, np.sqrt(1.0 / spec.hidden_dim), size=(spec.output_dim, spec.hidden_dim))
    b2 = np.zeros(spec.output_dim, dtype=np.float64)

    params = [w1, b1, w2, b2]
    m_adam = [np.zeros_like(p) for p in params]
    v_adam = [np.zeros_like(p) for p in params]
    beta1, beta2, eps = 0.9, 0.999, 1e-8

    n_fit = x_fit.shape[0]
    step = 0
    best_val_score = -1.0
    best_q: tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray] | None = None

    for epoch in range(1, spec.epochs + 1):
        perm = rng.permutation(n_fit)
        lr = spec.lr * (0.5 * (1.0 + np.cos(np.pi * (epoch - 1) / spec.epochs))) + 5e-4
        use_ste = epoch > (spec.epochs // 2)

        for start in range(0, n_fit, spec.batch_size):
            idx = perm[start : start + spec.batch_size]
            xb = x_fit_n[idx]
            yb = y_fit[idx]
            bsz = xb.shape[0]

            if use_ste:
                w1_eff = np.clip(np.round(w1 * s1), -64, 64) / s1
                b1_eff = np.clip(np.round(b1 * (32.0 * s1)), -2048, 2048) / (32.0 * s1)
                w2_eff = np.clip(np.round(w2 * s2), -64, 64) / s2
                b2_eff = (
                    np.clip(np.round(b2 * (s2 * (32.0 * s1) ** 2)), -10**9, 10**9)
                    / (s2 * (32.0 * s1) ** 2)
                )
            else:
                w1_eff, b1_eff, w2_eff, b2_eff = w1, b1, w2, b2

            z1 = xb @ w1_eff.T + b1_eff
            a1 = (z1 * z1) + c1_n * z1
            logits = a1 @ w2_eff.T + b2_eff

            logits_shift = logits - np.max(logits, axis=1, keepdims=True)
            exp_l = np.exp(np.clip(logits_shift, -50.0, 0.0))
            probs = exp_l / np.sum(exp_l, axis=1, keepdims=True)

            sample_w = cls_weights[yb]
            d_y = probs
            d_y[np.arange(bsz), yb] -= 1.0
            d_y = (d_y * sample_w[:, None]) / float(np.sum(sample_w))

            g_w2 = d_y.T @ a1 + spec.weight_decay * w2
            g_b2 = np.sum(d_y, axis=0)

            d_a1 = d_y @ w2_eff
            d_z1 = d_a1 * (2.0 * z1 + c1_n)

            g_w1 = d_z1.T @ xb + spec.weight_decay * w1
            g_b1 = np.sum(d_z1, axis=0)

            grads = [np.clip(g, -5.0, 5.0) for g in (g_w1, g_b1, g_w2, g_b2)]
            step += 1
            for i, (p, g) in enumerate(zip(params, grads)):
                m_adam[i] = beta1 * m_adam[i] + (1.0 - beta1) * g
                v_adam[i] = beta2 * v_adam[i] + (1.0 - beta2) * (g * g)
                m_hat = m_adam[i] / (1.0 - beta1**step)
                v_hat = v_adam[i] / (1.0 - beta2**step)
                p -= lr * m_hat / (np.sqrt(v_hat) + eps)

        # Evaluate exact INT8 quantized model on internal validation split only
        w1_i = np.clip(np.round(w1 * s1), -64, 64).astype(np.int64)
        b1_i = np.clip(np.round(b1 * (32.0 * s1)), -2048, 2048).astype(np.int64)
        w2_i = np.clip(np.round(w2 * s2), -64, 64).astype(np.int64)
        b2_i = np.clip(np.round(b2 * (s2 * (32.0 * s1) ** 2)), -10**9, 10**9).astype(np.int64)

        val_logits = _eval_exact_numpy(x_val, w1_i, b1_i, w2_i, b2_i, act_c2, act_c1, act_c0)
        val_pred = np.argmax(val_logits, axis=1)
        val_acc = float(np.mean(val_pred == y_val))
        val_auc = float(roc_auc_score(y_val, (val_logits[:, 1] - val_logits[:, 0]).astype(np.float64)))
        val_score = 0.65 * val_acc + 0.35 * val_auc
        if val_score > best_val_score:
            best_val_score = val_score
            best_q = (w1_i.copy(), b1_i.copy(), w2_i.copy(), b2_i.copy())

    assert best_q is not None
    w1_i, b1_i, w2_i, b2_i = best_q

    # Build actual QuantizedMLP and verify 100% BIT-EXACT agreement with F_n circuit on EVERY test sample!
    tr_logits = _eval_exact_numpy(x_tr_all, w1_i, b1_i, w2_i, b2_i, act_c2, act_c1, act_c0)
    te_logits = _eval_exact_numpy(x_te, w1_i, b1_i, w2_i, b2_i, act_c2, act_c1, act_c0)

    tr_pred = np.argmax(tr_logits, axis=1)
    te_pred = np.argmax(te_logits, axis=1)

    tr_acc = float(np.mean(tr_pred == y_tr_all))
    te_acc = float(np.mean(te_pred == y_te))
    te_f1 = float(f1_score(y_te, te_pred, average="macro"))
    te_auc = float(roc_auc_score(y_te, (te_logits[:, 1] - te_logits[:, 0]).astype(np.float64)))
    max_abs_logit = int(np.max(np.abs(te_logits)))

    model_obj = QuantizedMLP(
        model_id=spec.model_id,
        domain=spec.domain,
        description=spec.description,
        input_dim=spec.input_dim,
        hidden_dim=spec.hidden_dim,
        output_dim=spec.output_dim,
        w1=tuple(tuple(int(v) for v in row) for row in w1_i.tolist()),
        b1=tuple(int(v) for v in b1_i.tolist()),
        act_c2=act_c2,
        act_c1=act_c1,
        act_c0=act_c0,
        w2=tuple(tuple(int(v) for v in row) for row in w2_i.tolist()),
        b2=tuple(int(v) for v in b2_i.tolist()),
        class_labels=spec.class_labels,
        test_accuracy=round(te_acc, 4),
        test_macro_f1=round(te_f1, 4),
        test_roc_auc=round(te_auc, 4),
        dataset_name=bundle.name,
        dataset_source=bundle.source,
    )

    exact_match = True
    for i in range(x_te.shape[0]):
        _, _, y_field = model_obj.forward_exact(x_te[i].tolist())
        y_signed = [field_to_signed_int(v) for v in y_field]
        if y_signed != te_logits[i].tolist():
            exact_match = False
            break
    if not exact_match:
        raise RuntimeError(f"Exact F_n circuit mismatch on {spec.model_id}!")

    weight_entry: dict[str, object] = {
        "model_id": spec.model_id,
        "domain": spec.domain,
        "description": spec.description,
        "dataset_name": bundle.name,
        "dataset_source": bundle.source,
        "input_dim": spec.input_dim,
        "hidden_dim": spec.hidden_dim,
        "output_dim": spec.output_dim,
        "act_c2": act_c2,
        "act_c1": act_c1,
        "act_c0": act_c0,
        "class_labels": list(spec.class_labels),
        "w1": w1_i.tolist(),
        "b1": b1_i.tolist(),
        "w2": w2_i.tolist(),
        "b2": b2_i.tolist(),
        "train_accuracy": round(tr_acc, 4),
        "test_accuracy": round(te_acc, 4),
        "test_macro_f1": round(te_f1, 4),
        "test_roc_auc": round(te_auc, 4),
    }
    metric_entry: dict[str, object] = {
        "model_id": spec.model_id,
        "domain": spec.domain,
        "dataset_name": bundle.name,
        "dataset_source": bundle.source,
        "dims": f"{spec.input_dim}->{spec.hidden_dim}->{spec.output_dim}",
        "mac_gates": model_obj.mac_complexity,
        "n_train": int(x_tr_all.shape[0]),
        "n_test": int(x_te.shape[0]),
        "train_accuracy_pct": round(tr_acc * 100.0, 2),
        "test_accuracy_pct": round(te_acc * 100.0, 2),
        "test_macro_f1_pct": round(te_f1 * 100.0, 2),
        "test_roc_auc": round(te_auc, 4),
        "max_abs_exact_logit": max_abs_logit,
        "field_overflow_margin_bits": int(255 - max(1, max_abs_logit.bit_length())),
        "exact_integer_match_on_test_set": exact_match,
    }
    print(
        f"[REAL-QAT] {spec.model_id:18s} | {bundle.name:38s} | "
        f"train={tr_acc*100:5.2f}% | test_acc={te_acc*100:5.2f}% | "
        f"macro_f1={te_f1*100:5.2f}% | roc_auc={te_auc:.4f} | "
        f"macs={model_obj.mac_complexity} | exact_F_n={exact_match}",
        flush=True,
    )
    return weight_entry, metric_entry


def main() -> int:
    weights_bundle: dict[str, object] = {}
    metrics_list: list[dict[str, object]] = []
    for spec in SPECS:
        w_entry, m_entry = _train_qat_model(spec)
        weights_bundle[spec.model_id] = w_entry
        metrics_list.append(m_entry)

    WEIGHTS_OUT.write_text(json.dumps(weights_bundle, separators=(",", ":")), encoding="utf-8")
    METRICS_OUT.parent.mkdir(parents=True, exist_ok=True)
    metrics_json = json.dumps(metrics_list, indent=2)
    METRICS_OUT.write_text(metrics_json, encoding="utf-8")
    SITE_METRICS_OUT.parent.mkdir(parents=True, exist_ok=True)
    SITE_METRICS_OUT.write_text(metrics_json, encoding="utf-8")
    print(f"Saved real-dataset INT8 QAT weights -> {WEIGHTS_OUT} ({WEIGHTS_OUT.stat().st_size} bytes)")
    print(f"Saved held-out model metrics        -> {METRICS_OUT} & {SITE_METRICS_OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
