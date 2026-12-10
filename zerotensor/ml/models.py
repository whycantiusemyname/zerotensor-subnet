"""
Canonical Quantized Neural Network Workloads for ZeroTensor.

Each model is a 2-layer quantized MLP with exact polynomial quadratic activation:
  z1 = W1 @ x + b1
  a1 = c2 * (z1^2) + c1 * z1 + c0
  y  = W2 @ a1 + b2

Three distinct real-world privacy-preserving inference domains:
1. `credit-risk-v1`   (16 -> 16 -> 4): Confidential DeFi undercollateralized credit scoring
2. `clinical-triage-v1` (32 -> 32 -> 4): Privacy-preserving medical triage risk classification
3. `agent-guard-v1`   (32 -> 64 -> 8): Verifiable autonomous AI agent policy & trade-risk model
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Sequence

from zerotensor.crypto.field import N, field_to_signed_int, int_to_field

TRAINED_WEIGHTS_PATH = Path(__file__).resolve().parent / "trained_weights.json"
ARCHIVED_WEIGHTS_PATH = Path(__file__).resolve().parent / "archived_weights.json"


def _deterministic_int_matrix(
    seed: str, rows: int, cols: int, low: int = -16, high: int = 16
) -> list[list[int]]:
    """Generate deterministic reproducible quantized weight matrices via BLAKE2b."""
    span = high - low + 1
    out: list[list[int]] = []
    for r in range(rows):
        row: list[int] = []
        h = hashlib.blake2b(f"{seed}:row:{r}".encode("utf-8"), digest_size=64).digest()
        for c in range(cols):
            if c > 0 and c % 32 == 0:
                h = hashlib.blake2b(f"{seed}:row:{r}:blk:{c}".encode("utf-8"), digest_size=64).digest()
            b = h[(c % 32) * 2] | (h[(c % 32) * 2 + 1] << 8)
            row.append(low + (b % span))
        out.append(row)
    return out


def _deterministic_int_vector(seed: str, length: int, low: int = -32, high: int = 32) -> list[int]:
    span = high - low + 1
    h = hashlib.blake2b(seed.encode("utf-8"), digest_size=64).digest()
    out: list[int] = []
    for i in range(length):
        if i > 0 and i % 32 == 0:
            h = hashlib.blake2b(f"{seed}:blk:{i}".encode("utf-8"), digest_size=64).digest()
        b = h[(i % 32) * 2] | (h[(i % 32) * 2 + 1] << 8)
        out.append(low + (b % span))
    return out


@dataclass(frozen=True)
class QuantizedMLP:
    """Exact integer / F_n 2-layer neural network with quadratic activation."""

    model_id: str
    domain: str
    description: str
    input_dim: int  # power of 2
    hidden_dim: int  # power of 2
    output_dim: int  # power of 2
    w1: tuple[tuple[int, ...], ...]  # [hidden_dim][input_dim] signed ints
    b1: tuple[int, ...]  # [hidden_dim] signed ints
    act_c2: int  # quadratic coefficient
    act_c1: int  # linear coefficient
    act_c0: int  # constant term
    w2: tuple[tuple[int, ...], ...]  # [output_dim][hidden_dim] signed ints
    b2: tuple[int, ...]  # [output_dim] signed ints
    class_labels: tuple[str, ...]
    test_accuracy: float | None = None
    test_macro_f1: float | None = None
    test_roc_auc: float | None = None
    dataset_name: str | None = None
    dataset_source: str | None = None

    @property
    def mac_complexity(self) -> int:
        """Exact arithmetic gate complexity (MACs + activation degree-3 ops)."""
        return (
            self.hidden_dim * self.input_dim
            + 3 * self.hidden_dim
            + self.output_dim * self.hidden_dim
        )

    @property
    def complexity_weight(self) -> float:
        """Normalized work unit relative to 16x16x4 baseline (~368 gates = 1.0 unit)."""
        return round(self.mac_complexity / 368.0, 4)

    @cached_property
    def model_root(self) -> str:
        """Deterministic SHA-256 commitment to all model architecture & quantized weights."""
        payload = json.dumps(
            {
                "id": self.model_id,
                "dims": [self.input_dim, self.hidden_dim, self.output_dim],
                "act": [self.act_c2, self.act_c1, self.act_c0],
                "w1": self.w1,
                "b1": self.b1,
                "w2": self.w2,
                "b2": self.b2,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def forward_exact(
        self, x_signed: Sequence[int]
    ) -> tuple[list[int], list[int], list[int]]:
        """
        Execute exact integer/F_n forward pass.
        Returns (z1_field, a1_field, y_field) in F_n (guaranteed zero wraparound for INT8 inputs).
        """
        if len(x_signed) != self.input_dim:
            raise ValueError(f"Expected input length {self.input_dim}, got {len(x_signed)}")
        x_f = [int_to_field(v) for v in x_signed]

        z1: list[int] = []
        for h in range(self.hidden_dim):
            acc = int_to_field(self.b1[h])
            w_row = self.w1[h]
            for k in range(self.input_dim):
                acc = (acc + int_to_field(w_row[k]) * x_f[k]) % N
            z1.append(acc)

        c2_f = int_to_field(self.act_c2)
        c1_f = int_to_field(self.act_c1)
        c0_f = int_to_field(self.act_c0)
        a1 = [(c2_f * z * z + c1_f * z + c0_f) % N for z in z1]

        y: list[int] = []
        for o in range(self.output_dim):
            acc = int_to_field(self.b2[o])
            w_row = self.w2[o]
            for h in range(self.hidden_dim):
                acc = (acc + int_to_field(w_row[h]) * a1[h]) % N
            y.append(acc)

        return z1, a1, y

    def predict(self, x_signed: Sequence[int]) -> tuple[list[int], int, str]:
        """Return (signed_logits, predicted_class_idx, predicted_label)."""
        _, _, y_f = self.forward_exact(x_signed)
        logits = [field_to_signed_int(v) for v in y_f]
        best_idx = max(range(len(logits)), key=lambda i: logits[i])
        return logits, best_idx, self.class_labels[best_idx]


def _build_genesis_models() -> dict[str, QuantizedMLP]:
    """Genesis v1.0 deterministic models archived for historical on-chain receipt replay."""
    models = [
        QuantizedMLP(
            model_id="credit-risk-v1",
            domain="DeFi Confidential Credit",
            description="Private undercollateralized borrower solvency & credit-tier MLP (16->16->4)",
            input_dim=16,
            hidden_dim=16,
            output_dim=4,
            w1=tuple(tuple(r) for r in _deterministic_int_matrix("zt-credit-w1-v1", 16, 16, -12, 12)),
            b1=tuple(_deterministic_int_vector("zt-credit-b1-v1", 16, -24, 24)),
            act_c2=1,
            act_c1=4,
            act_c0=2,
            w2=tuple(tuple(r) for r in _deterministic_int_matrix("zt-credit-w2-v1", 4, 16, -10, 10)),
            b2=tuple(_deterministic_int_vector("zt-credit-b2-v1", 4, -16, 16)),
            class_labels=("TIER_AAA", "TIER_AA", "TIER_B", "REJECT"),
        ),
        QuantizedMLP(
            model_id="clinical-triage-v1",
            domain="Confidential Healthcare Triage",
            description="Zero-knowledge clinical risk stratification MLP hiding patient PHI (32->32->4)",
            input_dim=32,
            hidden_dim=32,
            output_dim=4,
            w1=tuple(tuple(r) for r in _deterministic_int_matrix("zt-clinical-w1-v1", 32, 32, -10, 10)),
            b1=tuple(_deterministic_int_vector("zt-clinical-b1-v1", 32, -20, 20)),
            act_c2=1,
            act_c1=6,
            act_c0=3,
            w2=tuple(tuple(r) for r in _deterministic_int_matrix("zt-clinical-w2-v1", 4, 32, -8, 8)),
            b2=tuple(_deterministic_int_vector("zt-clinical-b2-v1", 4, -16, 16)),
            class_labels=("LOW_RISK", "OBSERVE", "PRIORITY", "CRITICAL"),
        ),
        QuantizedMLP(
            model_id="agent-guard-v1",
            domain="AI Agent Policy Attestation",
            description="Verifiable autonomous trading/agent action guard MLP (32->64->8)",
            input_dim=32,
            hidden_dim=64,
            output_dim=8,
            w1=tuple(tuple(r) for r in _deterministic_int_matrix("zt-agent-w1-v1", 64, 32, -8, 8)),
            b1=tuple(_deterministic_int_vector("zt-agent-b1-v1", 64, -16, 16)),
            act_c2=1,
            act_c1=3,
            act_c0=1,
            w2=tuple(tuple(r) for r in _deterministic_int_matrix("zt-agent-w2-v1", 8, 64, -8, 8)),
            b2=tuple(_deterministic_int_vector("zt-agent-b2-v1", 8, -16, 16)),
            class_labels=(
                "HOLD",
                "BUY_SMALL",
                "BUY_MED",
                "SELL_SMALL",
                "SELL_MED",
                "HEDGE",
                "REBALANCE",
                "HALT_RISK",
            ),
        ),
    ]
    return {m.model_id: m for m in models}


def _deserialize_model(d: dict[str, object]) -> QuantizedMLP:
    return QuantizedMLP(
        model_id=str(d["model_id"]),
        domain=str(d["domain"]),
        description=str(d["description"]),
        input_dim=int(d["input_dim"]),  # type: ignore[arg-type]
        hidden_dim=int(d["hidden_dim"]),  # type: ignore[arg-type]
        output_dim=int(d["output_dim"]),  # type: ignore[arg-type]
        w1=tuple(tuple(int(v) for v in row) for row in d["w1"]),  # type: ignore[union-attr]
        b1=tuple(int(v) for v in d["b1"]),  # type: ignore[union-attr]
        act_c2=int(d["act_c2"]),  # type: ignore[arg-type]
        act_c1=int(d["act_c1"]),  # type: ignore[arg-type]
        act_c0=int(d["act_c0"]),  # type: ignore[arg-type]
        w2=tuple(tuple(int(v) for v in row) for row in d["w2"]),  # type: ignore[union-attr]
        b2=tuple(int(v) for v in d["b2"]),  # type: ignore[union-attr]
        class_labels=tuple(str(c) for c in d["class_labels"]),  # type: ignore[union-attr]
        test_accuracy=float(d["test_accuracy"]) if d.get("test_accuracy") is not None else None,  # type: ignore[arg-type]
        test_macro_f1=float(d["test_macro_f1"]) if d.get("test_macro_f1") is not None else None,  # type: ignore[arg-type]
        test_roc_auc=float(d["test_roc_auc"]) if d.get("test_roc_auc") is not None else None,  # type: ignore[arg-type]
        dataset_name=str(d["dataset_name"]) if d.get("dataset_name") is not None else None,
        dataset_source=str(d["dataset_source"]) if d.get("dataset_source") is not None else None,
    )


def _load_qat_trained_registry() -> dict[str, QuantizedMLP]:
    """Load real QAT-trained INT8 weights from `trained_weights.json`, falling back to genesis."""
    genesis = _build_genesis_models()
    if not TRAINED_WEIGHTS_PATH.exists():
        return genesis
    raw = json.loads(TRAINED_WEIGHTS_PATH.read_text(encoding="utf-8"))
    return {mid: _deserialize_model(d) for mid, d in raw.items()}


class _LazyArchivedRegistry(dict[tuple[str, str], QuantizedMLP]):
    """Lazily loads archived historical models (genesis v1 + QAT v2) on first lookup."""

    def __init__(self) -> None:
        super().__init__()
        self._loaded = False

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        for m in _GENESIS_MODELS.values():
            super().__setitem__((m.model_id, m.model_root), m)
        if ARCHIVED_WEIGHTS_PATH.exists():
            raw = json.loads(ARCHIVED_WEIGHTS_PATH.read_text(encoding="utf-8"))
            for entry in raw:
                m = _deserialize_model(entry)
                super().__setitem__((m.model_id, m.model_root), m)

    def get(self, key: tuple[str, str], default: QuantizedMLP | None = None) -> QuantizedMLP | None:  # type: ignore[override]
        self._ensure_loaded()
        return super().get(key, default)

    def __contains__(self, key: object) -> bool:
        self._ensure_loaded()
        return super().__contains__(key)

    def __getitem__(self, key: tuple[str, str]) -> QuantizedMLP:
        self._ensure_loaded()
        return super().__getitem__(key)

    def __len__(self) -> int:
        self._ensure_loaded()
        return super().__len__()

    def items(self):  # type: ignore[override]
        self._ensure_loaded()
        return super().items()


_GENESIS_MODELS: dict[str, QuantizedMLP] = _build_genesis_models()
MODEL_REGISTRY: dict[str, QuantizedMLP] = _load_qat_trained_registry()
ARCHIVED_MODEL_BY_ROOT: dict[tuple[str, str], QuantizedMLP] = _LazyArchivedRegistry()


def has_archived_model(model_id: str, model_root: str) -> bool:
    """Return True if `(model_id, model_root)` matches an archived historical protocol model."""
    return (model_id, model_root) in ARCHIVED_MODEL_BY_ROOT


def get_model(model_id: str, *, model_root: str | None = None) -> QuantizedMLP:
    """Return active QAT-trained model, or archived historical model if matching a pinned root."""
    if model_id not in MODEL_REGISTRY:
        raise KeyError(f"Unknown model_id '{model_id}'. Available: {list(MODEL_REGISTRY)}")
    active = MODEL_REGISTRY[model_id]
    if model_root is None or model_root == active.model_root:
        return active
    archived = ARCHIVED_MODEL_BY_ROOT.get((model_id, model_root))
    if archived is not None:
        return archived
    return active


def list_models() -> list[QuantizedMLP]:
    return list(MODEL_REGISTRY.values())
