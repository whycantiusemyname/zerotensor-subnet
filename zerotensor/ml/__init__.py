"""Quantized ML models and ZeroTensor ZK-ML prover/verifier."""

from .fixed_point import dequantize_output, quantize_matrix, quantize_vector
from .models import MODEL_REGISTRY, QuantizedMLP, get_model, list_models
from .prover import ProofContext, VerificationResult, ZKMLProof, prove_inference, verify_inference

__all__ = [
    "quantize_vector",
    "quantize_matrix",
    "dequantize_output",
    "QuantizedMLP",
    "MODEL_REGISTRY",
    "get_model",
    "list_models",
    "ProofContext",
    "ZKMLProof",
    "VerificationResult",
    "prove_inference",
    "verify_inference",
]
