"""Protocol constants, security bounds, and incentive hyperparameters for ZeroTensor."""

from dataclasses import dataclass

# secp256k1 group scalar order n (256-bit prime)
SECP256K1_ORDER: int = (
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
)

# Domain separation tags
PROTOCOL_VERSION: str = "zt1"
TRANSCRIPT_DOMAIN: bytes = b"ZeroTensor::ZKML::v1"
PEDERSEN_H_DOMAIN: bytes = b"ZeroTensor::Pedersen::H::v1"

# Fixed-point quantization precision for deterministic neural network arithmetic
FIXED_POINT_SCALE: int = 1 << 8  # Q8 fixed-point (256)

# Structural & anti-DoS caps
MAX_PROOF_BYTES: int = 65_536  # 64 KiB hard cap per proof
MAX_TASKS_PER_EPOCH: int = 64
CANONICAL_PROOF_REF_BYTES: int = 12_000  # Reference compact proof size target

# Incentive mechanism hyperparameters (matching docs/INCENTIVE_MECHANISM.md)
CONVEXITY_GAMMA: float = 2.0  # Strictly convex super-linear exponent (Sybil-proof)
BASELINE_UTILITY_FLOOR: float = 1.0  # Minimum verified MAC-units to earn >0 emissions
CHAMPION_DECAY: float = 0.95  # Per-epoch standing-champion exponential decay
SLASH_COOLDOWN_EPOCHS: int = 2  # Cooldown epochs after any forged/invalid proof or non-reveal
MIN_SUCCINCTNESS_FACTOR: float = 0.85
MIN_EARLY_FACTOR: float = 0.90
STAGNATION_BURN_FLOOR: float = 0.15  # Minimum burn share when miners drop below decayed champion

# Bittensor epoch / Drand Quicknet defaults
DEFAULT_EPOCH_BLOCKS: int = 360
DEFAULT_COMMIT_WINDOW_BLOCKS: int = 180
DEFAULT_REVEAL_WINDOW_BLOCKS: int = 120
DRAND_QUICKNET_GENESIS: int = 1692803367
DRAND_QUICKNET_PERIOD: int = 3
DRAND_QUICKNET_BASE_URL: str = (
    "https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
    "/public"
)


@dataclass(frozen=True)
class IncentiveConfig:
    """Configurable incentive parameters for scoring & simulation."""

    gamma: float = CONVEXITY_GAMMA
    baseline_floor: float = BASELINE_UTILITY_FLOOR
    champion_decay: float = CHAMPION_DECAY
    slash_cooldown_epochs: int = SLASH_COOLDOWN_EPOCHS
    commit_window_blocks: int = DEFAULT_COMMIT_WINDOW_BLOCKS
    canonical_proof_ref_bytes: int = CANONICAL_PROOF_REF_BYTES
    max_proof_bytes: int = MAX_PROOF_BYTES
    min_succinctness_factor: float = MIN_SUCCINCTNESS_FACTOR
    min_early_factor: float = MIN_EARLY_FACTOR
    uid0_burn_enabled: bool = True
    stagnation_burn_floor: float = STAGNATION_BURN_FLOOR
