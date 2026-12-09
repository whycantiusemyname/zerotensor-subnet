"""ZeroTensor Bittensor protocol layer: Drand beacons, task streams, on-chain commitments, and Synapses."""

from .commitment import BatchCommitment, compute_batch_root, decode_commitment, encode_commitment
from .drand import EpochBeacon, InferenceTask, derive_local_beacon, fetch_drand_beacon, generate_epoch_tasks
from .synapse import ProofRevealSynapse, ZKMLTaskSynapse

__all__ = [
    "EpochBeacon",
    "InferenceTask",
    "fetch_drand_beacon",
    "derive_local_beacon",
    "generate_epoch_tasks",
    "BatchCommitment",
    "compute_batch_root",
    "encode_commitment",
    "decode_commitment",
    "ZKMLTaskSynapse",
    "ProofRevealSynapse",
]
