# ZeroTensor — Engineering Limitations, Threat Boundaries & Scaling Roadmap

We believe institutional Bittensor judges (Bitstarter, General Tensor, Yuma Group, SN44, SN80, SN114) value radical technical honesty over inflated claims. This document states the exact current limitations of ZeroTensor's hackathon release and the concrete engineering path to address each before Mainnet.

---

## 1. Current Cryptographic Complexity & Prover/Verifier Trade-Offs

1. **Per-Coordinate Input & Hidden-Layer Pedersen Commitments ($O(d_{\text{in}} + d_{\text{hid}})$)**:
   - While our Libra ZK-Sumcheck rounds communicate only $O(\log d)$ field elements per matrix multiplication, the current reference protocol commits to input $x \in \mathbb{F}_n^{d_{\text{in}}}$ and hidden vectors $z_1, a_1 \in \mathbb{F}_n^{d_{\text{hid}}}$ element-wise via Pedersen commitments on `secp256k1`.
   - **Consequence**: Proof size and verifier elliptic-curve work grow linearly with layer width $O(d_{\text{in}} + d_{\text{hid}})$ rather than logarithmically. For compact decision models (`d <= 128`), proof sizes stay `10–25 KB` and verification runs in milliseconds on a single CPU core; for much wider layers (`d >= 1024`), commitment size would become a bottleneck.
   - **Mainnet Phase 2 Fix**: Upgrade vector commitments from element-wise Pedersen to **IPA / Bulletproofs** or **KZG / Binius-style polynomial commitments** (reducing commitment size to $O(1)$ or $O(\log d)$) while keeping the subnet's hotkey-bound Fiat-Shamir transcript, Drand tasking, and convex incentive layer untouched.

2. **Python Reference Prover vs. Production Hardware Provers**:
   - Our reference miner uses Python + `coincurve` (C `libsecp256k1` bindings) + `ProcessPoolExecutor`. Single-core proving and verification are measured strictly apples-to-apples in `scripts/redteam_benchmark.py`; multi-core proving achieves real parallel throughput speedups over single-threaded baselines.
   - **Mainnet Phase 2 Fix**: Release a **Rust + CUDA/FPGA MSM & Sumcheck miner SDK** (compatible with ICICLE / Expander backends). Because the verifier specification is pure deterministic integer arithmetic modulo $n$, miners can drop in arbitrary hardware provers permissionlessly without changing validator code.

---

## 2. Model Scope: Why Compact Quantized MLPs (Not 70B LLMs)

- ZeroTensor currently verifies **2-layer quantized integer MLPs with exact polynomial quadratic activations** (`z1 = W1*x + b1 -> a1 = c2*z1^2 + c1*z1 + c0 -> y = W2*a1 + b2`), trained via Quantization-Aware Training (QAT) on real public structured-feature datasets (UCI German Credit, UCI Wisconsin Breast Cancer, UCI Phishing Websites).
- **We intentionally do NOT claim to prove 70B LLM token generation in real time.** As demonstrated by Subnet 2's October 2026 pivot away from general-purpose heavy ZK-ML, proving massive transformers in zero-knowledge remains economically unviable today. ZeroTensor deliberately targets **high-stakes, structured-feature underwriting, triage, and AI-agent policy-guard models** where exact ZK-ML is commercially practical now.
- Extending from 2-layer MLPs to arbitrary $L$-layer MLPs or small Tabular/CNN blocks is straightforward by chaining the exact same Libra ZK-Sumcheck + Okamoto Square Sigma primitives per layer, subject to the polynomial commitment upgrade above for wide layers.

---

## 3. Privacy Boundary: Competition Epochs vs. Enterprise Gateway

- **Validator Competition Epochs (Incentive Benchmarking)**: During permissionless subnet epochs, task inputs $x$ are deterministically derived from the public Drand Quicknet beacon + Subtensor block hash so that every miner faces identical un-precomputable work and every third party can replay receipts offline (`zerotensor verify-receipt`). In this mode, the verifier *still* verifies proofs strictly against the Pedersen commitment $C_x$ without reading $x$ inside `verify_inference_proof`, testing the full HVZK circuit end-to-end.
- **Enterprise Private Inference Gateway (`POST /v1/prove`, `POST /v1/verify`)**: In enterprise deployment, the client holds private $x$ locally (or transmits $x$ over an attested TLS channel to a bonded prover), while third-party verifiers (DeFi contracts, compliance auditors, counterparties) receive **only** the public commitment $C_x$, output logits $y$, and ZK proof $\pi$—leaking **0 bits** of $x$ or hidden activations $(z_1, a_1)$.

---

## 4. Testnet vs. Mainnet Infrastructure Boundaries

- **Finney Testnet `NetUID 699` Neurons**: The live Finney Testnet neurons (`UID 0..3`) and HTTP Axon/Dendrite proofs are operated on our hackathon test infrastructure rather than globally distributed third-party mining pools. All on-chain extrinsics (`register_subnet`, `set_identity`, `burned_register`, `set_channel_commitment`, CRv3 `commit_weights`, auto-revealed `Weights`, and Subtensor EVM Chain 945 `ZeroTensorHub.sol` transactions) are 100% real and independently verifiable on Finney Testnet.
- **Alpha-Burn Accounting (`ZeroTensorHub.sol` + Gateway)**: On Testnet, `ZeroTensorHub.sol` settles enterprise fee splits (80% Alpha-burn accrual / 15% miner SLA tips / 5% maintenance) and anchors Epoch audit receipt hashes on Subtensor EVM Chain 945 (`https://test.chain.opentensor.ai`). Automated mainnet DEX Alpha buyback-and-burn execution (`IGamma` / liquidity pool swap-and-burn) activates upon Mainnet dTAO subnet launch.
- **Gateway Default Mode**: When launched without `--miner-url` / `ZEROTENSOR_MINER_URL`, the FastAPI Gateway transparently reports `"execution_mode": "local_prover_fallback"`; when pointed at live `zerotensor miner` HTTP Axon endpoints, it routes proving requests over HTTP, verifies the returned ZK proof cryptographically before responding, and reports `"execution_mode": "remote_miner_axon"`.
