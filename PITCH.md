# ZeroTensor — Short Pitch & Go-To-Market Strategy (Track 1: Build a Subnet)

## 1. The Opportunity: Privacy & Zero-Knowledge ML Inference ($10B+ Wedge)

Enterprise AI adoption is blocked in regulated industries (finance, healthcare, legal, autonomous trading) by a fundamental trust paradox: **clients cannot send sensitive inputs to untrusted decentralized miners, yet cannot trust centralized black-box APIs to run the exact audited model without silent tampering or downgrade.**

Meanwhile, among all **12 existing Track 1 submissions** in the 2026 Bittensor Global Hackathon, **0 of 12** address Bittensor's official **"Privacy and Zero-Knowledge"** category.

**ZeroTensor** fills this Category-of-One gap: a decentralized Bittensor subnet where miners compete to generate **zero-trusted-setup, cryptographically verifiable Zero-Knowledge Proofs of quantized neural network inference** (`secp256k1` Pedersen commitments + Libra ZK-Sumcheck + Okamoto Square Sigma Protocol), verified deterministically by validators in milliseconds with **zero bits of private input or hidden activation leaked**.

> **Live Verification Console**: [`https://whycantiusemyname.github.io/zerotensor-subnet/`](https://whycantiusemyname.github.io/zerotensor-subnet/) · **Live Finney Testnet**: **`NetUID 699`** (`STARTED`, Auto-Revealed Yuma Emissions, Dual-Validator CRv3) · **Live Subtensor EVM Chain 945**: `ZeroTensorHub.sol` (`0x558B1C9a46Ce687a5049f48596679279250F5220`)

**Why ZeroTensor Succeeds Where SN2 (Omron / Inference Labs) Pivoted (Oct 2026)**: When Inference Labs transitioned Subnet 2 to DaniLabs in October 2026, it confirmed that heavy general-purpose zkVM proving for large LLMs is not yet economically viable. ZeroTensor intentionally avoids that trap and targets **high-stakes compact structured-feature decision models** trained with real QAT on real public UCI benchmarks: **UCI German Credit** (`74.00%` acc, beats FP64 LogReg), **UCI Wisconsin Breast Cancer** (`99.12%` acc, `0.9957` AUC), and **UCI Phishing Websites** (`95.25%` acc, `0.9917` AUC, 4,736 MACs). With our GKR layer-chained `zt2-gkr` protocol + direct `libsecp256k1` CFFI MSM, **single-core verification is 1.07×–1.50× faster than single-core proving** today while remaining prover-backend agnostic for Rust/CUDA/FPGA scaling. See [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) for candid engineering boundaries.

---

## 2. Why Bittensor?

ZK-ML proving exhibits **textbook asymmetric compute-to-verification economics**:
- **Proving is parallelizable and hardware-competitive, while same-core verification is faster and bit-exact**: Single-core verification (`8.5–15.1 ms`) runs **1.07×–1.50× faster** than single-core proving (`10.0–22.6 ms`), while 4-core parallel proving already hits **3.03×–3.14× throughput (`139–302 prf/s`)** and scales cleanly to Rust/CUDA/FPGA MSM provers (matching the hardware fleet already operating on ZK prover networks like Boundless and Succinct).
- **Verification is fast and bit-exact deterministic**: Pure integer modular arithmetic modulo the `secp256k1` group order ($n \approx 2^{256}$) eliminates cross-hardware floating-point drift, guaranteeing **1.0000 honest validator Yuma Consensus alignment**.

---

## 3. Target Customers & Monetization (Non-Emission Alpha-Burn Flywheel)

ZeroTensor does not rely on circular TAO emissions. Our working **Enterprise Proving Gateway (`POST /v1/prove`, `POST /v1/verify`)** monetizes real external demand via **dTAO Alpha-Burn Credits**:

1. **Beachhead 1 (Months 1–6) — Confidential DeFi Credit & Risk Underwriting (`credit-risk-v1`)**:
   - *Buyers*: Undercollateralized DeFi lending protocols, RWA credit desks, institutional vault curators.
   - *Value*: Borrowers prove their private off-chain financials pass a protocol's committed ML risk model without revealing balance sheets.
2. **Beachhead 2 (Months 6–12) — Verifiable Autonomous AI Agent Policy Guards (`agent-guard-v1`)**:
   - *Buyers*: On-chain AI agent frameworks, automated treasury managers, quant desks.
   - *Value*: Agents attach cryptographic receipts proving each trade/action cleared a committed safety/risk neural policy before execution.
3. **Beachhead 3 (Months 12–24) — Regulated Healthcare & Compliance Scoring (`clinical-triage-v1`)**:
   - *Buyers*: Telehealth platforms, diagnostic SaaS, HIPAA/GDPR-regulated AI pipelines.
   - *Value*: Verifiable audit trails of diagnostic inference without exposing patient PHI.

**Revenue Routing**:
- **80%** of external API proving fees execute automated **Subnet Alpha ($\alpha_{\text{SN}}$) buyback-and-burn** (Gamma/dTAO native deflationary demand).
- **15%** flows to direct low-latency miner SLA priority tips.
- **5%** funds open-source circuit maintenance & gateway infrastructure.
- **Downside Guard**: Automatic **UID 0 emission burn** (up to **100% burn** during idle epochs) protects Alpha holders whenever miner throughput stagnates.

---

## 4. Roadmap to Mainnet (With Bitstarter Incubation)

- **Phase 1 (Complete — Hackathon Sprint)**: Full `secp256k1` CFFI Pedersen + GKR-Chained Libra ZK-Sumcheck (`zt2-gkr`) + Okamoto Square prover/verifier (`1-Core Verify < 1-Core Prove`), 3 real public UCI QAT models (`74.00% / 99.12% / 95.25%`), independent adversarial audit (5 P0 + 8 P1/P2 fixed, 29/29 pytest), live Finney Testnet **`NetUID 699`** auto-revealed Yuma emissions (`136.40 / 11.20 / 0.00 α`), live multi-process HTTP Axon/Dendrite + dual-validator CRv3 commits (`8627324-0006` & `8627326-0006`), live Subtensor EVM Chain 945 `ZeroTensorHub.sol` (`0x558B...5220`) calling native `IMetagraph`/`IAlpha` precompiles, and live GitHub Pages Interactive Verification Console.
- **Phase 2 (Q1 2027 — Finney Testnet Scale & GPU Miners)**: Upgrade element-wise Pedersen commitments to IPA/Bulletproofs ($O(\log d)$), release Rust/CUDA MSM miner SDK, scale to 100K+ parameter tabular risk & guard networks, and onboard 3 DeFi credit & AI-agent design partners.
- **Phase 3 (Q2 2027 — Mainnet Launch via Bitstarter)**: Independent cryptographic audit, multi-layer Transformer/Attention ZK circuit expansion, Subtensor EVM on-chain receipt verifier precompile integration, and Mainnet Subnet launch with live Alpha-Burn enterprise billing.
