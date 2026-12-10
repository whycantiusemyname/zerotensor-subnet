# ZeroTensor — Track 1 Competitive Landscape & SN2 Ecosystem Positioning

> **Event**: 2026 Bittensor Global Hackathon (HackQuest × Bittensor)  
> **Target Track**: Track 1 — *Build a Subnet* ($11,000 USDC liquid prize pool: 1st $7,000 / 2nd $2,000 / 3rd $1,000 + 10 × $100)  
> **ZeroTensor Category**: **Privacy and Zero-Knowledge** (0 of 12 existing Track 1 submissions)  
> **Audit Date**: December 10, 2026 (verified directly against public GitHub repositories and HackQuest Track 1 gallery)

---

## 1. Executive Summary: Category-of-One in Privacy & ZK

A direct repository-level audit of all **12 existing Track 1 ("Build a Subnet") submissions** on HackQuest shows a highly competitive systems field (9 of 12 already deployed on Finney Testnet), heavily concentrated in **Web3/DeFi security** and **forecasting/prediction markets**, with **zero submissions** targeting Bittensor's official **"Privacy and Zero-Knowledge"** category:

| Track 1 Official / Emerging Category | Existing Submissions | Share of Field | Competitive Density |
| :--- | :---: | :---: | :--- |
| **Forecasting & Prediction Markets** (`TaoTell`, `GridBand`, `VeriSignal`, `herdcast`) | **4** | 33.3% | Saturated — 4 teams competing on Brier / proper scoring rules |
| **Web3 / DeFi / Agent Security** (`Tensile`, `Vantage`, `Specwright`, `TRACEWARDEN`) | **4** | 33.3% | High technical bar — Rust REVM, Foundry sandboxes, EVM precompiles |
| **Verifiable Compute / Systems Optimization** (`CycleTithe`) | **1** | 8.3% | Very strong WASM metering & dual-validator Finney execution |
| **Vertical Domain AI (Bio / Legal)** (`Ribosome`, `Sabi`) | **2** | 16.7% | Domain-specific retrieval / sequence scoring |
| **Validator Supply-Chain Tooling** (`Mona`) | **1** | 8.3% | Rigorous engineering, structurally closer to Track 2 |
| **Privacy and Zero-Knowledge** *(Official Track 1 Category)* | **0** | **0.0%** | **Uncontested Blue Ocean — ZeroTensor is 1 of 1** |

---

## 2. Accurate Audit of the Top Contenders (Repository-Verified)

| Project | Finney NetUID | Verified Technical Core | Genuine Strengths | Architectural Trade-Off / Differentiation vs. ZeroTensor |
| :--- | :---: | :--- | :--- | :--- |
| **Tensile** (`Faiz-abdurrachman/tensile`) | **680** (+EVM 945) | Rust `revm 43` adversarial DeFi stress-testing + `StressEVMHub.sol` calling native Subtensor EVM precompiles (`IGamma`, `IMetagraph`, `IDrand`) | Native dual-mechanism (50/50 red/blue team), ~0.51ms deterministic REVM execution, live Subtensor EVM Chain 945 hub & live API | Plaintext synthetic single-pool DeFi models (`<=500B` 8-step DSL); no zero-knowledge privacy or ML inference; competes in crowded DeFi security bucket |
| **CycleTithe** (`mevlanayalcin/cycletithe`) | **673** | Rust-to-WASM kernel optimization metered deterministically via Wasmtime fuel across 5 compute kernels | Strongest mechanism-plus-runtime parity in the field: dual validators with bit-exact CRv3 reveal, live Yuma dividends, real FastAPI Axon & live VPS console | Plaintext compute micro-kernels only (no private inputs / no ZK proofs); narrower external buyer market than regulated confidential ML inference |
| **Vantage** (`wakhidpangestu/vantage-subnet`) | **682** (+EVM 945) | Rust + Python + Next.js + Chrome MV3 pre-click threat firewall + `VantageThreatRegistry.sol` on Chain 945 | Huge engineering footprint, dual-validator CRv3 on NetUID 682, browser extension UX | Multi-region physical egress nodes & public backend explicitly marked `PENDING_EXTERNAL` in repo; inherent web/IP non-determinism; no ZK privacy |
| **Specwright** (`VladimirRadev/specwright`) | **698** | Sandboxed Solidity Foundry mutation testing with `solc` AST cheatcode whitelisting & `prlimit` isolation | Clean long-running multi-process nodes, Drand timelock, 3 full 72-min revealed epochs on NetUID 698 catching 4 cheat classes | Relies on owner-curated hidden contract/mutant corpora; zero Web UI / CI; plaintext Solidity security bucket |
| **TaoTell** (`yu7dan/taotell`) | **674** | Long-running HTTP miner/validator prediction subnet with 65 test files & 6-question wave settlement | Strong test coverage and clean append-only settlement ledger | 1 of 4 forecasting subnets; delayed market settlement; no demo video on HackQuest |
| **Mona** (`dotmantissa/mona`) | **677** | Bubblewrap reproducible Python dependency verification + PM2 rollback harness for validators | Exceptional engineering rigor & intellectual honesty; dual-validator same-block weight writes | Author candidly notes closer alignment with validator ops tooling than a competitive external-buyer commodity |

---

## 3. Why ZeroTensor Succeeds Where SN2 (Omron / Inference Labs) Pivoted

Every Bittensor veteran knows the elephant in the room: **in October 2026, Inference Labs handed off Subnet 2 (Omron) to DaniLabs and pivoted away from heavy general-purpose ZK-ML proving toward low-cost LLM inference.** Ignoring that history would be naive. ZeroTensor is explicitly designed around the exact structural lesson of SN2:

| Failure Mode of Heavy General-Purpose ZK-ML (SN2 Era) | ZeroTensor's Pragmatic Architecture |
| :--- | :--- |
| **1. Chasing LLM-scale / heavy zkVM circuits**: Trying to generate SNARK/zkVM proofs for huge foundation models produced multi-second to multi-minute proving latency and high cost per query that enterprise buyers refused to pay. | **High-stakes compact decision, underwriting & guardrail MLPs**: We focus strictly on real structured-feature risk models (e.g., UCI credit risk, clinical biopsy triage, autonomous agent malicious-action guards) where exact integer QAT models achieve 75%–97% real accuracy with millisecond-to-second proving. |
| **2. Heavy trusted-setup / bespoke zkVM overhead**: Complex preprocessing keys and fragile circuit compilers slowed miner onboarding and validator verification. | **Zero-trusted-setup `secp256k1` Pedersen + Libra ZK-Sumcheck + $O(1)$ Okamoto Square Sigma**: Pure integer modular arithmetic modulo $n$, zero trusted setup, `< 2^-248` soundness, and bit-exact deterministic validator consensus. |
| **3. Circular emission dependence without downside protection**: When external proving volume lagged, emissions diluted Alpha holders. | **On-chain `ZeroTensorHub.sol` (Subtensor EVM Chain 945) + Automatic UID 0 Burn**: External enterprise API fees settle transparently on-chain (80% Alpha-burn accrual / 15% miner SLA tips / 5% maintenance), while automatic UID 0 burn (up to 100% during idle epochs) protects Alpha holders whenever real proving throughput stagnates. |

---

## 4. Head-to-Head Summary: ZeroTensor's Differentiated Position

ZeroTensor combines **uncontested category positioning (`Privacy & Zero-Knowledge`, 0/12 peers)** with the same production-grade Bittensor engineering bar set by the top S-tier contenders:
- **Real Open-Benchmark QAT ML Models** (UCI German Credit, UCI Wisconsin Breast Cancer, UCI Phishing Websites — zero synthetic toy datasets);
- **Zero-Trusted-Setup ZK-ML Cryptography** (audited through independent adversarial review: 5 P0 + 8 P1/P2 findings fixed and regressed);
- **Live Bittensor Finney Testnet `NetUID 699`** (auto-revealed CRv3 weights `[(1, 65535), (2, 5379)]` matching Epoch 2 bit-for-bit, UID 3 proof copier slashed to `0.0`, real HTTP Axon/Dendrite multi-process transport, and dual-validator deterministic replay);
- **Live Subtensor EVM Chain 945 `ZeroTensorHub.sol`** calling native Bittensor precompiles (`IMetagraph 0x0802`) and anchoring verified Epoch audit receipt hashes + on-chain enterprise settlement;
- **Candid Engineering Boundaries**: Full architectural trade-offs and scaling roadmap documented openly in [`docs/LIMITATIONS.md`](LIMITATIONS.md).
