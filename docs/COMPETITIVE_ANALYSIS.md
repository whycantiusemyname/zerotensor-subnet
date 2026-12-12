# Track 1 design comparison

These research notes describe twelve entries reviewed on 10 December 2026. The gallery, repositories and deployments may have changed. Comparisons are limited to the sampled projects. They establish neither uniqueness nor current rankings.

| Track 1 Official / Emerging Category | Existing Submissions | Share of Field | Competitive Density |
| :--- | :---: | :---: | :--- |
| **Forecasting & Prediction Markets** (`TaoTell`, `GridBand`, `VeriSignal`, `herdcast`) | **4** | 33.3% | Saturated — 4 teams competing on Brier / proper scoring rules |
| **Web3 / DeFi / Agent Security** (`Tensile`, `Vantage`, `Specwright`, `TRACEWARDEN`) | **4** | 33.3% | High technical bar — Rust REVM, Foundry sandboxes, EVM precompiles |
| **Verifiable Compute / Systems Optimization** (`CycleTithe`) | **1** | 8.3% | Very strong WASM metering & dual-validator testnet execution |
| **Vertical Domain AI (Bio / Legal)** (`Ribosome`, `Sabi`) | **2** | 16.7% | Domain-specific retrieval / sequence scoring |
| **Validator Supply-Chain Tooling** (`Mona`) | **1** | 8.3% | Rigorous engineering, structurally closer to Track 2 |
| **Privacy and Zero-Knowledge** *(Official Track 1 Category)* | **0** | **0.0%** | No entry in the sample |

---

## Selected examples from the sample

| Project | Testnet NetUID | Verified Technical Core | Genuine Strengths | Architectural Trade-Off / Differentiation vs. ZeroTensor |
| :--- | :---: | :--- | :--- | :--- |
| **Tensile** ([repository](https://github.com/Faiz-abdurrachman/tensile)) | **680** (+EVM 945) | Rust `revm 43` adversarial DeFi stress-testing + `StressEVMHub.sol` calling native Subtensor EVM precompiles (`IGamma`, `IMetagraph`, `IDrand`) | Native dual-mechanism (50/50 red/blue team), ~0.51ms deterministic REVM execution, live Subtensor EVM Chain 945 hub & live API | Plaintext synthetic single-pool DeFi models (`<=500B` 8-step DSL); no zero-knowledge privacy or ML inference; competes in crowded DeFi security bucket |
| **CycleTithe** ([repository](https://github.com/mevlanayalcin/cycletithe)) | **673** | Rust-to-WASM kernel optimization metered deterministically via Wasmtime fuel across 5 compute kernels | dual validators with bit-exact CRv3 reveal, live Yuma dividends, real FastAPI Axon & live VPS console | Plaintext compute micro-kernels only (no private inputs / no ZK proofs); different intended buyers |
| **Vantage** ([repository](https://github.com/wakhidpangestu/vantage-subnet)) | **682** (+EVM 945) | Rust + Python + Next.js + Chrome MV3 pre-click threat firewall + `VantageThreatRegistry.sol` on Chain 945 | Huge engineering footprint, dual-validator CRv3 on NetUID 682, browser extension UX | Multi-region physical egress nodes & public backend explicitly marked `PENDING_EXTERNAL` in repo; inherent web/IP non-determinism; no ZK privacy |
| **Specwright** ([repository](https://github.com/VladimirRadev/specwright)) | **698** | Sandboxed Solidity Foundry mutation testing with `solc` AST cheatcode whitelisting & `prlimit` isolation | Clean long-running multi-process nodes, Drand timelock, 3 full 72-min revealed epochs on NetUID 698 catching 4 cheat classes | Relies on owner-curated hidden contract/mutant corpora; zero Web UI / CI; plaintext Solidity security bucket |
| **TaoTell** ([repository](https://github.com/yu7dan/taotell)) | **674** | Long-running HTTP miner/validator prediction subnet with 65 test files & 6-question wave settlement | Strong test coverage and clean append-only settlement ledger | 1 of 4 forecasting subnets; delayed market settlement; no demo video on HackQuest |
| **Mona** ([repository](https://github.com/dotmantissa/mona)) | **677** | Bubblewrap reproducible Python dependency verification + PM2 rollback harness for validators | Exceptional engineering rigor & intellectual honesty; dual-validator same-block weight writes | Author candidly notes closer alignment with validator ops tooling than a competitive external-buyer commodity |

---
