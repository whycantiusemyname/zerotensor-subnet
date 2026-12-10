# ZeroTensor — Verifiable Zero-Knowledge ML Inference Subnet for Bittensor

> **2026 Bittensor Global Hackathon (HackQuest × Bittensor) · Track 1: Build a Subnet**  
> **Live Interactive Verification Console**: [`https://whycantiusemyname.github.io/zerotensor-subnet/`](https://whycantiusemyname.github.io/zerotensor-subnet/)  
> **Live Bittensor Finney Testnet**: **`NetUID 699`** (`STARTED` · 4 Live Neurons `UID 0..3` · Auto-Revealed CRv3 Weights `[(1, 65535), (2, 5379)]` + Real Yuma Emissions `136.40 / 11.20 / 0.00 α` · Dual-Validator CRv3 Commits `8627324-0006` & `8627326-0006`)  
> **Live Subtensor EVM (Chain ID `945`)**: [`ZeroTensorHub.sol`](contracts/ZeroTensorHub.sol) at **`0x558B1C9a46Ce687a5049f48596679279250F5220`** (Native `IMetagraph 0x0802` + `IAlpha 0x0808` Precompiles · Anchored Epoch 1/2 Receipts · 80/15/5 On-Chain Settlement)  
> **Demo Video (1080p Live-Execution Walkthrough)**: [`v0.3.0 Release (zerotensor_demo.mp4)`](https://github.com/whycantiusemyname/zerotensor-subnet/releases/tag/v0.3.0)  
> **Category**: *Privacy and Zero-Knowledge* (Uncontested — 0 of 12 existing Track 1 submissions)  
> **Stack**: Bittensor SDK `v11.3.8` (`CRv3` · `Yuma3` · HTTP Axon/Dendrite · Subtensor EVM Chain 945) · `secp256k1` Direct-CFFI Pedersen + GKR-Chained Libra ZK-Sumcheck (`zt2-gkr`) + Okamoto Square Sigma · Real UCI QAT Models · FastAPI Enterprise Gateway

![ZeroTensor Empirical Cryptography & Anti-Gaming Benchmarks](assets/zerotensor_benchmarks.png)

---

## 1. What ZeroTensor Solves

Regulated enterprises (DeFi credit underwriting, clinical diagnostics, autonomous AI agent policy guards) cannot send confidential inputs to untrusted plaintext AI miners, yet cannot trust centralized black-box APIs to run the exact committed neural network without silent model downgrade or output tampering.

**ZeroTensor** turns **cryptographically verified private machine learning inference** into a Bittensor digital commodity:
- **Zero Trusted Setup**: Hash-to-curve NUMS generator $H = \text{HashToCurve}(\texttt{"ZeroTensor::Pedersen::H::v1"})$ on `secp256k1`.
- **True Honest-Verifier Zero-Knowledge (HVZK)**: Proves full 2-layer quantized neural network inference ($z_1 = W_1 x + b_1 \to a_1 = c_2 z_1^2 + c_1 z_1 + c_0 \to y = W_2 a_1 + b_2$) over $\mathbb{F}_n$ ($n \approx 2^{256}$) while leaking **0 bits** of private input $x$ or hidden activations $(z_1, a_1)$.
- **Cryptographic Soundness $< 2^{-248}$**: Combines degree-2 linear Libra ZK-Sumcheck, degree-3 quadratic activation Libra ZK-Sumcheck + single $O(1)$ Okamoto Square Sigma Protocol, Schnorr zero-openings, and canonical centered logit range gates (preventing mod-$N$ `argmax` forgery).
- **100% Bit-Exact Validator Consensus**: Verification uses pure deterministic integer modular arithmetic modulo $n$ and deterministic largest-remainder `u16` quantization (`sum == 65535`) — **zero cross-hardware floating-point drift**.
- **Why ZeroTensor Succeeds Where SN2 (Omron) Pivoted (Oct 2026)**: When Inference Labs handed off Subnet 2 in October 2026, it proved that general-purpose heavy zkVM proving of foundation LLMs is not yet economically viable. ZeroTensor deliberately targets **high-stakes, compact structured-feature decision models** (UCI credit underwriting, clinical biopsy triage, autonomous agent security guards) where our GKR-chained `zt2-gkr` protocol achieves **single-core verification 1.07×–1.50× faster than single-core proving** in milliseconds today, while remaining prover-backend agnostic for Rust/CUDA/FPGA scaling. Full architectural trade-offs and scaling boundaries are documented candidly in [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md).

---

## 2. Anti-Gaming Incentive Mechanism (30% Judging Weight)

Full formal proofs and threat model: [`docs/INCENTIVE_MECHANISM.md`](docs/INCENTIVE_MECHANISM.md) · Repository-verified competitive audit & SN2 analysis: [`docs/COMPETITIVE_ANALYSIS.md`](docs/COMPETITIVE_ANALYSIS.md) · Engineering limitations & roadmap: [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) · Commercialization pitch: [`PITCH.md`](PITCH.md).

| Attack Vector | ZeroTensor Defense | Empirical Result |
| :--- | :--- | :---: |
| **Proof Copier / Mempool Sniffer** | Hotkey-bound BLAKE2b-512 Fiat-Shamir transcript (`netuid \|\| epoch \|\| drand \|\| task_id \|\| miner_hotkey`) + Hard Integrity Gate | **0.0% capture** + 2-epoch slash |
| **Forged / Tampered Output Logit** | Libra ZK-Sumcheck + Okamoto Square Sigma + canonical centered logit gate ($-(n//2) \le y_j \le n//2$) | **0.0% capture** ($<2^{-248}$) + 2-epoch slash |
| **Sybil Farm Split ($1\times \to 8\times$)** | Strictly convex super-linear score $S_i = \max(0, U_i - U_{\text{floor}})^{2.0}$ + hotkey binding | **87.3% → 0.0%** at 8× split (vs. 88.9% naive) |
| **Precomputation / LUT** | Deterministic Drand Quicknet round pinned to `open_block` timestamp + Subtensor block hash | **0.0% capture** + 2-epoch slash |
| **Selective Non-Reveal** | On-chain `set_channel_commitment` (`zt1\|...` 256-bit batch root) pinned at `commit_cutoff_block` | **0.0% capture** + 2-epoch slash |
| **Proof Bloat / DoS** | Pre-parse hard cap (`64 KiB` / `task_count <= len(tasks)`) + succinctness multiplier $\eta_{\text{succinct}} \in [0.85, 1.0]$ | Rejected in $O(1)$ + 2-epoch slash |
| **Lazy / Stale Weight Copier** | On-chain **CRv3 (`commit_reveal_weights_enabled=True`)** + `Yuma3` + offline `zerotensor verify-receipt` | **-49.8% validator ROI penalty** |
| **Network Stagnation / Cartel** | Decaying standing champion ($\delta=0.95$) + automatic **UID 0 Burn Target** (0% on steady optimal, 100% when idle) | **0.0% steady → 100.0% idle burn** |

---

## 3. Empirical Cryptography & Localnet Verification Results

### 3.1 Real Open-Benchmark UCI QAT Models & Apples-to-Apples Same-Core ZK-ML Benchmarks

All three subnet workloads are trained strictly on **real, publicly verifiable UCI / OpenML benchmark datasets** (zero synthetic data; strict 80/20 stratified split; train-only scaler; 100% exact $\mathbb{F}_n$ integer match on test sets) via [`scripts/train_quantized_models.py`](scripts/train_quantized_models.py) (`assets/model_metrics.json`). Historical v1/v2 model roots are archived in `zerotensor/ml/archived_weights.json` so every earlier on-chain receipt continues to replay bit-identically (`0.0` weight diff).

With **GKR layer-chained ZK-Sumcheck (`zt2-gkr`, cutting full-vector MSMs from 5 → 3)** and **direct `libsecp256k1` CFFI batch MSM (3.21× faster)**, **1-Core Verifier is measurably faster than 1-Core Prover across every model** (strictly apples-to-apples, with 4-Core Prover batch throughput reported separately):

| Model ID | Real Public Dataset (UCI / OpenML) | Architecture (MACs) | Real Test Acc / ROC-AUC | 1-Core Prover | 1-Core Verifier | Same-Core Speedup | 4-Core Prover Throughput | Proof Size |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `credit-risk-v1` | **UCI Statlog German Credit** (#144 / OpenML #31) | `32→16→2` (592) | **74.00%** / `0.7720` *(>FP64 LogReg 73.0%)* | 11.21 ms | **10.50 ms** | **1.07× faster verify** | 272.3 prf/s (`3.05×`) | 11.7 KB |
| `clinical-triage-v1` | **UCI Wisconsin Breast Cancer** (UCI #17) | `32→32→2` (1,184) | **99.12%** (113/114) / `0.9957` | 10.01 ms | **8.53 ms** | **1.17× faster verify** | 302.5 prf/s (`3.03×`) | 14.8 KB |
| `agent-guard-v1` | **UCI Phishing Websites** (#327 / OpenML #4534, 11k rows) | `32→128→2` (**4,736**) | **95.25%** / `0.9917` | 22.55 ms | **15.08 ms** | **1.50× faster verify** | 139.2 prf/s (`3.14×`) | 29.7 KB |

### 3.2 Live Bittensor Finney Testnet (`NetUID 699`) — Revealed Yuma Emissions, Dual-Validator HTTP Axon & Subtensor EVM Chain 945

- **Subnet Registration & Identity**: **`NetUID 699`** (`STARTED`, block `#8626125`, `tempo=360`, `CRv3=True`, `Yuma3=True`, identity `"ZeroTensor"` `8626126-0007`, 4 active neurons `UID 0..3`).
- **Auto-Revealed CRv3 Weights & Real Live Yuma Emissions (`receipts/testnet_netuid_699_yuma_revealed.json`, Block `#8627241`)**:
  - On-chain auto-revealed `u16` weights: **`[[1, 65535], [2, 5379]]`** (`0.924148` / `0.075852`, matching Epoch 2 receipt within `1.6e-7`!);
  - **Live On-Chain Yuma Consensus Emissions**:
    - `UID 0` (Validator): `validator_permit=true`, `dividends=1.0`, `alpha_stake=436.00 α`, `emission=147.60 α`;
    - `UID 1` (`zt_m1_opt`, Honest Optimized): `incentive=0.924147`, **`emission=136.4049 α` earned on-chain**;
    - `UID 2` (`zt_m2_base`, Honest Baseline): `incentive=0.075837`, **`emission=11.1959 α` earned on-chain**;
    - `UID 3` (`zt_m3_copier`, Adversary Proof Copier): **`incentive=0.0`, `emission=0.0 α` (100% slashed in live Yuma Consensus!)**.
- **Epoch 3 — Live Multi-Process HTTP Axon/Dendrite + Dual-Validator Bit-Exact CRv3 Commits (`receipts/testnet_netuid_699_axon_epoch_3.json`)**:
  - 3 independent OS `zerotensor miner` HTTP Axon processes (`127.0.0.1:18091..18093`) + 3 live `set_channel_commitment` extrinsics (`8627319-0006`, `8627320-0006`, `8627321-0006`);
  - **2 independent validators** (`UID 0` & `UID 2`) independently queried miners over TCP/HTTP (`DendriteHTTPClient`), agreed bit-for-bit (`{1: 0.95736629, 2: 0.04263371}`, `UID 3` slashed to `0.0`, **`max_abs_diff = 0.0`**), and **BOTH landed live CRv3 commits on `NetUID 699`**: **`commit_weights:8627324-0006`** (UID 0) & **`commit_weights:8627326-0006`** (UID 2);
  - Live Enterprise Gateway routed over TCP/HTTP to `UID 1` Axon (`execution_mode: "remote_miner_axon"`, `prove_ms: 23.88`, `verify_ms: 5.82`, `verified: true`);
  - Offline replay (`zerotensor verify-receipt receipts/testnet_netuid_699_axon_epoch_3.json`): **`exact_bit_match: true`, `max_abs_weight_diff: 0.0`**.
- **Live Subtensor EVM Testnet (Chain ID `945`) Smart Contract (`contracts/ZeroTensorHub.sol` · `receipts/subtensor_evm_chain945_proof.json`)**:
  - Deployed live at **`0x558B1C9a46Ce687a5049f48596679279250F5220`** (deploy tx `0x544d0571732d...`, Block `#8627265`);
  - Calls Bittensor native **`IMetagraph (0x0802)`** (`getLiveSubnetUidCount(699) == 4`, live incentives `60564 / 4970 / 0`) & **`IAlpha (0x0808)`** precompiles on-chain;
  - Anchored Epoch 1 (`0x4576729033dc...`) & Epoch 2 (`0xf9cfbd34d196...`) receipt roots on-chain (`verifyReceiptHash == True`) and executed live 80/15/5 enterprise settlement (`depositCredits: 0x13f92322...`, `settleProofJob: 0x5b12a350...`).
- **Epoch 1 & Epoch 2 Archive Receipts**: `receipts/testnet_netuid_699_epoch_1.json` (`commit_weights:8626230-0006`) and `receipts/testnet_netuid_699_multiminer_epoch_2.json` (`commit_weights:8626581-0008`), both `exact_bit_match: true, max_abs_weight_diff: 0.0`.

### 3.3 Live Bittensor v11.3.8 `subtensor-localnet` Multi-Miner E2E Proof

Executed live against `ghcr.io/raofoundation/subtensor-localnet:devnet` (`receipts/localnet_e2e_proof.json` & `receipts/localnet_e2e_epoch_1.json`):
- **Subnet Created**: NetUID `2` (extrinsic `26-0003`), on-chain identity `"ZeroTensor"` (`34-0002`), `commit_reveal_weights_enabled=True` (`47-0002`), `yuma3_enabled=True` (`52-0002`), `start_call` (`60-0002`).
- **5 Registered Neurons (`UID 0..4`)** & **4 On-Chain `set_channel_commitment` Extrinsics** (`327-0002`..`330-0002`).
- **Deterministic Scoring & CRv3 Weight Commit (`commit_weights:332-0002`)**:
  - `UID 1` (`honest_optimized_miner`, 4 tasks): **`weight = 0.8449836`**
  - `UID 2` (`honest_baseline_miner`, 2 tasks): **`weight = 0.1550164`**
  - `UID 3` (`adversary_proof_copier`): **`slashed_invalid_proof` → `0.0000`**
  - `UID 4` (`adversary_forged_logit`): **`slashed_invalid_proof` → `0.0000`**
- **Third-Party Receipt Replay (`zerotensor verify-receipt receipts/localnet_e2e_epoch_1.json`)**: **`exact_bit_match: true`**, **`max_abs_weight_diff: 0.0`**.

---

## 4. Quickstart & 30-Second Verification

```bash
# 1. Interactive Web Verification Console (no install needed)
#    https://whycantiusemyname.github.io/zerotensor-subnet/

# 2. Install (Python 3.12 + uv recommended)
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -e ".[dev]"

# 3. Run full test suite (29/29 passing: crypto, UCI QAT accuracy, audit regressions, HTTP Axon & EVM contract)
pytest -v

# 4. Re-train real UCI QAT models from scratch (German Credit 74.0% / Breast Cancer 99.1% / Phishing 95.3%)
python scripts/train_quantized_models.py

# 5. Independently verify ALL 4 live Finney Testnet & localnet epoch receipts bit-for-bit (0.0 weight diff!)
zerotensor verify-receipt receipts/testnet_netuid_699_axon_epoch_3.json
zerotensor verify-receipt receipts/testnet_netuid_699_multiminer_epoch_2.json
zerotensor verify-receipt receipts/testnet_netuid_699_epoch_1.json
zerotensor verify-receipt receipts/localnet_e2e_epoch_1.json

# 6. Run live ZK-ML proving + Proof-Copier rejection demo on real UCI Breast Cancer model
zerotensor demo --model clinical-triage-v1

# 7. Launch a real HTTP Axon miner node & route Enterprise Gateway proofs to it over HTTP
zerotensor miner --netuid 699 --hotkey 5CornYoZ3g... --port 8091 --mode optimized
zerotensor gateway --host 127.0.0.1 --port 8080 --miner-urls http://127.0.0.1:8091

# 5. Re-run 7-attack Red-Team benchmark & regenerate charts
python scripts/redteam_benchmark.py

# 6. Run live Docker subtensor-localnet E2E test
docker run -d --rm --name zt-localnet -p 9944:9944 -p 9945:9945 ghcr.io/raofoundation/subtensor-localnet:devnet
python scripts/localnet_e2e.py ws://127.0.0.1:9944
docker stop zt-localnet

# 7. Launch Enterprise Alpha-Burn Proving Gateway (FastAPI)
zerotensor gateway --host 127.0.0.1 --port 8080
```

---

## 5. Finney Testnet Deployment (Track 1 Deliverable)

```bash
# Check tTAO balance & current lock_cost safely (never prints secrets!)
python scripts/testnet_deploy.py --wallet-name <YOUR_TESTNET_WALLET> --dry-run

# Register ZeroTensor on Bittensor Finney Testnet (exports receipts/testnet_netuid_<N>_proof.json)
python scripts/testnet_deploy.py --wallet-name <YOUR_TESTNET_WALLET> --github-url <YOUR_PUBLIC_REPO_URL>

# Run 5-neuron live multi-miner adversarial E2E on NetUID 699 (2 honest + 2 adversaries + CRv3 commit)
python scripts/testnet_multiminer_e2e.py --netuid 699 --dry-run
python scripts/testnet_multiminer_e2e.py --netuid 699
```
