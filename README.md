# ZeroTensor — Verifiable Zero-Knowledge ML Inference Subnet for Bittensor

> **2026 Bittensor Global Hackathon (HackQuest × Bittensor) · Track 1: Build a Subnet**  
> **Live Interactive Verification Console**: [`https://whycantiusemyname.github.io/zerotensor-subnet/`](https://whycantiusemyname.github.io/zerotensor-subnet/)  
> **Live Bittensor Finney Testnet**: **`NetUID 699`** (`STARTED` · 4 Live Neurons `UID 0..3` · Registered `#8626125` · Identity `"ZeroTensor"` `8626126-0007` · Multi-Miner CRv3 `commit_weights:8626581-0008` · `CRv3=True` · `Yuma3=True`)  
> **Demo Video (1080p Narrated)**: [`v0.2.0 Release (zerotensor_demo.mp4)`](https://github.com/whycantiusemyname/zerotensor-subnet/releases/tag/v0.2.0)
> **Category**: *Privacy and Zero-Knowledge* (Uncontested — 0 of 12 existing Track 1 submissions)  
> **Stack**: Bittensor SDK `v11.3.8` (`CRv3` Commit-Reveal Weights · `Yuma3` · On-Chain Channel Commitments) · `secp256k1` (`libsecp256k1`/`coincurve`) Pedersen Commitments · Libra ZK-Sumcheck · Okamoto Square Sigma Protocol · QAT Quantized ML Models · FastAPI Alpha-Burn Enterprise Gateway

![ZeroTensor Empirical Cryptography & Anti-Gaming Benchmarks](assets/zerotensor_benchmarks.png)

---

## 1. What ZeroTensor Solves

Regulated enterprises (DeFi credit underwriting, clinical diagnostics, autonomous AI agent policy guards) cannot send confidential inputs to untrusted plaintext AI miners, yet cannot trust centralized black-box APIs to run the exact committed neural network without silent model downgrade or output tampering.

**ZeroTensor** turns **cryptographically verified private machine learning inference** into a Bittensor digital commodity:
- **Zero Trusted Setup**: Hash-to-curve NUMS generator $H = \text{HashToCurve}(\texttt{"ZeroTensor::Pedersen::H::v1"})$ on `secp256k1`.
- **True Honest-Verifier Zero-Knowledge (HVZK)**: Proves full 2-layer quantized neural network inference ($z_1 = W_1 x + b_1 \to a_1 = c_2 z_1^2 + c_1 z_1 + c_0 \to y = W_2 a_1 + b_2$) over $\mathbb{F}_n$ ($n \approx 2^{256}$) while leaking **0 bits** of private input $x$ or hidden activations $(z_1, a_1)$.
- **Cryptographic Soundness $< 2^{-248}$**: Combines degree-2 linear Libra ZK-Sumcheck, degree-3 quadratic activation Libra ZK-Sumcheck + single $O(1)$ Okamoto Square Sigma Protocol, Schnorr zero-openings, and canonical centered logit range gates (preventing mod-$N$ `argmax` forgery).
- **100% Bit-Exact Validator Consensus**: Verification uses pure deterministic integer modular arithmetic modulo $n$ and deterministic largest-remainder `u16` quantization (`sum == 65535`) — **zero cross-hardware floating-point drift**.
- **Pragmatic Production Scope & Miner Hardware Scaling**: ZeroTensor intentionally targets **high-stakes compact decision, underwriting, and policy-guard models** (DeFi credit scoring, autonomous AI agent trade guards, clinical triage) where ZK-ML is commercially viable in milliseconds-to-seconds today—rather than making unrealistic claims about proving 70B LLMs per token. Because the subnet protocol and verification math are completely decoupled from the prover implementation, miners can replace the reference Python prover with **Rust + CUDA/FPGA MSM & Sumcheck backends** to scale seamlessly to tens or hundreds of thousands of parameters without changing validator consensus or incentive rules.

---

## 2. Anti-Gaming Incentive Mechanism (30% Judging Weight)

Full formal proofs and threat model: [`docs/INCENTIVE_MECHANISM.md`](docs/INCENTIVE_MECHANISM.md) · Competitive analysis vs. all 12 Track 1 submissions: [`docs/COMPETITIVE_ANALYSIS.md`](docs/COMPETITIVE_ANALYSIS.md) · Commercialization pitch: [`PITCH.md`](PITCH.md).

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

### 3.1 Real QAT-Trained Quantized ML Workloads (Held-Out Accuracy, Multi-Core Proving & Deterministic Verification)

All three subnet workloads are trained with **Quantization-Aware Training (QAT)** via [`scripts/train_quantized_models.py`](scripts/train_quantized_models.py) (`zerotensor/ml/trained_weights.json`, reproducible metrics in [`assets/model_metrics.json`](assets/model_metrics.json)) with exact integer arithmetic (`223–224` bits of field overflow safety margin below $n$). Historical genesis model hashes remain archived so earlier on-chain receipts always replay bit-identically (`0.0` weight diff).

| Model ID | Enterprise Domain | Architecture | Held-Out QAT Acc (Macro-F1) | Baseline Prover | Optimized Prover | Speedup | Verifier (CPU) | Proof Size |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `credit-risk-v1` | DeFi Confidential Credit | `16 → 16 → 4` | **96.20%** (95.96%) | 8.82 ms | **3.26 ms** | **2.70×** | 8.09 ms | 10.3 KB |
| `clinical-triage-v1` | Confidential Healthcare | `32 → 32 → 4` | **90.67%** (89.96%) | 11.42 ms | **3.52 ms** | **3.24×** | 12.75 ms | 14.8 KB |
| `agent-guard-v1` | AI Agent Policy Guard | `32 → 64 → 8` | **88.38%** (86.37%) | 17.43 ms | **5.07 ms** | **3.44×** | 18.92 ms | 20.1 KB |

### 3.2 Live Bittensor Finney Testnet Deployment (`NetUID 699` — 4 Live Neurons & Adversarial Slashing)

- **Subnet Registration**: **`NetUID 699`** on Bittensor Finney Testnet (`test`), registered at block `#8626125`, lifecycle state **`STARTED`**, `tempo = 360`, `commit_reveal_weights_enabled = True`, `yuma3_enabled = True` (`receipts/testnet_netuid_699_proof.json`).
- **On-Chain Identity**: `"ZeroTensor"` anchored to `https://github.com/whycantiusemyname/zerotensor-subnet` (extrinsic `8626126-0007`).
- **Epoch 2 — Live 4-Neuron Multi-Miner Adversarial Proof (`receipts/testnet_netuid_699_multiminer_epoch_2.json` & `receipts/testnet_netuid_699_multiminer_proof.json`)**:
  - **4 Registered Neurons on Live Finney Testnet `NetUID 699`**: Validator `UID 0` (`179.16` Alpha staked) + 3 live miners registered on-chain (`burned_register`: `8626509-0008`, `8626513-0007`, `8626517-0007`);
  - **Live Drand Quicknet Round `#34686000`** pinned to finalized Finney Testnet block `#8626575` (`0xcf45ff4e0536...`), deriving 4 real QAT tasks (`credit-risk-v1`, `clinical-triage-v1`, `agent-guard-v1`, `credit-risk-v1`);
  - **3 Real On-Chain `set_channel_commitment` Extrinsics & Deterministic Scoring**:
    - `UID 1` (`zt_m1_opt`, Honest Optimized, 4/4 QAT tasks in `58.4 ms`, commit `8626577-0006`): **`weight = 0.9241474` (92.41%)**
    - `UID 2` (`zt_m2_base`, Honest Baseline, 2/4 QAT tasks in `29.5 ms`, commit `8626578-0006`): **`weight = 0.0758526` (7.59%)**
    - `UID 3` (`zt_m3_copier`, Adversarial Proof Copier stealing UID 1's proofs, commit `8626579-0006`): **`slashed_invalid_proof` (`layer2_sumcheck_failed`) → `0.000000`**
  - **Live On-Chain CRv3 Weight Commit**: **`commit_weights:8626581-0008`**;
  - **Third-Party Receipt Replay (`zerotensor verify-receipt receipts/testnet_netuid_699_multiminer_epoch_2.json`)**: **`exact_bit_match: true`**, **`max_abs_weight_diff: 0.0`**.
- **Epoch 1 — Genesis Live CRv3 Proof (`receipts/testnet_netuid_699_epoch_1.json`)**:
  - Live Finney Testnet block `#8626227` (`0xf2b6b2b55666...`) + live Drand Quicknet round `#34684608` + CRv3 **`commit_weights:8626230-0006`** (`exact_bit_match: true`, `max_abs_weight_diff: 0.0`).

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

# 3. Run full test suite (21/21 passing, including 6 adversarial audit regressions & QAT accuracy checks)
pytest -v

# 4. Re-train quantized ML models from scratch (QAT -> 96.20% / 90.67% / 88.38% held-out accuracy)
python scripts/train_quantized_models.py

# 5. Independently verify ALL live Finney Testnet & localnet epoch receipts bit-for-bit (0.0 weight diff!)
zerotensor verify-receipt receipts/testnet_netuid_699_multiminer_epoch_2.json
zerotensor verify-receipt receipts/testnet_netuid_699_epoch_1.json
zerotensor verify-receipt receipts/localnet_e2e_epoch_1.json

# 4. Run live ZK-ML proving + Proof-Copier rejection demo
zerotensor demo --model agent-guard-v1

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
