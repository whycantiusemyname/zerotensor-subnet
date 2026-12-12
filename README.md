![ZeroTensor. Miners prove a model’s output. Validators reward verified work.](assets/01_zerotensor.png)

# ZeroTensor · Verifiable ML inference on Bittensor

**2026 Bittensor Global Hackathon · Track 1 — Build a Subnet · Testnet NetUID 699**

[Interactive console](https://whycantiusemyname.github.io/zerotensor-subnet/) · [Narrated demo](https://github.com/whycantiusemyname/zerotensor-subnet/releases/tag/v0.3.1) · [Short pitch](PITCH.md) · [Incentive design](docs/INCENTIVE_MECHANISM.md) · [Limitations](docs/LIMITATIONS.md)

A wallet operator wants an auditor to check that a phishing classifier ran as specified without sharing the underlying feature vector with that auditor. ZeroTensor miners produce proofs for compact, public integer models. Validators check those proofs against the model, input commitments and task identity, then reward accepted work.

**Trust boundary.** The gateway and the selected prover receive the raw features. A separate verifier can check a proof using commitments and public logits, which can themselves reveal information. Competition inputs are public and reproducible. Use test inputs only.

**Hackathon scope.** Development in this repository began on 9 December 2026. The proving and scoring code, HTTP prototype, testnet deployments, replay tools and console were built during the event. The Bittensor SDK, cryptographic libraries and public UCI datasets are upstream resources.

## Try it locally

Use Python 3.12 on Linux or WSL. These commands need no wallet, chain transaction or model download. The model weights ship with the package.

```bash
git clone https://github.com/whycantiusemyname/zerotensor-subnet.git
cd zerotensor-subnet
uv venv .venv --python 3.12
source .venv/bin/activate
uv pip install -e ".[dev]"
zerotensor demo --model clinical-triage-v1
zerotensor verify-receipt receipts/testnet_netuid_699_axon_epoch_3.json
python -m pytest
```

Expect `honest_verified=true`, `proof_copier_verified=false` and `max_abs_weight_diff=0.0`. The full local run passed 32 tests including Solidity compilation. The compiler test skips when solc 0.8.24 is absent. To include it, run `python -c "import solcx; solcx.install_solc('0.8.24')"` before pytest.

To run a new four-task HTTP round, leave the miner running in one terminal. In a second terminal in this checkout, activate the same environment and run the validator and replay commands.

```bash
# Terminal 1
zerotensor miner --netuid 699 --port 8091 --mode optimized

# Terminal 2
source .venv/bin/activate
zerotensor validator --netuid 699 --miner-urls http://127.0.0.1:8091 --trigger-prove --receipt-out tmp/local.json
zerotensor verify-receipt tmp/local.json
# Optional gateway and interactive API at http://127.0.0.1:8080/docs
zerotensor gateway --host 127.0.0.1 --port 8080 --miner-urls http://127.0.0.1:8091
```

The local identity is a demo label. The HTTP round does not register a node or set weights. Scripts under `scripts/testnet_*` and `scripts/evm_deploy_and_anchor.py` can sign transactions and spend test funds. They are unnecessary for evaluation.

## What happened on testnet

![Two validator clients revealed identical weights on testnet.](assets/03_testnet.png)

[Block 8,640,969](receipts/testnet_netuid_699_epoch3_reveal.json), 12 December 2026 UTC, shows **ZeroTensor registered and started**, four registered UIDs and two matching revealed weight vectors. All four UIDs were inactive at this later snapshot, beyond the 5,000-block activity cutoff. Nodes run on demand. The console shows archived results and simulations.

| Evidence | Result |
| --- | --- |
| [Localnet](receipts/localnet_e2e_epoch_1.json) | Five UIDs. Two miners earned weight. A copied proof and a modified output earned zero. |
| [Testnet epoch 1](receipts/testnet_netuid_699_epoch_1.json) | Single-UID smoke test, weight commit `8626230-0006`. |
| [Epoch 2](receipts/testnet_netuid_699_multiminer_epoch_2.json) · [Yuma snapshot](receipts/testnet_netuid_699_yuma_revealed.json) | At block 8,627,241 the revealed weights were `[[1,65535],[2,5379]]`. Emission readings for UIDs 1, 2 and 3 were 136.4049, 11.1959 and 0. The copier received no reward. No stake was confiscated. |
| [Epoch 3](receipts/testnet_netuid_699_axon_epoch_3.json) · [Revealed weights](receipts/testnet_netuid_699_epoch3_reveal.json) | Three HTTP miner processes and two validator clients on one host. UIDs 0 and 2 submitted `8627324-0006` and `8627326-0006`. Both subsequently revealed `[[1,65535],[2,2918]]`, about 95.74% and 4.26%. UID 2 also mined. |
| [Subtensor EVM 945](receipts/subtensor_evm_chain945_proof.json) · [Contract](contracts/ZeroTensorHub.sol) | `0x558B1C9a46Ce687a5049f48596679279250F5220` read the metagraph and Alpha precompiles, anchored the first two testnet receipt hashes and accounted for one test fee in an 80/15/5 split. No automatic buyback or burn. |

To check the deployed subnet without a wallet, query the public Bittensor test network with SDK 11.3.8. Omit the block argument for the latest state if your RPC has pruned historical data.

```python
import bittensor as bt
st = bt.Subtensor(network="test")
block = 8640969
mg = st.subnets.metagraph(699, block=block, commitments=False)
print(mg.identity, [(n.uid, n.active, n.last_update) for n in mg.neurons])
for uid in (0, 2):
    print(uid, st.query(("SubtensorModule", "Weights"), [699, uid], block=block))
```

`verify-receipt` checks the core SHA-256 digest, regenerates challenges, applies the proof and scoring gates and compares the local weights exactly. It never contacts the chain. The four scoring receipts replay with zero difference. On-chain integer encoding can introduce rounding. The supplemental HTTP audit appended to epoch 3 is outside the original core hash. Replay cross-checks both client weight records. See [evidence boundaries](docs/LIMITATIONS.md).

## Incentives and measurements

A validator counts only committed, timely work that passes verification. The default score is `max(0, utility − 1)²`. Utility measures verified model work adjusted for proof size and commit timing. A copied proof under a different identity fails the transcript check. Invalid submissions receive zero weight and enter a local cooldown when ledger state is carried forward.

![CPU timings, fixed-budget identity splits, attack outcomes and simulated UID 0 allocation](assets/zerotensor_benchmarks.png)

In the [simulation](assets/redteam_metrics.json), splitting eight tasks over eight identities reduced the modeled reward share from 87.28% to zero. The simulation uses a floor of 1.5 credit tasks. The five tested miner strategies earned zero, while a stale validator lost 49.77% of simulated dividends per stake relative to the honest validator. These results depend on the scenario.

| Public benchmark | Holdout | Accuracy | ROC AUC | Prove / verify, one core |
| --- | ---: | ---: | ---: | ---: |
| [German Credit](https://archive.ics.uci.edu/dataset/144/statlog+german+credit+data) | 200 | 74.00% | 0.7720 | 11.21 / 10.50 ms |
| [Wisconsin Diagnostic](https://archive.ics.uci.edu/dataset/17/breast+cancer+wisconsin+diagnostic) | 114 | 99.12% | 0.9957 | 10.01 / 8.53 ms |
| [Phishing Websites](https://archive.ics.uci.edu/dataset/327/phishing+websites) | 2,211 | 95.25% | 0.9917 | 22.55 / 15.08 ms |

The three quantized models use quadratic activations. [Held-out results](assets/model_metrics.json) come from a single stratified split per dataset. Proof timings vary by host and exclude network latency. Historical epochs use archived model versions, including synthetic benchmarks. Epoch 3 uses the UCI-trained models on public generated challenges.

Optional regeneration writes local artifacts. `python scripts/train_quantized_models.py` downloads the datasets and retrains. `python scripts/redteam_benchmark.py` reruns the simulations and timings. For a narrated walkthrough, install `edge-tts imageio-ffmpeg pillow` and DejaVu fonts. The gallery sources are in `scripts/render_gallery.py`. To render the video, run `python scripts/build_demo_video.py`. This sends the public narration to the speech service.
