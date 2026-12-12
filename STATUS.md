# ZeroTensor · Track 1 · Build a Subnet

## 2026-12-12 · Release review

- [HackQuest requirements](https://www.hackquest.io/hackathons/2026-Bittensor-Global-Hackathon) checked. Submission deadline 12 January 2027 at 23:59 UTC+8. Git history starts 9 December 2026. [Setup and evidence](README.md) · [Pitch](PITCH.md) · [Limits](docs/LIMITATIONS.md).
- Bittensor testnet NetUID 699 is registered and started. The 12 December read-only snapshot at block 8,640,969 confirms equal revealed weights for UIDs 0 and 2. Four UIDs remained registered and inactive. Epoch 2 emission readings were taken separately at block 8,627,241.
- EVM chain 945 returned successful receipts for the deployment, both anchors, test deposit and settlement. The 80/15/5 split is accounting only.
- Python 3.12 on WSL passed 32 tests. All four archived scoring receipts replayed exactly. A new local HTTP miner and validator completed four tasks and independently replayed the resulting receipt. Three UCI retraining runs reproduced the published weights and metrics.
- v0.3.1 includes an updated demo, gallery and console, a read-only chain snapshot, model-root checks, receipt integrity checks and revised documentation. Project publication and official competition submission are separate actions.
