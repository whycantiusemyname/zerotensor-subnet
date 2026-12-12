# ZeroTensor · A proof for a model decision

A wallet team may need to explain whether its phishing classifier actually ran before a transaction. A log entry requires trusting the service. A proof lets a separate auditor check the reported result against a committed feature vector and a named model. The auditor still needs an independent basis for trusting the source of those features.

![Phishing classifier pilot and testnet evidence](assets/04_pilot.png)

## First pilot

Approach wallet and browser-extension maintainers through their open-source integration channels. Offer a sandbox that runs public phishing examples alongside their existing checks. Measure end-to-end latency, false alarms, proof cost per thousand checks, and the cost of verifying each receipt. Ask maintainers which decisions require a durable audit trail. Walk away if signing a conventional log meets the same need more cheaply.

The wallet operator or an approved prover would handle the features. Public miners can benchmark proving on reproducible challenges. Sending confidential records to arbitrary miners is outside the pilot. The credit and clinical datasets demonstrate circuit portability only.

## Why Bittensor

A fixed model and deterministic verification let different implementations compete on valid work. A client can compare proof latency and cost across operators without trusting a reported benchmark. Today the testnet exercise uses one team’s hardware. The next experiment would invite external miners to run the same public workload, measure costs including verification and compare against one centrally operated prover.

## What would pay for it

Test per-proof pricing with an optional monthly minimum for retention and service guarantees. The gateway currently meters demo credits. A separate chain 945 contract recorded one test job with 80% reserved for a proposed buyback pool, 15% for miner incentives and 5% for maintenance. The split is experimental. There are no claimed paying customers, automated swaps, token burns or incubation commitments.

Before a production pilot, commission a cryptographic review, authenticate requests and data sources, measure privacy leakage through outputs and test independent validators across hosts. A mainnet decision depends on repeat demand and net costs after verification, support and security review.

[Evidence and reproduction](README.md) · [Limits](docs/LIMITATIONS.md)
