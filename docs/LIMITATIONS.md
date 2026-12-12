# What the prototype establishes

## Privacy and authenticity

A proof binds a quantized computation to commitments, model parameters, disclosed logits and a task context. This implementation is experimental. It has no independent cryptographic audit, end-to-end security bound or guarantee of zero information leakage. Public logits and repeated queries can reveal information. A proof says nothing about the accuracy, fairness, provenance or legitimacy of the supplied features.

- Benchmark features and blindings are deterministic public data. The testnet runs did not process customer records.
- The FastAPI gateway receives raw input. When configured with a miner URL, it forwards the input and blindings to that prover. The demo uses loopback HTTP. It supplies neither authenticated transport nor confidential computing. Do not use sensitive data or expose these demo endpoints to the public internet.
- The verification API accepts a proof without raw features. Pin the expected commitment, task ID, model ID, netuid, epoch, miner identity and beacon when checking a specific request. Without those expectations it checks a self-described statement. A hotkey in a transcript binds the label, but does not authenticate the HTTP peer.
- The CLI demo uses generated features. The public datasets measure classifier performance on a single held-out split. The phishing model does not validate arbitrary agent actions. None of these networks has been validated for clinical or financial decisions.

## What a replay checks

The CLI recomputes the core receipt checksum and the scoring result from recorded inputs. A checksum alone cannot identify the publisher. The EVM contract anchors hashes for testnet epochs 1 and 2. Epoch 3 includes additional HTTP and transaction metadata appended after the core hash. The CLI cross-checks both recorded weight vectors against the core, but does not authenticate the supplementary fields or query the chain. The separate [snapshot](../receipts/testnet_netuid_699_epoch3_reveal.json) gives a block number and hash for cross-checking the revealed weights.

The challenge generator supports Drand Quicknet mixed with a block hash and a block-hash fallback. Epoch 3 used the fallback. The Drand path checks a digest, without independently verifying the BLS signature. The harness can collect reveals before the end of the configured window. It demonstrates verification and commitment inclusion under controlled timing. It does not establish fair public scheduling or resilience to a malicious operator.

## Scope of the deployment

NetUID 699 is deployed on Bittensor **testnet**. The experiment used three same-host HTTP miner processes, two validator clients and team-operated test identities. UID 2 also served as a miner. The gateway integration used a FastAPI test client with a real loopback HTTP call to the prover. The nodes run on demand. At block 8,640,969, all four registrations were outside the chain activity window. The site is a static evidence viewer with a local simulator.

The proof verifier uses integer field arithmetic. Utility scoring includes floating point and deterministic rounding. The observed exact offline replay and equal revealed rows are evidence for these runs. Independent operators, adversarial network delays, sustained uptime and hardware portability still need testing.

## Costs and settlement

Element-wise commitments make proof size and verifier curve work linear in input and hidden widths. The archived reference proofs are about 12–30 kB. Parallel proving throughput and single-request latency measure different things. A proof can cost much more than simply running the tiny model. Its proposed value is third-party auditability.

The gateway credit balance resets on restart. Its legacy `alpha_burned` field denotes simulated debits. The chain 945 contract separately records test credits, a fee split and hashes supplied by an operator. It does not verify ML proofs, buy tokens or execute a burn. UID 0 weight assignment is a scoring policy. The experiment demonstrates neither permanent token destruction nor customer demand.
