# Project Q v1.6 — internal security review and external audit scope

**Status: NOT AN INDEPENDENT AUDIT.** This document was prepared during development; no independent third party has reviewed or signed off on the implementation.

## Findings / blockers

- **CRITICAL — No safe public permissionless network.** The server only binds to loopback and HMAC authentication relies on pre-shared secrets. There is no decentralized peer discovery, identity lifecycle, encryption in transit or Sybil resistance. Do not expose ports to the Internet.
- **CRITICAL — Toy consensus and fixed difficulty.** Fork choice by height is equivalent to cumulative work only while all valid blocks share a fixed target; real networks need validated variable-target chainwork, difficulty adjustment, time rules and finality/reorg policy.
- **HIGH — Synchronization scalability.** Incremental HTTP batches cap transfer size but candidate validation replays the full chain; common-ancestor search is linear and request-budget bounded. No snapshot trust model or pruning.
- **HIGH — No safe atomic cross-process database.** JSON replace is not a transactional chain-state database and has no process-level lock.
- **HIGH — Peer resource exhaustion.** Request admission and rate limiting do not provide full DoS/DDoS defense; per-IP quotas, memory/CPU budgets, ingress controls and load tests are missing.
- **HIGH — Key and signature migration.** CSP activation is hardcoded; deprecating an algorithm can strand funds. No audited migration governance.
- **HIGH — No mature transaction relay/reorg handling.** Mempool is cleared on adoption; orphaned transactions are not safely reconsidered.

## Independent audit deliverables (not yet commissioned)

1. Separate auditor organization with no authorship of Project Q code.
2. Threat model covering consensus, cryptography, network, wallet, economics and operational security.
3. Source and dependency review with reproducible builds and documented versions.
4. Fuzzing, property tests, adversarial multi-node simulations and performance tests.
5. Written findings with severity, exploit reproduction, remediation and retest.
6. Publicly verifiable signed audit report and scope/version/commit identifier.

**Launch gate:** no mainnet, tokens with real value, public port exposure or security claims until independent review and major architectural work are complete.
