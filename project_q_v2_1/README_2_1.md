# Project Q 2.1 — Integrated research node

**Experimental only. Do not expose to the Internet or use with funds of real value.**

## What is new

`integrated_v21.py` connects the v2 dynamic-target / cumulative-work UTXO chain (`consensus_v2.py`) with the encrypted ML-DSA wallet (`wallet_v2.py`). It provides a persisted research node, transaction submission, mining, simulated transaction relay, and simulated chain synchronization/reorganization. Five new integration tests cover three in-process nodes, offline/reconnection, signed spending, double-spend rejection, fork adoption, and persistence.

**Important limitation:** the new integrated node has **no P2P socket transport**. The earlier `private_testnet.py` TLS demo is a separate, incompatible network and is **not** wired to the v2.1 consensus. Three nodes in the tests are three separate chain stores in **one process**, not three physical computers. Do not claim a live public testnet or end-to-end TLS integration.

## Run tests

Requires Python 3.13 (or compatible), `cryptography`, and OpenSSL 3.5+ with ML-DSA support.

```sh
python -m unittest -q test_integrated_v21
python -m unittest -q
```

The full suite currently contains 92 tests. Some legacy TLS tests produce connection-close warnings.

## Important architecture constraints

- This is an incompatible experimental network identified by `consensus_v2.NETWORK`.
- `wallet_v2.create(..., network=consensus_v2.NETWORK)` and `make_signed_tx(..., network=...)` are required for v2.1 transactions. Legacy wallet files remain bound to the legacy network.
- Validation replays the complete chain and does not scale to a large public network.
- The difficulty algorithm is educational, not a peer-reviewed production retarget rule.
- No safe P2P protocol, secure bootstrap, resource quotas for public peers, or audited consensus specification.
- Vault encryption is experimental; private keys can exist in process memory.
- **Do not import existing funds or use Q coins for economic value.**

## Next steps

Integrate an authenticated transport *without bypassing TLS certificate verification*, add untrusted peer limits and robust fork/reorg tests, define immutable genesis and canonical wire encoding, independently implement consensus verification, perform a third-party security audit.
