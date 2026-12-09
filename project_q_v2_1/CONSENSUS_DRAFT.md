# Project Q — Consensus draft 0.1 (research only)

This document describes **the current implementation**, not a safe or frozen public protocol. It is not independently implementable in full yet.

## Identity and serialization
- UTXO experiment network identifier: `project-q-utxo-experiment-v0.3`.
- Block fields: `height`, `previous`, `timestamp`, `nonce`, `miner`, `transactions`, `hash`.
- Block hash: SHA-256 of JSON encoding of all block fields **except** `hash`, with keys sorted lexicographically, no whitespace between separators, ASCII escaping per Python `json.dumps` defaults.
- Transaction ID: SHA-256 of the entire transaction object using the same JSON encoding. Witnesses are included in the transaction ID.
- This encoding is Python-dependent for certain edge cases; a future version MUST define canonical byte encoding, UTF-8 normalization and numeric constraints more rigorously.

## Monetary rules
- Unit: 100,000,000 atomic units/Q. Max supply: 21,000,000 Q.
- Initial subsidy: 50 Q/block. Halving every 210,000 blocks, via integer right shift.
- Miner reward = subsidy + collected fees. No explicit coinbase transaction; reward is a synthetic UTXO indexed by block hash.

## Experimental block acceptance
- Height starts at zero; previous hash is 64 zeros at genesis.
- Timestamp must be nonnegative and never less than previous timestamp. **No future time bound yet.**
- PoW requires the block hash to begin with two hexadecimal zeroes. This is intentionally trivial and insecure.
- Max 100 transactions and 1,000,000 serialized bytes per block.
- CSP policy is hard-coded: ML-DSA-44 and ML-DSA-65 before height 100; only ML-DSA-65 spending signatures from height 100. This can strand funds and is NOT a recommended mainnet policy.

## Verification scope
- `vectors.json` contains three deterministic empty-transaction blocks and their hashes.
- `reference_validator.py` independently computes block hashes and checks a subset of header rules. It **does not** independently validate UTXOs, signatures, CSP, or complete consensus.
- `test_reference.py` checks the vectors, supply, and rejection of some corrupted headers.

## Blocking issues before any public testnet
- Fully specified byte serialization and independently implemented full validator.
- Canonical transaction signatures, replay protection, resource metering and key storage.
- Chainwork-based fork choice, retargeting, timestamp limits, network DoS protection.
- Safe cryptographic migration policy and protection for unmigrated UTXOs.
- External security reviews. Never use real funds or expose this prototype to the Internet.
