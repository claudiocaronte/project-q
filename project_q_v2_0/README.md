# Project Q 2.0 — research release, NOT public mainnet

This archive includes the 1.9 historical research code plus **new independent v2 consensus and wallet modules**.

## New modules

- `consensus_v2.py`: validates blocks with an explicit target, bounded retargeting and cumulative work; replay-validates competing chains before adoption. **Separate chain ID and incompatible with v1.9 P2P/UTXO chain.**
- `wallet_v2.py`: creates ML-DSA-65 wallets with AES-GCM/scrypt vault (no plaintext PEM file), verifies a backup on restore and signs UTXO transactions. **Wallet transaction network remains the original UTXO experiment, not v2 consensus network.**
- `test_consensus_v2.py`, `test_wallet_v2.py`: regression tests.
- `RELEASE_CHECKLIST.md`: explicit unmet gates before any Internet deployment.

## Run

`python -m unittest -q` from this folder. Requires Python, cryptography and OpenSSL 3.5+ with ML-DSA support.

## Security and protocol caveats

Dynamic retarget uses short experimental windows and monotonic timestamps; no median-time-past, bounded timestamp drift enforcement in all paths, difficulty-attack analysis, binary canonical consensus codec, or persistent chainwork index. v2 uses full-chain replay. The v2 chain is **not wired into P2P**; old 1.9 nodes retain fixed difficulty. The 1.9 P2P network remains private/allowlisted and uses Ed25519; it is **not permissionless**.

The vault's scrypt parameters are fixed and there is no memory zeroization or hardware-backed storage. Back up `private.vault.json`, `public.pem`, and `wallet.json` together, offline. Never use real funds.

**No public deployment, no external audit, no security guarantees.**
