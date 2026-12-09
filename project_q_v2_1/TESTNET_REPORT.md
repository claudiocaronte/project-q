# Project Q 1.9 — integration report

## Implemented
- Three independent local TLS 1.3 listeners with per-node state and keys.
- Application-level mutual Ed25519 challenge-response; fixed peer allowlist.
- Seed bootstrap, signed peer advertisements, bounded discovery propagation.
- Incremental block paging (32 blocks per page) and full-chain validation before reorg.
- Validated UTXO transaction relay and propagation of newly mined blocks via polling.
- Automatic reconnection and retry after temporary disconnection.
- Fork reorganization after verifying a strictly higher-work fixed-difficulty branch.

## Not implemented
- Internet-accessible permissionless public P2P, transport-layer identity PKI,
  post-quantum P2P identity, robust Sybil/DoS defenses, difficulty retarget in
  the active UTXO consensus, multi-host integration, external security audit.
- Production-safe chain selection, reorg mempool repair, scalable state sync.

## Important architecture warning
The v1.8 work_consensus.py is a standalone *experiment*. The active UTXO chain
still uses a fixed two-leading-hex-zero PoW target. Therefore choosing by
validated cumulative work is identical to choosing the longer chain. No claim
of dynamic-difficulty consensus should be made for v1.9.
