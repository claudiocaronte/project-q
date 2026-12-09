# Public decentralization: implementation gates

Current deliverable: signed public peer **advertisement primitives only**. No public network has been deployed.

1. Define and freeze transport wire protocol, version negotiation, network magic, maximum message sizes, and identity-to-TLS binding.
2. Implement outbound-only public testnet client with verified handshakes and strict connection budgets; prohibit SSRF and non-public destinations.
3. Implement peer exchange, bootstrap diversity, outbound peer rotation, eclipse/Sybil mitigations and independent identity keys.
4. Replace toy longest-chain selection with validated accumulated work and deterministic difficulty retargeting; test partitions and reorgs.
5. Enforce CPU, memory, disk, bandwidth, validation and mempool quotas with adversarial load testing.
6. Commission independent protocol, crypto, networking and implementation audits before any public funds.

Security notes: Ed25519 identities are NOT post-quantum; peer advertisements do not prove endpoint ownership; signatures do not stop Sybil attacks; a public IP check alone does not prevent SSRF if future code follows redirects or resolves DNS; HTTPS by itself does not bind the certificate to the advertised peer ID.
