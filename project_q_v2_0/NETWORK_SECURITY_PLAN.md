# Project Q 1.8 — P2P and consensus security review

Status: INTERNAL ENGINEERING NOTES; NOT AN INDEPENDENT AUDIT.

| Requirement | Implemented | Critical missing element |
|---|---|---|
| Authenticated P2P | Mutual pinned-key challenge primitive | TLS listener, channel binding, trust bootstrap, gossip |
| Peer discovery | Signed-record validation and candidate selection | Automated seed exchange, endpoint reachability, eclipse resistance |
| Anti-Sybil | Bounded peer slots per IP and /24-/48 subnet | No identity cost, network diversity, reputation or eclipse guarantees |
| Dynamic difficulty | Standalone target retarget calculation | Timestamp defenses, consensus integration, deterministic activation |
| Cumulative work | Standalone score comparator | Full validation of blocks, ancestry, target schedules and reorgs |
| Hostile node tests | Unit-level malformed frames, wrong identity, quotas | Chaos tests across multiple real nodes and Internet-like networks |

**Blocking issues before any public testnet:**
1. Implement authenticated encrypted TLS transport end-to-end, including
   certificate verification/pinning, no downgrade, limits on handshakes and
   connection lifetime, and identity/channel binding.
2. Define canonical consensus serialization and immutable genesis; integrate
   PoW target, chainwork and retarget rules into block validation.
3. Add deterministic multi-node fault simulations and bounded storage/CPU.
4. Independent code review and external penetration test.
5. Replace Ed25519 identity signatures with a reviewed post-quantum design.
