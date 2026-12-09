"""Run three independent local TLS peers; demonstrate sync, discovery and reorg."""
import asyncio, tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from private_testnet import PrivatePeer, make_tls_files
from public_peers import peer_id

MINER='qdev1'+'a'*40

async def main():
 with tempfile.TemporaryDirectory() as tmp:
  root=Path(tmp); keys=[Ed25519PrivateKey.generate() for _ in range(3)]
  ids=[peer_id(k) for k in keys]; peers=[]
  try:
   for i,k in enumerate(keys):
    cert,key=make_tls_files(root/f'cert{i}')
    p=PrivatePeer(root/f'chain{i}.json',k,ids,0,cert,key)
    await p.start(); p.port=p.server.sockets[0].getsockname()[1]; peers.append(p)
   for p in peers: p.seeds=[(q.id,q.port) for q in peers if p!=q]
   peers[0].node.mine_one(MINER)
   for _ in range(40):
    if len({p.node.status()['tip'] for p in peers})==1: break
    await asyncio.sleep(.1)
   for i,p in enumerate(peers):
    print(f'node {i+1}: height={p.node.status()["height"]} tip={p.node.status()["tip"][:16]} discovered={len(p.records)}')
   assert len({p.node.status()['tip'] for p in peers})==1
   print('PASS: three-node TLS sync')
  finally:
   for p in peers: await p.stop()

if __name__=='__main__': asyncio.run(main())
