import asyncio, tempfile, unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from private_testnet import PrivatePeer, make_tls_files
from public_peers import peer_id
from utxo import UNIT, make_tx
from project_q import keygen

MINER='qdev1'+'a'*40

class PrivateNetworkTests(unittest.IsolatedAsyncioTestCase):
 async def asyncSetUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
  root=Path(self.tmp.name)
  keys=[Ed25519PrivateKey.generate() for _ in range(3)]
  ids=[peer_id(k) for k in keys]
  self.peers=[]
  for i,key in enumerate(keys):
   cert,secret=make_tls_files(root/f'tls{i}')
   peer=PrivatePeer(root/f'node{i}.json',key,ids,0,cert,secret)
   await peer.start(); peer.port=peer.server.sockets[0].getsockname()[1]
   self.peers.append(peer)
  for peer in self.peers:
   peer.seeds=[(p.id,p.port) for p in self.peers if p!=peer]

 async def asyncTearDown(self):
  for p in self.peers: await p.stop()

 async def converge(self,seconds=4):
  for _ in range(int(seconds*10)):
   if len({p.node.status()['tip'] for p in self.peers})==1: return True
   await asyncio.sleep(.1)
  return False

 async def test_discovery_tls_and_block_sync(self):
  self.peers[0].node.mine_one(MINER)
  self.assertTrue(await self.converge())
  self.assertTrue(all(len(p.records)>=1 for p in self.peers))
  self.assertTrue(all(p.node.status()['height']==0 for p in self.peers))

 async def test_reconnect_after_disconnection(self):
  peer=self.peers[2]; await peer.stop()
  self.peers[0].node.mine_one(MINER)
  await asyncio.sleep(1)
  self.assertEqual(peer.node.status()['height'],-1)
  await peer.start()
  self.assertTrue(await self.converge())

 async def test_fork_and_reorg(self):
  # Suspend automatic propagation while constructing two independent forks.
  for p in self.peers: p.task.cancel()
  await asyncio.gather(*(p.task for p in self.peers),return_exceptions=True)
  self.peers[0].node.mine_one(MINER)
  self.peers[1].node.mine_one('qdev1'+'b'*40)
  self.peers[1].node.mine_one('qdev1'+'b'*40)
  self.assertTrue(await self.peers[0].sync(self.peers[1].id,self.peers[1].port))
  self.assertEqual(self.peers[0].node.status()['tip'],self.peers[1].node.status()['tip'])

 async def test_transaction_relay(self):
  root=Path(self.tmp.name)
  alice=keygen(root/'alice','ML-DSA-44')['address']
  bob=keygen(root/'bob','ML-DSA-65')['address']
  self.peers[0].node.mine_one(alice)
  self.assertTrue(await self.converge())
  tx=make_tx([(self.peers[0].node.blocks[0]['hash'],0)], [{'address':bob,'amount':40*UNIT}], [root/'alice'])
  self.peers[0].node.submit_tx(tx)
  for _ in range(40):
   if all(p.node.mempool for p in self.peers): break
   await asyncio.sleep(.1)
  self.assertTrue(all(p.node.mempool for p in self.peers))
  self.peers[0].node.mine_one(alice)
  self.assertTrue(await self.converge())
  self.assertTrue(all(p.node.balance().get(bob)==40*UNIT for p in self.peers))

 async def test_unauthorized_identity_rejected(self):
  outsider=Ed25519PrivateKey.generate()
  cert,key=make_tls_files(Path(self.tmp.name)/'outsider')
  rogue=PrivatePeer(Path(self.tmp.name)/'rogue.json',outsider,[self.peers[0].id],0,cert,key)
  with self.assertRaises((ValueError,ConnectionError,asyncio.IncompleteReadError)):
   await rogue.request(self.peers[0].id,self.peers[0].port,{'type':'status'})

 async def test_malformed_request_rejected(self):
  with self.assertRaises(ValueError):
   await self.peers[0].request(self.peers[1].id,self.peers[1].port,{'type':'nonsense'})

if __name__=='__main__': unittest.main()
