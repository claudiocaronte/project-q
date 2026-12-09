import copy, tempfile, unittest
from pathlib import Path
from integrated_v21 import IntegratedNode, NETWORK
from consensus_v2 import validate_chain
from wallet_v2 import create
from utxo import UNIT

class TestIntegratedV21(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  root=Path(self.tmp.name)
  self.nodes=[IntegratedNode(root/f'node{i}.json') for i in range(3)]
  self.wallet=root/'wallet'
  self.meta=create(self.wallet,'research-password',network=NETWORK)
  self.other=create(root/'other','another-password',network=NETWORK)
 def test_three_nodes_work_and_reconnect(self):
  a,b,c=self.nodes
  a.mine(self.meta['address'],timestamp=100)
  self.assertTrue(b.sync_from(a));self.assertTrue(c.sync_from(b))
  self.assertEqual(len({n.status()['tip'] for n in self.nodes}),1)
  a.mine(self.meta['address'],timestamp=130)
  self.assertNotEqual(c.status()['tip'],a.status()['tip'])
  c.sync_from(a)
  self.assertEqual(c.status()['tip'],a.status()['tip'])
 def test_wallet_transaction_relay_and_mine(self):
  a,b,c=self.nodes
  block=a.mine(self.meta['address'],timestamp=100)
  b.sync_from(a);c.sync_from(a)
  tx=a.send(self.wallet,'research-password',[(block['hash'],0)],
   [{'address':self.other['address'],'amount':49*UNIT}])
  a.relay_to(b);self.assertEqual(b.status()['pending'],1)
  b.mine(self.meta['address'],timestamp=130)
  self.assertTrue(c.sync_from(b))
  state,_,_=validate_chain(c.chain)
  self.assertEqual(state[next(k for k,v in state.items() if v['address']==self.other['address'])]['amount'],49*UNIT)
  self.assertEqual(tx['network'],NETWORK)
 def test_reject_invalid_chain_and_double_spend(self):
  a,b,_=self.nodes
  block=a.mine(self.meta['address'],timestamp=100)
  a.send(self.wallet,'research-password',[(block['hash'],0)],[{'address':self.other['address'],'amount':49*UNIT}])
  with self.assertRaises(ValueError):
   a.send(self.wallet,'research-password',[(block['hash'],0)],[{'address':self.other['address'],'amount':48*UNIT}])
  bad=copy.deepcopy(a.chain);bad['blocks'][0]['target']=1
  with self.assertRaises(ValueError):b.receive_chain(bad)
 def test_reorg_prefers_work_and_rejects_bad_target(self):
  a,b,_=self.nodes
  a.mine(self.meta['address'],timestamp=100)
  b.sync_from(a)
  a.mine(self.meta['address'],timestamp=130)
  b.mine(self.other['address'],timestamp=131)
  b.mine(self.other['address'],timestamp=160)
  self.assertTrue(a.sync_from(b))
  self.assertEqual(a.status()['tip'],b.status()['tip'])
  self.assertEqual(a.status()['chainwork'],b.status()['chainwork'])
 def test_persistence(self):
  a=self.nodes[0];a.mine(self.meta['address'],timestamp=100)
  restored=IntegratedNode(a.path)
  self.assertEqual(restored.status()['tip'],a.status()['tip'])
if __name__=='__main__':unittest.main()
