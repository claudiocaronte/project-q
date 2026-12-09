import tempfile,unittest
from pathlib import Path
from network import Node, NET_ID, GENESIS, envelope, unframe, check_blocks
from project_q import keygen
from utxo import UNIT, make_tx

class NetworkTests(unittest.TestCase):
 def test_framing(self):
  b=envelope({'a':2}); self.assertEqual(unframe(b),{'a':2})
  with self.assertRaises(ValueError): unframe(b[:-1])
 def test_fixed_identity(self):
  self.assertEqual(len(NET_ID),64)
  self.assertEqual(GENESIS['height'],-1)
 def test_mine_sync_fork_and_spend(self):
  with tempfile.TemporaryDirectory() as d:
   a=Node(Path(d)/'a.json'); b=Node(Path(d)/'b.json')
   wa=keygen(Path(d)/'alice','ML-DSA-44')['address']
   wb=keygen(Path(d)/'bob','ML-DSA-65')['address']
   a.mine_one(wa)
   self.assertTrue(b.accept_chain(a.blocks))
   self.assertFalse(b.accept_chain(a.blocks))
   tx=make_tx([(a.blocks[0]['hash'],0)], [{'address':wb,'amount':40*UNIT},{'address':wa,'amount':9*UNIT}], [str(Path(d)/'alice')])
   a.submit_tx(tx)
   with self.assertRaises(ValueError): a.submit_tx(tx)
   a.mine_one(wa)
   self.assertEqual(a.balance()[wb],40*UNIT)
   self.assertTrue(b.accept_chain(a.blocks))
   self.assertEqual(a.balance(),b.balance())
   self.assertEqual(len(check_blocks(a.blocks)[0]),3)
   c=Node(Path(d)/'a.json'); self.assertEqual(c.balance(),a.balance())
 def test_reject_tampering(self):
  with tempfile.TemporaryDirectory() as d:
   n=Node(Path(d)/'n.json'); addr=keygen(Path(d)/'w','ML-DSA-44')['address']
   n.mine_one(addr)
   bad=[dict(n.blocks[0],nonce=n.blocks[0]['nonce']+1)]
   with self.assertRaises(ValueError): n.accept_chain(bad)

if __name__=='__main__': unittest.main()
