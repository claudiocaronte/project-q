import copy, unittest
from consensus_v2 import *
from utxo import GENESIS_PREV
A='qdev1'+'a'*40
class TestV2(unittest.TestCase):
 def setUp(self): self.c={'network':NETWORK,'blocks':[]}
 def add(self,t): self.c['blocks'].append(mine(self.c,A,timestamp=t))
 def test_valid(self):
  for i in range(6):self.add(100+i*30)
  self.assertEqual(validate_chain(self.c)[1],6*50*100000000)
 def test_wrong_target(self):
  self.add(100); bad=copy.deepcopy(self.c);bad['blocks'][0]['target']//=2
  with self.assertRaises(ValueError):validate_chain(bad)
 def test_tamper(self):
  self.add(100);bad=copy.deepcopy(self.c);bad['blocks'][0]['miner']='qdev1'+'b'*40
  with self.assertRaises(ValueError):validate_chain(bad)
 def test_chainwork_fork(self):
  self.add(100); other=copy.deepcopy(self.c);self.add(130)
  self.assertEqual(len(adopt(other,self.c)['blocks']),2)
  self.assertEqual(len(adopt(self.c,other)['blocks']),2)
 def test_wrong_network(self):
  with self.assertRaises(ValueError):validate_chain({'network':'old','blocks':[]})
 def test_future(self):
  self.add(10000)
  with self.assertRaises(ValueError):validate_chain(self.c,now=100)
 def test_target_adjusts(self):
  for t in (100,101,102,103,104):self.add(t)
  self.assertLess(self.c['blocks'][4]['target'],INITIAL_TARGET)
 def test_supply(self):
  self.add(100);self.assertEqual(sum(v['amount'] for v in validate_chain(self.c)[0].values()),50*100000000)
if __name__=='__main__':unittest.main()
