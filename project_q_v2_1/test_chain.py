import copy, unittest
from chain import *

ADDR='qdev1'+'a'*40
ADDR2='qdev1'+'b'*40
class ChainTests(unittest.TestCase):
    def chain(self): return {'chain':CHAIN,'difficulty':1,'blocks':[]}
    def test_mine_and_verify(self):
        c=self.chain()
        for _ in range(3): c['blocks'].append(mine(c,ADDR))
        state,issued=validate_chain(c)
        self.assertEqual(issued,3*INITIAL)
        self.assertEqual(state['balances'][ADDR],issued)
    def test_tampering(self):
        c=self.chain(); c['blocks'].append(mine(c,ADDR))
        c['blocks'][0]['miner']=ADDR2
        with self.assertRaises(ValueError): validate_chain(c)
    def test_invalid_previous(self):
        c=self.chain(); c['blocks'].append(mine(c,ADDR)); c['blocks'].append(mine(c,ADDR))
        c['blocks'][1]['previous']='f'*64
        with self.assertRaises(ValueError): validate_chain(c)
    def test_supply_limit(self):
        self.assertLessEqual(sum(reward(i) for i in range(0,210000*34,210000))*210000,CAP)
    def test_invalid_difficulty(self):
        c=self.chain(); c['difficulty']=0
        with self.assertRaises(ValueError): validate_chain(c)
if __name__=='__main__': unittest.main()
