import tempfile, unittest
from pathlib import Path
from network import Node, GENESIS
from utxo import mine, NETWORK

MINER='qdev1'+'a'*40

class IncrementalTests(unittest.TestCase):
    def test_batch_and_unknown_parent(self):
        with tempfile.TemporaryDirectory() as d:
            n=Node(Path(d)/'n.json')
            self.assertEqual(n.headers(GENESIS['hash'])['blocks'],[])
            with self.assertRaises(ValueError): n.headers('f'*64)
            b=n.mine_one(MINER)
            self.assertEqual(n.headers(GENESIS['hash'])['blocks'][0]['hash'],b['hash'])
            self.assertEqual(n.headers(b['hash'])['blocks'],[])
    def test_branch_rejects_bad_and_short_forks(self):
        with tempfile.TemporaryDirectory() as d:
            n=Node(Path(d)/'n.json'); first=n.mine_one(MINER)
            with self.assertRaises(ValueError): n.accept_branch('bad',[])
            with self.assertRaises(ValueError): n.accept_branch(GENESIS['hash'],[{'bad':1}])
            self.assertFalse(n.accept_branch(GENESIS['hash'],[]))
            self.assertEqual(n.status()['tip'],first['hash'])
    def test_branch_accepts_longer_valid_fork(self):
        with tempfile.TemporaryDirectory() as d:
            n=Node(Path(d)/'n.json'); n.mine_one(MINER)
            chain={'network':NETWORK,'blocks':[]}
            for _ in range(2): chain['blocks'].append(mine(chain,MINER))
            self.assertTrue(n.accept_branch(GENESIS['hash'],chain['blocks']))
            self.assertEqual(n.status()['height'],1)
    def test_limit(self):
        with tempfile.TemporaryDirectory() as d:
            n=Node(Path(d)/'n.json')
            with self.assertRaises(ValueError): n.accept_branch(GENESIS['hash'],[{}]*33)
if __name__=='__main__': unittest.main()
