import copy, json, tempfile, unittest
from pathlib import Path
from project_q import keygen
from utxo import *

class UTXOTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.a=Path(self.tmp.name)/'a'; self.b=Path(self.tmp.name)/'b'
        try:
            self.wa=keygen(self.a,'ML-DSA-44'); self.wb=keygen(self.b,'ML-DSA-65')
        except (RuntimeError,FileNotFoundError) as e: self.skipTest(f'OpenSSL 3.5+ required: {e}')
        self.chain={'network':NETWORK,'blocks':[]}
        self.chain['blocks'].append(mine(self.chain,self.wa['address']))
        self.utxos,_=validate_chain(self.chain)
        self.key=next(iter(self.utxos)); self.hash=self.key.split(':')[0]
    def transfer(self):
        tx=make_tx([(self.hash,0)],[{'address':self.wb['address'],'amount':20*UNIT},{'address':self.wa['address'],'amount':29*UNIT}],[self.a])
        return tx
    def test_transfer_fee_and_supply(self):
        tx=self.transfer()
        self.chain['blocks'].append(mine(self.chain,self.wb['address'],[tx]))
        utxos,issued=validate_chain(self.chain)
        bal=balances(utxos)
        self.assertEqual(bal[self.wa['address']],29*UNIT)
        self.assertEqual(bal[self.wb['address']],71*UNIT)
        self.assertEqual(issued,100*UNIT)
    def test_double_spend(self):
        tx=self.transfer()
        with self.assertRaises(ValueError): mine(self.chain,self.wa['address'],[tx,tx])
    def test_overspend(self):
        tx=self.transfer(); tx['outputs'][0]['amount']=60*UNIT
        with self.assertRaises(ValueError): mine(self.chain,self.wa['address'],[tx])
    def test_tampered_signature(self):
        tx=self.transfer(); tx['witnesses'][0]['signature']='00'
        with self.assertRaises(ValueError): mine(self.chain,self.wa['address'],[tx])
    def test_wrong_owner(self):
        tx=make_tx([(self.hash,0)],[{'address':self.wb['address'],'amount':20*UNIT}],[self.b])
        with self.assertRaises(ValueError): mine(self.chain,self.wa['address'],[tx])
    def test_supply(self):
        _,issued=validate_chain(self.chain)
        self.assertEqual(issued,50*UNIT)
    def test_tamper(self):
        changed=copy.deepcopy(self.chain); changed['blocks'][0]['miner']=self.wb['address']
        with self.assertRaises(ValueError): validate_chain(changed)
    def test_bad_reward(self):
        self.assertEqual(reward(210000),25*UNIT)
        self.assertEqual(reward(210000*64),0)

if __name__=='__main__': unittest.main()
