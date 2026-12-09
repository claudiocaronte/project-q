import tempfile, unittest
from pathlib import Path
from project_q import keygen
from utxo import UNIT, txid
from csp import policy_for_height, identify_algorithm, validate_policy_tx, migration_transaction

class CSPTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); root=Path(self.tmp.name)
        self.old=root/'old'; self.new=root/'new'
        self.old_info=keygen(self.old,'ML-DSA-44'); self.new_info=keygen(self.new,'ML-DSA-65')
        self.utxos={'a'*64+':0':{'address':self.old_info['address'],'amount':5*UNIT}}
    def tearDown(self): self.tmp.cleanup()
    def test_policy_transition(self):
        self.assertIn('ML-DSA-44',policy_for_height(99)['allowed_spend_algorithms'])
        self.assertNotIn('ML-DSA-44',policy_for_height(100)['allowed_spend_algorithms'])
    def test_migration_before_activation(self):
        tx=migration_transaction(self.old,self.new,self.utxos)
        self.assertEqual(tx['outputs'][0]['address'],self.new_info['address'])
        self.assertEqual(tx['outputs'][0]['amount'],5*UNIT-1000)
        validate_policy_tx(tx,self.utxos,policy_for_height(99))
        with self.assertRaisesRegex(ValueError,'deprecated'):
            validate_policy_tx(tx,self.utxos,policy_for_height(100))
    def test_invalid_key_or_funds(self):
        self.assertEqual(identify_algorithm((self.old/'public.pem').read_bytes()),'ML-DSA-44')
        with self.assertRaises(ValueError): identify_algorithm(b'not a key')
        with self.assertRaises(ValueError): migration_transaction(self.old,self.new,{},fee=1)
    def test_no_fake_migration(self):
        tx=migration_transaction(self.old,self.new,self.utxos)
        tx['outputs'][0]['amount']+=1
        with self.assertRaises(ValueError): validate_policy_tx(tx,self.utxos,policy_for_height(99))
    def test_bad_policy(self):
        tx=migration_transaction(self.old,self.new,self.utxos)
        with self.assertRaises(ValueError): validate_policy_tx(tx,self.utxos,{'version':1,'allowed_spend_algorithms':['UNSAFE']})

if __name__=='__main__': unittest.main()
