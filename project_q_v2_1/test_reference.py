import copy, json, unittest
from pathlib import Path
from reference_validator import check_header, header_hash
from utxo import block_hash, validate_chain, reward, UNIT

class ReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors=json.loads((Path(__file__).parent/'vectors.json').read_text())
    def test_reference_hashes_and_parent_links(self):
        prev=None
        for block, expected in zip(self.vectors['valid_chain']['blocks'],self.vectors['expected_hashes']):
            self.assertEqual(header_hash(block),expected)
            self.assertEqual(block_hash(block),expected)
            self.assertTrue(check_header(block,prev))
            prev=block
    def test_chain_and_issuance(self):
        _, issued=validate_chain(self.vectors['valid_chain'])
        self.assertEqual(issued,self.vectors['expected_issued_atomic'])
    def test_modified_nonce_rejected(self):
        block=copy.deepcopy(self.vectors['valid_chain']['blocks'][0]); block['nonce']+=1
        with self.assertRaises(ValueError): check_header(block)
    def test_wrong_parent_rejected(self):
        block=copy.deepcopy(self.vectors['valid_chain']['blocks'][1]); block['previous']='f'*64
        with self.assertRaises(ValueError): check_header(block,self.vectors['valid_chain']['blocks'][0])
    def test_bool_nonce_rejected(self):
        block=copy.deepcopy(self.vectors['valid_chain']['blocks'][0]); block['nonce']=True
        with self.assertRaises(ValueError): check_header(block)
    def test_reward_boundary(self):
        self.assertEqual(reward(0),50*UNIT)
        self.assertEqual(reward(210000),25*UNIT)
        self.assertEqual(reward(420000),1250000000)
