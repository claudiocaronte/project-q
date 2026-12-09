"""Consensus-boundary regression tests for the educational v1.1 network."""
import tempfile
import unittest
from pathlib import Path
from project_q import keygen
from utxo import (NETWORK, UNIT, CSP_ACTIVATION_HEIGHT, make_tx, mine,
                  validate_chain, validate_block)

class ConsensusCSPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        root=Path(cls.tmp.name)
        cls.old=root/'old'; cls.new=root/'new'
        cls.old_info=keygen(cls.old,'ML-DSA-44')
        cls.new_info=keygen(cls.new,'ML-DSA-65')
        cls.chain={'network':NETWORK,'blocks':[]}
        # Mine a pre-activation output, then advance to the policy boundary.
        cls.chain['blocks'].append(mine(cls.chain,cls.old_info['address']))
        for _ in range(1,CSP_ACTIVATION_HEIGHT-1):
            cls.chain['blocks'].append(mine(cls.chain,cls.new_info['address']))
        cls.utxos,_=validate_chain(cls.chain)
        cls.old_input=(cls.chain['blocks'][0]['hash'],0)

    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()

    def old_tx(self):
        return make_tx([self.old_input],
                       [{'address':self.new_info['address'],'amount':49*UNIT}],
                       [self.old])

    def test_pre_activation_accepts_old_signature(self):
        block=mine(self.chain,self.new_info['address'],[self.old_tx()])
        candidate={'network':NETWORK,'blocks':self.chain['blocks']+[block]}
        validate_chain(candidate)

    def test_activation_rejects_old_signature_for_mining(self):
        pre=mine(self.chain,self.new_info['address'])
        activated={'network':NETWORK,'blocks':self.chain['blocks']+[pre]}
        self.assertEqual(len(activated['blocks']),CSP_ACTIVATION_HEIGHT)
        with self.assertRaisesRegex(ValueError,'deprecated'):
            mine(activated,self.new_info['address'],[self.old_tx()])

    def test_activation_accepts_new_signature(self):
        pre=mine(self.chain,self.new_info['address'])
        activated={'network':NETWORK,'blocks':self.chain['blocks']+[pre]}
        utxos,_=validate_chain(activated)
        key=next(k for k,v in utxos.items() if v['address']==self.new_info['address'])
        h,i=key.split(':')
        tx=make_tx([(h,int(i))],
                   [{'address':self.old_info['address'],'amount':49*UNIT}],
                   [self.new])
        block=mine(activated,self.new_info['address'],[tx])
        validate_chain({'network':NETWORK,'blocks':activated['blocks']+[block]})

if __name__=='__main__': unittest.main()
