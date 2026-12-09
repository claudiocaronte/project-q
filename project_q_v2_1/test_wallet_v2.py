import tempfile,unittest,json
from pathlib import Path
from wallet_v2 import create,restore,make_signed_tx
from utxo import validate_tx
class WalletV2Tests(unittest.TestCase):
 def test_create_backup_sign(self):
  with tempfile.TemporaryDirectory() as d:
   folder=Path(d)/'wallet';meta=create(folder,'strong passphrase')
   self.assertFalse((folder/'private.pem').exists())
   self.assertTrue((folder/'private.vault.json').exists())
   restored=restore(folder,Path(d)/'restored','strong passphrase')
   self.assertEqual(restored['address'],meta['address'])
   tx=make_signed_tx(folder,'strong passphrase',[('a'*64,0)],[{'address':meta['address'],'amount':1}])
   self.assertEqual(validate_tx(tx,{'a'*64+':0':{'address':meta['address'],'amount':2}})[1],1)
 def test_wrong_password(self):
  with tempfile.TemporaryDirectory() as d:
   folder=Path(d)/'wallet';create(folder,'good')
   with self.assertRaises(Exception):restore(folder,Path(d)/'bad','wrong')
if __name__=='__main__':unittest.main()
