import json
import os
import tempfile
import unittest
from pathlib import Path
from vault import encrypt_private_key, decrypt_private_key, create_vault

KEY = b'-----BEGIN PRIVATE KEY-----\nEXPERIMENTAL\n-----END PRIVATE KEY-----\n'

class VaultTests(unittest.TestCase):
    def test_roundtrip(self):
        vault = encrypt_private_key(KEY, 'correct horse battery staple')
        self.assertEqual(decrypt_private_key(vault, 'correct horse battery staple'), KEY)
        self.assertNotIn('EXPERIMENTAL', json.dumps(vault))
    def test_wrong_password(self):
        with self.assertRaises(Exception):
            decrypt_private_key(encrypt_private_key(KEY, 'password one'), 'password two')
    def test_tampering(self):
        vault = encrypt_private_key(KEY, 'password')
        vault['ciphertext'] = 'AAAA' + vault['ciphertext'][4:]
        with self.assertRaises(Exception):
            decrypt_private_key(vault, 'password')
    def test_no_overwrite_and_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'key.qvault'
            create_vault(KEY, path, 'password')
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                create_vault(KEY, path, 'password')
    def test_reject_empty_password(self):
        with self.assertRaises(ValueError):
            encrypt_private_key(KEY, '')

if __name__ == '__main__': unittest.main()
