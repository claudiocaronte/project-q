import unittest
from network import strict_json, check_local_bind, envelope, unframe, MAX_MESSAGE

class HardeningTests(unittest.TestCase):
    def test_duplicate_keys(self):
        with self.assertRaises(ValueError): strict_json('{"a":1,"a":2}')
    def test_nan_rejected(self):
        with self.assertRaises(ValueError): strict_json('{"a":NaN}')
    def test_nested_duplicate(self):
        with self.assertRaises(ValueError): strict_json('{"x":{"y":1,"y":2}}')
    def test_loopback_allowed(self):
        check_local_bind('127.0.0.1')
    def test_public_bind_rejected(self):
        with self.assertRaises(ValueError): check_local_bind('0.0.0.0')
    def test_frame_roundtrip(self):
        self.assertEqual(unframe(envelope({'hello':'world'})),{'hello':'world'})
    def test_frame_truncated(self):
        with self.assertRaises(ValueError): unframe(envelope({'a':1})[:-1])
    def test_oversize_frame(self):
        with self.assertRaises(ValueError): envelope({'x':'a'*MAX_MESSAGE})
if __name__=='__main__': unittest.main()
