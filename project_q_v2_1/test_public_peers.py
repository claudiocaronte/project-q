import copy
import unittest
from public_peers import generate_identity, make_record, verify_record, PeerBook

NOW = 1800000000

class PublicPeersTests(unittest.TestCase):
    def setUp(self):
        self.key = generate_identity()
        self.record = make_record(self.key, 'https://8.8.8.8:18444', now=NOW)

    def test_signed_record(self):
        self.assertTrue(verify_record(self.record, now=NOW))

    def test_tampered_record(self):
        changed = copy.deepcopy(self.record)
        changed['endpoint'] = 'https://1.1.1.1:18444'
        with self.assertRaises(ValueError): verify_record(changed, now=NOW)

    def test_expired_record(self):
        with self.assertRaises(ValueError): verify_record(self.record, now=NOW+601)

    def test_wrong_network(self):
        changed = dict(self.record, network_id='wrong')
        with self.assertRaises(ValueError): verify_record(changed, now=NOW)

    def test_private_endpoint_blocked(self):
        with self.assertRaises(ValueError): make_record(self.key, 'https://127.0.0.1:18444', now=NOW)

    def test_dns_endpoint_blocked(self):
        with self.assertRaises(ValueError): make_record(self.key, 'https://example.com:18444', now=NOW)

    def test_peer_book_capacity(self):
        book = PeerBook(max_peers=1, clock=lambda: NOW)
        book.add(self.record)
        self.assertEqual(len(book.snapshot()), 1)
        second = make_record(generate_identity(), 'https://1.1.1.1:18444', now=NOW)
        with self.assertRaises(ValueError): book.add(second)

    def test_old_record_rejected(self):
        book = PeerBook(clock=lambda: NOW+100)
        book.add(make_record(self.key, 'https://8.8.8.8:18444', now=NOW+50))
        with self.assertRaises(ValueError): book.add(self.record)

    def test_invalid_signature(self):
        changed = dict(self.record, signature=self.record['signature'][:-2]+'AA')
        with self.assertRaises(ValueError): verify_record(changed, now=NOW)

if __name__ == '__main__': unittest.main()
