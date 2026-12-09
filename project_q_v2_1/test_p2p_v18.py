import asyncio, base64, unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from p2p import authenticate, PeerAdmission, send, receive
from public_peers import peer_id, make_record
from discovery import Discovery
from work_consensus import work, verify_pow, retarget, choose_chain, MAX_TARGET

class P2PTests(unittest.IsolatedAsyncioTestCase):
    async def test_mutual_auth(self):
        a,b=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
        async def handler(r,w):
            try: await authenticate(r,w,b,peer_id(a))
            finally: w.close()
        server=await asyncio.start_server(handler,'127.0.0.1',0)
        try:
            r,w=await asyncio.open_connection('127.0.0.1',server.sockets[0].getsockname()[1])
            self.assertEqual(await authenticate(r,w,a,peer_id(b)),peer_id(b))
            w.close(); await w.wait_closed()
        finally: server.close(); await server.wait_closed()
    async def test_wrong_identity(self):
        a,b,c=(Ed25519PrivateKey.generate() for _ in range(3))
        async def handler(r,w):
            try: await authenticate(r,w,b,peer_id(a))
            except (ValueError,asyncio.IncompleteReadError,ConnectionError): pass
            finally: w.close()
        server=await asyncio.start_server(handler,'127.0.0.1',0)
        try:
            r,w=await asyncio.open_connection('127.0.0.1',server.sockets[0].getsockname()[1])
            with self.assertRaises(ValueError): await authenticate(r,w,a,peer_id(c))
            w.close(); await w.wait_closed()
        finally: server.close(); await server.wait_closed()
    async def test_oversized_frame(self):
        async def handler(r,w):
            w.write((9000).to_bytes(4,'big')); await w.drain(); w.close()
        server=await asyncio.start_server(handler,'127.0.0.1',0)
        try:
            r,w=await asyncio.open_connection('127.0.0.1',server.sockets[0].getsockname()[1])
            with self.assertRaises(ValueError): await receive(r)
            w.close(); await w.wait_closed()
        finally: server.close(); await server.wait_closed()

class PolicyTests(unittest.TestCase):
    def test_ip_quotas(self):
        p=PeerAdmission(max_total=3,max_ip=1,max_subnet=2)
        p.admit('a','1.2.3.4')
        with self.assertRaises(ValueError): p.admit('b','1.2.3.4')
        p.admit('b','1.2.3.5')
        with self.assertRaises(ValueError): p.admit('c','1.2.3.6')
        p.release('a'); p.admit('c','1.2.3.6')
    def test_discovery_bad_records(self):
        d=Discovery(allow_private=True)
        key=Ed25519PrivateKey.generate()
        good=make_record(key,'https://127.0.0.1:18444',allow_private=True)
        bad=dict(good, endpoint='https://127.0.0.1:12345')
        self.assertEqual(d.ingest([bad,good]),1)
        self.assertEqual(len(d.candidates()),1)
        with self.assertRaises(ValueError): d.ingest([good]*33)
    def test_chainwork_prefers_work(self):
        easy=MAX_TARGET//2
        hard=MAX_TARGET//16
        self.assertTrue(choose_chain([('0'*64,easy)]*5,[('0'*64,hard)]))
        self.assertFalse(choose_chain([('0'*64,hard)],[('0'*64,easy)]*5))
    def test_retarget_bounds(self):
        target=MAX_TARGET//100
        self.assertEqual(retarget(target,list(range(11)),spacing=60),target//4)
        self.assertEqual(retarget(target,[i*1000 for i in range(11)],spacing=60),target*4)
    def test_invalid_pow(self):
        self.assertFalse(verify_pow('f'*64,MAX_TARGET//2))
        with self.assertRaises(ValueError): work(0)
