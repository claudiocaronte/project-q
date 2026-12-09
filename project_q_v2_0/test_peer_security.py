import http.client, json, tempfile, threading, time, unittest
from pathlib import Path
from peer_security import PeerAuthenticator, TokenBucket, load_peers
from network import Node, NET_ID, create_server

class PeerSecurityTests(unittest.TestCase):
 def setUp(self):
  self.secret=b'a'*32
  self.auth=PeerAuthenticator({'alice':self.secret},NET_ID)
 def test_valid_and_replay(self):
  h=self.auth.headers('alice','GET','/status')
  self.assertEqual(self.auth.verify(h,'GET','/status'),'alice')
  with self.assertRaisesRegex(ValueError,'replayed'): self.auth.verify(h,'GET','/status')
 def test_tamper_and_unknown(self):
  h=self.auth.headers('alice','POST','/sync',b'{}')
  with self.assertRaises(ValueError): self.auth.verify(h,'POST','/sync',b'{ }')
  with self.assertRaises(ValueError): self.auth.verify(dict(h,**{'X-Q-Peer':'mallory'}),'POST','/sync',b'{}')
 def test_expired(self):
  clock=[1000]
  a=PeerAuthenticator({'alice':self.secret},NET_ID,clock=lambda:clock[0])
  h=a.headers('alice','GET','/status');clock[0]+=31
  with self.assertRaisesRegex(ValueError,'expired'):a.verify(h,'GET','/status')
 def test_bucket(self):
  clock=[0.0];b=TokenBucket(rate=1,burst=2,clock=lambda:clock[0])
  self.assertTrue(b.allow('alice'));self.assertTrue(b.allow('alice'));self.assertFalse(b.allow('alice'))
  clock[0]+=1;self.assertTrue(b.allow('alice'))
 def test_secret_file(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'peers';p.write_text('alice:'+self.secret.hex()+'\n');p.chmod(0o600)
   self.assertEqual(load_peers(p)['alice'],self.secret)
   p.chmod(0o644)
   with self.assertRaises(ValueError):load_peers(p)
 def test_http_auth_and_disabled_mining(self):
  with tempfile.TemporaryDirectory() as d:
   server=create_server(Node(Path(d)/'node.json'),self.auth,port=0)
   thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
   try:
    def request(method,path,body=None,headers=None):
     conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3)
     conn.request(method,path,body=body,headers=headers or {})
     response=conn.getresponse();data=response.read();conn.close();return response.status,data
    self.assertEqual(request('GET','/status')[0],401)
    headers=self.auth.headers('alice','GET','/status')
    self.assertEqual(request('GET','/status',headers=headers)[0],200)
    self.assertEqual(request('GET','/status',headers=headers)[0],401)
    body=json.dumps({'miner':'invalid'}).encode()
    headers=self.auth.headers('alice','POST','/mine',body)
    headers['Content-Type']='application/json'
    self.assertEqual(request('POST','/mine',body,headers)[0],403)
   finally:server.shutdown();server.server_close();thread.join(timeout=3)

if __name__=='__main__':unittest.main()
