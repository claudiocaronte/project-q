"""Project Q v0.8 research-only local testnet. NOT safe for public exposure."""
import copy, json, hashlib, threading, urllib.request, ipaddress, socket
from urllib.parse import urlsplit, parse_qs
from peer_security import PeerAuthenticator, TokenBucket, load_peers
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from utxo import (NETWORK, GENESIS_PREV, DIFFICULTY, CAP, validate_block,
                  validate_tx, apply_tx, check_address, mine, canonical, digest,
                  validate_chain, balances)

# Fixed genesis: deterministic, unmined, no spendable allocation. This is a
# protocol-specific checkpoint, not a production genesis or secure PoW anchor.
GENESIS = {'height': -1, 'previous': GENESIS_PREV, 'timestamp': 0,
           'nonce': 0, 'miner': None, 'transactions': [], 'hash': ''}
GENESIS['hash'] = digest({k: v for k,v in GENESIS.items() if k != 'hash'})
NET_ID = hashlib.sha256(('project-q-testnet-v0.8:' + GENESIS['hash']).encode()).hexdigest()
MAX_MESSAGE = 2_000_000
MAX_CHAIN_RESPONSE = 2_000_000
MAX_REQUEST = 256_000
MAX_BATCH = 32
MAX_CLIENTS = 16
REQUEST_TIMEOUT = 5

def strict_json(data):
    """Reject duplicate keys and nonstandard numeric constants."""
    def unique_pairs(pairs):
        out = {}
        for k, v in pairs:
            if k in out: raise ValueError('duplicate JSON key')
            out[k] = v
        return out
    def bad_constant(value): raise ValueError('invalid JSON constant')
    return json.loads(data, object_pairs_hook=unique_pairs, parse_constant=bad_constant)

def check_local_bind(host):
    try:
        if not ipaddress.ip_address(socket.gethostbyname(host)).is_loopback:
            raise ValueError('research server may only bind to loopback')
    except socket.gaierror as exc:
        raise ValueError('invalid bind host') from exc

def envelope(obj):
    """Versioned, length-prefixed deterministic JSON wire framing (NOT a binary consensus codec)."""
    data = canonical({'version': 1, 'network_id': NET_ID, 'payload': obj})
    if len(data) > MAX_MESSAGE: raise ValueError('oversized message')
    return len(data).to_bytes(4, 'big') + data

def unframe(buf):
    if len(buf)<4 or int.from_bytes(buf[:4], 'big') != len(buf)-4 or len(buf)>MAX_MESSAGE+4:
        raise ValueError('invalid frame')
    obj=strict_json(buf[4:])
    if canonical(obj)!=buf[4:] or obj.get('network_id')!=NET_ID or obj.get('version')!=1:
        raise ValueError('invalid network frame')
    return obj['payload']

def check_blocks(blocks):
    if not isinstance(blocks,list) or len(blocks)>1000: raise ValueError('invalid chain length')
    previous=None; utxos={}; issued=0
    for b in blocks:
        # v0.3 expects height zero and the original previous hash. The fixed
        # genesis is a network identity checkpoint, not a spendable block.
        utxos,issued=validate_block(b,previous,utxos,issued)
        previous=b
    if sum(o['amount'] for o in utxos.values())!=issued: raise ValueError('supply invariant')
    return utxos,issued

class Node:
    def __init__(self, path):
        self.path=Path(path); self.lock=threading.RLock()
        self.blocks=[]; self.mempool=[]
        if self.path.exists():
            saved=json.loads(self.path.read_text())
            if saved.get('network_id')!=NET_ID: raise ValueError('wrong network identity')
            check_blocks(saved['blocks']); self.blocks=saved['blocks']
    def persist(self):
        tmp=self.path.with_suffix('.tmp')
        tmp.write_text(json.dumps({'network_id':NET_ID,'blocks':self.blocks},sort_keys=True))
        tmp.replace(self.path)
    def status(self):
        with self.lock:
            return {'network_id':NET_ID,'height':len(self.blocks)-1,
                    'tip':self.blocks[-1]['hash'] if self.blocks else GENESIS['hash'],
                    'pending':len(self.mempool),'genesis':GENESIS['hash']}
    def submit_tx(self,tx):
        with self.lock:
            utxos,_=check_blocks(self.blocks)
            for pending in self.mempool: apply_tx(pending,utxos)
            apply_tx(tx,utxos)
            if len(self.mempool)>=100: raise ValueError('mempool full')
            self.mempool.append(tx)
            return digest(tx)
    def mine_one(self,miner):
        with self.lock:
            check_address(miner)
            chain={'network':NETWORK,'blocks':copy.deepcopy(self.blocks)}
            block=mine(chain,miner,copy.deepcopy(self.mempool))
            check_blocks(self.blocks+[block])
            self.blocks.append(block); self.mempool=[]; self.persist()
            return block
    def headers(self, locator=None):
        """Return bounded block headers from a known parent hash (or genesis)."""
        with self.lock:
            hashes = {b['hash']: i for i,b in enumerate(self.blocks)}
            if locator is None: locator = GENESIS['hash']
            if locator == GENESIS['hash']: start = 0
            elif locator in hashes: start = hashes[locator] + 1
            else: raise ValueError('unknown ancestor')
            return {'network_id': NET_ID, 'ancestor': locator,
                    'blocks': copy.deepcopy(self.blocks[start:start+MAX_BATCH]),
                    'more': start+MAX_BATCH < len(self.blocks)}

    def accept_branch(self, ancestor, suffix):
        """Atomic branch validation and deterministic fixed-difficulty fork choice."""
        if not isinstance(suffix,list) or len(suffix)>MAX_BATCH:
            raise ValueError('invalid branch batch')
        with self.lock:
            if ancestor == GENESIS['hash']: prefix=[]
            else:
                match=next((i for i,b in enumerate(self.blocks) if b['hash']==ancestor),None)
                if match is None: raise ValueError('unknown ancestor')
                prefix=self.blocks[:match+1]
            return self.accept_chain(prefix+suffix)

    def accept_chain(self,blocks):
        with self.lock:
            check_blocks(blocks)
            # Fixed difficulty: strictly longer chain = more accumulated work.
            # This is NOT a production fork-choice rule.
            if len(blocks)<=len(self.blocks): return False
            self.blocks=copy.deepcopy(blocks); self.mempool=[]; self.persist()
            return True
    def balance(self):
        with self.lock: return balances(check_blocks(self.blocks)[0])

class BoundedHTTPServer(ThreadingHTTPServer):
    """Admission before thread creation, unlike a handler-only semaphore."""
    daemon_threads = True
    request_queue_size = 16
    def __init__(self, address, handler, max_workers=16):
        self.workers = threading.BoundedSemaphore(max_workers)
        super().__init__(address, handler)
    def process_request(self, request, client_address):
        if not self.workers.acquire(blocking=False):
            request.close()
            return
        try: super().process_request(request, client_address)
        except BaseException:
            self.workers.release()
            raise
    def process_request_thread(self, request, client_address):
        try: super().process_request_thread(request, client_address)
        finally: self.workers.release()


def create_server(node, auth, host='127.0.0.1', port=18444, enable_remote_mining=False):
    check_local_bind(host)
    if not isinstance(auth, PeerAuthenticator): raise ValueError('peer authentication required')
    limiter = TokenBucket()
    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.0'
        def setup(self):
            super().setup()
            self.connection.settimeout(REQUEST_TIMEOUT)
        def log_message(self,*args): pass
        def respond(self,status,obj):
            data=json.dumps(obj).encode()
            try:
                self.send_response(status)
                self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(data)))
                self.send_header('Connection','close')
                self.end_headers(); self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError, TimeoutError): pass
            self.close_connection = True
        def authenticate(self, body=b''):
            try:
                peer=auth.verify(self.headers,self.command,self.path,body)
                if not limiter.allow(peer):
                    self.respond(429,{'error':'rate limit'})
                    return False
                return True
            except ValueError:
                self.respond(401,{'error':'unauthorized'})
                return False
        def do_GET(self):
            if not self.authenticate(): return
            if self.path=='/status': return self.respond(200,node.status())
            if self.path.startswith('/blocks?'):
                query=parse_qs(urlsplit(self.path).query, strict_parsing=True)
                if set(query)!={'after'} or len(query['after'])!=1:
                    return self.respond(400,{'error':'invalid locator'})
                try: result=node.headers(query['after'][0])
                except ValueError: return self.respond(404,{'error':'unknown ancestor'})
                return self.respond(200,result)
            if self.path=='/chain':
                with node.lock: payload={'network_id':NET_ID,'blocks':copy.deepcopy(node.blocks)}
                if len(json.dumps(payload).encode())>MAX_CHAIN_RESPONSE:
                    return self.respond(413,{'error':'chain too large for demo endpoint'})
                return self.respond(200,payload)
            if self.path=='/balances': return self.respond(200,node.balance())
            return self.respond(404,{'error':'not found'})
        def do_POST(self):
            try:
                if self.headers.get('Transfer-Encoding'):
                    raise ValueError('chunked requests unsupported')
                if self.headers.get('Content-Type','').split(';')[0].strip().lower()!='application/json':
                    raise ValueError('JSON content type required')
                length=self.headers.get('Content-Length')
                if length is None or len(length)>10 or not length.isascii() or not length.isdecimal():
                    raise ValueError('invalid content length')
                size=int(length)
                if not 0<size<=MAX_REQUEST: raise ValueError('invalid payload size')
                raw=self.rfile.read(size)
                if len(raw)!=size: raise ValueError('truncated request')
                if not self.authenticate(raw): return
                body=strict_json(raw)
                if not isinstance(body,dict): raise ValueError('JSON object required')
                if self.path=='/tx': result={'txid':node.submit_tx(body)}
                elif self.path=='/branch':
                    if body.get('network_id')!=NET_ID: raise ValueError('network mismatch')
                    if set(body)!={'network_id','ancestor','blocks'}: raise ValueError('invalid branch request')
                    result={'adopted':node.accept_branch(body['ancestor'],body['blocks'])}
                elif self.path=='/sync':
                    if body.get('network_id')!=NET_ID: raise ValueError('network mismatch')
                    result={'adopted':node.accept_chain(body['blocks'])}
                elif self.path=='/mine':
                    if not enable_remote_mining: return self.respond(403,{'error':'remote mining disabled'})
                    result={'block':node.mine_one(body['miner'])}
                else: return self.respond(404,{'error':'not found'})
                self.respond(200,result)
            except (ValueError,KeyError,TypeError,UnicodeDecodeError,TimeoutError) as e:
                self.respond(400,{'error':str(e)})
    return BoundedHTTPServer((host,port),Handler,MAX_CLIENTS)


def serve(node, auth, host='127.0.0.1', port=18444):
    with create_server(node,auth,host,port) as server:
        server.serve_forever()


def sync_from(node,url,auth=None,peer_id=None):
    from urllib.parse import urlparse
    parsed=urlparse(url)
    if parsed.scheme!='http' or parsed.hostname not in ('127.0.0.1','localhost') or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('','/'):
        raise ValueError('only loopback peers supported')
    if not isinstance(auth,PeerAuthenticator) or not peer_id:
        raise ValueError('authenticated peer identity required')
    req=urllib.request.Request(url.rstrip('/')+'/chain',headers=auth.headers(peer_id,'GET','/chain'))
    with urllib.request.urlopen(req,timeout=REQUEST_TIMEOUT) as response:
        if int(response.headers.get('Content-Length','0'))>MAX_CHAIN_RESPONSE: raise ValueError('oversized peer response')
        data=response.read(MAX_CHAIN_RESPONSE+1)
    if len(data)>MAX_CHAIN_RESPONSE: raise ValueError('oversized peer response')
    obj=strict_json(data)
    if obj.get('network_id')!=NET_ID: raise ValueError('network mismatch')
    return node.accept_chain(obj['blocks'])

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(); p.add_argument('--db',default='qnode.json')
    p.add_argument('--peers-file',required=True,help='0600 file with peer-id:hex-secret lines')
    p.add_argument('--port',type=int,default=18444)
    a=p.parse_args(); print('PROJECT Q RESEARCH TESTNET',NET_ID,'127.0.0.1:',a.port,flush=True)
    serve(Node(a.db),PeerAuthenticator(load_peers(a.peers_file),NET_ID),port=a.port)


def sync_incremental(node, url, auth, peer_id, max_batches=32):
    """Authenticated bounded pull; finds common ancestor, validates candidate before adoption.

    Research limitation: fork search scans local history and still replays the
    candidate chain. No untrusted peer discovery, TLS, or production chainwork.
    """
    from urllib.parse import urlparse, quote
    parsed=urlparse(url)
    if parsed.scheme!='http' or parsed.hostname not in ('127.0.0.1','localhost') or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('','/'):
        raise ValueError('only loopback peers supported')
    if not isinstance(auth,PeerAuthenticator): raise ValueError('peer auth required')
    with node.lock: local=copy.deepcopy(node.blocks)
    def fetch(ancestor):
        path='/blocks?after='+quote(ancestor,safe='')
        req=urllib.request.Request(url.rstrip('/')+path,headers=auth.headers(peer_id,'GET',path))
        with urllib.request.urlopen(req,timeout=REQUEST_TIMEOUT) as response:
            data=response.read(MAX_CHAIN_RESPONSE+1)
        if len(data)>MAX_CHAIN_RESPONSE: raise ValueError('oversized response')
        result=strict_json(data)
        if not isinstance(result,dict) or set(result)!={'network_id','ancestor','blocks','more'} or result['network_id']!=NET_ID or result['ancestor']!=ancestor or type(result['more']) is not bool or not isinstance(result['blocks'],list) or len(result['blocks'])>MAX_BATCH:
            raise ValueError('malformed peer response')
        return result
    # Find common ancestor by walking back locally; bounded requests.
    budget=max_batches
    for n in range(len(local),-1,-1):
        if budget<=0: raise ValueError('sync request budget exhausted')
        budget-=1
        ancestor=local[n-1]['hash'] if n else GENESIS['hash']
        try: first=fetch(ancestor)
        except urllib.error.HTTPError as e:
            if e.code==404: continue
            raise
        candidate=local[:n]
        result=first
        while True:
            batch=result['blocks']
            if result['more'] and not batch: raise ValueError('peer did not advance')
            candidate.extend(batch)
            if not result['more']: break
            if budget<=0: raise ValueError('sync request budget exhausted')
            budget-=1
            result=fetch(candidate[-1]['hash'])
        return node.accept_chain(candidate)
    raise ValueError('no common genesis')
