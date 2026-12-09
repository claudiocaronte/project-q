"""PRIVATE, PINNED 3-node TLS overlay for Project Q research; never expose publicly.
TLS encrypts transport; signed challenge binds configured Ed25519 peer identities.
Existing UTXO consensus uses fixed difficulty: cumulative work is therefore proportional
 to chain length. Dynamic difficulty is NOT activated by this overlay.
"""
import asyncio, copy, datetime, ipaddress, json, os, ssl, tempfile, time
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID
from network import Node, NET_ID, check_blocks, canonical
from public_peers import peer_id, make_record, verify_record, unb64
from p2p import authenticate, send, receive
from work_consensus import work
from utxo import DIFFICULTY, digest

MAX_CHAIN_BLOCKS = 1000
MAX_PEERS = 8
MAX_TRANSACTIONS = 100


def make_tls_files(directory):
    """Ephemeral local self-signed TLS certificate; identity is pinned at app layer."""
    directory = Path(directory); directory.mkdir(parents=True, exist_ok=True)
    key = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'project-q-private-testnet')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-datetime.timedelta(minutes=1))
            .not_valid_after(now+datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'),
                x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),critical=False)
            .sign(key, algorithm=None))
    key_path=directory/'tls.key'; cert_path=directory/'tls.crt'
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(key_path,0o600)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(cert_path),str(key_path)


def contexts(cert_path,key_path):
    server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version=ssl.TLSVersion.TLSv1_3
    server.load_cert_chain(cert_path,key_path)
    client=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.minimum_version=ssl.TLSVersion.TLSv1_3
    # Demo: TLS certificate is not PKI-validated; pinned application handshake
    # authenticates peers AFTER TLS negotiation. Not suitable for public networks.
    client.check_hostname=False; client.verify_mode=ssl.CERT_NONE
    return server,client


class PrivatePeer:
    def __init__(self, path, identity, allowed, port, cert_path, key_path):
        self.node=Node(path); self.identity=identity; self.id=peer_id(identity)
        self.allowed=set(allowed)-{self.id}; self.port=port
        self.server_context,self.client_context=contexts(cert_path,key_path)
        self.records={}; self.server=None; self.running=False; self.task=None
        self.lock=asyncio.Lock(); self.seen_tx=set(); self.errors=[]
        self.seeds=[]

    def record(self):
        return make_record(self.identity,f'https://127.0.0.1:{self.port}',allow_private=True,ttl=600)

    def ingest(self,records):
        if not isinstance(records,list) or len(records)>MAX_PEERS: raise ValueError('invalid peer batch')
        for record in records:
            try:
                verify_record(record,allow_private=True)
                if record['peer_id'] in self.allowed and record['peer_id']!=self.id:
                    self.records[record['peer_id']]=record
            except (ValueError,TypeError,KeyError): pass

    def candidates(self):
        endpoints={r['peer_id']:r['endpoint'] for r in self.records.values() if r['expires']>time.time()}
        for identity,port in self.seeds:
            if identity in self.allowed: endpoints.setdefault(identity,f'https://127.0.0.1:{port}')
        return sorted(endpoints.items())[:MAX_PEERS]

    async def start(self):
        self.server=await asyncio.start_server(self.handle,'127.0.0.1',self.port,ssl=self.server_context,limit=16384)
        self.running=True
        self.task=asyncio.create_task(self.loop())

    async def stop(self):
        self.running=False
        if self.task:
            self.task.cancel()
            try: await self.task
            except asyncio.CancelledError: pass
        if self.server:
            self.server.close(); await self.server.wait_closed()

    async def handle(self,reader,writer):
        try:
            # Authentication checks pinned identity; peers are tried against the
            # fixed allowlist because handshake's hello messages are symmetric.
            # Read hello first and then execute the remainder of the handshake.
            await self.exchange(reader,writer)
        except (ValueError,EOFError,ConnectionError,asyncio.TimeoutError,ssl.SSLError,asyncio.IncompleteReadError) as exc:
            self.errors.append(type(exc).__name__)
        finally:
            writer.close()
            try: await writer.wait_closed()
            except (ConnectionError,ssl.SSLError): pass

    async def exchange(self,reader,writer,expected=None):
        # Unlike p2p.authenticate, dynamically determine expected peer from hello,
        # then validate against explicit allowlist before trusting its signature.
        import base64
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from p2p import DOMAIN
        challenge=os.urandom(32)
        await send(writer,{'type':'hello','network':NET_ID,'peer':self.id,'challenge':base64.b64encode(challenge).decode()})
        hello=await receive(reader)
        if set(hello)!={'type','network','peer','challenge'} or hello['type']!='hello' or hello['network']!=NET_ID:
            raise ValueError('invalid hello')
        remote=hello['peer']
        if remote not in self.allowed or (expected is not None and remote!=expected): raise ValueError('unauthorized peer')
        remote_challenge=unb64(hello['challenge'],32)
        await send(writer,{'type':'proof','signature':base64.b64encode(self.identity.sign(DOMAIN+NET_ID.encode()+remote_challenge+challenge)).decode()})
        proof=await receive(reader)
        if set(proof)!={'type','signature'} or proof['type']!='proof': raise ValueError('invalid proof')
        try:
            Ed25519PublicKey.from_public_bytes(unb64(remote,32)).verify(unb64(proof['signature'],64),DOMAIN+NET_ID.encode()+challenge+remote_challenge)
        except Exception as exc: raise ValueError('bad peer proof') from exc
        # One request per connection. Strict frame size and timeouts in p2p.py.
        request=await receive(reader)
        try:
            response=await self.dispatch(request)
        except ValueError as exc:
            response={'type':'error','network':NET_ID,'error':str(exc)[:120]}
        await send(writer,response)

    async def dispatch(self,request):
        if not isinstance(request,dict) or request.get('network')!=NET_ID: raise ValueError('network mismatch')
        kind=request.get('type')
        if kind=='discover':
            return {'type':'peers','network':NET_ID,'records':[self.record()]+list(self.records.values())[:MAX_PEERS-1]}
        if kind=='status':
            return {'type':'status','network':NET_ID,**self.node.status()}
        if kind=='blocks':
            ancestor=request.get('ancestor')
            if not isinstance(ancestor,str) or len(ancestor)!=64: raise ValueError('invalid ancestor')
            return {'type':'blocks','network':NET_ID,**self.node.headers(ancestor)}
        if kind=='transaction':
            tx=request.get('tx')
            if not isinstance(tx,dict): raise ValueError('invalid transaction')
            txid=self.node.submit_tx(tx)
            return {'type':'accepted','network':NET_ID,'txid':txid}
        raise ValueError('unknown request')

    async def request(self,remote,port,message):
        reader,writer=await asyncio.wait_for(asyncio.open_connection('127.0.0.1',port,ssl=self.client_context,server_hostname='localhost'),5)
        try:
            # Full symmetric authentication followed by request/response
            import base64
            from p2p import DOMAIN
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            challenge=os.urandom(32)
            await send(writer,{'type':'hello','network':NET_ID,'peer':self.id,'challenge':base64.b64encode(challenge).decode()})
            hello=await receive(reader)
            if set(hello)!={'type','network','peer','challenge'} or hello['type']!='hello' or hello['network']!=NET_ID or hello['peer']!=remote or remote not in self.allowed: raise ValueError('unexpected peer')
            remote_challenge=unb64(hello['challenge'],32)
            await send(writer,{'type':'proof','signature':base64.b64encode(self.identity.sign(DOMAIN+NET_ID.encode()+remote_challenge+challenge)).decode()})
            proof=await receive(reader)
            if set(proof)!={'type','signature'} or proof['type']!='proof': raise ValueError('bad proof')
            Ed25519PublicKey.from_public_bytes(unb64(remote,32)).verify(unb64(proof['signature'],64),DOMAIN+NET_ID.encode()+challenge+remote_challenge)
            await send(writer,{'network':NET_ID,**message})
            response=await receive(reader)
            if response.get('network')!=NET_ID: raise ValueError('bad response network')
            if response.get('type')=='error' and message.get('type')!='blocks': raise ValueError(response.get('error','remote error'))
            return response
        finally:
            writer.close(); await writer.wait_closed()

    async def sync(self,remote,port):
        """Bounded paged block sync, validates full candidate chain before adoption.
        Reorg only when more cumulative *fixed-difficulty* work; ties retain tip.
        """
        status=await self.request(remote,port,{'type':'status'})
        if status['type']!='status' or status['genesis']!=self.node.status()['genesis']: raise ValueError('genesis mismatch')
        if status['height']<=self.node.status()['height']: return False
        # For a fork, retry from earlier ancestors, ending at genesis checkpoint.
        with self.node.lock: local=copy.deepcopy(self.node.blocks)
        from network import GENESIS
        ancestors=[(b['hash'],i+1) for i,b in enumerate(local)][::-1]+[(GENESIS['hash'],0)]
        for ancestor,prefix_len in ancestors:
            candidate=local[:prefix_len]
            current=ancestor
            try:
                for _ in range((MAX_CHAIN_BLOCKS//32)+1):
                    page=await self.request(remote,port,{'type':'blocks','ancestor':current})
                    if page.get('type')=='error': raise ValueError(page.get('error','remote error'))
                    if page.get('type')!='blocks' or page.get('ancestor')!=current or not isinstance(page.get('blocks'),list) or len(page['blocks'])>32:
                        raise ValueError('invalid block page')
                    if page.get('more') and not page['blocks']: raise ValueError('empty continuation')
                    candidate.extend(page['blocks'])
                    if len(candidate)>MAX_CHAIN_BLOCKS: raise ValueError('chain too long')
                    if not page.get('more'): break
                    current=page['blocks'][-1]['hash']
                else: raise ValueError('too many pages')
                if len(candidate)<=len(local): return False
                # The underlying UTXO PoW target is fixed: each valid block has
                # identical work. Dynamic retarget is deliberately NOT active.
                check_blocks(candidate)
                target=int('00'*DIFFICULTY+'ff'*(32-DIFFICULTY),16)
                if len(candidate)*work(target)<=len(local)*work(target): return False
                return self.node.accept_chain(candidate)
            except ValueError as exc:
                if 'unknown ancestor' in str(exc): continue
                raise
        return False

    async def tick(self):
        for remote,endpoint in self.candidates():
            try:
                # Only loopback endpoints; no untrusted URL fetch or SSRF.
                from public_peers import validate_endpoint
                host,port=validate_endpoint(endpoint,allow_private=True)
                if host!='127.0.0.1': continue
                response=await self.request(remote,port,{'type':'discover'})
                if response.get('type')=='peers': self.ingest(response['records'])
                await self.sync(remote,port)
                # Send pending transactions after block sync. Invalid tx is
                # rejected by receiver; one bad peer cannot modify consensus.
                for tx in list(self.node.mempool)[:MAX_TRANSACTIONS]:
                    try: await self.request(remote,port,{'type':'transaction','tx':tx})
                    except ValueError: pass
            except (ValueError,ConnectionError,OSError,asyncio.TimeoutError,ssl.SSLError,asyncio.IncompleteReadError) as exc:
                self.errors.append(type(exc).__name__)

    async def loop(self):
        while self.running:
            await self.tick()
            await asyncio.sleep(.4)
