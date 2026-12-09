"""Experimental authenticated peer exchange over TLS; not production P2P.
TLS provides channel encryption; Ed25519 signed challenge responses bind peer IDs.
Certificate verification is deliberately disabled: authentication relies on the
out-of-band expected peer public key. Never use without an expected identity.
"""
import asyncio, base64, json, os, ssl, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from public_peers import peer_id, unb64
from network import NET_ID, canonical, strict_json

MAX_FRAME = 8192
TIMEOUT = 4
DOMAIN = b'PROJECT-Q-P2P-CHALLENGE-v1\x00'

async def send(writer, obj):
    data = canonical(obj)
    if len(data) > MAX_FRAME: raise ValueError('frame too large')
    writer.write(len(data).to_bytes(4, 'big') + data)
    await asyncio.wait_for(writer.drain(), TIMEOUT)

async def receive(reader):
    size = int.from_bytes(await asyncio.wait_for(reader.readexactly(4), TIMEOUT), 'big')
    if size < 2 or size > MAX_FRAME: raise ValueError('frame size invalid')
    raw = await asyncio.wait_for(reader.readexactly(size), TIMEOUT)
    obj = strict_json(raw)
    if not isinstance(obj, dict) or canonical(obj) != raw: raise ValueError('noncanonical message')
    return obj

async def authenticate(reader, writer, private_key, expected_peer):
    """Mutual proof of key possession; expected_peer must be pinned in advance."""
    if not isinstance(expected_peer, str): raise ValueError('pinned peer required')
    remote_key = Ed25519PublicKey.from_public_bytes(unb64(expected_peer, 32))
    challenge = os.urandom(32)
    await send(writer, {'type':'hello', 'network':NET_ID, 'peer':peer_id(private_key),
                        'challenge':base64.b64encode(challenge).decode()})
    hello = await receive(reader)
    if set(hello) != {'type','network','peer','challenge'} or hello['type']!='hello' or hello['network']!=NET_ID or hello['peer']!=expected_peer:
        raise ValueError('unexpected peer/network')
    remote_challenge = unb64(hello['challenge'], 32)
    signature = private_key.sign(DOMAIN + NET_ID.encode() + remote_challenge + challenge)
    await send(writer, {'type':'proof','signature':base64.b64encode(signature).decode()})
    proof = await receive(reader)
    if set(proof) != {'type','signature'} or proof['type'] != 'proof': raise ValueError('invalid proof')
    try:
        remote_key.verify(unb64(proof['signature'], 64), DOMAIN + NET_ID.encode() + challenge + remote_challenge)
    except Exception as exc:
        raise ValueError('peer authentication failed') from exc
    return expected_peer

async def connect(host, port, private_key, expected_peer, tls_context):
    """Caller supplies TLS context; no plaintext fallback. TLS must be used."""
    if not isinstance(tls_context, ssl.SSLContext): raise ValueError('TLS required')
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=tls_context, server_hostname=host), TIMEOUT)
    try:
        await authenticate(reader, writer, private_key, expected_peer)
        return reader, writer
    except BaseException:
        writer.close(); await writer.wait_closed()
        raise

class PeerAdmission:
    """Bounded per-IP and per-subnet peer slots; NOT Sybil resistance."""
    def __init__(self, max_total=32, max_ip=2, max_subnet=4):
        import ipaddress
        self.max_total, self.max_ip, self.max_subnet = max_total, max_ip, max_subnet
        self.active = {}
    def subnet(self, address):
        import ipaddress
        ip = ipaddress.ip_address(address)
        return str(ipaddress.ip_network(f'{ip}/{24 if ip.version==4 else 48}', strict=False))
    def admit(self, peer, address):
        import ipaddress
        ipaddress.ip_address(address)
        if peer in self.active: raise ValueError('duplicate peer')
        if len(self.active) >= self.max_total: raise ValueError('peer capacity')
        if sum(a == address for a in self.active.values()) >= self.max_ip: raise ValueError('IP quota')
        if sum(self.subnet(a) == self.subnet(address) for a in self.active.values()) >= self.max_subnet: raise ValueError('subnet quota')
        self.active[peer] = address
    def release(self, peer): self.active.pop(peer, None)
