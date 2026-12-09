"""Experimental permissionless peer identity/discovery primitives; NOT a public node server.
Ed25519 authenticates advertisements, but is NOT post-quantum secure.
"""
import base64
import ipaddress
import json
import time
from dataclasses import dataclass
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from network import NET_ID, canonical

MAX_PEERS = 128
MAX_RECORD_BYTES = 2048
MAX_TTL = 3600
MAX_CLOCK_SKEW = 60


def b64(raw):
    return base64.b64encode(raw).decode('ascii')


def unb64(value, size):
    if not isinstance(value, str) or len(value) > 256:
        raise ValueError('invalid encoding')
    raw = base64.b64decode(value, validate=True)
    if len(raw) != size or b64(raw) != value:
        raise ValueError('invalid encoding')
    return raw


def generate_identity():
    """Returns a private key object; caller must protect it (never plaintext on disk)."""
    return Ed25519PrivateKey.generate()


def peer_id(key):
    if isinstance(key, Ed25519PrivateKey):
        key = key.public_key()
    return b64(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def validate_endpoint(endpoint, *, allow_private=False):
    """IP literals only: no DNS resolution or DNS rebinding in this experimental layer."""
    if not isinstance(endpoint, str) or len(endpoint) > 160:
        raise ValueError('invalid endpoint')
    p = urlsplit(endpoint)
    if p.scheme != 'https' or p.username or p.password or p.path not in ('', '/') or p.query or p.fragment:
        raise ValueError('HTTPS endpoint required')
    try:
        host = ipaddress.ip_address(p.hostname)
        port = p.port
    except (ValueError, TypeError) as exc:
        raise ValueError('IP literal and valid port required') from exc
    if port is None or port < 1024 or port > 65535:
        raise ValueError('invalid port')
    if not allow_private and not host.is_global:
        raise ValueError('public routable IP required')
    return str(host), port


def make_record(private_key, endpoint, now=None, ttl=600, *, allow_private=False):
    validate_endpoint(endpoint, allow_private=allow_private)
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not 1 <= ttl <= MAX_TTL:
        raise ValueError('invalid TTL')
    now = int(time.time() if now is None else now)
    payload = {'version': 1, 'network_id': NET_ID, 'peer_id': peer_id(private_key),
               'endpoint': endpoint, 'issued': now, 'expires': now + ttl}
    signature = private_key.sign(b'PROJECT-Q-PEER-RECORD-v1\x00' + canonical(payload))
    return {**payload, 'signature': b64(signature)}


def verify_record(record, now=None, *, allow_private=False):
    if not isinstance(record, dict) or set(record) != {'version','network_id','peer_id','endpoint','issued','expires','signature'}:
        raise ValueError('invalid peer record schema')
    if len(canonical(record)) > MAX_RECORD_BYTES:
        raise ValueError('oversized record')
    if type(record['version']) is not int or record['version'] != 1 or record['network_id'] != NET_ID:
        raise ValueError('wrong network or version')
    if type(record['issued']) is not int or type(record['expires']) is not int:
        raise ValueError('invalid timestamps')
    now = int(time.time() if now is None else now)
    if record['issued'] > now + MAX_CLOCK_SKEW or record['expires'] <= now or not 0 < record['expires'] - record['issued'] <= MAX_TTL:
        raise ValueError('expired or invalid record')
    validate_endpoint(record['endpoint'], allow_private=allow_private)
    public = Ed25519PublicKey.from_public_bytes(unb64(record['peer_id'], 32))
    signature = unb64(record['signature'], 64)
    payload = {k:v for k,v in record.items() if k != 'signature'}
    try:
        public.verify(signature, b'PROJECT-Q-PEER-RECORD-v1\x00' + canonical(payload))
    except Exception as exc:
        raise ValueError('invalid peer signature') from exc
    return True


class PeerBook:
    """Bounded in-memory peer directory. Discovery does not imply peer trust."""
    def __init__(self, *, allow_private=False, max_peers=MAX_PEERS, clock=time.time):
        if not 1 <= max_peers <= MAX_PEERS: raise ValueError('invalid peer limit')
        self.allow_private, self.max_peers, self.clock = allow_private, max_peers, clock
        self.records = {}

    def add(self, record):
        now = int(self.clock())
        verify_record(record, now, allow_private=self.allow_private)
        self.records = {k:v for k,v in self.records.items() if v['expires'] > now}
        key = record['peer_id']
        if key in self.records and record['issued'] < self.records[key]['issued']:
            raise ValueError('stale advertisement')
        if key not in self.records and len(self.records) >= self.max_peers:
            raise ValueError('peer book full')
        self.records[key] = dict(record)

    def snapshot(self):
        now = int(self.clock())
        return [dict(v) for v in self.records.values() if v['expires'] > now]
