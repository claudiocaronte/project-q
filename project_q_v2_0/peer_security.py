"""Local research HTTP peer authentication and bounded resource admission.
HMAC authenticates peers sharing a pre-provisioned secret; NOT decentralized identity.
"""
import hashlib, hmac, os, secrets, threading, time
from collections import OrderedDict

MAX_SKEW = 30
NONCE_TTL = 90
MAX_NONCES = 4096


def signing_bytes(method, path, body, timestamp, nonce, network_id):
    if method not in ('GET', 'POST') or not path.startswith('/') or '\n' in path:
        raise ValueError('invalid signed request')
    return ('PQ-HTTP-AUTH-v1\n' + network_id + '\n' + method + '\n' + path + '\n' +
            str(timestamp) + '\n' + nonce + '\n' + hashlib.sha256(body).hexdigest()).encode()


def sign(secret, method, path, body, timestamp, nonce, network_id):
    return hmac.new(secret, signing_bytes(method, path, body, timestamp, nonce, network_id), hashlib.sha256).hexdigest()


class PeerAuthenticator:
    def __init__(self, peers, network_id, clock=time.time):
        if not peers or any(not isinstance(k, str) or not k or not isinstance(v, bytes) or len(v) < 32 for k, v in peers.items()):
            raise ValueError('peer IDs and 32+ byte secrets required')
        self.peers = dict(peers)
        self.network_id = network_id
        self.clock = clock
        self.lock = threading.Lock()
        self.seen = OrderedDict()

    def headers(self, peer_id, method, path, body=b''):
        if peer_id not in self.peers: raise ValueError('unknown peer')
        stamp = int(self.clock())
        nonce = secrets.token_hex(16)
        return {'X-Q-Peer': peer_id, 'X-Q-Time': str(stamp), 'X-Q-Nonce': nonce,
                'X-Q-Signature': sign(self.peers[peer_id], method, path, body, stamp, nonce, self.network_id)}

    def verify(self, headers, method, path, body=b''):
        peer = headers.get('X-Q-Peer', '')
        stamp_str = headers.get('X-Q-Time', '')
        nonce = headers.get('X-Q-Nonce', '')
        signature = headers.get('X-Q-Signature', '')
        if peer not in self.peers or len(stamp_str) > 12 or not stamp_str.isdecimal() or len(nonce) != 32 or any(c not in '0123456789abcdef' for c in nonce) or len(signature) != 64:
            raise ValueError('unauthorized peer')
        try: stamp = int(stamp_str)
        except ValueError: raise ValueError('unauthorized peer')
        now = self.clock()
        if abs(now - stamp) > MAX_SKEW: raise ValueError('expired peer request')
        expected = sign(self.peers[peer], method, path, body, stamp, nonce, self.network_id)
        if not hmac.compare_digest(expected, signature): raise ValueError('unauthorized peer')
        with self.lock:
            for key, expiry in list(self.seen.items()):
                if expiry < now: self.seen.pop(key, None)
            key = (peer, nonce)
            if key in self.seen: raise ValueError('replayed peer request')
            if len(self.seen) >= MAX_NONCES: raise ValueError('authentication capacity reached')
            self.seen[key] = now + NONCE_TTL
        return peer


class TokenBucket:
    def __init__(self, rate=3.0, burst=10.0, clock=time.monotonic):
        self.rate, self.burst, self.clock = rate, burst, clock
        self.lock = threading.Lock()
        self.entries = {}

    def allow(self, key):
        with self.lock:
            now = self.clock()
            tokens, last = self.entries.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + max(0, now - last) * self.rate)
            if tokens < 1:
                self.entries[key] = (tokens, now)
                return False
            self.entries[key] = (tokens - 1, now)
            if len(self.entries) > 128:
                self.entries = {k:v for k,v in self.entries.items() if now - v[1] < 60}
            return True


def load_peers(path):
    """File lines: peer-id:64+ hexadecimal chars; file must be owner-only on POSIX."""
    from pathlib import Path
    p = Path(path)
    if os.name == 'posix' and p.stat().st_mode & 0o077:
        raise ValueError('peer secret file must have mode 0600')
    peers = {}
    for line in p.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith('#'): continue
        peer, sep, value = line.partition(':')
        if not sep or peer in peers or not peer.isascii() or not peer.replace('-', '').replace('_', '').isalnum():
            raise ValueError('invalid peer configuration')
        secret = bytes.fromhex(value.strip())
        if len(secret) < 32: raise ValueError('weak peer secret')
        peers[peer] = secret
    return peers
