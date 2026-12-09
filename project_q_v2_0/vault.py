"""Experimental password-encrypted key vault. NOT production-ready custody software."""
import base64
import json
import os
import subprocess
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

FORMAT = 'project-q-experimental-vault-v1'

def _derive(password, salt):
    if not isinstance(password, str) or not password:
        raise ValueError('Nonempty password required')
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode('utf-8'))

def encrypt_private_key(private_pem, password):
    if not isinstance(private_pem, bytes) or not private_pem.startswith(b'-----BEGIN PRIVATE KEY-----'):
        raise ValueError('Expected unencrypted PKCS8 PEM bytes')
    salt, nonce = os.urandom(16), os.urandom(12)
    ciphertext = AESGCM(_derive(password, salt)).encrypt(nonce, private_pem, FORMAT.encode())
    return {'format': FORMAT, 'kdf': 'scrypt', 'n': 32768, 'r': 8, 'p': 1,
            'cipher': 'AES-256-GCM', 'salt': base64.b64encode(salt).decode(),
            'nonce': base64.b64encode(nonce).decode(),
            'ciphertext': base64.b64encode(ciphertext).decode()}

def decrypt_private_key(vault, password):
    if vault.get('format') != FORMAT or vault.get('kdf') != 'scrypt' or vault.get('cipher') != 'AES-256-GCM':
        raise ValueError('Unsupported vault format')
    if (vault.get('n'), vault.get('r'), vault.get('p')) != (32768, 8, 1):
        raise ValueError('Unsupported KDF parameters')
    try:
        salt = base64.b64decode(vault['salt'], validate=True)
        nonce = base64.b64decode(vault['nonce'], validate=True)
        ciphertext = base64.b64decode(vault['ciphertext'], validate=True)
        if len(salt) != 16 or len(nonce) != 12 or len(ciphertext) > 1024*1024:
            raise ValueError('Invalid vault data')
        return AESGCM(_derive(password, salt)).decrypt(nonce, ciphertext, FORMAT.encode())
    except (KeyError, TypeError) as exc:
        raise ValueError('Invalid vault structure') from exc

def create_vault(private_pem, destination, password):
    """Writes encrypted key atomically with owner-only permissions; does not delete source."""
    dest = Path(destination)
    if dest.exists():
        raise FileExistsError('Refusing to overwrite existing vault')
    data = json.dumps(encrypt_private_key(private_pem, password), indent=2).encode()
    fd, tmp = tempfile.mkstemp(prefix='.vault-', dir=str(dest.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        # Exclusive destination creation avoids silently overwriting a concurrent file.
        os.link(tmp, dest)
    finally:
        os.unlink(tmp)
    return dest

def sign_from_vault(vault_path, password, message):
    """OpenSSL 3.5+ ML-DSA signing using a private key through a Linux/macOS fd, not a plaintext disk file."""
    private = decrypt_private_key(json.loads(Path(vault_path).read_text()), password)
    rfd, wfd = os.pipe()
    try:
        with tempfile.TemporaryDirectory() as d:
            msg = Path(d)/'message'
            msg.write_bytes(message)
            os.write(wfd, private)
            os.close(wfd)
            wfd = -1
            proc = subprocess.run(['openssl', 'pkeyutl', '-sign', '-inkey', f'/dev/fd/{rfd}', '-in', str(msg)],
                                  pass_fds=(rfd,), capture_output=True, timeout=15)
            if proc.returncode:
                raise RuntimeError(proc.stderr.decode(errors='replace'))
            return proc.stdout
    finally:
        os.close(rfd)
        if wfd != -1:
            os.close(wfd)
