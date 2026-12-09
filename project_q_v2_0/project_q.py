#!/usr/bin/env python3
"""Project Q educational local ledger. NOT a cryptocurrency or secure wallet."""
import argparse, hashlib, json, os, subprocess, tempfile
from pathlib import Path

ALGORITHMS = {'ML-DSA-44', 'ML-DSA-65'}

def openssl(*args):
    p = subprocess.run(['openssl', *args], capture_output=True)
    if p.returncode: raise RuntimeError(p.stderr.decode(errors='replace'))
    return p.stdout

def canonical(obj): return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()
def sha(data): return hashlib.sha256(data).hexdigest()
def address(pub): return 'qdev1'+sha(pub)[:40]
def keygen(folder, algo):
    if algo not in ALGORITHMS: raise ValueError('Unsupported algorithm')
    folder = Path(folder); folder.mkdir(parents=True, exist_ok=True)
    private = folder/'private.pem'; public = folder/'public.pem'
    if private.exists() or public.exists(): raise ValueError('Wallet already exists')
    try:
        private.write_bytes(openssl('genpkey', '-algorithm', algo))
        os.chmod(private, 0o600)
        public.write_bytes(openssl('pkey', '-in', str(private), '-pubout'))
    except Exception:
        private.unlink(missing_ok=True); public.unlink(missing_ok=True); raise
    metadata = {'algorithm': algo, 'address': address(public.read_bytes())}
    (folder/'wallet.json').write_text(json.dumps(metadata, indent=2)+'\n')
    return metadata

def sign(private_path, data):
    with tempfile.TemporaryDirectory() as tmp:
        f=Path(tmp)/'message'; f.write_bytes(data)
        return openssl('pkeyutl', '-sign', '-inkey', str(private_path), '-in', str(f))

def verify(public_pem, data, signature):
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp); (p/'pub').write_bytes(public_pem); (p/'msg').write_bytes(data); (p/'sig').write_bytes(signature)
        result=subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey',str(p/'pub'),'-in',str(p/'msg'),'-sigfile',str(p/'sig')],capture_output=True)
        return result.returncode == 0

def init_ledger(path, wallet, amount):
    if amount <= 0: raise ValueError('Amount must be positive')
    p=Path(path)
    if p.exists(): raise ValueError('Ledger already exists')
    info=json.loads((Path(wallet)/'wallet.json').read_text())
    ledger={'network':'project-q-local-demo-v0.1','balances':{info['address']:amount},'nonces':{},'transactions':[], 'genesis_note':'Demo allocation only. No real Q exists.'}
    p.write_text(json.dumps(ledger,indent=2)+'\n')
    return ledger

def create_transaction(wallet, recipient, amount, nonce):
    w=Path(wallet); info=json.loads((w/'wallet.json').read_text()); pub=(w/'public.pem').read_bytes()
    if address(pub)!=info['address']: raise ValueError('Wallet public key mismatch')
    if amount<=0 or not isinstance(amount,int): raise ValueError('Positive integer atomic units required')
    payload={'network':'project-q-local-demo-v0.1','from':info['address'],'to':recipient,'amount':amount,'nonce':nonce,'algorithm':info['algorithm'],'public_key':pub.decode()}
    signature=sign(w/'private.pem',canonical(payload))
    return {'payload':payload,'signature':signature.hex()}

def apply_transaction(ledger, tx):
    if ledger['network']!='project-q-local-demo-v0.1': raise ValueError('Wrong network')
    p=tx['payload']; amount=p['amount']; sender=p['from']; recipient=p['to']
    if p['network']!=ledger['network'] or p['algorithm'] not in ALGORITHMS: raise ValueError('Invalid network or algorithm')
    if type(amount) is not int or amount<=0: raise ValueError('Invalid amount')
    if type(p['nonce']) is not int or p['nonce'] != ledger['nonces'].get(sender,0): raise ValueError('Invalid nonce / replay')
    if not isinstance(recipient,str) or not recipient.startswith('qdev1') or len(recipient)!=45: raise ValueError('Invalid recipient')
    pub=p['public_key'].encode()
    if address(pub)!=sender or not verify(pub,canonical(p),bytes.fromhex(tx['signature'])): raise ValueError('Invalid signature')
    if ledger['balances'].get(sender,0)<amount: raise ValueError('Insufficient funds')
    ledger['balances'][sender]-=amount
    ledger['balances'][recipient]=ledger['balances'].get(recipient,0)+amount
    ledger['nonces'][sender]=p['nonce']+1
    ledger['transactions'].append({'id':sha(canonical(tx)),'transaction':tx})
    return ledger

def main():
    ap=argparse.ArgumentParser(description='Project Q v0.1 LOCAL EDUCATIONAL DEMO')
    sub=ap.add_subparsers(dest='command',required=True)
    w=sub.add_parser('wallet'); w.add_argument('folder'); w.add_argument('--algorithm',choices=sorted(ALGORITHMS),default='ML-DSA-44')
    g=sub.add_parser('genesis'); g.add_argument('ledger'); g.add_argument('wallet'); g.add_argument('--amount',type=int,default=10000000000)
    s=sub.add_parser('send'); s.add_argument('ledger'); s.add_argument('wallet'); s.add_argument('recipient'); s.add_argument('amount',type=int)
    b=sub.add_parser('balances'); b.add_argument('ledger')
    a=ap.parse_args()
    if a.command=='wallet': result=keygen(a.folder,a.algorithm)
    elif a.command=='genesis': result=init_ledger(a.ledger,a.wallet,a.amount)
    elif a.command=='balances': result=json.loads(Path(a.ledger).read_text())['balances']
    else:
        path=Path(a.ledger); ledger=json.loads(path.read_text()); info=json.loads((Path(a.wallet)/'wallet.json').read_text()); nonce=ledger['nonces'].get(info['address'],0)
        tx=create_transaction(a.wallet,a.recipient,a.amount,nonce); result=apply_transaction(ledger,tx)
        path.write_text(json.dumps(result,indent=2)+'\n')
        result={'transaction_id':result['transactions'][-1]['id'],'balances':result['balances']}
    print(json.dumps(result,indent=2))
if __name__=='__main__': main()
