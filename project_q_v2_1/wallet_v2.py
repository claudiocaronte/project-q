"""Experimental encrypted wallet bridge. No plaintext private key written by this module."""
import json, os, pathlib, tempfile
from project_q import openssl, address, canonical
from vault import create_vault, sign_from_vault, decrypt_private_key
from utxo import NETWORK, unsigned

def create(folder,password,algorithm='ML-DSA-65',*,network=NETWORK):
    if algorithm not in ('ML-DSA-44','ML-DSA-65'): raise ValueError('algorithm')
    folder=pathlib.Path(folder);folder.mkdir(parents=True,exist_ok=True)
    if any(folder.iterdir()): raise FileExistsError('wallet directory must be empty')
    private=openssl('genpkey','-algorithm',algorithm)
    # Extract public key through stdin; no private key file created.
    import subprocess
    proc=subprocess.run(['openssl','pkey','-pubout'],input=private,capture_output=True,timeout=15)
    if proc.returncode: raise RuntimeError(proc.stderr.decode(errors='replace'))
    pub=proc.stdout
    create_vault(private,folder/'private.vault.json',password)
    (folder/'public.pem').write_bytes(pub)
    meta={'algorithm':algorithm,'address':address(pub),'network':network}
    (folder/'wallet.json').write_text(json.dumps(meta,indent=2)+'\n')
    return meta

def make_signed_tx(wallet,password,inputs,outputs,*,network=NETWORK):
    wallet=pathlib.Path(wallet)
    meta=json.loads((wallet/'wallet.json').read_text());pub=(wallet/'public.pem').read_bytes()
    if meta['network']!=network or address(pub)!=meta['address']: raise ValueError('wallet mismatch')
    tx={'network':network,'inputs':[{'txid':h,'index':i} for h,i in inputs],'outputs':outputs}
    msg=canonical(unsigned(tx))
    sig=sign_from_vault(wallet/'private.vault.json',password,msg).hex()
    tx['witnesses']=[{'public_key':pub.decode('ascii'),'signature':sig} for _ in inputs]
    return tx

def restore(backup_directory,destination,password):
    source=pathlib.Path(backup_directory); dest=pathlib.Path(destination)
    if dest.exists(): raise FileExistsError('destination exists')
    vault=json.loads((source/'private.vault.json').read_text())
    key=decrypt_private_key(vault,password)
    pub=(source/'public.pem').read_bytes()
    import subprocess
    actual=subprocess.run(['openssl','pkey','-pubout'],input=key,capture_output=True,timeout=15)
    if actual.returncode or actual.stdout!=pub: raise ValueError('backup key mismatch')
    meta=json.loads((source/'wallet.json').read_text())
    if meta['address']!=address(pub): raise ValueError('backup address mismatch')
    import shutil
    shutil.copytree(source,dest)
    return meta
