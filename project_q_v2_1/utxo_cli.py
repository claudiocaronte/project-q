#!/usr/bin/env python3
"""Local-only UTXO experiment CLI."""
import argparse,json
from pathlib import Path
from utxo import NETWORK, validate_chain, mine, balances

def main():
    p=argparse.ArgumentParser(description='Project Q UTXO demo; no real value')
    s=p.add_subparsers(dest='command',required=True)
    x=s.add_parser('init');x.add_argument('file')
    for cmd in ('mine','verify','balances'):
        x=s.add_parser(cmd);x.add_argument('file')
        if cmd=='mine': x.add_argument('miner');x.add_argument('--transactions',help='JSON file with array of signed transactions')
    a=p.parse_args();path=Path(a.file)
    if a.command=='init':
        if path.exists(): raise ValueError('file exists')
        chain={'network':NETWORK,'blocks':[]};path.write_text(json.dumps(chain,indent=2)+'\n');print('Created experimental chain');return
    chain=json.loads(path.read_text())
    if a.command=='mine':
        txs=json.loads(Path(a.transactions).read_text()) if a.transactions else []
        block=mine(chain,a.miner,txs);chain['blocks'].append(block)
        path.write_text(json.dumps(chain,indent=2)+'\n')
        print(json.dumps({'height':block['height'],'hash':block['hash']},indent=2));return
    utxos,issued=validate_chain(chain)
    print(json.dumps({'valid':True,'height':len(chain['blocks'])-1,'issued_atomic':issued,**({'balances_atomic':balances(utxos),'utxos':utxos} if a.command=='balances' else {})},indent=2))
if __name__=='__main__':main()
