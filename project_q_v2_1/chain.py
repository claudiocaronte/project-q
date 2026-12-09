#!/usr/bin/env python3
"""Project Q v0.2: local educational proof-of-work chain, NOT production consensus."""
import argparse, copy, hashlib, json, time
from pathlib import Path
from project_q import canonical, apply_transaction, sha

NETWORK='project-q-local-demo-v0.1'
CHAIN='project-q-pow-demo-v0.2'
UNIT=100_000_000
CAP=21_000_000*UNIT
INITIAL=50*UNIT
HALVING=210_000
MAX_AMOUNT=2**63-1

def reward(height):
    shifts=height//HALVING
    return INITIAL>>shifts if shifts<64 else 0

def new_state():
    return {'network':NETWORK,'balances':{},'nonces':{},'transactions':[]}

def check_address(a):
    if not isinstance(a,str) or len(a)!=45 or not a.startswith('qdev1') or any(c not in '0123456789abcdef' for c in a[5:]):
        raise ValueError('Bad address')

def header_hash(block):
    return sha(canonical({k:block[k] for k in ('height','previous','timestamp','difficulty','nonce','miner','transactions')}))

def validate_block(block, previous, state, issued, difficulty):
    if set(block)!={'height','previous','timestamp','difficulty','nonce','miner','transactions','hash'}: raise ValueError('Invalid block fields')
    if type(block['height']) is not int or block['height'] != (previous['height']+1 if previous else 0): raise ValueError('Bad height')
    if block['previous'] != (previous['hash'] if previous else '0'*64): raise ValueError('Bad previous hash')
    if type(block['timestamp']) is not int or block['timestamp']<0 or (previous and block['timestamp']<previous['timestamp']): raise ValueError('Bad timestamp')
    if type(block['nonce']) is not int or block['nonce']<0: raise ValueError('Bad nonce')
    if type(block['difficulty']) is not int or block['difficulty']!=difficulty: raise ValueError('Bad difficulty')
    check_address(block['miner'])
    if not isinstance(block['transactions'],list) or len(block['transactions'])>100: raise ValueError('Bad transaction list')
    digest=header_hash(block)
    if digest!=block['hash'] or not digest.startswith('0'*difficulty): raise ValueError('Invalid proof of work')
    nxt=copy.deepcopy(state)
    for tx in block['transactions']:
        apply_transaction(nxt,tx)
    payout=min(reward(block['height']),CAP-issued)
    nxt['balances'][block['miner']]=nxt['balances'].get(block['miner'],0)+payout
    if nxt['balances'][block['miner']]>MAX_AMOUNT: raise ValueError('Balance overflow')
    if sum(nxt['balances'].values())!=issued+payout: raise ValueError('Supply invariant broken')
    return nxt,issued+payout

def validate_chain(chain):
    if set(chain)!={'chain','difficulty','blocks'} or chain['chain']!=CHAIN: raise ValueError('Wrong chain')
    d=chain['difficulty']
    if type(d) is not int or not 1<=d<=5: raise ValueError('Invalid demo difficulty')
    if not isinstance(chain['blocks'],list) or len(chain['blocks'])>10000: raise ValueError('Bad blocks')
    state=new_state(); issued=0; prev=None
    for block in chain['blocks']:
        state,issued=validate_block(block,prev,state,issued,d)
        prev=block
    return state,issued

def mine(chain,miner,transactions=None):
    check_address(miner)
    state,issued=validate_chain(chain)
    blocks=chain['blocks']; prev=blocks[-1] if blocks else None
    block={'height':len(blocks),'previous':prev['hash'] if prev else '0'*64,
           'timestamp':max(int(time.time()),prev['timestamp'] if prev else 0),
           'difficulty':chain['difficulty'],'nonce':0,'miner':miner,'transactions':transactions or []}
    # Validate transactions before attempting proof-of-work.
    draft=copy.deepcopy(state)
    for tx in block['transactions']: apply_transaction(draft,tx)
    while True:
        digest=header_hash(block)
        if digest.startswith('0'*chain['difficulty']):
            block['hash']=digest
            validate_block(block,prev,state,issued,chain['difficulty'])
            return block
        block['nonce']+=1

def save(path,obj):
    p=Path(path)
    tmp=p.with_name(p.name+'.tmp')
    tmp.write_text(json.dumps(obj,indent=2)+'\n')
    tmp.replace(p)

def main():
    parser=argparse.ArgumentParser(description='Project Q v0.2 local PoW demo (NOT a real cryptocurrency)')
    subs=parser.add_subparsers(dest='cmd',required=True)
    p=subs.add_parser('init'); p.add_argument('file'); p.add_argument('--difficulty',type=int,default=2)
    for command in ('mine','verify','balances'):
        p=subs.add_parser(command); p.add_argument('file')
        if command=='mine': p.add_argument('miner')
    a=parser.parse_args()
    if a.cmd=='init':
        if Path(a.file).exists(): raise ValueError('File exists')
        chain={'chain':CHAIN,'difficulty':a.difficulty,'blocks':[]}
        validate_chain(chain); save(a.file,chain); result={'created':a.file}
    else:
        chain=json.loads(Path(a.file).read_text())
        if a.cmd=='mine':
            block=mine(chain,a.miner); chain['blocks'].append(block); save(a.file,chain)
            result={'height':block['height'],'hash':block['hash'],'reward_atomic':reward(block['height'])}
        else:
            state,issued=validate_chain(chain)
            result={'valid':True,'height':len(chain['blocks'])-1,'issued_atomic':issued}
            if a.cmd=='balances': result['balances']=state['balances']
    print(json.dumps(result,indent=2))
if __name__=='__main__': main()
