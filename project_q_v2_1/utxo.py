"""Project Q v0.3: isolated educational UTXO PoW experiment; NOT production consensus."""
import copy, hashlib, json, time
from project_q import canonical, address, verify, sign

UNIT=100_000_000
CAP=21_000_000*UNIT
INITIAL=50*UNIT
HALVING=210_000
NETWORK='project-q-utxo-experiment-v0.3'
# Research-only consensus policy: activation fixed in source, not governance.
CSP_ACTIVATION_HEIGHT=100
GENESIS_PREV='0'*64
DIFFICULTY=2
MAX_TX=100
MAX_BLOCK_BYTES=1_000_000

def digest(obj): return hashlib.sha256(canonical(obj)).hexdigest()
def reward(height): return INITIAL >> (height//HALVING) if height//HALVING < 64 else 0
def is_int(x): return type(x) is int

def check_address(a):
    if not isinstance(a,str) or len(a)!=45 or not a.startswith('qdev1') or any(c not in '0123456789abcdef' for c in a[5:]):
        raise ValueError('invalid address')

def check_output(out):
    if not isinstance(out,dict) or set(out)!={'address','amount'}: raise ValueError('invalid output fields')
    check_address(out['address'])
    if not is_int(out['amount']) or not 0<out['amount']<=CAP: raise ValueError('invalid output amount')

def txid(tx): return digest(tx)

def unsigned(tx):
    return {k:tx[k] for k in ('network','inputs','outputs')}

def make_tx(inputs, outputs, wallet_paths):
    """inputs: [(txid,index), ...]; wallet_paths: corresponding wallet directories."""
    from pathlib import Path
    if len(inputs)!=len(wallet_paths): raise ValueError('wallet count mismatch')
    tx={'network':NETWORK,'inputs':[{'txid':h,'index':i} for h,i in inputs], 'outputs':outputs}
    message=canonical(unsigned(tx))
    witnesses=[]
    for folder in wallet_paths:
        p=Path(folder)
        pub=(p/'public.pem').read_bytes()
        witnesses.append({'public_key':pub.decode('ascii'),'signature':sign(p/'private.pem',message).hex()})
    tx['witnesses']=witnesses
    return tx

def validate_tx(tx,utxos,*,network=NETWORK):
    if not isinstance(tx,dict) or set(tx)!={'network','inputs','outputs','witnesses'} or tx['network']!=network: raise ValueError('invalid transaction')
    inputs,outputs,witnesses=tx['inputs'],tx['outputs'],tx['witnesses']
    if not isinstance(inputs,list) or not 1<=len(inputs)<=100 or not isinstance(witnesses,list) or len(witnesses)!=len(inputs): raise ValueError('invalid inputs')
    if not isinstance(outputs,list) or not 1<=len(outputs)<=100: raise ValueError('invalid outputs')
    for o in outputs: check_output(o)
    message=canonical(unsigned(tx)); consumed=set(); total_in=0
    for inp,w in zip(inputs,witnesses):
        if not isinstance(inp,dict) or set(inp)!={'txid','index'}: raise ValueError('invalid outpoint')
        h,i=inp['txid'],inp['index']
        if not isinstance(h,str) or len(h)!=64 or any(c not in '0123456789abcdef' for c in h) or not is_int(i) or i<0: raise ValueError('invalid outpoint')
        key=f'{h}:{i}'
        if key in consumed or key not in utxos: raise ValueError('double spend or missing input')
        consumed.add(key)
        if not isinstance(w,dict) or set(w)!={'public_key','signature'}: raise ValueError('invalid witness')
        if not isinstance(w['public_key'],str) or not isinstance(w['signature'],str): raise ValueError('invalid witness type')
        pub=w['public_key'].encode()
        if len(pub)>10000 or len(w['signature'])>40000 or address(pub)!=utxos[key]['address']: raise ValueError('wrong spending key')
        try: sig=bytes.fromhex(w['signature'])
        except ValueError: raise ValueError('invalid signature encoding')
        if not verify(pub,message,sig): raise ValueError('bad signature')
        total_in+=utxos[key]['amount']
    total_out=sum(o['amount'] for o in outputs)
    if total_out>total_in: raise ValueError('overspend')
    return consumed,total_in-total_out

def apply_tx(tx,utxos,*,network=NETWORK):
    consumed,fee=validate_tx(tx,utxos,network=network)
    for key in consumed: del utxos[key]
    h=txid(tx)
    for i,out in enumerate(tx['outputs']):
        key=f'{h}:{i}'
        if key in utxos: raise ValueError('duplicate transaction identifier')
        utxos[key]=copy.deepcopy(out)
    return fee

def block_hash(block): return digest({k:block[k] for k in ('height','previous','timestamp','nonce','miner','transactions')})

def validate_block(block, previous, utxos, issued):
    if not isinstance(block,dict) or set(block)!={'height','previous','timestamp','nonce','miner','transactions','hash'}: raise ValueError('invalid block')
    height=previous['height']+1 if previous else 0
    if not is_int(block['height']) or block['height']!=height: raise ValueError('bad height')
    if block['previous']!=(previous['hash'] if previous else GENESIS_PREV): raise ValueError('bad parent')
    if not is_int(block['timestamp']) or block['timestamp']<0 or (previous and block['timestamp']<previous['timestamp']): raise ValueError('bad time')
    if not is_int(block['nonce']) or block['nonce']<0: raise ValueError('bad nonce')
    check_address(block['miner'])
    if not isinstance(block['transactions'],list) or len(block['transactions'])>MAX_TX or len(canonical(block))>MAX_BLOCK_BYTES: raise ValueError('block too large')
    h=block_hash(block)
    if block['hash']!=h or not h.startswith('0'*DIFFICULTY): raise ValueError('invalid proof')
    state=copy.deepcopy(utxos); fees=0
    from csp import policy_for_height, validate_policy_tx
    policy=policy_for_height(height, activation_height=CSP_ACTIVATION_HEIGHT)
    for tx in block['transactions']:
        validate_policy_tx(tx,state,policy)
        fees+=apply_tx(tx,state)
    subsidy=min(reward(height),CAP-issued)
    coinbase_amount=subsidy+fees
    if coinbase_amount:
        key=f'{h}:0'
        state[key]={'address':block['miner'],'amount':coinbase_amount}
    return state,issued+subsidy

def validate_chain(chain):
    if not isinstance(chain,dict) or set(chain)!={'network','blocks'} or chain['network']!=NETWORK or not isinstance(chain['blocks'],list) or len(chain['blocks'])>10000: raise ValueError('invalid chain')
    utxos={}; issued=0; previous=None
    for block in chain['blocks']:
        utxos,issued=validate_block(block,previous,utxos,issued)
        previous=block
    if sum(o['amount'] for o in utxos.values())!=issued: raise ValueError('supply invariant')
    return utxos,issued

def mine(chain,miner,transactions=None):
    check_address(miner)
    utxos,issued=validate_chain(chain)
    prev=chain['blocks'][-1] if chain['blocks'] else None
    block={'height':len(chain['blocks']),'previous':prev['hash'] if prev else GENESIS_PREV,'timestamp':max(int(time.time()),prev['timestamp'] if prev else 0),'nonce':0,'miner':miner,'transactions':transactions or []}
    # Reject invalid transactions before mining.
    draft=copy.deepcopy(utxos)
    from csp import policy_for_height, validate_policy_tx
    policy=policy_for_height(len(chain['blocks']), activation_height=CSP_ACTIVATION_HEIGHT)
    for tx in block['transactions']:
        validate_policy_tx(tx,draft,policy)
        apply_tx(tx,draft)
    while True:
        h=block_hash(block)
        if h.startswith('0'*DIFFICULTY):
            block['hash']=h
            validate_block(block,prev,utxos,issued)
            return block
        block['nonce']+=1

def balances(utxos):
    result={}
    for out in utxos.values(): result[out['address']]=result.get(out['address'],0)+out['amount']
    return result
