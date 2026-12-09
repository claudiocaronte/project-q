"""INCOMPATIBLE v2 research chain: dynamic target enforced in UTXO block validation.
Not production consensus. No network listener, no deployment authorization.
"""
import copy, time
from project_q import canonical
from utxo import (NETWORK as OLD_NETWORK, GENESIS_PREV, CAP, MAX_TX, MAX_BLOCK_BYTES,
                  check_address, reward, digest, apply_tx, balances, CSP_ACTIVATION_HEIGHT)
from csp import policy_for_height, validate_policy_tx
from work_consensus import work, verify_pow, retarget

NETWORK = 'project-q-v2-consensus-experiment-INCOMPATIBLE'
MAX_TARGET = (1 << 252) - 1  # easy educational mining
INITIAL_TARGET = MAX_TARGET
INTERVAL = 4
SPACING = 30
MAX_BLOCKS = 1000
MAX_FUTURE_SECONDS = 120

def expected_target(prefix):
    height=len(prefix)
    if height == 0: return INITIAL_TARGET
    prior=prefix[-1]['target']
    if height % INTERVAL: return prior
    # retarget from prior interval's boundary, no future information
    stamps=[b['timestamp'] for b in prefix[-INTERVAL:]]
    return min(MAX_TARGET,retarget(prior,stamps,interval=INTERVAL-1,spacing=SPACING))

def block_hash(block):
    return digest({k:block[k] for k in ('height','previous','timestamp','target','nonce','miner','transactions')})

def validate_block(block,prefix,utxos,issued,*,now=None):
    if type(block) is not dict or set(block)!={'height','previous','timestamp','target','nonce','miner','transactions','hash'}: raise ValueError('bad block fields')
    height=len(prefix)
    if type(block['height']) is not int or block['height']!=height: raise ValueError('bad height')
    if block['previous']!=(prefix[-1]['hash'] if prefix else GENESIS_PREV): raise ValueError('bad parent')
    if type(block['timestamp']) is not int or block['timestamp']<0: raise ValueError('bad time')
    if prefix and block['timestamp']<prefix[-1]['timestamp']: raise ValueError('nonmonotonic time')
    if now is not None and block['timestamp']>now+MAX_FUTURE_SECONDS: raise ValueError('future block')
    if type(block['nonce']) is not int or not 0<=block['nonce']<2**64: raise ValueError('bad nonce')
    if type(block['target']) is not int or block['target']!=expected_target(prefix): raise ValueError('incorrect target')
    check_address(block['miner'])
    if type(block['transactions']) is not list or len(block['transactions'])>MAX_TX or len(canonical(block))>MAX_BLOCK_BYTES: raise ValueError('oversized block')
    h=block_hash(block)
    if block['hash']!=h or not verify_pow(h,block['target']): raise ValueError('bad proof')
    state=copy.deepcopy(utxos); fees=0
    policy=policy_for_height(height,activation_height=CSP_ACTIVATION_HEIGHT)
    for tx in block['transactions']:
        validate_policy_tx(tx,state,policy,network=NETWORK)
        fees+=apply_tx(tx,state,network=NETWORK)
    subsidy=min(reward(height),CAP-issued)
    if subsidy+fees: state[h+':0']={'address':block['miner'],'amount':subsidy+fees}
    return state,issued+subsidy

def validate_chain(chain,*,now=None):
    if type(chain) is not dict or set(chain)!={'network','blocks'} or chain['network']!=NETWORK: raise ValueError('wrong network')
    if type(chain['blocks']) is not list or len(chain['blocks'])>MAX_BLOCKS: raise ValueError('invalid length')
    state={}; issued=0; prefix=[]; chainwork=0
    for b in chain['blocks']:
        state,issued=validate_block(b,prefix,state,issued,now=now)
        chainwork+=work(b['target']);prefix.append(b)
    if sum(o['amount'] for o in state.values())!=issued: raise ValueError('supply invariant')
    return state,issued,chainwork

def mine(chain,miner,transactions=None,*,timestamp=None):
    check_address(miner)
    state,issued,_=validate_chain(chain)
    prefix=chain['blocks']; height=len(prefix)
    timestamp=max(int(time.time()) if timestamp is None else timestamp,prefix[-1]['timestamp'] if prefix else 0)
    block={'height':height,'previous':prefix[-1]['hash'] if prefix else GENESIS_PREV,
           'timestamp':timestamp,'target':expected_target(prefix),'nonce':0,'miner':miner,'transactions':transactions or []}
    draft=copy.deepcopy(state)
    for tx in block['transactions']:
        validate_policy_tx(tx,draft,policy_for_height(height,activation_height=CSP_ACTIVATION_HEIGHT),network=NETWORK);apply_tx(tx,draft,network=NETWORK)
    while block['nonce']<2**64:
        h=block_hash(block)
        if verify_pow(h,block['target']):
            block['hash']=h;validate_block(block,prefix,state,issued);return block
        block['nonce']+=1
    raise RuntimeError('nonce exhausted')

def adopt(current,candidate,*,now=None):
    # Full replay of both candidates; never trust advertised chainwork.
    _,_,old_work=validate_chain(current,now=now)
    _,_,new_work=validate_chain(candidate,now=now)
    return copy.deepcopy(candidate if new_work>old_work else current)
