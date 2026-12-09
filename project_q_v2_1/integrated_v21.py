"""Project Q 2.1: integrated dynamic-work UTXO node for controlled simulations.
No network listener. In-process peers are not a public P2P implementation.
"""
import copy, json, os, threading
from pathlib import Path
from consensus_v2 import NETWORK, validate_chain, mine, adopt
from utxo import apply_tx, check_address, txid
from csp import policy_for_height, validate_policy_tx
from utxo import CSP_ACTIVATION_HEIGHT
from wallet_v2 import make_signed_tx

MAX_MEMPOOL=100

class IntegratedNode:
    def __init__(self, path):
        self.path=Path(path);self.lock=threading.RLock()
        self.chain={'network':NETWORK,'blocks':[]};self.mempool=[]
        if self.path.exists():
            saved=json.loads(self.path.read_text())
            validate_chain(saved)
            self.chain=saved

    def _save(self):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        tmp=self.path.with_name(self.path.name+'.tmp')
        with open(tmp,'x') as f:
            json.dump(self.chain,f,sort_keys=True)
            f.flush();os.fsync(f.fileno())
        os.replace(tmp,self.path)

    def status(self):
        with self.lock:
            _,_,work=validate_chain(self.chain)
            return {'network':NETWORK,'height':len(self.chain['blocks']),
                    'tip':self.chain['blocks'][-1]['hash'] if self.chain['blocks'] else None,
                    'chainwork':work,'pending':len(self.mempool)}

    def submit(self,tx):
        with self.lock:
            state,_,_=validate_chain(self.chain)
            height=len(self.chain['blocks'])
            policy=policy_for_height(height,activation_height=CSP_ACTIVATION_HEIGHT)
            for pending in self.mempool:
                validate_policy_tx(pending,state,policy,network=NETWORK)
                apply_tx(pending,state,network=NETWORK)
            validate_policy_tx(tx,state,policy,network=NETWORK)
            apply_tx(tx,state,network=NETWORK)
            if len(self.mempool)>=MAX_MEMPOOL:raise ValueError('mempool full')
            self.mempool.append(copy.deepcopy(tx))
            return txid(tx)

    def send(self,wallet,password,inputs,outputs):
        tx=make_signed_tx(wallet,password,inputs,outputs,network=NETWORK)
        self.submit(tx)
        return tx

    def mine(self,miner,*,timestamp=None):
        check_address(miner)
        with self.lock:
            block=mine(self.chain,miner,copy.deepcopy(self.mempool),timestamp=timestamp)
            self.chain['blocks'].append(block)
            validate_chain(self.chain)
            self.mempool=[];self._save()
            return copy.deepcopy(block)

    def receive_chain(self,candidate):
        with self.lock:
            result=adopt(self.chain,candidate)
            if result==self.chain:return False
            # Reconsider transactions from disconnected blocks and mempool.
            old_transactions=[tx for block in self.chain['blocks'] for tx in block['transactions']]
            old_transactions+=self.mempool
            self.chain=result;self.mempool=[]
            confirmed={txid(tx) for b in self.chain['blocks'] for tx in b['transactions']}
            state,_,_=validate_chain(self.chain)
            policy=policy_for_height(len(self.chain['blocks']),activation_height=CSP_ACTIVATION_HEIGHT)
            for tx in old_transactions:
                if txid(tx) in confirmed:continue
                try:
                    validate_policy_tx(tx,state,policy,network=NETWORK)
                    apply_tx(tx,state,network=NETWORK)
                    if len(self.mempool)<MAX_MEMPOOL:self.mempool.append(copy.deepcopy(tx))
                except (ValueError,TypeError,KeyError):pass
            self._save();return True

    def sync_from(self,peer):
        """Simulated bounded data exchange, NOT transport-layer peer sync."""
        with peer.lock:
            if len(peer.chain['blocks'])>1000:raise ValueError('too many blocks')
            snapshot=copy.deepcopy(peer.chain)
        return self.receive_chain(snapshot)

    def relay_to(self,peer):
        for tx in copy.deepcopy(self.mempool):
            try:peer.submit(tx)
            except (ValueError,TypeError,KeyError):pass
