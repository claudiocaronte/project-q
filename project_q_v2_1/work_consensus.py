"""Separate PoW target/chainwork experiment. NOT integrated with UTXO chain.
Consensus versioning, retarget boundary rules, and a mined genesis are missing.
"""
MAX_TARGET = (1 << 256) - 1

def work(target):
    if type(target) is not int or not 1 <= target <= MAX_TARGET: raise ValueError('invalid target')
    return (1 << 256) // (target + 1)

def verify_pow(hex_hash, target):
    if not isinstance(hex_hash, str) or len(hex_hash)!=64: raise ValueError('invalid hash')
    try: number=int(hex_hash,16)
    except ValueError as exc: raise ValueError('invalid hash') from exc
    return number <= target

def retarget(previous_target, timestamps, *, interval=10, spacing=60):
    """Educational bounded retarget: time window of interval blocks, 4x clamp."""
    if type(interval) is not int or interval < 2 or type(spacing) is not int or spacing < 1:
        raise ValueError('invalid parameters')
    work(previous_target)
    if len(timestamps)!=interval+1 or any(type(t) is not int or t<0 for t in timestamps):
        raise ValueError('invalid timestamps')
    if any(a>b for a,b in zip(timestamps,timestamps[1:])): raise ValueError('nonmonotonic timestamps')
    expected=interval*spacing
    actual=max(expected//4, min(expected*4, timestamps[-1]-timestamps[0]))
    return max(1,min(MAX_TARGET,previous_target*actual//expected))

def choose_chain(current, candidate):
    """Inputs are independently verified (hash,target) pairs from common genesis.
    Caller MUST validate block contents, targets, ancestry and checkpoints first.
    """
    def score(chain):
        total=0
        for hash_hex,target in chain:
            if not verify_pow(hash_hex,target): raise ValueError('invalid proof of work')
            total+=work(target)
        return total
    return score(candidate)>score(current)
