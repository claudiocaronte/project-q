"""Independent, standard-library-only reference for deterministic header hashing.
NOT an independent full consensus implementation.
"""
import hashlib
import json

HEADER_FIELDS = ('height','previous','timestamp','nonce','miner','transactions')

def encode_header(block):
    return json.dumps({field:block[field] for field in HEADER_FIELDS}, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode('utf-8')

def header_hash(block):
    return hashlib.sha256(encode_header(block)).hexdigest()

def check_header(block, parent=None):
    if type(block) is not dict or set(block) != set(HEADER_FIELDS) | {'hash'}:
        raise ValueError('header fields')
    if type(block['height']) is not int or block['height'] != (parent['height']+1 if parent else 0):
        raise ValueError('height')
    if block['previous'] != (parent['hash'] if parent else '0'*64):
        raise ValueError('parent')
    if type(block['timestamp']) is not int or block['timestamp'] < 0 or (parent and block['timestamp'] < parent['timestamp']):
        raise ValueError('timestamp')
    if type(block['nonce']) is not int or block['nonce'] < 0:
        raise ValueError('nonce')
    if type(block['miner']) is not str or len(block['miner']) != 45 or not block['miner'].startswith('qdev1') or any(c not in '0123456789abcdef' for c in block['miner'][5:]):
        raise ValueError('miner')
    if type(block['transactions']) is not list:
        raise ValueError('transactions')
    computed=header_hash(block)
    if block['hash'] != computed or not computed.startswith('00'):
        raise ValueError('proof')
    return True
