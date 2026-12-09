"""Project Q CSP v1.0: offline policy/migration RESEARCH DEMO.

This is not network consensus, governance, emergency recovery or quantum-proof security.
"""
import copy
import json
from pathlib import Path
from project_q import ALGORITHMS, address, canonical, sign, verify
from utxo import make_tx, validate_tx, check_address, UNIT

POLICY_VERSION = 1
SUPPORTED = frozenset(ALGORITHMS)


def policy_for_height(height, activation_height=100):
    """Deterministic *example* policy: ML-DSA-44 spend disabled at activation.

    This is deliberately NOT wired into v0.8 block validation.
    """
    if type(height) is not int or height < 0: raise ValueError('invalid height')
    if type(activation_height) is not int or activation_height < 1: raise ValueError('invalid activation')
    return {'version': POLICY_VERSION, 'height': height,
            'allowed_spend_algorithms': sorted(SUPPORTED if height < activation_height else {'ML-DSA-65'}),
            'activation_height': activation_height}


def identify_algorithm(public_pem):
    """Extract exact public-key algorithm via OpenSSL text output; never infer from address."""
    import subprocess, tempfile
    with tempfile.TemporaryDirectory() as d:
        f = Path(d)/'public.pem'; f.write_bytes(public_pem)
        p = subprocess.run(['openssl','pkey','-pubin','-in',str(f),'-text','-noout'], capture_output=True, text=True)
        if p.returncode: raise ValueError('invalid public key')
        output = p.stdout.upper()
        found = [a for a in SUPPORTED if a in output]
        if len(found) != 1: raise ValueError('unknown or ambiguous algorithm')
        return found[0]


def validate_policy_tx(tx, utxos, policy, *, network=None):
    """Validate ordinary UTXO rules AND each spending key's permitted algorithm."""
    if not isinstance(policy,dict) or policy.get('version') != POLICY_VERSION: raise ValueError('invalid policy')
    allowed = policy.get('allowed_spend_algorithms')
    if not isinstance(allowed,list) or any(x not in SUPPORTED for x in allowed): raise ValueError('invalid allowed algorithms')
    result = validate_tx(tx,utxos,**({"network":network} if network is not None else {}))
    for witness in tx['witnesses']:
        algorithm = identify_algorithm(witness['public_key'].encode('ascii'))
        if algorithm not in allowed: raise ValueError('spending algorithm deprecated by policy')
    return result


def migration_transaction(old_wallet, new_wallet, utxos, fee=1000):
    """Create a *normal, signed* UTXO spend from old wallet to new wallet.

    No admin privileges, no secret-key recovery and no forced migration.
    """
    old = Path(old_wallet); new = Path(new_wallet)
    old_info=json.loads((old/'wallet.json').read_text())
    new_info=json.loads((new/'wallet.json').read_text())
    old_pub=(old/'public.pem').read_bytes(); new_pub=(new/'public.pem').read_bytes()
    if address(old_pub)!=old_info['address'] or address(new_pub)!=new_info['address']:
        raise ValueError('wallet metadata mismatch')
    if identify_algorithm(old_pub)==identify_algorithm(new_pub):
        raise ValueError('migration must change algorithm')
    if type(fee) is not int or fee < 0: raise ValueError('invalid fee')
    inputs=[]; total=0
    for outpoint,output in sorted(utxos.items()):
        if output['address'] == old_info['address']:
            h,index=outpoint.rsplit(':',1)
            inputs.append((h,int(index))); total+=output['amount']
    if not inputs or total<=fee: raise ValueError('no sufficient spendable outputs')
    if len(inputs)>100: raise ValueError('too many inputs for demo transaction')
    tx=make_tx(inputs,[{'address':new_info['address'],'amount':total-fee}],[old]*len(inputs))
    validate_tx(tx,utxos)
    return tx
