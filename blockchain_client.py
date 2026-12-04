"""Issuer cryptography, adapted from the classroom Transaction client."""
import json
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature


def canonical(value):
    """Stable encoding shared by the signer and every validating node."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')


def generate_private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def public_pem(key):
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def private_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


class Transaction:
    def __init__(self, action, issuer, document_hash, timestamp):
        self.payload = dict(action=action, issuer=issuer, document_hash=document_hash, timestamp=timestamp)

    def sign_transaction(self, private_key):
        signature = private_key.sign(canonical(self.payload), padding.PKCS1v15(), hashes.SHA256())
        return dict(self.payload, signature=signature.hex())


def verify_transaction_signature(public_key, transaction):
    try:
        payload = {k: v for k, v in transaction.items() if k != 'signature'}
        serialization.load_pem_public_key(public_key).verify(
            bytes.fromhex(transaction['signature']), canonical(payload), padding.PKCS1v15(), hashes.SHA256())
        return True
    except (InvalidSignature, ValueError, TypeError, KeyError, AttributeError, IndexError):
        return False
