import copy
import hashlib
import io
import importlib.util
import tempfile
import unittest
from pathlib import Path
from time import time
from blockchain import Blockchain, ISSUER, create_app
from blockchain_client import Transaction, generate_private_key, public_pem

DIGEST = hashlib.sha256(b'original document').hexdigest()
ALTERED = hashlib.sha256(b'altered document').hexdigest()


class LedgerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = generate_private_key()
        cls.keys = {ISSUER: public_pem(cls.key.public_key())}

    def setUp(self):
        self.ledger = Blockchain(self.keys)

    def tx(self, action='ISSUE', digest=DIGEST, key=None):
        return Transaction(action, ISSUER, digest, time()).sign_transaction(key or self.key)

    def issue(self):
        self.assertEqual(self.ledger.submit_transaction(self.tx()), 2)
        return self.ledger.create_block()

    def test_genesis(self):
        self.assertEqual(len(self.ledger.chain), 1)
        self.assertTrue(self.ledger.valid_chain(self.ledger.chain))

    def test_pending_issue(self):
        self.assertEqual(self.ledger.submit_transaction(self.tx()), 2)
        self.assertEqual(self.ledger.verify_document(DIGEST)['status'], 'PENDING')

    def test_mining_and_verification(self):
        block = self.issue()
        self.assertTrue(self.ledger.hash(block).startswith('00'))
        self.assertTrue(self.ledger.valid_chain(self.ledger.chain))
        self.assertEqual(self.ledger.verify_document(DIGEST)['status'], 'VERIFIED')

    def test_altered_file(self):
        self.issue()
        self.assertEqual(self.ledger.verify_document(ALTERED)['status'], 'NOT_FOUND')

    def test_wrong_key(self):
        self.assertFalse(self.ledger.submit_transaction(self.tx(key=generate_private_key())))

    def test_signature_tampering(self):
        tx = self.tx()
        tx['document_hash'] = ALTERED
        self.assertFalse(self.ledger.submit_transaction(tx))

    def test_duplicate_issue(self):
        self.issue()
        self.assertFalse(self.ledger.submit_transaction(self.tx()))

    def test_revoke_and_replay(self):
        self.issue()
        self.assertEqual(self.ledger.submit_transaction(self.tx('REVOKE')), 3)
        self.ledger.create_block()
        self.assertEqual(self.ledger.verify_document(DIGEST)['status'], 'REVOKED')
        self.assertFalse(self.ledger.submit_transaction(self.tx('REVOKE')))
        self.assertFalse(self.ledger.submit_transaction(self.tx()))

    def test_unknown_revocation(self):
        self.assertFalse(self.ledger.submit_transaction(self.tx('REVOKE')))

    def test_tampered_chain_even_with_new_pow(self):
        self.issue()
        candidate = copy.deepcopy(self.ledger.chain)
        candidate[1]['transactions'][0]['document_hash'] = ALTERED
        candidate[1]['nonce'] = 0
        self.ledger.proof_of_work(candidate[1])
        self.assertFalse(self.ledger.valid_chain(candidate))

    def test_broken_link(self):
        self.issue()
        candidate = copy.deepcopy(self.ledger.chain)
        candidate[1]['previous_hash'] = 'f'*64
        self.ledger.proof_of_work(candidate[1])
        self.assertFalse(self.ledger.valid_chain(candidate))

    def test_replication(self):
        self.issue()
        replica = Blockchain(self.keys)
        replica.resolve_conflicts(self.ledger.chain)
        self.assertEqual(replica.verify_document(DIGEST)['status'], 'VERIFIED')
        with self.assertRaises(ValueError):
            replica.resolve_conflicts(self.ledger.chain)

    def test_invalid_replica(self):
        self.issue()
        candidate = copy.deepcopy(self.ledger.chain)
        candidate[1]['transactions'][0]['signature'] = '00'
        replica = Blockchain(self.keys)
        with self.assertRaises(ValueError):
            replica.resolve_conflicts(candidate)

    def test_persistence(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'chain.json'
            self.ledger = Blockchain(self.keys, path)
            self.issue()
            self.assertEqual(Blockchain(self.keys, path).verify_document(DIGEST)['status'], 'VERIFIED')

    def test_empty_mining(self):
        with self.assertRaises(ValueError):
            self.ledger.create_block()


@unittest.skipUnless(importlib.util.find_spec('flask'), 'Flask not installed')
class WebTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.app = create_app(self.temp.name, testing=True)
        self.client = self.app.test_client()
        self.addCleanup(self.temp.cleanup)

    def upload(self, route, content=b'demo', **fields):
        return self.client.post(route, data=dict(document=(io.BytesIO(content), 'demo.txt'), **fields), follow_redirects=True)

    def test_dashboard(self):
        self.assertIn(b'Ledger dashboard', self.client.get('/').data)

    def test_full_workflow(self):
        self.upload('/transactions/new', action='ISSUE', password='demo-issuer')
        self.assertIn(b'PENDING', self.upload('/verify').data)
        self.client.post('/mine', data={'password':'demo-issuer'}, follow_redirects=True)
        self.assertIn(b'VERIFIED', self.upload('/verify').data)
        self.assertIn(b'NOT FOUND', self.upload('/verify', content=b'changed').data)
        self.upload('/transactions/new', action='REVOKE', password='demo-issuer')
        self.client.post('/mine', data={'password':'demo-issuer'}, follow_redirects=True)
        self.assertIn(b'REVOKED', self.upload('/verify').data)
        self.assertTrue(self.client.get('/chain').json['valid'])

    def test_wrong_password(self):
        self.assertIn(b'authorization failed', self.upload('/transactions/new', action='ISSUE', password='wrong').data)
        self.assertEqual(self.client.get('/transactions/get').json['transactions'], [])


if __name__ == '__main__':
    unittest.main()
