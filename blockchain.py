"R&M-EducationalChain: local educational proof-of-work credential ledger."""
import argparse
import copy
import hashlib
import hmac
import json
import math
import os
import re
from pathlib import Path
from threading import RLock
from time import time, strftime, localtime
from cryptography.hazmat.primitives import serialization
from blockchain_client import (Transaction, canonical, verify_transaction_signature,
                               generate_private_key, public_pem, private_pem)

MINING_DIFFICULTY = 2
ISSUER = 'R & M University Registrar Demo'
GENESIS = {'block_number': 1, 'timestamp': 0, 'transactions': [], 'nonce': 0, 'previous_hash': '00'}
# Apply Proof of Work to the genesis block
while not hashlib.sha256(
    canonical(GENESIS)
).hexdigest().startswith('0' * MINING_DIFFICULTY):
    GENESIS['nonce'] += 1
HEX64 = re.compile(r'[0-9a-f]{64}')


class Blockchain:
    def __init__(self, public_keys, path=None):
        self.public_keys = public_keys
        self.path = Path(path) if path else None
        self.transactions = []
        self.chain = [copy.deepcopy(GENESIS)]
        self.lock = RLock()
        if self.path and self.path.exists():
            data = json.loads(self.path.read_text(encoding='utf-8'))
            if not self.valid_chain(data['chain']):
                raise ValueError('Saved chain failed validation; restore a trusted backup.')
            self.chain = data['chain']

    @staticmethod
    def hash(block):
        return hashlib.sha256(canonical(block)).hexdigest()

    @classmethod
    def valid_proof(cls, block):
        return cls.hash(block).startswith('0' * MINING_DIFFICULTY)

    def proof_of_work(self, block):
        while not self.valid_proof(block):
            block['nonce'] += 1
        return block['nonce']

    def save(self, chain):
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temp = self.path.with_suffix('.tmp')
            temp.write_text(json.dumps({'chain': chain}, indent=2), encoding='utf-8')
            temp.replace(self.path)

    @staticmethod
    def state(chain):
        records = {}
        for block in chain:
            for tx in block['transactions']:
                records[tx['document_hash']] = dict(tx, block_number=block['block_number'])
        return records

    def apply_transaction(self, tx, records):
        """Check issuer identity, signature and valid state transition."""
        try:
            if set(tx) != {'action', 'issuer', 'document_hash', 'timestamp', 'signature'}:
                return False
            action, issuer, digest = tx['action'], tx['issuer'], tx['document_hash']
            stamp = tx['timestamp']
            if not isinstance(digest, str) or not HEX64.fullmatch(digest):
                return False
            if type(stamp) not in (int, float) or not math.isfinite(stamp) or stamp <= 0:
                return False
            if issuer not in self.public_keys or not verify_transaction_signature(self.public_keys[issuer], tx):
                return False
            old = records.get(digest)
            if action == 'ISSUE' and old is None:
                pass
            elif action == 'REVOKE' and old and old['action'] == 'ISSUE' and old['issuer'] == issuer and stamp >= old['timestamp']:
                pass
            else:
                return False
            records[digest] = tx
            return True
        except (TypeError, KeyError, ValueError, AttributeError, OverflowError):
            return False

    def submit_transaction(self, transaction):
        with self.lock:
            records = self.state(self.chain)
            for pending in self.transactions:
                if not self.apply_transaction(pending, records):
                    return False
            if not self.apply_transaction(transaction, records):
                return False
            self.transactions.append(copy.deepcopy(transaction))
            return len(self.chain) + 1

    def create_block(self):
        with self.lock:
            if not self.transactions:
                raise ValueError('No pending transactions to mine.')
            block = dict(block_number=len(self.chain)+1, timestamp=time(),
                         transactions=copy.deepcopy(self.transactions), nonce=0,
                         previous_hash=self.hash(self.chain[-1]))
            self.proof_of_work(block)
            candidate = self.chain + [block]
            if not self.valid_chain(candidate):
                raise ValueError('Candidate block failed validation.')
            self.save(candidate)
            self.chain = candidate
            self.transactions = []
            return copy.deepcopy(block)

    def valid_chain(self, chain):
        try:
            if not isinstance(chain, list) or not chain or chain[0] != GENESIS:
                return False
            # Validate the genesis block Proof of Work
            if not self.valid_proof(chain[0]):
                return False
            records = {}
            for i, block in enumerate(chain[1:], 1):
                if set(block) != set(GENESIS) or type(block['block_number']) is not int or block['block_number'] != i+1:
                    return False
                if type(block['nonce']) is not int or block['nonce'] < 0:
                    return False
                if type(block['timestamp']) not in (int, float) or not math.isfinite(block['timestamp']) or block['timestamp'] <= 0:
                    return False
                if block['previous_hash'] != self.hash(chain[i-1]) or not self.valid_proof(block):
                    return False
                if not isinstance(block['transactions'], list) or not block['transactions']:
                    return False
                for tx in block['transactions']:
                    if not self.apply_transaction(tx, records):
                        return False
            return True
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
            return False

    def resolve_conflicts(self, candidate):
        """Manual replica synchronization. Fixed difficulty, longer valid chain only."""
        with self.lock:
            if self.transactions:
                raise ValueError('Mine pending transactions before importing a chain.')
            if not self.valid_chain(candidate):
                raise ValueError('Imported chain is invalid.')
            if len(candidate) <= len(self.chain):
                raise ValueError('Imported chain must be longer than the local chain.')
            self.save(candidate)
            self.chain = copy.deepcopy(candidate)

    def verify_document(self, digest):
        with self.lock:
            if not self.valid_chain(self.chain):
                return {'status': 'INVALID_CHAIN', 'document_hash': digest}
            record = self.state(self.chain).get(digest)
            if record:
                return {'status': 'VERIFIED' if record['action'] == 'ISSUE' else 'REVOKED',
                        'document_hash': digest, 'issuer': record['issuer'], 'block_number': record['block_number']}
            return {'status': 'PENDING' if any(t['document_hash'] == digest for t in self.transactions) else 'NOT_FOUND', 'document_hash': digest}


def load_key(data_dir):
    """Local demo key; never commit generated keys to GitHub."""
    data_dir.mkdir(parents=True, exist_ok=True)
    key_path = data_dir / 'issuer_private.pem'
    if key_path.exists():
        return serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    key = generate_private_key()
    key_path.write_bytes(private_pem(key))
    try:
        key_path.chmod(0o600)
    except OSError:
        pass
    return key


def create_app(data_dir='data', ledger_name='chain.json', testing=False, public_only=False):
    from flask import Flask, jsonify, render_template, request, flash, redirect, url_for, Response
    data_dir = Path(data_dir)
    if public_only:
        key = None
        issuer_public = (data_dir / 'issuer_public.pem').read_bytes()
        serialization.load_pem_public_key(issuer_public)
    else:
        key = load_key(data_dir)
        issuer_public = public_pem(key.public_key())
        (data_dir / 'issuer_public.pem').write_bytes(issuer_public)
    ledger = Blockchain({ISSUER: issuer_public}, data_dir / ledger_name)
    app = Flask(__name__)
    @app.template_filter('format_timestamp')
    def format_timestamp(timestamp):
        if timestamp == 0:
            return "00 : 00"
        return strftime("%M : %S", localtime(timestamp))
    app.config.update(SECRET_KEY=os.environ.get('M&R-EDUCATIONALCHAIN_SESSION_KEY') or os.urandom(32),
                      MAX_CONTENT_LENGTH=8*1024*1024, TESTING=testing)
    app.extensions['ledger'] = ledger
    demo_password = os.environ.get('M&R-EDUCATIONALCHAIN_ISSUER_PASSWORD', 'demo-issuer')

    def authorized():
        return hmac.compare_digest(request.form.get('password', '').encode(), demo_password.encode())

    def file_hash():
        uploaded = request.files.get('document')
        if not uploaded or not uploaded.filename:
            raise ValueError('Choose a credential file first.')
        content = uploaded.read()
        if not content:
            raise ValueError('Empty files are not accepted.')
        return hashlib.sha256(content).hexdigest()

    def snapshot():
        with ledger.lock:
            chain = copy.deepcopy(ledger.chain)
            return chain, copy.deepcopy(ledger.transactions), ledger.valid_chain(chain)


    @app.get('/')
    def index():
        chain, pending, valid = snapshot()
        records = ledger.state(chain)

        # Calculate the current hash of every block
        block_hashes = {
            block['block_number']: ledger.hash(block)
            for block in chain
        }

        return render_template(
            'index.html',
            chain=chain,
            pending=pending,
            valid=valid,
            records=records,
            issuer=ISSUER,
            public_only=public_only,
            block_hashes=block_hashes,
            difficulty=MINING_DIFFICULTY
        )


    @app.post('/transactions/new')
    def new_transaction():
        if public_only or not authorized():
            flash('Issuer authorization failed.', 'error')
            return redirect(url_for('index'))
        try:
            action = request.form.get('action')
            if action not in ('ISSUE', 'REVOKE'):
                raise ValueError('Invalid action.')
            digest = file_hash()
            tx = Transaction(action, ISSUER, digest, time()).sign_transaction(key)
            if not ledger.submit_transaction(tx):
                raise ValueError('Duplicate issue, invalid revocation or invalid signature.')
            flash(f'{action} queued. Mine the pending block to confirm it.', 'ok')
        except ValueError as exc:
            flash(str(exc), 'error')
        return redirect(url_for('index'))

    @app.post('/mine')
    def mine():
        if public_only or not authorized():
            flash('Issuer authorization failed.', 'error')
        else:
            try:
                block = ledger.create_block()
                flash(f"Block {block['block_number']} mined. Nonce: {block['nonce']}", 'ok')
            except ValueError as exc:
                flash(str(exc), 'error')
        return redirect(url_for('index'))

    @app.post('/verify')
    def verify():
        try:
            result = ledger.verify_document(file_hash())
            return render_template('verify.html', result=result)
        except ValueError as exc:
            flash(str(exc), 'error')
            return redirect(url_for('index'))

    @app.get('/chain')
    def get_chain():
        chain, _, valid = snapshot()
        return jsonify(chain=chain, length=len(chain), valid=valid)

    @app.get('/transactions/get')
    def get_transactions():
        _, pending, _ = snapshot()
        return jsonify(transactions=pending)

    @app.get('/chain/download')
    def export_chain():
        chain, _, _ = snapshot()
        return Response(json.dumps({'chain': chain}, indent=2), mimetype='application/json',
                        headers={'Content-Disposition': 'attachment; filename=chain-export.json'})

    @app.post('/nodes/resolve')
    def consensus():
        if not authorized():
            flash('Replica administrator authorization failed.', 'error')
        else:
            try:
                upload = request.files.get('chain_file')
                if not upload:
                    raise ValueError('Choose a chain export.')
                candidate = json.load(upload)['chain']
                ledger.resolve_conflicts(candidate)
                flash('Replica synchronized with a longer valid chain.', 'ok')
            except (ValueError, TypeError, KeyError, RecursionError) as exc:
                flash(f'Import rejected: {exc}', 'error')
        return redirect(url_for('index'))

    @app.errorhandler(413)
    def too_large(_):
        return 'File exceeds the 8 MB request limit.', 413

    return app


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('-p', '--port', type=int, default=5001)
    parser.add_argument('--data-dir', default='data')
    parser.add_argument('--ledger', default='chain.json')
    parser.add_argument('--public-only', action='store_true')
    args = parser.parse_args()
    app = create_app(args.data_dir, args.ledger, public_only=args.public_only)
    app.run(host='127.0.0.1', port=args.port, debug=False)
