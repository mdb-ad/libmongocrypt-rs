"""Local equality QE trial against a disposable MongoDB replica set."""
import os
import socket
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from bson import Binary
from pymongo import MongoClient
from pymongo.encryption import Algorithm, ClientEncryption, QueryType
from pymongo.encryption_options import AutoEncryptionOpts
from pymongocrypt.binding import libmongocrypt_version

ROOT = Path(__file__).resolve().parent
PROVIDERS = {'local': {'key': bytes(range(96))}}
VAULT = 'qeTrial.keys'


def peer(uri):
    # A separate process prevents sharing a native crypt_shared singleton.
    assert 'rust.experimental' not in libmongocrypt_version()
    with MongoClient(uri) as plain:
        opts = AutoEncryptionOpts(PROVIDERS, VAULT, key_vault_client=plain,
                                  crypt_shared_lib_path=os.environ['CRYPT_SHARED'],
                                  crypt_shared_lib_required=True, mongocryptd_bypass_spawn=True)
        with MongoClient(uri, auto_encryption_opts=opts) as client:
            coll = client.qeTrial.records
            assert [(d['_id'], d['note']) for d in coll.find({'category': 'red'}).sort('_id')] == [
                (0, 'private'), (2, 'private')]
            coll.insert_one({'_id': 4, 'category': 'red', 'note': 'from C'})
    print('PASS bundled C library', libmongocrypt_version(), 'queried Rust writes and inserted a peer record')


@contextmanager
def replica_set(version='8.0', *, test_commands=False):
    mongod = ROOT.parent / 'mongodb-binaries' / version / 'bin/mongod'
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    host = f'localhost:{port}'
    uri = f'mongodb://{host}/?replicaSet=qeTrial&serverSelectionTimeoutMS=12000'
    with tempfile.TemporaryDirectory(dir=ROOT / 'build') as data:
        log = Path(data) / 'mongod.log'
        proc = subprocess.Popen([mongod, '--dbpath', data, '--logpath', log, '--port', str(port),
                                 '--bind_ip', '127.0.0.1', '--replSet', 'qeTrial', '--oplogSize', '64',
                                 '--setParameter', 'shutdownTimeoutMillisForSignaledShutdown=100',
                                 *(['--setParameter', 'enableTestCommands=1'] if test_commands else [])])
        try:
            with MongoClient(host, directConnection=True, serverSelectionTimeoutMS=10000) as bootstrap:
                bootstrap.admin.command('replSetInitiate', {'_id': 'qeTrial', 'members': [{'_id': 0, 'host': host}]})
            with MongoClient(uri) as client:
                print('Local replica set:', client.server_info()['version'], flush=True)
                yield uri, client
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            elif log.exists():
                print(log.read_text()[-1500:])


def exercise(uri, plain):
    vault, providers = VAULT, PROVIDERS
    with ClientEncryption(providers, vault, plain, plain.codec_options) as enc:
        indexed = enc.create_data_key('local')
        unindexed = enc.create_data_key('local')
        ef = {'fields': [
            {'path': 'category', 'keyId': indexed, 'bsonType': 'string',
             'queries': {'queryType': 'equality', 'contention': 2}},
            {'path': 'note', 'keyId': unindexed, 'bsonType': 'string'}]}
        db = plain.qeTrial
        db.create_collection('records', encryptedFields=ef)
        config = dict(kms_providers=providers, key_vault_namespace=vault, key_vault_client=plain,
                      encrypted_fields_map={'qeTrial.records': ef}, mongocryptd_bypass_spawn=True)
        # Explicit payloads still require encryptionInformation when sent to mongod.
        opts = AutoEncryptionOpts(**config, bypass_query_analysis=True)
        with MongoClient(uri, auto_encryption_opts=opts) as explicit:
            coll = explicit.qeTrial.records
            for i, category in enumerate(['red', 'blue', 'red']):
                write = enc.encrypt(category, Algorithm.INDEXED, key_id=indexed, contention_factor=2)
                note = enc.encrypt('private', Algorithm.UNINDEXED, key_id=unindexed)
                assert write[0] == 11 and note[0] == 16
                coll.insert_one({'_id': i, 'category': write, 'note': note})
            query = enc.encrypt('red', Algorithm.INDEXED, key_id=indexed, contention_factor=2,
                                query_type=QueryType.EQUALITY)
            assert query[0] == 12
            matches = list(coll.find({'category': query}).sort('_id'))
            assert [r['_id'] for r in matches] == [0, 2]
            assert all(r['category'] == 'red' and r['note'] == 'private' for r in matches)
            rows = list(db.records.find().sort('_id'))
            for row in rows:
                for field, tag in [('category', 14), ('note', 16)]:
                    value = row[field]
                    assert isinstance(value, Binary) and value.subtype == 6 and value[0] == tag
                assert row['__safeContent__']
            assert rows[0]['category'] != rows[2]['category']
            assert enc.decrypt(rows[0]['category']) == 'red'
            print('PASS explicit equality with contention, randomized storage and unindexed decryption')

        peer_env = os.environ.copy()
        peer_env.pop('PYMONGOCRYPT_LIB', None)
        subprocess.run([sys.executable, __file__, '--peer', uri], check=True, env=peer_env, timeout=60)
        # Discover the schema from the server on a new client as well.
        del config['encrypted_fields_map']
        opts = AutoEncryptionOpts(**config, crypt_shared_lib_path=os.environ['CRYPT_SHARED'],
                                  crypt_shared_lib_required=True)
        with MongoClient(uri, auto_encryption_opts=opts) as auto:
            coll = auto.qeTrial.records
            coll.insert_one({'_id': 3, 'category': 'red', 'note': 'automatic'})
            found = list(coll.find({'category': 'red'}).sort('_id'))
            assert [r['_id'] for r in found] == [0, 2, 3, 4] and found[-1]['note'] == 'from C'
            assert coll.find_one({'category': 'green'}) is None
            assert coll.update_one({'category': 'blue'}, {'$set': {'category': 'green'}}).modified_count == 1
            assert coll.find_one({'category': 'green'})['_id'] == 1
            assert coll.delete_many({'category': 'red'}).deleted_count == 4
            assert coll.find_one({'category': 'red'}) is None
            print('PASS automatic QE insert, equality matches/nonmatches, update, delete')


if __name__ == '__main__':
    if sys.argv[1:2] == ['--peer']:
        peer(sys.argv[2])
        sys.exit(0)
    assert 'rust.experimental' in libmongocrypt_version(), 'expected the staged Rust candidate'
    print('Library:', libmongocrypt_version(), flush=True)
    with replica_set() as (uri, client):
        exercise(uri, client)
