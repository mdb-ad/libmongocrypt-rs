"""Local range QE trial against a disposable MongoDB 8.0 replica set."""
import os
import datetime
import subprocess
import sys

from bson import Binary, Decimal128, Int64
from pymongo import MongoClient
from pymongo.encryption import Algorithm, ClientEncryption, QueryType, RangeOpts
from pymongo.encryption_options import AutoEncryptionOpts

from live_qe import PROVIDERS, VAULT, replica_set
from pymongocrypt.binding import libmongocrypt_version

# The explicit driver and the server's queries document must use the same
# domain, sparsity and trim factor for prefix tokens to be interoperable.
DOMAIN = dict(min=-100, max=100, sparsity=Int64(2))
RANGE_OPTS = RangeOpts(**DOMAIN, trim_factor=1)


def peer(uri):
    # A separate process prevents sharing a native crypt_shared singleton.
    assert 'rust.experimental' not in libmongocrypt_version()
    with MongoClient(uri) as plain:
        opts = AutoEncryptionOpts(PROVIDERS, VAULT, key_vault_client=plain,
                                  crypt_shared_lib_path=os.environ['CRYPT_SHARED'],
                                  crypt_shared_lib_required=True, mongocryptd_bypass_spawn=True)
        with MongoClient(uri, auto_encryption_opts=opts) as client:
            coll = client.qeTrial.rangeRecords
            found = list(coll.find({'value': {'$gte': -1, '$lt': 50}}).sort('_id'))
            assert [(r['_id'], r['value']) for r in found] == [(1, -1), (2, 0), (3, 10)], found
            coll.insert_one({'_id': 5, 'value': 20})
    print('PASS bundled C library', libmongocrypt_version(), 'ran range queries on Rust writes')


def exercise(uri, plain):
    vault, providers = VAULT, PROVIDERS
    with ClientEncryption(providers, vault, plain, plain.codec_options) as enc:
        key = enc.create_data_key('local')
        ef = {'fields': [
            {'path': 'value', 'keyId': key, 'bsonType': 'int',
             'queries': {'queryType': 'range', 'contention': Int64(2), 'trimFactor': 1, **DOMAIN}}]}
        db = plain.qeTrial
        db.create_collection('rangeRecords', encryptedFields=ef)
        config = dict(kms_providers=providers, key_vault_namespace=vault, key_vault_client=plain,
                      encrypted_fields_map={'qeTrial.rangeRecords': ef}, mongocryptd_bypass_spawn=True)
        # Explicit payloads still require encryptionInformation when sent to mongod.
        opts = AutoEncryptionOpts(**config, bypass_query_analysis=True)
        with MongoClient(uri, auto_encryption_opts=opts) as explicit:
            coll = explicit.qeTrial.rangeRecords
            values = [-50, -1, 0, 10, 50]
            for i, value in enumerate(values):
                write = enc.encrypt(value, Algorithm.RANGE, key_id=key, contention_factor=2,
                                    range_opts=RANGE_OPTS)
                coll.insert_one({'_id': i, 'value': write})
            qt, cf = QueryType.RANGE, 2

            def expr(low_op=None, low=None, high_op=None, high=None):
                parts = []
                if low_op:
                    parts.append({'value': {low_op: low}})
                if high_op:
                    parts.append({'value': {high_op: high}})
                return {'$and': parts}

            inq = enc.encrypt_expression(expr('$gte', 0, '$lte', 50), Algorithm.RANGE,
                                         key_id=key, query_type=qt, contention_factor=cf,
                                         range_opts=RANGE_OPTS)
            assert [r['_id'] for r in coll.find(inq).sort('_id')] == [2, 3, 4]
            # Exclusive bounds.
            exq = enc.encrypt_expression(expr('$gt', 0, '$lt', 50), Algorithm.RANGE,
                                         key_id=key, query_type=qt, contention_factor=cf,
                                         range_opts=RANGE_OPTS)
            assert [r['_id'] for r in coll.find(exq).sort('_id')] == [3]
            # Open-ended range.
            openq = enc.encrypt_expression(expr('$lt', 0), Algorithm.RANGE,
                                           key_id=key, query_type=qt, contention_factor=cf,
                                           range_opts=RANGE_OPTS)
            assert [r['_id'] for r in coll.find(openq).sort('_id')] == [0, 1]
            # Empty match.
            noneq = enc.encrypt_expression(expr('$gte', 60, '$lte', 70), Algorithm.RANGE,
                                           key_id=key, query_type=qt, contention_factor=cf,
                                           range_opts=RANGE_OPTS)
            assert list(coll.find(noneq)) == []
            # Stored ciphertext is an encrypted payload, not plaintext.
            row = db.rangeRecords.find_one({'_id': 0})
            value = row['value']
            assert isinstance(value, Binary) and value.subtype == 6 and value[0] == 15
            assert row['__safeContent__']
            # Decrypt round trip including negatives.
            assert [enc.decrypt(db.rangeRecords.find_one({'_id': i})['value']) for i in range(5)] == values
            print('PASS explicit range: inclusive/exclusive, open-ended, empty match, tag, decryption')

        # Optional cross-query peer: only meaningful when this run used the Rust
        # candidate, so the bundled-C peer can query Rust-written ciphertexts.
        if 'rust.experimental' in libmongocrypt_version():
            peer_env = os.environ.copy()
            peer_env.pop('PYMONGOCRYPT_LIB', None)
            subprocess.run([sys.executable, __file__, '--peer', uri], check=True, env=peer_env, timeout=60)

        # Discover the server-side schema from a fresh client.
        del config['encrypted_fields_map']
        opts = AutoEncryptionOpts(**config, crypt_shared_lib_path=os.environ['CRYPT_SHARED'],
                                  crypt_shared_lib_required=True)
        with MongoClient(uri, auto_encryption_opts=opts) as auto:
            coll = auto.qeTrial.rangeRecords
            if 'rust.experimental' not in libmongocrypt_version():
                coll.insert_one({'_id': 5, 'value': 20})
            coll.insert_one({'_id': 8, 'value': -25})
            found = list(coll.find({'value': {'$gte': -1, '$lte': 50}}).sort('_id'))
            assert [(r['_id'], r['value']) for r in found] == [(1,-1),(2,0),(3,10),(4,50),(5,20)], found
            with_negative = list(coll.find({'value': {'$gte': -25, '$lte': 50}}).sort('_id'))
            assert [r['value'] for r in with_negative] == [-1,0,10,50,20,-25]
            assert list(coll.find({'value': {'$gt': 50}})) == []
            assert list(coll.find({'value': {'$gt': 10, '$lte': 20}}).sort('_id'))[0]['_id'] == 5
            assert coll.update_one({'value': {'$gte': 40, '$lte': 60}},
                                   {'$set': {'value': 75}}).modified_count == 1
            assert coll.find_one({'_id': 4})['value'] == 75
            assert coll.find_one({'value': {'$gte': 75, '$lte': 75}})['_id'] == 4
            assert coll.delete_many({'value': {'$lt': 0}}).deleted_count == 3
            assert coll.find_one({'value': {'$lt': 0, '$gte': -25}}) is None
            print('PASS automatic range QE insert, matches/nonmatches, update, delete')

        # Exercise all the other BSON range domains using real query analysis.
        def date(n):
            return datetime.datetime(1970, 1, 1) + datetime.timedelta(milliseconds=n)

        for typ, cast in [('long', Int64), ('date', date), ('double', float), ('decimal', Decimal128)]:
            def value(n):
                return cast(str(n)) if typ == 'decimal' else cast(n)
            precision = typ in ('double', 'decimal')
            queries = {'queryType': 'range', 'contention': Int64(0), 'sparsity': Int64(2),
                       'min': value(-100), 'max': value(100)}
            if precision:
                queries['precision'] = 2
            name = 'range_' + typ
            key = enc.create_data_key('local')
            db.create_collection(name, encryptedFields={'fields': [
                {'path': 'n', 'keyId': key, 'bsonType': typ, 'queries': queries}]})
            with MongoClient(uri, auto_encryption_opts=opts) as client:
                c = client.qeTrial[name]
                samples = [-100, -1.25 if precision else -1, 0, 1.25 if precision else 1, 100]
                c.insert_many([{'_id': i, 'n': value(n)} for i, n in enumerate(samples)])
                for op, boundary in [('$gte', 0), ('$lt', 0), ('$gt', -100), ('$lte', 100)]:
                    expected = {'$gte': [2, 3, 4], '$lt': [0, 1], '$gt': [1, 2, 3, 4], '$lte': [0, 1, 2, 3, 4]}
                    found = list(c.find({'n': {op: value(boundary)}}).sort('_id'))
                    assert [row['_id'] for row in found] == expected[op], (typ, op, found)
                    assert all(row['n'] == value(samples[row['_id']]) for row in found)
            print('PASS live range domain:', typ)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--peer']:
        peer(sys.argv[2])
        sys.exit(0)
    assert os.environ.get('CRYPT_SHARED'), 'set CRYPT_SHARED to the real mongocrypt shared library'
    print('Library:', libmongocrypt_version(), flush=True)
    with replica_set() as (uri, client):
        exercise(uri, client)
