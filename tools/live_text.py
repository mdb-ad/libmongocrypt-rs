"""Live QE text (prefix/suffix/substring) trial against a disposable MongoDB 9.0 replica set.

Runs with the bundled C pymongocrypt as the initial reference, or with the staged
Rust candidate via PYMONGOCRYPT_LIB. A separate peer process always uses the
bundled C library to cross-query the writes. CRYPT_SHARED must point at a
9.0-compatible crypt_shared library, e.g. build/analyzer9/lib/mongo_crypt_v1.dylib.
Follows specifications/source/client-side-encryption/tests/unified/QE-Text-*.json.
"""
import os
import subprocess
import sys

from bson import Binary
from pymongo import MongoClient
from pymongo.encryption import Algorithm, ClientEncryption, QueryType, StringOpts
from pymongo.encryption_options import AutoEncryptionOpts
from pymongocrypt.binding import libmongocrypt_version

from live_qe import PROVIDERS, VAULT, replica_set
DB, COLL = 'qeTextTrial', 'notes'
# strMin/strMaxQueryLength per query type; substring additionally needs strMaxLength.
QUERY_TYPES = {'pfx': QueryType.PREFIX, 'sfx': QueryType.SUFFIX, 'sub': QueryType.SUBSTRING}
OPERATORS = {'pfx': ('$encStrStartsWith', 'prefix'), 'sfx': ('$encStrEndsWith', 'suffix'),
             'sub': ('$encStrContains', 'substring')}
MIN_QUERY = {'pfx': 2, 'sfx': 2, 'sub': 3}
MAX_QUERY = 6
MAX_LENGTH = 24  # substring strMaxLength
DOCS = [(0, 'foobar'), (1, 'FÖÓbar'), (2, 'barfoo')]


def options(path):
    lengths = {'strMinQueryLength': MIN_QUERY[path], 'strMaxQueryLength': MAX_QUERY}
    if path == 'sub':
        lengths['strMaxLength'] = MAX_LENGTH
    return StringOpts(**{OPERATORS[path][1]: lengths}, case_sensitive=False, diacritic_sensitive=False)


def field(path, qt, key_id):
    return {'path': path, 'keyId': key_id, 'bsonType': 'string',
            'queries': [{'queryType': QUERY_TYPES[qt], 'contention': 0,
                         'strMinQueryLength': MIN_QUERY[qt], 'strMaxQueryLength': MAX_QUERY,
                         'caseSensitive': False, 'diacriticSensitive': False,
                         **({'strMaxLength': MAX_LENGTH} if qt == 'sub' else {})}]}


def text_filter(path, text):
    op, arg = OPERATORS[path]
    return {'$expr': {op: {'input': f'${path}', arg: text}}}


def peer(uri):
    # A separate process prevents sharing a native crypt_shared singleton and
    # always exercises the bundled C library against the other process' writes.
    assert 'rust.experimental' not in libmongocrypt_version()
    with MongoClient(uri) as plain:
        opts = AutoEncryptionOpts(PROVIDERS, VAULT, key_vault_client=plain,
                                  crypt_shared_lib_path=os.environ['CRYPT_SHARED'],
                                  crypt_shared_lib_required=True, mongocryptd_bypass_spawn=True)
        with MongoClient(uri, auto_encryption_opts=opts) as client:
            coll = client[DB][COLL]
            coll.insert_one({'_id': 9, 'pfx': 'foobar', 'sfx': 'foobar', 'sub': 'foobar'})
            found = list(coll.find(text_filter('pfx', 'föó')).sort('_id'))
            assert [r['_id'] for r in found] == [0, 1, 9], found
            assert all(r['pfx'] in ('foobar', 'FÖÓbar') for r in found)
            assert coll.find_one(text_filter('sfx', 'rab')) is None
            assert [r['_id'] for r in coll.find(text_filter('sub', 'oba')).sort('_id')] == [
                0, 1, 9]
    print('PASS bundled C library', libmongocrypt_version(), 'cross-queried the other peer')


def enc_decodable(value):
    return isinstance(value, Binary) and value.subtype == 6


def exercise(uri, plain):
    with ClientEncryption(PROVIDERS, VAULT, plain, plain.codec_options) as enc:
        keys = {path: enc.create_data_key('local') for path in QUERY_TYPES}
        ef = {'strEncodeVersion': 1, 'fields': [field(path, path, keys[path]) for path in QUERY_TYPES]}
        plain[DB].create_collection(COLL, encryptedFields=ef)
        config = dict(kms_providers=PROVIDERS, key_vault_namespace=VAULT, key_vault_client=plain,
                      encrypted_fields_map={f'{DB}.{COLL}': ef}, mongocryptd_bypass_spawn=True)
        # Explicit phase: bypass analysis, pre-encrypt insert payloads and query tokens.
        opts = AutoEncryptionOpts(**config, bypass_query_analysis=True)
        with MongoClient(uri, auto_encryption_opts=opts) as explicit:
            coll = explicit[DB][COLL]
            for i, value in DOCS:
                doc = {'_id': i}
                for path in QUERY_TYPES:
                    doc[path] = enc.encrypt(value, Algorithm.STRING, key_id=keys[path],
                                            contention_factor=0, string_opts=options(path))
                    assert enc_decodable(doc[path]) and doc[path][0] == 11
                coll.insert_one(doc)
            rows = list(plain[DB][COLL].find().sort('_id'))
            for row in rows:
                for path in QUERY_TYPES:
                    assert enc_decodable(row[path]) and row[path][0] == 17, (path, row[path])
                assert row['__safeContent__']
            for i, value in DOCS:
                for path in QUERY_TYPES:
                    assert enc.decrypt(rows[i][path]) == value

            def query(path, text):
                qt = QUERY_TYPES[path]
                token = enc.encrypt(text, Algorithm.STRING, key_id=keys[path], query_type=qt,
                                    contention_factor=0, string_opts=options(path))
                assert enc_decodable(token) and token[0] == 18
                return list(coll.find(text_filter(path, token)).sort('_id'))

            # Prefix: matches and misses, case- and diacritic-insensitive.
            assert [r['_id'] for r in query('pfx', 'foo')] == [0, 1]
            assert [r['_id'] for r in query('pfx', 'FOO')] == [0, 1]
            assert [r['_id'] for r in query('pfx', 'föó')] == [0, 1]
            assert [r['_id'] for r in query('pfx', 'rab')] == []
            assert [r['_id'] for r in query('pfx', 'bar')] == [2]
            # Suffix: matches and misses, case- and diacritic-insensitive.
            assert [r['_id'] for r in query('sfx', 'bar')] == [0, 1]
            assert [r['_id'] for r in query('sfx', 'BAR')] == [0, 1]
            assert [r['_id'] for r in query('sfx', 'bår')] == [0, 1]
            assert [r['_id'] for r in query('sfx', 'rab')] == []
            assert [r['_id'] for r in query('sfx', 'foo')] == [2]
            # Substring: matches and misses, case- and diacritic-insensitive.
            assert [r['_id'] for r in query('sub', 'oba')] == [0, 1]
            assert [r['_id'] for r in query('sub', 'ÖBA')] == [0, 1]
            assert [r['_id'] for r in query('sub', 'foo')] == [0, 1, 2]
            assert [r['_id'] for r in query('sub', 'xyz')] == []
            print('PASS explicit text prefix/suffix/substring matches, misses, '
                  'case/diacritic-insensitive, tag 17 at rest, decrypt')

        peer_env = os.environ.copy()
        peer_env.pop('PYMONGOCRYPT_LIB', None)
        subprocess.run([sys.executable, __file__, '--peer', uri], check=True, env=peer_env,
                       timeout=60)

        # Automatic phase: discover the schema and let crypt_shared rewrite $encStr* operators.
        del config['encrypted_fields_map']
        opts = AutoEncryptionOpts(**config, crypt_shared_lib_path=os.environ['CRYPT_SHARED'],
                                  crypt_shared_lib_required=True)
        with MongoClient(uri, auto_encryption_opts=opts) as auto:
            coll = auto[DB][COLL]
            coll.insert_one({'_id': 3, 'pfx': 'foobar', 'sfx': 'foobar', 'sub': 'foobar'})
            found = list(coll.find(text_filter('pfx', 'foo')).sort('_id'))
            assert [r['_id'] for r in found] == [0, 1, 3, 9], found
            assert all(r['pfx'] in ('foobar', 'FÖÓbar') for r in found)
            assert coll.find_one(text_filter('pfx', 'rab')) is None
            assert [r['_id'] for r in coll.find(text_filter('sfx', 'bar')).sort('_id')] == [
                0, 1, 3, 9]
            assert coll.find_one(text_filter('sfx', 'oof')) is None
            assert [r['_id'] for r in coll.find(text_filter('sub', 'oba')).sort('_id')] == [
                0, 1, 3, 9]
            assert coll.find_one(text_filter('sub', 'xyz')) is None
            assert coll.update_one(text_filter('pfx', 'foo'),
                                   {'$set': {'pfx': 'bazqux', 'sfx': 'bazqux', 'sub': 'bazqux'}}
                                   ).modified_count == 1
            assert coll.find_one(text_filter('pfx', 'baz'))['sub'] == 'bazqux'
            assert coll.delete_one(text_filter('sub', 'qux')).deleted_count == 1
            print('PASS automatic text insert, prefix/suffix/substring matches and misses, '
                  'update, delete')


if __name__ == '__main__':
    if sys.argv[1:2] == ['--peer']:
        peer(sys.argv[2])
        sys.exit(0)
    assert 'CRYPT_SHARED' in os.environ, 'set CRYPT_SHARED to the 9.0 mongo_crypt_v1.dylib'
    print('Library:', libmongocrypt_version(), flush=True)
    with replica_set('9.0') as (uri, client):
        exercise(uri, client)
