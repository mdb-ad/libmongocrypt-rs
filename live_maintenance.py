"""QE state maintenance (compact/cleanup) trial against a disposable replica set."""
import os

from bson import Int64
from pymongo import MongoClient
from pymongo.encryption import ClientEncryption
from pymongo.encryption_options import AutoEncryptionOpts

from live_qe import PROVIDERS, VAULT, replica_set
from pymongocrypt.binding import libmongocrypt_version

DOMAIN = dict(min=-100, max=100, sparsity=Int64(2))


def encrypted_fields(enc):
    cat_key = enc.create_data_key('local')
    val_key = enc.create_data_key('local')
    note_key = enc.create_data_key('local')
    return {'fields': [
        {'path': 'category', 'keyId': cat_key, 'bsonType': 'string',
         'queries': {'queryType': 'equality', 'contention': 2}},
        {'path': 'value', 'keyId': val_key, 'bsonType': 'int',
         'queries': {'queryType': 'range', 'contention': 2, 'trimFactor': 1, **DOMAIN}},
        {'path': 'note', 'keyId': note_key, 'bsonType': 'string'}]}


def state_stats(db):
    """Count the ESC/ECOC documents with an unencrypted client."""
    stats = {}
    for suffix, coll in [('esc', db['enxcol_.maint.esc']), ('ecoc', db['enxcol_.maint.ecoc'])]:
        stats[suffix] = coll.count_documents({})
    return stats


def auto_client(uri, plain, ef=None):
    opts = AutoEncryptionOpts(kms_providers=PROVIDERS, key_vault_namespace=VAULT,
                              key_vault_client=plain, encrypted_fields_map={'qeMaint.maint': ef} if ef else None,
                              crypt_shared_lib_path=os.environ['CRYPT_SHARED'],
                              crypt_shared_lib_required=True, mongocryptd_bypass_spawn=True)
    return MongoClient(uri, auto_encryption_opts=opts)


def exercise(uri, plain):
    with ClientEncryption(PROVIDERS, VAULT, plain, plain.codec_options) as enc:
        ef = encrypted_fields(enc)
        plain.qeMaint.create_collection('maint', encryptedFields=ef)

        with auto_client(uri, plain, ef) as client:
            coll = client.qeMaint.maint
            # Seed: categories with contention so updates/deletes accrue stale ECOC tags.
            for i, (category, value) in enumerate([('red', -50), ('blue', 0), ('red', 10),
                                                   ('green', 50), ('red', -1)]):
                coll.insert_one({'_id': i, 'category': category, 'value': value, 'note': 'seed'})
            assert [r['_id'] for r in coll.find({'category': 'red'}).sort('_id')] == [0, 2, 4]
            found = [r['_id'] for r in coll.find({'value': {'$gte': -1, '$lt': 50}}).sort('_id')]
            assert found == [1, 2, 4], found  # values 0, 10, -1
            print('before maintenance:', state_stats(plain.qeMaint))

            # Updates and deletes generate stale indexed state awaiting compaction.
            assert coll.update_one({'_id': 0}, {'$set': {'category': 'green', 'value': 20}}).modified_count == 1
            assert coll.update_one({'category': 'blue'}, {'$set': {'category': 'red'}}).modified_count == 1
            assert coll.delete_one({'_id': 3, 'category': 'green'}).deleted_count == 1
            assert coll.delete_one({'value': {'$gte': 10, '$lte': 10}}).deleted_count == 1
            # Still consistent after churn.
            assert sorted(r['_id'] for r in coll.find({'category': 'red'})) == [1, 4]
            got = [r['_id'] for r in coll.find({'value': {'$gt': 0}}).sort('_id')]
            assert got == [0], got  # values 20 (id 0), 0 (id 1), -1 (id 4)
            stats_mid = state_stats(plain.qeMaint)
            print('after updates/deletes:', stats_mid)
            assert stats_mid['esc'] > 0 and stats_mid['ecoc'] > 0

            # Compact: folds stale tags, preserves live state.
            out = client.qeMaint.command({'compactStructuredEncryptionData': 'maint'})
            assert out['ok'] == 1, out
            stats_compact = state_stats(plain.qeMaint)
            print('after compact:', stats_compact)
            assert stats_compact['ecoc'] < stats_mid['ecoc']
            assert [r['_id'] for r in coll.find({'category': 'red'}).sort('_id')] == [1, 4]
            assert [r['_id'] for r in coll.find({'value': {'$gte': 0}}).sort('_id')] == [0, 1]
            coll.insert_one({'_id': 10, 'category': 'red', 'value': -2, 'note': 'post-compact'})
            assert sorted(r['_id'] for r in coll.find({'category': 'red'})) == [1, 4, 10]
            before_cleanup = state_stats(plain.qeMaint)
            assert before_cleanup['ecoc'] > 0
            # Cleanup must retain the indexed records and their query results.
            # A fresh client must discover the schema and reload the three keys.
            with auto_client(uri, plain) as fresh:
                out = fresh.qeMaint.command({'cleanupStructuredEncryptionData': 'maint'})
            assert out['ok'] == 1, out
            stats_clean = state_stats(plain.qeMaint)
            print('after cleanup:', stats_clean)
            assert stats_clean['ecoc'] == 0, stats_clean
            assert sorted(r['_id'] for r in coll.find({'category': 'red'})) == [1, 4, 10]
            assert sorted(r['_id'] for r in coll.find({'value': {'$lt': 0}})) == [4, 10]
            assert coll.find_one({'_id': 10})['note'] == 'post-compact'

            # State transparently rebuilds for subsequent writes and queries.
            coll.insert_one({'_id': 11, 'category': 'red', 'value': 5, 'note': 'rebuilt'})
            assert sorted(r['_id'] for r in coll.find({'category': 'red'})) == [1, 4, 10, 11]
            assert [r['_id'] for r in coll.find({'value': {'$gt': 0, '$lt': 6}})] == [11]
            assert coll.find_one({'category': 'blue'}) is None
            stats_rebuilt = state_stats(plain.qeMaint)
            print('after rebuild:', stats_rebuilt)
            assert stats_rebuilt['ecoc'] > 0
            assert coll.delete_many({}).deleted_count == 5
            assert client.qeMaint.command({'cleanupStructuredEncryptionData': 'maint'})['ok'] == 1
            assert coll.find_one({}) is None and state_stats(plain.qeMaint)['ecoc'] == 0
            print('PASS compact and cleanup preserved live queries, post-maintenance writes, empty cleanup')


if __name__ == '__main__':
    print('Library:', libmongocrypt_version(), flush=True)
    with replica_set() as (uri, client):
        exercise(uri, client)
