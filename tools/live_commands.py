"""Exercise automatic QE command construction with PyMongo and MongoDB 9.0."""
import os
import subprocess
import sys

from pymongo import MongoClient
from pymongo.encryption import ClientEncryption
from pymongo.encryption_options import AutoEncryptionOpts
from pymongo.errors import EncryptionError

from compat_audit import BUILD, RUST, image
from live_qe import PROVIDERS, VAULT, replica_set


def exercise(peer):
    image(peer)
    with replica_set('9.0') as (uri, plain):
        db = plain.qeTrial
        configs = {}
        with ClientEncryption(PROVIDERS, VAULT, plain, plain.codec_options) as enc:
            for name in ('orders', 'items'):
                config = {'fields': [{'path': 'secret', 'bsonType': 'string',
                                      'keyId': enc.create_data_key('local'),
                                      'queries': {'queryType': 'equality', 'contention': 0}}]}
                db.create_collection(name, encryptedFields=config)
                configs[f'qeTrial.{name}'] = config
        opts = dict(key_vault_client=plain, mongocryptd_bypass_spawn=True,
                    crypt_shared_lib_path=str(BUILD / 'analyzer9/lib/mongo_crypt_v1.dylib'),
                    crypt_shared_lib_required=True)
        # PyMongo's high-level client.bulk_write rejects auto-encryption. Use
        # the public command API and a local map (the driver lacks state 8).
        local = AutoEncryptionOpts(PROVIDERS, VAULT, encrypted_fields_map=configs, **opts)
        with MongoClient(uri, auto_encryption_opts=local) as client:
            def bulk(ops):
                return client.admin.command({'bulkWrite': 1, 'ops': ops, 'nsInfo': [{'ns': 'qeTrial.items'}]})

            result = bulk([{'insert': 0, 'document': {'_id': i, 'secret': color}}
                           for i, color in enumerate(('red', 'blue'))])
            assert result['nInserted'] == 2 and not result['nErrors'], result
            assert db.items.find_one(0)['secret'][0] == 14
            replacement = {'update': 0, 'filter': {'secret': 'red'},
                           'updateMods': {'_id': 0, 'secret': 'green'}, 'multi': False}
            result = bulk([replacement])
            assert result['nModified'] == 1 and not result['nErrors'], result
            assert client.qeTrial.items.find_one({'secret': 'green'})['_id'] == 0
            try:
                bulk([replacement, replacement.copy()])
            except EncryptionError as exc:
                assert 'Only insert is supported' in str(exc), exc
            else:
                raise AssertionError('multiple replacements accepted')
            client.qeTrial.orders.insert_one({'_id': 10, 'item': 0, 'secret': 'order'})
            print('PASS bulkWrite: two inserts, indexed replacement, multiple replacement rejection')

        remote = AutoEncryptionOpts(PROVIDERS, VAULT, **opts)
        with MongoClient(uri, auto_encryption_opts=remote) as client:
            orders = client.qeTrial.orders
            lookup = {'$lookup': {'from': 'items', 'localField': 'item', 'foreignField': '_id', 'as': 'matches'}}
            for value in ('order', 'missing'):
                rows = list(orders.aggregate([lookup, {'$match': {'secret': value}}]))
                if value == 'order':
                    assert len(rows) == 1 and rows[0]['secret'] == 'order'
                    assert rows[0]['matches'][0]['secret'] == 'green'
                else:
                    assert not rows
            print('PASS $lookup: two discovered schemas, indexed match/miss and nested decryption')
            plan = client.qeTrial.command({'explain': {'find': 'items', 'filter': {'secret': 'green'}},
                                           'verbosity': 'executionStats'})
            assert plan['executionStats']['nReturned'] == 1
            print('PASS explain: indexed filter with execution statistics')


if __name__ == '__main__':
    if len(sys.argv) == 2:
        exercise(sys.argv[1])
    else:
        for peer in ('c', 'rust'):
            env = os.environ.copy()
            env.pop('PYMONGOCRYPT_LIB', None)
            if peer == 'rust':
                env['PYMONGOCRYPT_LIB'] = str(RUST)
            subprocess.run([sys.executable, __file__, peer], check=True, env=env)
