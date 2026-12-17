"""Live PyMongo automatic encryption with the real crypt_shared analyzer."""
import os
from uuid import uuid4

from bson import Binary
from pymongo import MongoClient
from pymongo.encryption import ClientEncryption
from pymongo.encryption_options import AutoEncryptionOpts
from pymongocrypt.binding import libmongocrypt_version


def main():
    version = libmongocrypt_version()
    assert 'rust.experimental' in version, version
    uri = 'mongodb://localhost:27017/?directConnection=true&serverSelectionTimeoutMS=4000'
    db = 'auto_smoke_' + uuid4().hex
    vault = db + '.vault'
    providers = {'local': {'key': bytes(range(96))}}
    with MongoClient(uri) as plain:
        try:
            with ClientEncryption(providers, vault, plain, plain.codec_options) as enc:
                key = enc.create_data_key('local')
            schema = {'bsonType': 'object', 'properties': {
                name: {'encrypt': {'bsonType': 'string', 'keyId': [key],
                                   'algorithm': 'AEAD_AES_256_CBC_HMAC_SHA_512-' + mode}}
                for name, mode in [('indexed', 'Deterministic'), ('secret', 'Random')]}}
            opts = AutoEncryptionOpts(providers, vault, key_vault_client=plain,
                                      schema_map={db + '.records': schema},
                                      crypt_shared_lib_path=os.environ['CRYPT_SHARED'],
                                      crypt_shared_lib_required=True, mongocryptd_bypass_spawn=True)
            with MongoClient(uri, auto_encryption_opts=opts) as encrypted:
                coll = encrypted[db].records
                docs = [{'_id': i, 'indexed': 'lookup', 'secret': 'private', 'plain': i} for i in range(2)]
                coll.insert_many(docs)
                raw = list(plain[db].records.find().sort('_id'))
                assert len(raw) == 2
                for row in raw:
                    for field, tag in [('indexed', 1), ('secret', 2)]:
                        value = row[field]
                        assert isinstance(value, Binary) and value.subtype == 6 and value[0] == tag
                        assert bytes(value[1:17]) == bytes(key)
                assert raw[0]['indexed'] == raw[1]['indexed'] and raw[0]['secret'] != raw[1]['secret']
                assert list(coll.find({'indexed': 'lookup'}).sort('_id')) == docs
                assert coll.find_one({'indexed': 'missing'}) is None
                assert coll.update_one({'indexed': 'lookup'}, {'$set': {'secret': 'changed'}}).modified_count == 1
                assert sum(d['secret'] == 'changed' for d in coll.find()) == 1
                assert coll.delete_many({'indexed': 'lookup'}).deleted_count == 2
                print('PASS PyMongo + crypt_shared: encrypted storage, query, update, delete and automatic decryption')
        finally:
            plain.drop_database(db)


if __name__ == '__main__':
    main()
