"""Read historical fixtures from an ordinary collection with unmodified PyMongo."""
from bson import BSON
from pymongo import MongoClient
from pymongo.encryption import ClientEncryption
from pymongo.encryption_options import AutoEncryptionOpts
from pymongo.errors import EncryptionError
from pymongocrypt.binding import libmongocrypt_version

from legacy_probe import LEGACY, KEYS, fixture, mixed, tamper
from live_qe import replica_set


def exercise(uri, plain):
    providers = {'local': {'key': bytes(96)}}
    vault = 'legacyTrial.keys'
    db = plain.legacyTrial
    db.keys.insert_many([BSON(raw).decode() for raw in KEYS.values()])
    # Store pre-existing bytes as-is. A modern server should not be asked to
    # process an obsolete QE insert/update payload as a new encrypted write.
    sealed, expected = mixed()
    indexed = fixture('IndexedEqualityEncryptedValue')
    db.archive.insert_many([
        {'_id': 1, 'value': indexed},
        {'_id': 2, 'value': sealed},
        {'_id': 3, 'value': [indexed, tamper(indexed)]},
    ])
    opts = AutoEncryptionOpts(providers, vault, key_vault_client=plain, bypass_auto_encryption=True)
    with MongoClient(uri, auto_encryption_opts=opts) as client:
        archive = client.legacyTrial.archive
        assert archive.find_one(1)['value'] == 'value123'
        assert archive.find_one(2)['value'] == expected
        try:
            archive.find_one(3)
        except EncryptionError as exc:
            assert 'HMAC validation failure' in str(exc), exc
        else:
            raise AssertionError('driver accepted a corrupt legacy reply')
        assert archive.find_one(1)['value'] == 'value123'
    with ClientEncryption(providers, vault, plain, plain.codec_options) as enc:
        for name, (_, value) in LEGACY.items():
            assert enc.decrypt(fixture(name)) == value
    assert db.archive.find_one(2)['value'] == sealed
    print('PASS PyMongo: archived QE v1, mixed replies, authentication failure and recovery')


if __name__ == '__main__':
    print('Library:', libmongocrypt_version(), flush=True)
    with replica_set() as (uri, client):
        exercise(uri, client)
