"""Run the official CSFLE corpus for configured providers under both schema sources."""
import base64
from collections import Counter
from copy import deepcopy

from bson import json_util
from pymongo import MongoClient
from pymongo.encryption import Algorithm, ClientEncryption
from pymongo.encryption_options import AutoEncryptionOpts
from pymongo.errors import EncryptionError

from compat_audit import BUILD, SERVER, SPECS

ALGORITHMS = {'det': Algorithm.AEAD_AES_256_CBC_HMAC_SHA_512_Deterministic,
              'rand': Algorithm.AEAD_AES_256_CBC_HMAC_SHA_512_Random}


def load(name):
    return json_util.loads((SPECS.parent / 'corpus' / (name + '.json')).read_text(),
                           json_options=json_util.JSONOptions(tz_aware=False))


def exercise(uri, aws=None, cloud=None, *, kms_tls_options=None):
    providers = {**(cloud or {}), 'local': {'key': base64.b64decode(
        'Mng0NCt4ZHVUYUJCa1kxNkVyNUR1QURhZ2h2UzR2d2RrZzh0cFBwM3R6NmdWMDFBMUN3YkQ'
        '5aXRRMkhGRGdQV09wOGVNYUMxT2k3NjZKelhaQmRCZGJkTXVyZG9uSjFk')}}
    if aws is not None:
        providers['aws'] = aws
    keys = {p: load('corpus-key-' + p) for p in providers}
    # PyMongo does not represent the deprecated BSON Symbol or DBPointer
    # wire types. Exclude them rather than counting converted values as tests.
    corpus = load('corpus')
    fields = {k: v for k, v in corpus.items() if isinstance(v, dict) and v['kms'] in providers
              and v['type'] not in ('symbol', 'dbPointer')}
    assert {v['kms'] for v in fields.values()} == set(providers)
    metadata = {'_id'} | {'altname_' + p for p in providers}
    original = {k: v for k, v in corpus.items() if k in fields or k in metadata}
    schema = load('corpus-schema')
    schema['properties'] = {k: v for k, v in schema['properties'].items() if k in original}
    expected = load('corpus-encrypted')
    analyzer = BUILD / {'9.0': 'analyzer9', '8.0': 'analyzer'}[SERVER] / 'lib/mongo_crypt_v1.dylib'
    results = {}
    with MongoClient(uri, timeoutMS=30000) as plain:
        plain.keyvault.datakeys.insert_many(list(keys.values()))
        for mode in ('remote', 'local'):
            plain.db.coll.drop()
            coll = plain.db.create_collection('coll', validator={'$jsonSchema': schema})
            opts = AutoEncryptionOpts(providers, 'keyvault.datakeys', key_vault_client=plain,
                                      kms_tls_options=kms_tls_options,
                                      schema_map={'db.coll': schema} if mode == 'local' else None,
                                      crypt_shared_lib_path=str(analyzer), crypt_shared_lib_required=True,
                                      mongocryptd_bypass_spawn=True)
            with MongoClient(uri, auto_encryption_opts=opts, timeoutMS=30000) as auto, \
                    ClientEncryption(providers, 'keyvault.datakeys', plain, plain.codec_options,
                                     kms_tls_options=kms_tls_options) as enc:
                counts = Counter()
                outgoing = deepcopy(original)
                for name, case in fields.items():
                    counts[case['kms']] += 1
                    if case['method'] == 'auto':
                        counts['automatic'] += 1
                        continue
                    assert case['method'] == 'explicit' and case['identifier'] in ('id', 'altname')
                    kms = case['kms']
                    selector = {'key_id': keys[kms]['_id']} if case['identifier'] == 'id' else {'key_alt_name': kms}
                    try:
                        value = enc.encrypt(case['value'], ALGORITHMS[case['algo']], **selector)
                    except EncryptionError:
                        if case['allowed']:
                            raise
                        counts['explicit_rejected'] += 1
                    else:
                        assert case['allowed'], name
                        counts['explicit_encrypted'] += 1
                        outgoing[name]['value'] = value
                auto.db.coll.insert_one(outgoing)
                assert auto.db.coll.find_one() == original
                stored = coll.find_one()
                for name, case in fields.items():
                    actual = stored[name]['value']
                    if not case['allowed']:
                        assert actual == case['value'], name
                        counts['unchanged'] += 1
                        continue
                    reference = expected[name]['value']
                    assert actual.subtype == reference.subtype == 6
                    assert (actual == reference) == (case['algo'] == 'det'), name
                    assert enc.decrypt(actual) == enc.decrypt(reference) == case['value'], name
                    counts[case['algo']] += 1
                results[mode] = dict(counts)
    return results
