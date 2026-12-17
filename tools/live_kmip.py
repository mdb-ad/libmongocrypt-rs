"""Local mTLS KMIP tests using the Evergreen server, two libraries and PyMongo."""
import json
import os
import subprocess
import sys

from pymongo import MongoClient
from pymongo.encryption import ClientEncryption, Algorithm
from pymongo.uri_parser import parse_uri

from aws_corpus import exercise as corpus
from compat_audit import BUILD, RUST, SERVER, SPECS, image, run_documents
from kmip_server import server, X509
from live_qe import replica_set

VAULT = 'kmipTrial.keys'
DET = Algorithm.AEAD_AES_256_CBC_HMAC_SHA_512_Deterministic


def interop(peer, uri, endpoint, phase):
    image(peer)
    providers = {'kmip': {'endpoint': endpoint}, 'kmip:other': {'endpoint': endpoint},
                 'local': {'key': bytes(96)}}
    tls = {p: {'tlsCAFile': str(X509 / 'ca.pem'), 'tlsCertificateKeyFile': str(X509 / 'client.pem')}
           for p in ('kmip', 'kmip:other')}
    with MongoClient(uri, timeoutMS=30000) as plain:
        db = plain.kmipTrial

        def fresh():
            return ClientEncryption(providers, VAULT, plain, plain.codec_options, kms_tls_options=tls)

        if phase == 'write':
            with fresh() as enc:
                for delegated in (False, True):
                    name = 'kmip:other' if delegated else 'kmip'
                    master = {'delegated': delegated}
                    for supplied in (False, True):
                        alias = f'{peer}-{delegated}-{supplied}'
                        uid = enc.create_data_key(name, master_key=master.copy(), key_alt_names=[alias])
                        key = db.keys.find_one(uid)
                        assert len(key['keyMaterial']) == (128 if delegated else 160)
                        stored = key['masterKey']
                        assert stored['provider'] == name and stored.get('delegated', False) == delegated
                        if supplied:
                            assert stored['keyId'] == master['keyId'] and stored['endpoint'] == endpoint
                        else:
                            master.update(keyId=stored['keyId'], endpoint=endpoint)
                        value = enc.encrypt(alias, DET, key_alt_name=alias)
                        db.samples.insert_one({'_id': alias, 'uid': uid, 'value': value})
        else:
            def check():
                with fresh() as enc:
                    rows = list(db.samples.find())
                    assert len(rows) == 8
                    for row in rows:
                        assert enc.decrypt(row['value']) == row['_id']
                        assert enc.encrypt(row['_id'], DET, key_id=row['uid']) == row['value']
            check()
            if phase == 'rewrap':
                for provider, master in [('local', None), ('kmip', {}), ('kmip:other', {'delegated': True})]:
                    with fresh() as enc:
                        result = enc.rewrap_many_data_key({}, provider=provider, master_key=master)
                        assert result.bulk_write_result.modified_count == 8
                    assert db.keys.count_documents({'masterKey.provider': provider}) == 8
                    check()
        print('PASS', peer, phase, flush=True)


def specs(peer, uri, endpoint):
    image(peer)
    os.environ.update(FLE_KMIP_ENDPOINT=endpoint, CA_PEM=str(X509 / 'ca.pem'),
                      CLIENT_PEM=str(X509 / 'client.pem'))
    docs = {}
    for stem in ('kmipKMS', 'createDataKey', 'namedKMS-createDataKey'):
        path = SPECS / 'unified' / (stem + '.json')
        doc = json.loads(path.read_text())
        if stem != 'kmipKMS':
            doc['tests'] = [case for case in doc['tests'] if
                            case['operations'][0]['arguments']['kmsProvider'].split(':')[0] == 'kmip']
            for entity in doc['createEntities']:
                if 'clientEncryption' in entity:
                    opts = entity['clientEncryption']['clientEncryptionOpts']
                    opts['kmsProviders'] = {k: v for k, v in opts['kmsProviders'].items() if k.startswith('kmip')}
        docs[path] = doc
    results = run_documents(peer, parse_uri(uri)['nodelist'][0], docs)
    assert len(results) == 5
    for name, (state, detail) in results.items():
        assert state == 'pass', (name, state, detail.splitlines()[-1][:200] if detail else '')
    # The runner populated the same fixture namespace used by the corpus.
    with MongoClient(uri) as plain:
        plain.keyvault.datakeys.drop()
    counts = corpus(uri, cloud={'kmip': {'endpoint': endpoint}}, kms_tls_options={
        'kmip': {'tlsCAFile': str(X509 / 'ca.pem'), 'tlsCertificateKeyFile': str(X509 / 'client.pem')}})
    assert counts['remote'] == counts['local']
    print('PASS', peer, 'KMIP/local corpus per schema:', counts['remote'], flush=True)
    (BUILD / f'kmip-{peer}.json').write_text(json.dumps({'cases': results, 'corpus': counts}, indent=2))


def main():
    with server() as (endpoint, _), replica_set(SERVER) as (uri, _):
        def run(peer, phase):
            env = os.environ.copy()
            env.pop('PYMONGOCRYPT_LIB', None)
            if peer == 'rust':
                env['PYMONGOCRYPT_LIB'] = str(RUST)
            subprocess.run([sys.executable, __file__, peer, uri, endpoint, phase],
                           env=env, check=True, timeout=120)
        for peer, phase in [('c', 'write'), ('rust', 'write'), ('c', 'read'),
                            ('rust', 'rewrap'), ('c', 'read'), ('c', 'specs'), ('rust', 'specs')]:
            run(peer, phase)
        assert (BUILD / 'kmip-c.json').read_text() == (BUILD / 'kmip-rust.json').read_text()


if __name__ == '__main__':
    if len(sys.argv) == 1:
        main()
    elif sys.argv[-1] == 'specs':
        specs(*sys.argv[1:-1])
    else:
        interop(*sys.argv[1:])
