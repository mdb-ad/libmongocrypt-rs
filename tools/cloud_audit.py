"""Azure and GCP live unified tests, called only by an isolated test worker."""
import json
import os

from pymongo.uri_parser import parse_uri

from compat_audit import SPECS, run_documents


def configure(service):
    fields = {'azure': {'TENANT_ID': 'TENANTID', 'CLIENT_ID': 'CLIENTID', 'CLIENT_SECRET': 'CLIENTSECRET'},
              'gcp': {'EMAIL': 'EMAIL', 'PRIVATEKEY': 'PRIVATEKEY'}}[service]
    prefix = service.upper() + '_'
    configured = True
    for source, dest in fields.items():
        key = 'FLE_' + prefix + dest
        if os.getenv('MONGOC_TEST_' + prefix + source):
            os.environ[key] = os.environ['MONGOC_TEST_' + prefix + source]
        configured &= bool(os.getenv(key))
    token = prefix + 'ACCESS_TOKEN'
    if os.getenv('MONGOC_TEST_' + token):
        os.environ['CSFLE_' + token] = os.environ['MONGOC_TEST_' + token]
    return configured, os.getenv('CSFLE_' + token)


def fresh_gcp_token():
    """Optional independent, short-lived test fixture for accessToken-gcp."""
    import base64
    from cryptography.hazmat.primitives.serialization import load_der_private_key
    from google.auth.crypt import RSASigner
    from google.auth.transport.requests import Request
    from google.oauth2.service_account import Credentials

    key = load_der_private_key(base64.b64decode(os.environ['FLE_GCP_PRIVATEKEY']), password=None)
    creds = Credentials(RSASigner(key), os.environ['FLE_GCP_EMAIL'], 'https://oauth2.googleapis.com/token',
                        scopes=['https://www.googleapis.com/auth/cloudkms'])
    creds.refresh(Request())
    return creds.token


def corpus_providers(names):
    result = {}
    for name in names:
        configured, _ = configure(name)
        if not configured:
            raise ValueError('fixture unavailable')
        fields = {'azure': {'tenantId': 'TENANTID', 'clientId': 'CLIENTID', 'clientSecret': 'CLIENTSECRET'},
                  'gcp': {'email': 'EMAIL', 'privateKey': 'PRIVATEKEY'}}[name]
        result[name] = {k: os.environ['FLE_' + name.upper() + '_' + v] for k, v in fields.items()}
    return result


def exercise(service, uri, describe, rust_case):
    configured, token = configure(service)
    docs, extra, projected = {}, {}, []
    original = [service + 'KMS', 'accessToken-' + service]
    for stem in [*original, 'createDataKey', 'namedKMS-createDataKey', 'rewrapManyDataKey-encrypt_failure']:
        if os.getenv('AUDIT_SPEC') and stem != os.environ['AUDIT_SPEC']:
            continue
        path = SPECS / 'unified' / (stem + '.json')
        doc = json.loads(path.read_text())
        if stem not in original:
            # Isolate the operation for this provider, retaining its assertions
            # and the local key needed by the failed rewrap test.
            def uses_provider(case):
                args = case['operations'][0]['arguments']
                name = args.get('kmsProvider') or args['opts']['provider']
                return name.split(':')[0] == service
            doc['tests'] = list(filter(uses_provider, doc['tests']))
            assert len(doc['tests']) == 1
            for entity in doc['createEntities']:
                if 'clientEncryption' in entity:
                    opts = entity['clientEncryption']['clientEncryptionOpts']
                    opts['kmsProviders'] = {k: v for k, v in opts['kmsProviders'].items()
                                            if k.split(':')[0] in (service, 'local')}
            projected.append(doc['description'])
        if stem == 'accessToken-gcp' and configured and os.getenv('FRESH_GCP_TOKEN') == '1':
            token = fresh_gcp_token()
        available = token if stem.startswith('accessToken-') else configured
        if available and stem.startswith('accessToken-'):
            # PyMongoCrypt 1.21.4 validates client-secret/service-account fields
            # before libmongocrypt sees a token-only provider.
            for case in doc['tests']:
                extra[stem + '/' + case['description']] = rust_case(
                    path, case['description'], {'CSFLE_' + service.upper() + '_ACCESS_TOKEN': token})
        elif available:
            docs[path] = doc
        else:
            for case in doc['tests']:
                extra[doc['description'] + '/' + case['description']] = ['skip', 'fixture unavailable']
    if not docs and not extra:
        raise ValueError('empty selection')
    results = run_documents(service, parse_uri(uri)['nodelist'][0], docs, describe=describe,
                            progress=lambda *args, **kwargs: None) if docs else {}
    return {'cases': {**results, **extra}, 'projected': projected}
