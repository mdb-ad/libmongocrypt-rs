"""Azure/GCP OAuth differential against pinned C, synthetic inputs, no network.

Reuses the aws_probe bind/context/serve plumbing. Drives data-key creation
(oauth request -> wrap/encrypt request), cold decryption (oauth -> unwrap/
decrypt), provided access tokens, named KMS providers ("azure:blue",
"gcp:red"), default and custom endpoints, option errors and HTTP failures.
The GCP JWT (RS256) is verified independently with `cryptography`.

Usage: build/py312/bin/python tools/oauth_probe.py [REFERENCE_PREFIX]
Pass the reference prefix to run the reference as its own candidate.
"""
import base64
import ctypes as c
import datetime as dt
import json
import time
import urllib.parse
from contextlib import contextmanager

from bson import BSON

from interop import ALGORITHM_DETERMINISTIC as ALGORITHM
from interop import Binary, Lib, REFERENCE, ROOT, read_output
from aws_probe import bind, context, reply, serve, MATERIAL, UID, PLAIN

PATH = ROOT.parent / 'libmongocrypt' / 'test' / 'data'

AZURE = {'tenantId': 'synthetic-tenant', 'clientId': 'synthetic-client',
         'clientSecret': 'test-only'}
GCP_KEY = None  # lazily generated ephemeral 2048-bit RSA key (PKCS#1 DER)
GCP = {'email': 'synthetic@test.invalid'}
TOKEN = 'test-access-token'  # value both fixture oauth responses contain


def gcp_private_key():
    """Ephemeral synthetic RSA-2048 key as PKCS#1 DER (no fixture needed)."""
    global GCP_KEY
    if GCP_KEY is None:
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        GCP_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        GCP['privateKey'] = GCP_KEY.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption())
    return GCP_KEY


def verify_jwt(assertion, email):
    """Independently verify the RS256 JWT the library produced for GCP oauth."""
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes
    head, claims_b64, sig_b64 = assertion.split('.')
    key = gcp_private_key()
    key.public_key().verify(base64.urlsafe_b64decode(sig_b64 + '=='),
                            f'{head}.{claims_b64}'.encode(),
                            padding.PKCS1v15(), hashes.SHA256())
    assert base64.urlsafe_b64decode(head + '==') == b'{"alg":"RS256","typ":"JWT"}'
    claims = json.loads(base64.urlsafe_b64decode(claims_b64 + '=='))
    now = time.time()
    assert claims['iss'] == email and claims['exp'] == claims['iat'] + 300
    assert now - 600 < claims['iat'] <= now + 5
    return claims


def fixture(name, kind=None):
    """Load a C test fixture, normalizing bare LF to CRLF exactly like
    test/test-mongocrypt.c does (the HTTP parser requires \r\n)."""
    path = PATH / f'kms-{name}' / (f'{kind}-response.txt' if kind else 'oauth-response.txt')
    return path.read_bytes().replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')


def oauth_response(name):
    return fixture(name)


def kms_response(name, kind):
    # C fixtures use encrypt/decrypt names for azure wrap/unwrap too.
    return fixture(name, {'wrap': 'encrypt', 'unwrap': 'decrypt'}.get(kind, kind))


def split(message):
    head, body = c.string_at(message.data, message.len).split(b'\r\n\r\n', 1)
    request, *lines = head.decode('ascii').split('\r\n')
    headers = {k.lower(): v.strip() for k, v in (line.split(':', 1) for line in lines)}
    return request, headers, body


def verify_oauth(lib, child, creds, *, host, endpoint, key_vault=None, kms_host=None,
                 email=None):
    """Assert the first-leg OAuth request and the follow-up KMS request."""
    d = lib.dll
    view, endpoint_out = Binary(), c.c_char_p()
    assert d.mongocrypt_kms_ctx_endpoint(child, c.byref(endpoint_out))
    assert endpoint_out.value.decode() == endpoint
    assert d.mongocrypt_kms_ctx_message(child, c.byref(view))
    request, headers, body = split(view)
    if creds['provider'].startswith('azure'):
        tenant = creds['tenantId']
        assert request == f'POST /{tenant}/oauth2/v2.0/token HTTP/1.1'
        assert headers['host'] == host
        assert headers['content-type'] == 'application/x-www-form-urlencoded'
        assert headers['accept'] == 'application/json'
        form = dict(pair.split('=', 1) for pair in body.decode().split('&'))
        assert form['client_id'] == creds['clientId']
        assert form['client_secret'] == creds['clientSecret']
        assert form['grant_type'] == 'client_credentials'
        scope = urllib.parse.unquote(form['scope'])
        domain = key_vault.split('.', 1)[1] if key_vault else 'vault.azure.net'
        assert scope == f'https://{domain}/.default'
        assert len(form) == 4
        return
    # GCP: POST /token with a signed JWT bearer assertion.
    assert request == 'POST /token HTTP/1.1' and headers['host'] == host
    assert headers['content-type'] == 'application/x-www-form-urlencoded'
    form = dict(urllib.parse.parse_qsl(body.decode(), keep_blank_values=True))
    assert form['grant_type'] == 'urn:ietf:params:oauth:grant-type:jwt-bearer'
    claims = verify_jwt(form['assertion'], email or creds['email'])
    assert claims['aud'] == f'https://{host}/token'
    if kms_host:
        # The scope derives from the KMS endpoint's "domain": everything
        # after the first label (mongocrypt endpoint parsing).
        scope_host = kms_host.split('.', 1)[1]
    else:
        scope_host = 'googleapis.com'
    assert claims['scope'] == f'https://www.{scope_host}/auth/cloudkms'


def verify_kms(lib, child, creds, *, kind, master, value, token=TOKEN):
    """Assert the second-leg wrap/wrapkey or encrypt request."""
    d = lib.dll
    view, endpoint = Binary(), c.c_char_p()
    assert d.mongocrypt_kms_ctx_endpoint(child, c.byref(endpoint))
    if creds['provider'].startswith('azure'):
        version = master.get('keyVersion', '')
        assert endpoint.value.decode() == master['keyVaultEndpoint'] + ':443'
        assert d.mongocrypt_kms_ctx_message(child, c.byref(view))
        request, headers, body = split(view)
        assert request == (f'POST /keys/{master["keyName"]}/{version}/'
                           f'{kind}key?api-version=7.1 HTTP/1.1')
        assert headers['host'] == master['keyVaultEndpoint']
        assert headers['authorization'] == f'Bearer {token}'
        assert headers['content-type'] == 'application/json'
        assert body == ('{"alg": "RSA-OAEP-256", "value": "%s"}' % base64.urlsafe_b64encode(value).decode()).encode()
        return json.loads(body)['value']
    assert endpoint.value.decode() == master.get('endpoint', 'cloudkms.googleapis.com') + ':443'
    assert d.mongocrypt_kms_ctx_message(child, c.byref(view))
    request, headers, body = split(view)
    path = (f'projects/{master["projectId"]}/locations/{master["location"]}'
            f'/keyRings/{master["keyRing"]}/cryptoKeys/{master["keyName"]}')
    # GCP only appends the key version on encrypt requests.
    suffix = (f'/cryptoKeyVersions/{master["keyVersion"]}'
              if master.get('keyVersion') and kind == 'encrypt' else '')
    assert request == f'POST /v1/{path}{suffix}:{kind} HTTP/1.1'
    assert headers['host'] == master.get('endpoint', 'cloudkms.googleapis.com')
    assert headers['authorization'] == f'Bearer {token}'
    payload = json.loads(body)
    assert payload == ({'plaintext': base64.b64encode(value).decode()} if kind == 'encrypt'
                       else {'ciphertext': base64.b64encode(value).decode()})
    return payload


@contextmanager
def client(lib, name, creds):
    d = lib.dll
    handle = d.mongocrypt_new()
    try:
        assert d.mongocrypt_setopt_kms_providers(
            handle, lib.data_binary(BSON.encode({name: creds})))
        assert d.mongocrypt_setopt_retry_kms(handle, True)
        assert d.mongocrypt_init(handle)
        yield handle
    finally:
        d.mongocrypt_destroy(handle)


def create(lib, name, creds, master, *, token=None):
    """Data-key creation; returns (key document, request traces)."""
    d = lib.dll
    provider = master['provider']
    with client(lib, provider, token or creds) as handle, \
            context(lib, handle) as ctx:
        assert d.mongocrypt_ctx_setopt_key_encryption_key(
            ctx, lib.data_binary(BSON.encode(master)))
        assert d.mongocrypt_ctx_setopt_key_material(
            ctx, lib.data_binary(BSON.encode({'keyMaterial': MATERIAL})))
        assert d.mongocrypt_ctx_datakey_init(ctx)
        assert d.mongocrypt_ctx_state(ctx) == 4
        child = d.mongocrypt_ctx_next_kms_ctx(ctx)
        length = c.c_uint32()
        assert d.mongocrypt_kms_ctx_get_kms_provider(child, c.byref(length)) \
            == provider.encode() and length.value == len(provider)
        kind = 'wrap' if provider.startswith('azure') else 'encrypt'
        if token:
            # Provided token: single leg, no oauth request.
            wrapped = verify_kms(lib, child, dict(creds, provider=provider),
                                 kind=kind, master=master, value=MATERIAL, token=TOKEN)
            assert serve(lib, child, kms_response(provider.split(':')[0], kind))
        else:
            if provider.startswith('azure'):
                verify_oauth(lib, child, dict(creds, provider=provider), host='login.microsoftonline.com',
                             endpoint='login.microsoftonline.com:443', key_vault=master['keyVaultEndpoint'])
            else:
                verify_oauth(lib, child, dict(creds, provider=provider), host='oauth2.googleapis.com',
                             endpoint='oauth2.googleapis.com:443')
            assert serve(lib, child, oauth_response(provider.split(':')[0]))
            assert d.mongocrypt_ctx_kms_done(ctx)
            child = d.mongocrypt_ctx_next_kms_ctx(ctx)
            assert child
            wrapped = verify_kms(lib, child, dict(creds, provider=provider),
                                 kind=kind, master=master, value=MATERIAL)
            assert serve(lib, child, kms_response(provider.split(':')[0], kind))
        assert d.mongocrypt_ctx_kms_done(ctx) and d.mongocrypt_ctx_state(ctx) == 5
        doc = BSON(read_output(lib, ctx)).decode()
        assert doc['masterKey'] == master and doc['keyMaterial'] != MATERIAL
        doc['_id'] = UID
        # creationDate/updateDate are wall-clock; pin them for comparison
        # (kept as real date type so the key document still validates).
        doc['creationDate'] = doc['updateDate'] = dt.datetime(1970, 1, 1)
        return BSON.encode(doc), wrapped


def run_kms(lib, ctx, creds, master, *, kind, value, token=None):
    """Drive the KMS legs of a context: oauth (if needed), then the KMS op."""
    d = lib.dll
    provider = master['provider']
    base = provider.split(':')[0]
    full = dict(creds, provider=provider)
    child = d.mongocrypt_ctx_next_kms_ctx(ctx)
    assert child
    if token:
        # Provided token: single leg, no oauth request.
        verify_kms(lib, child, full, kind=kind, master=master, value=value, token=TOKEN)
    else:
        if provider.startswith('azure'):
            verify_oauth(lib, child, full, host='login.microsoftonline.com',
                         endpoint='login.microsoftonline.com:443')
        else:
            verify_oauth(lib, child, full, host='oauth2.googleapis.com',
                         endpoint='oauth2.googleapis.com:443')
        assert serve(lib, child, oauth_response(base))
        assert d.mongocrypt_ctx_kms_done(ctx)
        child = d.mongocrypt_ctx_next_kms_ctx(ctx)
        assert child
        verify_kms(lib, child, full, kind=kind, master=master, value=value)
    assert serve(lib, child, kms_response(base, kind))
    assert d.mongocrypt_ctx_kms_done(ctx)


def roundtrip(lib, doc, master, creds, *, token=None):
    """Explicit encrypt (KMS wrap/encrypt of the DEK) then cold explicit
    decrypt (oauth + unwrap/decrypt). Returns (ciphertext, keyMaterial)."""
    d = lib.dll
    provider = master['provider']
    # Both legs unwrap/decrypt the wrapped DEK stored in the key document;
    # the wrap/encrypt op only happens during data-key creation.
    kind = 'unwrap' if provider.startswith('azure') else 'decrypt'
    key = BSON(doc).decode()
    with client(lib, provider, token or creds) as handle:
        with context(lib, handle) as ctx:
            assert d.mongocrypt_ctx_setopt_key_id(ctx, lib.data_binary(UID))
            assert d.mongocrypt_ctx_setopt_algorithm(ctx, ALGORITHM.encode(), -1)
            assert d.mongocrypt_ctx_explicit_encrypt_init(ctx, lib.data_binary(PLAIN))
            assert d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(doc))
            assert d.mongocrypt_ctx_mongo_done(ctx)
            run_kms(lib, ctx, creds, master, kind=kind, value=key['keyMaterial'], token=token)
            assert d.mongocrypt_ctx_state(ctx) == 5
            ciphertext = read_output(lib, ctx)
    # Fresh handle: the DEK is cached per-handle, so use a cold one for the
    # genuine oauth + unwrap decrypt leg.
    with client(lib, provider, token or creds) as handle, \
            context(lib, handle) as ctx:
        assert d.mongocrypt_ctx_explicit_decrypt_init(ctx, lib.data_binary(ciphertext))
        assert d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(doc))
        assert d.mongocrypt_ctx_mongo_done(ctx)
        run_kms(lib, ctx, creds, master, kind=kind,
                value=key['keyMaterial'], token=token)
        assert d.mongocrypt_ctx_state(ctx) == 5
        assert read_output(lib, ctx) == PLAIN
    return ciphertext, key['keyMaterial']


def custom_endpoints(lib, name, creds, master):
    """Custom oauth and KMS endpoints (azure identityPlatform, gcp endpoint)."""
    d = lib.dll
    provider = master['provider']
    base = provider.split(':')[0]
    creds = dict(creds, **({'identityPlatformEndpoint': 'login-fake.invalid'}
                           if provider.startswith('azure') else {'endpoint': 'oauth2-fake.invalid'}))
    master = dict(master, endpoint='cloudkms-fake.invalid') if provider.startswith('gcp') else master
    with client(lib, provider, creds) as handle, context(lib, handle) as ctx:
        assert d.mongocrypt_ctx_setopt_key_encryption_key(
            ctx, lib.data_binary(BSON.encode(master)))
        assert d.mongocrypt_ctx_setopt_key_material(
            ctx, lib.data_binary(BSON.encode({'keyMaterial': MATERIAL})))
        assert d.mongocrypt_ctx_datakey_init(ctx)
        child = d.mongocrypt_ctx_next_kms_ctx(ctx)
        verify_oauth(lib, child, dict(creds, provider=provider),
                     host='login-fake.invalid' if provider.startswith('azure') else 'oauth2-fake.invalid',
                     endpoint=('login-fake.invalid:443' if provider.startswith('azure')
                               else 'oauth2-fake.invalid:443'),
                     key_vault=master.get('keyVaultEndpoint'),
                     kms_host='cloudkms-fake.invalid' if provider.startswith('gcp') else None)
        assert serve(lib, child, oauth_response(base))
        assert d.mongocrypt_ctx_kms_done(ctx)
        child = d.mongocrypt_ctx_next_kms_ctx(ctx)
        verify_kms(lib, child, dict(creds, provider=provider),
                   kind='encrypt' if base == 'gcp' else 'wrap', master=master, value=MATERIAL)
        assert serve(lib, child, kms_response(base, 'encrypt'))
        assert d.mongocrypt_ctx_kms_done(ctx)
        return BSON(read_output(lib, ctx)).decode()['masterKey']


def invalid_options(lib):
    """Exact client-side validation errors, no KMS request is ever issued."""
    d = lib.dll
    results = []
    for provider in [{'azure': {'tenantId': 't'}},
                     {'azure': {'tenantId': 't', 'clientId': 'c', 'clientSecret': 's',
                                'accessToken': 'x'}},
                     {'azure': {'tenantId': 't', 'clientId': 'c', 'clientSecret': 1}},
                     {'gcp': {'email': 'e'}},
                     {'gcp': {'email': 'e', 'privateKey': 'not-binary'}},
                     {'azure:blue': {}}]:
        handle, status = d.mongocrypt_new(), d.mongocrypt_status_new()
        try:
            assert not d.mongocrypt_setopt_kms_providers(
                handle, lib.data_binary(BSON.encode(provider)))
            assert not d.mongocrypt_status(handle, status)
            results.append((d.mongocrypt_status_type(status),
                            d.mongocrypt_status_code(status),
                            d.mongocrypt_status_message(status, None)))
        finally:
            d.mongocrypt_status_destroy(status)
            d.mongocrypt_destroy(handle)
    # Path-segment validation happens when the wrap/encrypt request is built,
    # i.e. only after the OAuth leg has been served.
    for name, creds, master in [('azure', AZURE,
                                 {'provider': 'azure', 'keyVaultEndpoint': 'v.azure.net',
                                  'keyName': 'bad/name'}),
                                ('gcp', GCP, {'provider': 'gcp', 'projectId': 'p',
                                              'location': 'l', 'keyRing': 'k',
                                              'keyName': 'bad/name'})]:
        if name == 'gcp':
            gcp_private_key()
        with client(lib, name, creds) as handle, context(lib, handle) as ctx:
            assert d.mongocrypt_ctx_setopt_key_encryption_key(
                ctx, lib.data_binary(BSON.encode(master)))
            assert d.mongocrypt_ctx_setopt_key_material(
                ctx, lib.data_binary(BSON.encode({'keyMaterial': MATERIAL})))
            assert d.mongocrypt_ctx_datakey_init(ctx)
            child = d.mongocrypt_ctx_next_kms_ctx(ctx)
            assert serve(lib, child, oauth_response(name)) is not None
            if not d.mongocrypt_ctx_kms_done(ctx) or not d.mongocrypt_ctx_next_kms_ctx(ctx):
                results.append(lib.status(ctx, 'masterKey'))
            else:
                results.append(('no-error',))
    # A malformed PKCS#1 DER private key fails at JWT signing time.
    with client(lib, 'gcp', {'email': 'e@x.invalid', 'privateKey': b'junk'}) \
            as handle, context(lib, handle) as ctx:
        assert d.mongocrypt_ctx_setopt_key_encryption_key(
            ctx, lib.data_binary(BSON.encode({'provider': 'gcp', 'projectId': 'p',
                                              'location': 'l', 'keyRing': 'k',
                                              'keyName': 'n'})))
        assert d.mongocrypt_ctx_setopt_key_material(
            ctx, lib.data_binary(BSON.encode({'keyMaterial': MATERIAL})))
        assert not d.mongocrypt_ctx_datakey_init(ctx)
        results.append(lib.status(ctx, 'datakey_init/jwt'))
    return results


def failures(lib, doc, ciphertext, master, creds):
    """Feed error/short responses and compare exact statuses."""
    d = lib.dll
    results = []
    base = master['provider'].split(':')[0]
    for response in [reply(400, error='invalid_client'), b'HTTP/1.1 200 OK\r\n', None]:
        with client(lib, base, creds) as handle, context(lib, handle) as ctx:
            assert d.mongocrypt_ctx_explicit_decrypt_init(ctx, lib.data_binary(ciphertext))
            assert d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(doc))
            assert d.mongocrypt_ctx_mongo_done(ctx)
            child = d.mongocrypt_ctx_next_kms_ctx(ctx)
            if response is None:
                for attempt in range(8):
                    if not d.mongocrypt_kms_ctx_fail(child):
                        break
                    assert d.mongocrypt_ctx_next_kms_ctx(ctx) == child
                    assert 0 < d.mongocrypt_kms_ctx_usleep(child) <= (200000 << attempt) + 1
                else:
                    raise AssertionError('kms_ctx_fail never exhausted')
            else:
                results.append(serve(lib, child, response))
            assert not d.mongocrypt_ctx_kms_done(ctx)
            results.append(lib.status(ctx, 'kms_done'))
            assert d.mongocrypt_ctx_state(ctx) == 0
    return results


def exercise(lib, name, creds, master, *, token=None, custom=False):
    if custom:
        return custom_endpoints(lib, name, creds, master)
    doc, wrapped = create(lib, name, creds, master, token=token)
    got = roundtrip(lib, doc, master, creds, token=token)
    return doc, wrapped, got


def on_demand(lib, name, master):
    """Two operations on one handle must ask the driver independently."""
    d = lib.dll
    handle = d.mongocrypt_new()
    try:
        d.mongocrypt_setopt_use_need_kms_credentials_state(handle)
        assert d.mongocrypt_setopt_kms_providers(handle, lib.data_binary(BSON.encode({name: {}})))
        assert d.mongocrypt_init(handle)
        for token in ('first', 'second'):
            with context(lib, handle) as ctx:
                assert d.mongocrypt_ctx_setopt_key_encryption_key(ctx, lib.data_binary(BSON.encode(master)))
                assert d.mongocrypt_ctx_setopt_key_material(ctx, lib.data_binary(BSON.encode({'keyMaterial': MATERIAL})))
                assert d.mongocrypt_ctx_datakey_init(ctx) and d.mongocrypt_ctx_state(ctx) == 7
                providers = BSON.encode({name: {'accessToken': token}})
                assert d.mongocrypt_ctx_provide_kms_providers(ctx, lib.data_binary(providers))
                child = d.mongocrypt_ctx_next_kms_ctx(ctx)
                assert child
                verify_kms(lib, child, master, kind='wrap' if name == 'azure' else 'encrypt',
                           master=master, value=MATERIAL, token=token)
                serve(lib, child, kms_response(name, 'encrypt'))
                assert d.mongocrypt_ctx_kms_done(ctx)
                assert BSON(read_output(lib, ctx)).decode()['masterKey'] == master
    finally:
        d.mongocrypt_destroy(handle)


if __name__ == '__main__':
    import sys
    # Optional prefix: run the reference library as its own candidate.
    candidate = sys.argv[1] if len(sys.argv) > 1 else ROOT / 'install'
    ref, rust = Lib(REFERENCE), Lib(candidate)
    for lib in (ref, rust):
        bind(lib)
        print(lib.path, lib.version())
    gcp_private_key()
    assert invalid_options(ref) == invalid_options(rust)
    print('PASS 9 exact azure/gcp provider, master key and key validation errors')
    cases = [
        ('azure oauth + wrapkey, cold unwrap decrypt',
         'azure', AZURE, {'provider': 'azure', 'keyVaultEndpoint': 'test.vault.azure.net',
                          'keyName': 'test'}),
        ('gcp oauth + encrypt, cold decrypt, JWT signature',
         'gcp', GCP, {'provider': 'gcp', 'projectId': 'test', 'location': 'global',
                      'keyRing': 'test', 'keyName': 'test'}),
    ]
    for label, name, creds, master in cases:
        creds = dict(creds)
        if name == 'gcp':
            gcp_private_key()
        a = exercise(ref, name, creds, master)
        b = exercise(rust, name, creds, master)
        assert a == b, label
        failures_run = failures(ref, a[0], a[2][0], master, creds)
        assert failures_run == failures(rust, b[0], b[2][0], master, creds)
        for lib in (ref, rust):
            on_demand(lib, name, master)
        print('PASS', name, 'on-demand token rotation, HTTP errors, unfinished response, retry exhaustion')
        print('PASS', label)
    for label, name, creds, master in [
            ('azure provided token', 'azure',
             {'accessToken': TOKEN},
             {'provider': 'azure', 'keyVaultEndpoint': 'test.vault.azure.net',
              'keyName': 'test', 'keyVersion': 'bf035425d3f44c51bb22244b7f58e350'}),
            ('gcp provided token', 'gcp', {'accessToken': TOKEN},
             {'provider': 'gcp', 'projectId': 'test', 'location': 'global',
              'keyRing': 'test', 'keyName': 'test', 'keyVersion': '1'})]:
        a = exercise(ref, name, creds, master, token=creds)
        b = exercise(rust, name, creds, master, token=creds)
        assert a == b, label
        print('PASS', label, '(single leg, no oauth request)')
    for label, name, creds, master in [
            ('azure:blue named provider', 'azure:blue',
             {'tenantId': 't', 'clientId': 'c', 'clientSecret': 's'},
             {'provider': 'azure:blue', 'keyVaultEndpoint': 'test.vault.azure.net',
              'keyName': 'test'}),
            ('gcp:red named provider', 'gcp:red',
             {'email': 'e@x.invalid', 'privateKey': None},
             {'provider': 'gcp:red', 'projectId': 'test', 'location': 'global',
              'keyRing': 'test', 'keyName': 'test'})]:
        if name == 'gcp:red':
            gcp_private_key()
            creds = dict(creds, privateKey=GCP['privateKey'])
        a = exercise(ref, name, creds, master)
        b = exercise(rust, name, creds, master)
        assert a == b, label
        print('PASS', label)
    a = exercise(ref, 'azure', AZURE,
                 {'provider': 'azure', 'keyVaultEndpoint': 'test.vault.azure.net', 'keyName': 'test'},
                 custom=True)
    b = exercise(rust, 'azure', AZURE,
                 {'provider': 'azure', 'keyVaultEndpoint': 'test.vault.azure.net', 'keyName': 'test'},
                 custom=True)
    assert a == b
    gcp_master = {'provider': 'gcp', 'projectId': 'test', 'location': 'global',
                  'keyRing': 'test', 'keyName': 'test', 'endpoint': 'cloudkms-fake.invalid'}
    a = exercise(ref, 'gcp', GCP, gcp_master, custom=True)
    b = exercise(rust, 'gcp', GCP, gcp_master, custom=True)
    assert a == b
    print('PASS custom azure identityPlatformEndpoint and gcp endpoint/scope/audience')
    print('PASS oauth differential complete')
