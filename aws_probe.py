"""Public ABI differential against pinned C, synthetic inputs, no network."""
import base64
import ctypes as c
import hashlib
import hmac
import json
from contextlib import contextmanager

from bson import BSON, Binary as UUID

from interop import ALGORITHM_DETERMINISTIC, Binary, Lib, REFERENCE, ROOT, read_output
from qe_probe import bind as bind_qe
from schema_probe import BIN, PTR

REGION = 'us-west-2'
HOST = f'kms.{REGION}.amazonaws.com'
ENDPOINT = 'kms-fake.invalid:8080'
MASTER = {'region': REGION, 'key': 'alias/demo'}
CREDS = {'accessKeyId': 'synthetic', 'secretAccessKey': 'test-only', 'sessionToken': 'session'}
MATERIAL = bytes(range(96))
BLOB = bytes(range(160))
UID = UUID(bytes(range(16)), 4)
PLAIN = BSON.encode({'v': 'aws interoperability'})


def bind(lib):
    bind_qe(lib)
    pair = [c.c_char_p, c.c_int32]
    for name, result, args in [
        ('setopt_kms_providers', c.c_bool, [BIN]),
        ('status', c.c_bool, [PTR]),
        ('setopt_kms_provider_aws', c.c_bool, pair * 2),
        ('setopt_use_need_kms_credentials_state', None, []),
        ('setopt_retry_kms', c.c_bool, [c.c_bool]),
        ('ctx_setopt_masterkey_aws', c.c_bool, pair * 2),
        ('ctx_setopt_masterkey_aws_endpoint', c.c_bool, pair),
        ('ctx_provide_kms_providers', c.c_bool, [BIN]),
        ('ctx_next_kms_ctx', PTR, []), ('ctx_kms_done', c.c_bool, []),
        ('kms_ctx_message', c.c_bool, [BIN]),
        ('kms_ctx_endpoint', c.c_bool, [c.POINTER(c.c_char_p)]),
        ('kms_ctx_get_kms_provider', c.c_char_p, [c.POINTER(c.c_uint32)]),
        ('kms_ctx_bytes_needed', c.c_uint32, []), ('kms_ctx_usleep', c.c_int64, []),
        ('kms_ctx_fail', c.c_bool, []), ('kms_ctx_status', c.c_bool, [PTR]),
        ('kms_ctx_feed', c.c_bool, [BIN]),
        ('kms_ctx_feed_with_retry', c.c_bool, [BIN, c.POINTER(c.c_bool)]),
    ]:
        fn = getattr(lib.dll, 'mongocrypt_' + name)
        fn.restype, fn.argtypes = result, [PTR, *args]


@contextmanager
def client(lib, name='aws', *, legacy=False, demand=False):
    d = lib.dll
    handle = d.mongocrypt_new()
    try:
        if legacy:
            assert d.mongocrypt_setopt_kms_provider_aws(handle, b'synthetic', -1, b'test-only', 9)
        else:
            opts = BSON.encode({name: {} if demand else CREDS})
            assert d.mongocrypt_setopt_kms_providers(handle, lib.data_binary(opts))
        if demand:
            d.mongocrypt_setopt_use_need_kms_credentials_state(handle)
        assert d.mongocrypt_setopt_retry_kms(handle, True)
        assert d.mongocrypt_init(handle)
        yield handle
    finally:
        d.mongocrypt_destroy(handle)


@contextmanager
def context(lib, handle):
    ctx = lib.dll.mongocrypt_ctx_new(handle)
    try:
        yield ctx
    finally:
        lib.dll.mongocrypt_ctx_destroy(ctx)


def verify(lib, child, name, master, encrypt, token=True):
    """Independently recompute SigV4 using the timestamp on the wire."""
    d = lib.dll
    view, endpoint, length = Binary(), c.c_char_p(), c.c_uint32()
    assert d.mongocrypt_kms_ctx_get_kms_provider(child, c.byref(length)) == name.encode()
    assert length.value == len(name)
    assert d.mongocrypt_kms_ctx_endpoint(child, c.byref(endpoint))
    assert endpoint.value.decode() == master.get('endpoint', HOST + ':443')
    assert d.mongocrypt_kms_ctx_message(child, c.byref(view))
    head, body = c.string_at(view.data, view.len).split(b'\r\n\r\n', 1)
    request, *lines = head.decode('ascii').split('\r\n')
    assert request == 'POST / HTTP/1.1'
    headers = {k.lower(): v.strip() for k, v in (line.split(':', 1) for line in lines)}
    host = master.get('endpoint', HOST)
    assert headers['host'] == (host.split(':')[0] if encrypt else host)
    assert int(headers['content-length']) == len(body)
    assert headers['content-type'] == 'application/x-amz-json-1.1'
    assert headers.get('x-amz-security-token') == ('session' if token else None)
    assert headers['x-amz-target'] == 'TrentService.' + ('Encrypt' if encrypt else 'Decrypt')
    payload = json.loads(body)
    if encrypt:
        assert payload['KeyId'] == MASTER['key'] and base64.b64decode(payload['Plaintext']) == MATERIAL
    else:
        assert base64.b64decode(payload['CiphertextBlob']) == BLOB
    algorithm, params = headers['authorization'].split(' ', 1)
    assert algorithm == 'AWS4-HMAC-SHA256'
    auth = dict(p.strip().split('=', 1) for p in params.split(','))
    date = headers['x-amz-date']
    scope = [date[:8], REGION, 'kms', 'aws4_request']
    assert auth['Credential'] == '/'.join(['synthetic', *scope])
    signed = auth['SignedHeaders']
    assert signed.split(';') == sorted(set(headers) - {'connection', 'authorization'})
    canonical = ''.join(f'{k}:{headers[k]}\n' for k in signed.split(';'))
    digest = hashlib.sha256(body).hexdigest()
    request_hash = hashlib.sha256(f'POST\n/\n\n{canonical}\n{signed}\n{digest}'.encode()).hexdigest()
    to_sign = '\n'.join([algorithm, date, '/'.join(scope), request_hash])
    key = ('AWS4' + CREDS['secretAccessKey']).encode()
    for term in scope:
        key = hmac.digest(key, term.encode(), 'sha256')
    assert hmac.compare_digest(auth['Signature'], hmac.digest(key, to_sign.encode(), 'sha256').hex())


def reply(status, **fields):
    body = json.dumps(fields).encode()
    return b'HTTP/1.1 %d Example\r\nContent-Length: %d\r\n\r\n' % (status, len(body)) + body


def serve(lib, child, response):
    d = lib.dll
    trace = []
    while response:
        need = d.mongocrypt_kms_ctx_bytes_needed(child)
        assert need > 0
        trace.append(need)
        n = min(need, 11, len(response))
        if not d.mongocrypt_kms_ctx_feed(child, lib.data_binary(response[:n])):
            trace.append('error')
            break
        response = response[n:]
    trace.append(d.mongocrypt_kms_ctx_bytes_needed(child))
    return trace


def provide(lib, ctx):
    assert lib.dll.mongocrypt_ctx_state(ctx) == 7
    assert lib.dll.mongocrypt_ctx_provide_kms_providers(ctx, lib.data_binary(BSON.encode({'aws': CREDS})))


def require_opt_in(lib):
    d = lib.dll
    handle = d.mongocrypt_new()
    status = d.mongocrypt_status_new()
    try:
        assert d.mongocrypt_setopt_kms_providers(handle, lib.data_binary(BSON.encode({'aws': {}})))
        assert not d.mongocrypt_init(handle)
        assert not d.mongocrypt_status(handle, status)
        assert d.mongocrypt_status_message(status, None) == b'on-demand credentials not enabled'
    finally:
        d.mongocrypt_status_destroy(status)
        d.mongocrypt_destroy(handle)


def invalid_options(lib):
    """Capture exact client errors without ever submitting a KMS request."""
    d = lib.dll
    results = []
    for provider in [{'aws': {'accessKeyId': 'test'}}, {'aws': {'secretAccessKey': 'test'}},
                     {'aws': dict(CREDS, sessionToken=1)}, {'aws': dict(CREDS, extra=1)},
                     {'aws:blue': {}}, {'aws:blue': dict(CREDS, accessKeyId=1)}]:
        handle, status = d.mongocrypt_new(), d.mongocrypt_status_new()
        try:
            assert not d.mongocrypt_setopt_kms_providers(handle, lib.data_binary(BSON.encode(provider)))
            assert not d.mongocrypt_status(handle, status)
            results.append((d.mongocrypt_status_type(status), d.mongocrypt_status_code(status),
                            d.mongocrypt_status_message(status, None)))
        finally:
            d.mongocrypt_status_destroy(status)
            d.mongocrypt_destroy(handle)
    with client(lib) as handle:
        for opts in [{}, {'key': 'k'}, dict(MASTER, extra=1), dict(MASTER, endpoint=5),
                     dict(MASTER, endpoint='localhost:443')]:
            with context(lib, handle) as ctx:
                doc = BSON.encode(dict(opts, provider='aws'))
                assert not d.mongocrypt_ctx_setopt_key_encryption_key(ctx, lib.data_binary(doc))
                results.append(lib.status(ctx, 'masterKey'))
        for endpoint, size in [(None, 0), (b'example.com', -2), (b'example', -1)]:
            with context(lib, handle) as ctx:
                assert not d.mongocrypt_ctx_setopt_masterkey_aws_endpoint(ctx, endpoint, size)
                results.append(lib.status(ctx, 'endpoint'))
    return results


def create(lib, handle, name, master, legacy, demand):
    d = lib.dll
    with context(lib, handle) as ctx:
        if legacy:
            assert d.mongocrypt_ctx_setopt_masterkey_aws(ctx, REGION.encode(), -1, MASTER['key'].encode(), -1)
            assert d.mongocrypt_ctx_setopt_masterkey_aws_endpoint(ctx, ENDPOINT.encode(), len(ENDPOINT))
        else:
            assert d.mongocrypt_ctx_setopt_key_encryption_key(ctx, lib.data_binary(BSON.encode(master)))
        assert d.mongocrypt_ctx_setopt_key_material(ctx, lib.data_binary(BSON.encode({'keyMaterial': MATERIAL})))
        assert d.mongocrypt_ctx_datakey_init(ctx)
        if demand:
            provide(lib, ctx)
        assert d.mongocrypt_ctx_state(ctx) == 4
        child = d.mongocrypt_ctx_next_kms_ctx(ctx)
        assert child and not d.mongocrypt_ctx_next_kms_ctx(ctx)
        verify(lib, child, name, master, True, not legacy)
        trace = serve(lib, child, reply(200, CiphertextBlob=base64.b64encode(BLOB).decode()))
        assert d.mongocrypt_ctx_kms_done(ctx) and d.mongocrypt_ctx_state(ctx) == 5
        doc = BSON(read_output(lib, ctx)).decode()
        assert doc['masterKey'] == master and doc['keyMaterial'] == BLOB
        doc['_id'] = UID
        return BSON.encode(doc), trace


def lookup(lib, ctx, doc, *, demand=False, warm=False, ciphertext=None):
    d = lib.dll
    if ciphertext:
        assert d.mongocrypt_ctx_explicit_decrypt_init(ctx, lib.data_binary(ciphertext))
    else:
        assert d.mongocrypt_ctx_setopt_key_id(ctx, lib.data_binary(UID))
        assert d.mongocrypt_ctx_setopt_algorithm(ctx, ALGORITHM_DETERMINISTIC.encode(), -1)
        assert d.mongocrypt_ctx_explicit_encrypt_init(ctx, lib.data_binary(PLAIN))
    if warm:
        assert d.mongocrypt_ctx_state(ctx) == 5
        return None
    if demand:
        provide(lib, ctx)
    assert d.mongocrypt_ctx_state(ctx) == 3
    view = Binary()
    assert d.mongocrypt_ctx_mongo_op(ctx, c.byref(view))
    assert BSON(c.string_at(view.data, view.len)).decode()['$or'][0]['_id']['$in'] == [UID]
    assert d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(doc))
    assert d.mongocrypt_ctx_mongo_done(ctx) and d.mongocrypt_ctx_state(ctx) == 4
    child = d.mongocrypt_ctx_next_kms_ctx(ctx)
    assert child
    return child


def exercise(lib, name='aws', legacy=False, demand=False):
    d = lib.dll
    master = dict(MASTER, provider=name)
    if legacy:
        master['endpoint'] = ENDPOINT
    with client(lib, name, legacy=legacy, demand=demand) as handle:
        doc, creation = create(lib, handle, name, master, legacy, demand)
        with context(lib, handle) as ctx:
            child = lookup(lib, ctx, doc, demand=demand)
            verify(lib, child, name, master, False, not legacy)
            retry = c.c_bool()
            assert d.mongocrypt_kms_ctx_feed_with_retry(child, lib.data_binary(reply(500)), c.byref(retry))
            assert retry.value and not d.mongocrypt_kms_ctx_bytes_needed(child)
            assert d.mongocrypt_ctx_next_kms_ctx(ctx) == child
            assert 0 < d.mongocrypt_kms_ctx_usleep(child) <= 200001
            verify(lib, child, name, master, False, not legacy)
            success = reply(200, Plaintext=base64.b64encode(MATERIAL).decode())
            trace = serve(lib, child, success)
            assert d.mongocrypt_ctx_kms_done(ctx)
            ciphertext = read_output(lib, ctx)
        with context(lib, handle) as ctx:
            lookup(lib, ctx, doc, warm=True)
            assert read_output(lib, ctx) == ciphertext
    with client(lib, name, legacy=legacy, demand=demand) as handle, context(lib, handle) as ctx:
        child = lookup(lib, ctx, doc, demand=demand, ciphertext=ciphertext)
        assert serve(lib, child, success) == trace
        assert d.mongocrypt_ctx_kms_done(ctx) and read_output(lib, ctx) == PLAIN
    return creation, trace, ciphertext, doc


def tls_mock_error(lib, name):
    # Evergreen's TLS mock expects Host: localhost; the driver uses 127.0.0.1.
    d = lib.dll
    master = dict(MASTER, provider=name, endpoint='127.0.0.1:9002')
    with client(lib, name) as handle, context(lib, handle) as ctx:
        assert d.mongocrypt_ctx_setopt_key_encryption_key(ctx, lib.data_binary(BSON.encode(master)))
        assert d.mongocrypt_ctx_datakey_init(ctx)
        child = d.mongocrypt_ctx_next_kms_ctx(ctx)
        assert child
        response = b'HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\nUnexpected host'
        assert 'error' in serve(lib, child, response)
        status = d.mongocrypt_status_new()
        try:
            assert not d.mongocrypt_kms_ctx_status(child, status)
            assert d.mongocrypt_status_code(status) == 1
            message = d.mongocrypt_status_message(status, None)
            assert b'parse error' in message.lower() and b'HTTP status=200' in message, lib.path
        finally:
            d.mongocrypt_status_destroy(status)


def failures(lib, doc):
    d = lib.dll
    results = []
    for response in [reply(400, message='synthetic denial'), b'HTTP/1.1 200 OK\r\n',
                     reply(200, Plaintext=base64.b64encode(MATERIAL[:-1]).decode()), None]:
        with client(lib) as handle, context(lib, handle) as ctx:
            child = lookup(lib, ctx, doc)
            if response is None:
                for attempt in range(3):
                    assert d.mongocrypt_kms_ctx_fail(child)
                    assert d.mongocrypt_ctx_next_kms_ctx(ctx) == child
                    assert 0 < d.mongocrypt_kms_ctx_usleep(child) <= (200000 << attempt) + 1
                assert not d.mongocrypt_kms_ctx_fail(child)
            else:
                results.append(serve(lib, child, response))
            assert not d.mongocrypt_ctx_kms_done(ctx)
            results.append(lib.status(ctx, 'kms_done'))
            assert d.mongocrypt_ctx_state(ctx) == 0
    return results


if __name__ == '__main__':
    ref, rust = Lib(REFERENCE), Lib(ROOT / 'install')
    for lib in (ref, rust):
        bind(lib)
        require_opt_in(lib)
        print(lib.path, lib.version())
        for name in ('aws', 'aws:with_tls'):
            tls_mock_error(lib, name)
    print('PASS kms_tls_options parse error for default and named AWS providers')
    assert invalid_options(ref) == invalid_options(rust)
    print('PASS 14 exact provider, master key and endpoint validation errors')
    for opts in ({}, {'name': 'aws:blue'}, {'legacy': True}, {'demand': True}):
        a, b = (exercise(lib, **opts) for lib in (ref, rust))
        assert a[:3] == b[:3], opts
        if not opts:
            assert failures(ref, a[3]) == failures(rust, b[3])
            print('PASS HTTP errors, unfinished response, short plaintext and network retry exhaustion')
        print('PASS', opts or 'aws', 'SigV4, split feeds, retry, cold and cached encryption, cold decryption')
