"""Offline KMIP ABI differential using the pinned C suite's actual TTLV arrays."""
import ctypes as c
import re
from contextlib import contextmanager

from bson import BSON

from aws_probe import UID, PLAIN, bind, context, serve
from interop import ALGORITHM_DETERMINISTIC, Binary, Lib, REFERENCE, ROOT, read_output

SOURCE = (REFERENCE.parent / 'test/test-mongocrypt-kms-ctx.c').read_text()
FIXTURES = {name: bytes(int(b, 16) for b in re.findall(r'0x([a-fA-F0-9]{2})', body))
            for name, body in re.findall(r'static const uint8_t (\w+)\[\] = \{(.*?)\};', SOURCE, re.S)}
MATERIAL = FIXTURES['PLAINTEXT']
ENDPOINT = 'kmip-fake.invalid:8080'


@contextmanager
def client(lib, name='kmip', demand=False):
    d = lib.dll
    handle = d.mongocrypt_new()
    try:
        if demand:
            d.mongocrypt_setopt_use_need_kms_credentials_state(handle)
        providers = {name: {} if demand else {'endpoint': ENDPOINT}}
        assert d.mongocrypt_setopt_kms_providers(handle, lib.data_binary(BSON.encode(providers)))
        assert d.mongocrypt_setopt_retry_kms(handle, True)
        assert d.mongocrypt_init(handle)
        yield handle
    finally:
        d.mongocrypt_destroy(handle)


def start(lib, ctx, master, demand=False):
    d = lib.dll
    assert d.mongocrypt_ctx_setopt_key_encryption_key(ctx, lib.data_binary(BSON.encode(master)))
    assert d.mongocrypt_ctx_setopt_key_material(ctx, lib.data_binary(BSON.encode({'keyMaterial': MATERIAL})))
    assert d.mongocrypt_ctx_datakey_init(ctx)
    if demand:
        assert d.mongocrypt_ctx_state(ctx) == 7
        opts = BSON.encode({'kmip': {'endpoint': ENDPOINT}})
        assert d.mongocrypt_ctx_provide_kms_providers(ctx, lib.data_binary(opts))
    assert d.mongocrypt_ctx_state(ctx) == 4


def exchange(lib, ctx, master, operation, key_id):
    d = lib.dll
    assert d.mongocrypt_ctx_state(ctx) == 4
    child = d.mongocrypt_ctx_next_kms_ctx(ctx)
    assert child and not d.mongocrypt_ctx_next_kms_ctx(ctx)
    endpoint, view = c.c_char_p(), Binary()
    assert d.mongocrypt_kms_ctx_endpoint(child, c.byref(endpoint))
    host = master.get('endpoint', ENDPOINT)
    assert endpoint.value.decode() == (host if ':' in host else host + ':5696')
    assert d.mongocrypt_kms_ctx_get_kms_provider(child, None).decode() == master['provider']
    assert d.mongocrypt_kms_ctx_message(child, c.byref(view))
    raw = c.string_at(view.data, view.len)
    expected = FIXTURES[operation + '_REQUEST']
    if operation == 'REGISTER':
        # The sole random field is the independent SecretData KEK at the end.
        assert len(raw) == len(expected) and raw[-96:] not in (MATERIAL, bytes(96))
        raw = raw[:-96] + bytes(96)
    elif operation == 'ACTIVATE' and key_id == '108':
        # C's standalone activation fixture uses "39"; Create assigned "108".
        # Both identifiers occupy the same padded width.
        expected = expected[:-12] + b'\x00\x00\x00\x03108' + bytes(5)
    elif operation == 'ENCRYPT' and key_id == '108':
        expected = expected.replace(b'\x42\x00\x94\x07\0\0\0\x03111', b'\x42\x00\x94\x07\0\0\0\x03108')
    assert raw == expected, operation
    trace = serve(lib, child, FIXTURES['SUCCESS_' + operation + '_RESPONSE'])
    assert trace[0] == 8 and trace[-1] == 0 and 'error' not in trace
    assert d.mongocrypt_ctx_kms_done(ctx), lib.status(ctx, 'kms_done')
    return trace


def create(lib, master, demand):
    delegated = master.get('delegated', False)
    supplied = 'keyId' in master
    key_id = master.get('keyId', '108' if delegated else '39')
    steps = [] if supplied else ['CREATE' if delegated else 'REGISTER', 'ACTIVATE']
    steps.append('ENCRYPT' if delegated else 'GET')
    with client(lib, master['provider'], demand) as handle, context(lib, handle) as ctx:
        start(lib, ctx, master, demand)
        trace = [exchange(lib, ctx, master, op, key_id) for op in steps]
        assert lib.dll.mongocrypt_ctx_state(ctx) == 5
        doc = BSON(read_output(lib, ctx)).decode()
        assert doc['masterKey'] == dict(master, keyId=key_id)
        if delegated:
            assert doc['keyMaterial'] == FIXTURES['IV_CIPHERTEXT']
        else:
            assert len(doc['keyMaterial']) == 160
        doc['_id'] = UID
        return trace, doc


def lookup(lib, doc, ciphertext=None):
    d = lib.dll
    master = doc['masterKey']
    with client(lib, master['provider']) as handle, context(lib, handle) as ctx:
        if ciphertext is None:
            assert d.mongocrypt_ctx_setopt_key_id(ctx, lib.data_binary(UID))
            assert d.mongocrypt_ctx_setopt_algorithm(ctx, ALGORITHM_DETERMINISTIC.encode(), -1)
            assert d.mongocrypt_ctx_explicit_encrypt_init(ctx, lib.data_binary(PLAIN))
        else:
            assert d.mongocrypt_ctx_explicit_decrypt_init(ctx, lib.data_binary(ciphertext))
        assert d.mongocrypt_ctx_state(ctx) == 3
        view = Binary()
        assert d.mongocrypt_ctx_mongo_op(ctx, c.byref(view))
        query = c.string_at(view.data, view.len)
        assert BSON(query).decode()['$or'][0]['_id']['$in'] == [UID]
        assert d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(BSON.encode(doc)))
        assert d.mongocrypt_ctx_mongo_done(ctx)
        op = 'DECRYPT' if master.get('delegated') else 'GET'
        trace = exchange(lib, ctx, master, op, master['keyId'])
        assert d.mongocrypt_ctx_state(ctx) == 5
        return query, trace, read_output(lib, ctx)


def errors(lib):
    d, results = lib.dll, []
    with client(lib) as handle:
        for opts in [{'endpoint': 123}, {'extra': True}, {'keyId': 1}, {'delegated': 1}]:
            with context(lib, handle) as ctx:
                doc = BSON.encode(dict(opts, provider='kmip'))
                assert not d.mongocrypt_ctx_setopt_key_encryption_key(ctx, lib.data_binary(doc))
                results.append(lib.status(ctx, 'masterKey'))
        # Replace ResultStatus=Success with OperationFailed in the C reply.
        denied = FIXTURES['SUCCESS_REGISTER_RESPONSE'].replace(
            bytes.fromhex('42007f050000000400000000'), bytes.fromhex('42007f050000000400000001'))
        for size in [0xffffffff, 1, 0, 'denied', 'network']:
            with context(lib, handle) as ctx:
                start(lib, ctx, {'provider': 'kmip'})
                child = d.mongocrypt_ctx_next_kms_ctx(ctx)
                assert child and d.mongocrypt_kms_ctx_bytes_needed(child) == 8
                if size == 'network':
                    retry = c.c_bool(True)
                    header = FIXTURES['SUCCESS_REGISTER_RESPONSE'][:8]
                    assert d.mongocrypt_kms_ctx_feed_with_retry(child, lib.data_binary(header), c.byref(retry))
                    assert not retry.value and not d.mongocrypt_kms_ctx_fail(child)
                    assert not d.mongocrypt_ctx_next_kms_ctx(ctx)
                elif size == 'denied':
                    results.append(serve(lib, child, denied))
                else:
                    header = lib.data_binary(bytes.fromhex('42007b01') + size.to_bytes(4, 'big'))
                    ok = d.mongocrypt_kms_ctx_feed(child, header)
                    if size == 1:
                        assert ok and d.mongocrypt_kms_ctx_bytes_needed(child) == 1
                        ok = d.mongocrypt_kms_ctx_feed(child, header)
                    assert not ok
                assert not d.mongocrypt_ctx_kms_done(ctx)
                results.append(lib.status(ctx, 'kms_done'))
                assert d.mongocrypt_ctx_state(ctx) == 0
    return results


if __name__ == '__main__':
    ref, rust = Lib(REFERENCE), Lib(ROOT / 'install')
    for lib in (ref, rust):
        bind(lib)
        print(lib.path, lib.version())
    for master, demand in [({'provider': 'kmip'}, False), ({'provider': 'kmip'}, True),
                           ({'provider': 'kmip', 'keyId': '39', 'endpoint': 'localhost'}, False),
                           ({'provider': 'kmip', 'delegated': True}, False),
                           ({'provider': 'kmip:blue', 'delegated': True, 'keyId': '111', 'endpoint': 'localhost:7777'}, False)]:
        a, c_doc = create(ref, master, demand)
        b, rust_doc = create(rust, master, demand)
        assert a == b
        # C's standalone Decrypt fixture targets 111, not the Create fixture's 108.
        if c_doc['masterKey']['keyId'] != '108':
            left, right = lookup(ref, rust_doc), lookup(rust, c_doc)
            assert left == right
            assert lookup(ref, rust_doc, right[2])[2] == lookup(rust, c_doc, left[2])[2] == PLAIN
    print('PASS all six TTLV requests, split feeds, endpoint precedence, named and on-demand providers, cold cross-reads')
    assert errors(ref) == errors(rust)
    print('PASS invalid master keys, oversized/short/empty responses, operation failures and no network retries')
