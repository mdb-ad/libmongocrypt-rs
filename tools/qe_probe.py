"""Differential QE v2 tests against the pinned C image. No server required."""
import ctypes as c
import json

from bson import BSON, Binary as BinData
from interop import Binary, Lib, REFERENCE, ROOT, read_output
from schema_probe import BIN, PTR, DATA, client, read, bind as bind_client

USER = BinData(bytes.fromhex('ABCDEFAB123498761234123456789012'), 4)
INDEX = BinData(bytes.fromhex('12345678123498761234123456789012'), 4)
KEYS = {k: read(DATA / f'keys/{k.hex().upper()}-local-document.json') for k in (USER, INDEX)}


def bind(lib):
    bind_client(lib)
    for name, args in [('setopt_index_key_id', [BIN]), ('setopt_contention_factor', [c.c_int64]),
                       ('setopt_algorithm_range', [BIN]), ('explicit_encrypt_expression_init', [BIN]),
                       ('setopt_query_type', [c.c_char_p, c.c_int]), ('decrypt_init', [BIN]),
                       ('setopt_key_material', [BIN]), ('setopt_key_encryption_key', [BIN]),
                       ('datakey_init', [])]:
        fn = getattr(lib.dll, 'mongocrypt_ctx_' + name)
        fn.argtypes, fn.restype = [PTR, *args], c.c_bool


def run(lib, msg, algorithm=None, contention=None, query=False, *, keys=KEYS, auto=False, failure=False,
        range_opts=None):
    """Record exact vault filters, including any second round after opening the index envelope."""
    d = lib.dll
    trace = []
    with client(lib) as handle:
        ctx = d.mongocrypt_ctx_new(handle)
        try:
            if algorithm:
                assert d.mongocrypt_ctx_setopt_key_id(ctx, lib.data_binary(USER))
                assert d.mongocrypt_ctx_setopt_index_key_id(ctx, lib.data_binary(INDEX))
                assert d.mongocrypt_ctx_setopt_algorithm(ctx, algorithm, -1)
                if contention is not None:
                    assert d.mongocrypt_ctx_setopt_contention_factor(ctx, contention)
                if query:
                    query_name = b'range' if range_opts is not None else b'equality'
                    assert d.mongocrypt_ctx_setopt_query_type(ctx, query_name, -1)
                init = d.mongocrypt_ctx_explicit_encrypt_init
                if range_opts is not None:
                    assert d.mongocrypt_ctx_setopt_algorithm_range(ctx, lib.data_binary(range_opts))
                    if query:
                        init = d.mongocrypt_ctx_explicit_encrypt_expression_init
            else:
                init = d.mongocrypt_ctx_decrypt_init if auto else d.mongocrypt_ctx_explicit_decrypt_init
            ok = init(ctx, lib.data_binary(msg))
            if not ok:
                assert failure, lib.status(ctx, 'init')
                return trace, lib.status(ctx, 'init')
            for _ in range(3):
                state = d.mongocrypt_ctx_state(ctx)
                trace.append(state)
                if state == 5:
                    if failure:
                        out = Binary()
                        assert not d.mongocrypt_ctx_finalize(ctx, c.byref(out))
                        assert not out.data and not out.len
                        return trace, lib.status(ctx, 'finalize')
                    return trace, read_output(lib, ctx)
                assert state == 3, trace
                op = Binary()
                assert d.mongocrypt_ctx_mongo_op(ctx, c.byref(op))
                raw = c.string_at(op.data, op.len)
                trace.append(raw)
                ids = BSON(raw).decode()['$or'][0]['_id']['$in']
                assert ids
                for uid in ids:
                    if uid in keys:
                        assert d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(keys[uid]))
                if not d.mongocrypt_ctx_mongo_done(ctx):
                    assert failure, lib.status(ctx, 'done')
                    return trace, lib.status(ctx, 'done')
            raise AssertionError('more than two vault rounds')
        finally:
            d.mongocrypt_ctx_destroy(ctx)


def wrap_fixture_key(lib, raw, uid):
    """Wrap the independent server vector's plaintext DEKs using the reference local provider."""
    d = lib.dll
    with client(lib) as handle:
        ctx = d.mongocrypt_ctx_new(handle)
        try:
            kek = BSON.encode({'provider': 'local'})
            key = BSON.encode({'keyMaterial': bytes.fromhex(raw)})
            assert d.mongocrypt_ctx_setopt_key_encryption_key(ctx, lib.data_binary(kek))
            assert d.mongocrypt_ctx_setopt_key_material(ctx, lib.data_binary(key))
            assert d.mongocrypt_ctx_datakey_init(ctx)
            doc = BSON(read_output(lib, ctx)).decode()
            doc['_id'] = uid
            return BSON.encode(doc)
        finally:
            d.mongocrypt_ctx_destroy(ctx)


def two_round(ref, rust):
    fixture = json.loads((DATA / 'iev-v2/FLECrudTest-insertOneV2.json').read_text())
    keys = {}
    for key in ('S_Key', 'K_Key'):
        uid = BinData(bytes.fromhex(fixture[key + 'Id']), 4)
        keys[uid] = wrap_fixture_key(ref, fixture[key], uid)
    blob = BinData(bytes.fromhex(fixture['payload']), 6)
    assert blob[0] == 14
    for auto in (False, True):
        msg = BSON.encode({'v': [blob, blob] if auto else blob})
        trace, result = run(ref, msg, keys=keys, auto=auto)
        assert trace[::2] == [3, 3, 5]
        assert BSON(result).decode()['v'] == (['secret', 'secret'] if auto else 'secret')
        assert run(rust, msg, keys=keys, auto=auto) == (trace, result)
        missing = {INDEX: keys[INDEX]}
        assert run(ref, msg, keys=missing, auto=auto, failure=True) == run(
            rust, msg, keys=missing, auto=auto, failure=True)
    print('PASS tag 14: distinct server/user keys, two vault rounds, duplicate values and missing second key')


def payload(doc):
    value = BSON(doc).decode()['v']
    assert value.subtype == 6 and value[0] == 11
    return BSON(value[1:]).decode()


def main():
    ref, rust = Lib(REFERENCE), Lib(ROOT / 'install')
    assert 'rust.experimental' in rust.version()
    for lib in (ref, rust):
        bind(lib)
    for cf, suffix in [(0, ''), (1, '-contentionFactor1')]:
        args = BSON.encode({'v': 123456}), b'Indexed', cf, True
        trace, result = run(ref, *args)
        assert run(rust, *args) == (trace, result)
        assert result == read(DATA / f'fle2-explicit/find-indexed{suffix}-v2.json')
        for lib in (ref, rust):
            assert run(lib, result, failure=True)[1]['type'] == 1
    plain = BSON.encode({'v': 'value123'})
    for cf in (-1, 2**63 - 1, None):
        args = plain, b'Indexed', cf
        assert run(ref, *args, failure=True) == run(rust, *args, failure=True)
    for alg, cf in [(b'Indexed', 0), (b'Indexed', 3), (b'Unindexed', None)]:
        trace, reference = run(ref, plain, alg, cf)
        actual, candidate = run(rust, plain, alg, cf)
        assert actual == trace and reference != candidate
        assert run(ref, candidate)[1] == run(rust, reference)[1] == plain
        if cf is not None:
            a, b = payload(reference), payload(candidate)
            assert 0 <= b['k'] <= cf and a['v'] != b['v'] and a['p'] != b['p']
            if cf == 0:
                fixture = payload(read(DATA / 'fle2-explicit/insert-indexed-v2.json'))
                for field in ('d', 's', 'e', 'l', 'u', 't', 'k'):
                    assert a[field] == b[field] == fixture[field], field
        else:
            blob = BSON(candidate).decode()['v']
            assert blob[:18] == b'\x10' + bytes(USER) + b'\x02'
            bad = BSON.encode({'v': BinData(blob[:-1] + bytes([blob[-1] ^ 1]), 6)})
            assert run(rust, bad, failure=True)[1]['message'] == 'HMAC validation failure'
    for name in ['InsertUpdatePayload', 'IndexedEqualityEncryptedValue', 'UnindexedEncryptedValue']:
        value = read(DATA / f'explicit-decrypt/FLE2{name}V2.json')
        assert run(ref, value) == run(rust, value)
    print('PASS pinned C vs Rust: QE v2 filters, equality tokens, find bytes, cross-decrypt and errors')
    two_round(ref, rust)


if __name__ == '__main__':
    main()
