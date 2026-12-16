"""Compare alias lookup, query analysis and finalization with pinned C."""
import ctypes as c

from bson import BSON, Binary as BinData, json_util
from bson.codec_options import DatetimeConversion

from interop import Binary, Lib, REFERENCE, ROOT, read_output
from maintenance_probe import client
from schema_probe import DATA, bind, read

FIXTURES = DATA / 'qe_keyAltName'
CONFIG = BSON(read(FIXTURES / 'create/cmd.json')).decode()['encryptedFields']


def selectors(lib, fields, invalid=False):
    handle = client(lib, BSON.encode({'db.coll': {'fields': fields}}))
    d = lib.dll
    ctx = d.mongocrypt_ctx_new(handle)
    try:
        command = BSON.encode({'find': 'coll', 'filter': {}})
        ok = d.mongocrypt_ctx_encrypt_init(ctx, b'db', -1, lib.data_binary(command))
        if invalid:
            assert not ok
            return lib.status(ctx, 'init')
        assert ok and d.mongocrypt_ctx_state(ctx) == 3
        op = Binary()
        assert d.mongocrypt_ctx_mongo_op(ctx, c.byref(op))
        return c.string_at(op.data, op.len)
    finally:
        d.mongocrypt_ctx_destroy(ctx)
        d.mongocrypt_destroy(handle)


def exercise(lib, mode, missing=False):
    create = mode == 'create'
    folder = FIXTURES / 'create' if create else FIXTURES
    config = None if create else BSON.encode({'db.coll': CONFIG})
    bypass = mode == 'bypass'
    handle = client(lib, config, bypass)
    command = read(folder / 'cmd.json') if create else BSON.encode({
        'insert': 'coll', 'documents': [{'secret': BinData(b'\x05', 6) if bypass else 'bar'}]})
    d = lib.dll
    trace = []
    try:
        for warm in (False, True):
            ctx = d.mongocrypt_ctx_new(handle)
            try:
                assert d.mongocrypt_ctx_encrypt_init(ctx, b'db', -1, lib.data_binary(command))
                for state in ([2] if create else []) + ([] if warm else [3]) + ([] if bypass else [2]):
                    assert d.mongocrypt_ctx_state(ctx) == state, (lib.version(), mode, warm, state)
                    op = Binary()
                    assert d.mongocrypt_ctx_mongo_op(ctx, c.byref(op))
                    raw = c.string_at(op.data, op.len)
                    trace.append((state, raw))
                    if state == 3:
                        if missing:
                            assert not d.mongocrypt_ctx_mongo_done(ctx)
                            return trace, lib.status(ctx, 'done')
                        opts = json_util.JSONOptions(datetime_conversion=DatetimeConversion.DATETIME_AUTO)
                        response = BSON.encode(json_util.loads((folder / 'key-document.json').read_text(), json_options=opts))
                    elif 'isMaster' in BSON(raw).decode():
                        response = BSON.encode({'maxWireVersion': 26})
                    else:
                        assert raw == read(folder / 'cmd-to-mongocryptd.json'), BSON(raw).decode()
                        response = read(folder / 'reply-from-mongocryptd.json')
                    assert d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(response)), lib.status(ctx, 'feed')
                    assert d.mongocrypt_ctx_mongo_done(ctx), lib.status(ctx, 'done')
                state = d.mongocrypt_ctx_state(ctx)
                # Like maintenance, pinned C unexpectedly requests markings on
                # a warm bypass hit. Check Rust against the cold result instead.
                if bypass and warm and state == 2 and 'rust.experimental' not in lib.version():
                    return trace
                assert state == 5, (mode, warm, state)
                raw = read_output(lib, ctx)
                if create:
                    assert raw == read(folder / 'cmd-to-mongod.json')
                elif not bypass:
                    # Randomized ciphertext: compare the tag and embedded UUID.
                    value = BSON(raw).decode()['documents'][0]['secret']
                    assert value.subtype == 6 and value[:17] == b'\x10' + b'a' * 16
                    raw = value[:17]
                else:
                    schema = BSON(raw).decode()['encryptionInformation']['schema']['db.coll']
                    assert schema['fields'][0]['keyId'] == BinData(b'a' * 16, 4)
                if bypass and warm:
                    assert trace[-1] == (5, raw)
                else:
                    trace.append((5, raw))
            finally:
                d.mongocrypt_ctx_destroy(ctx)
    finally:
        d.mongocrypt_destroy(handle)
    return trace


if __name__ == '__main__':
    ref, rust = Lib(REFERENCE), Lib(ROOT / 'install')
    for lib in (ref, rust):
        bind(lib)
    a = {'path': 'x', 'keyAltName': 'first'}
    b = {'path': 'y', 'keyAltName': 'second'}
    uid = {'path': 'z', 'keyId': BinData(bytes(16), 4)}
    assert selectors(ref, [a, uid, b]) == selectors(rust, [a, uid, b])
    for fields in ([a, dict(b, keyAltName='first')], [dict(uid, keyAltName='first')]):
        assert selectors(ref, fields, True) == selectors(rust, fields, True)
    print('PASS mixed alias/UUID selection, duplicate and conflicting selectors')
    for mode in ('create', 'insert', 'bypass'):
        assert exercise(ref, mode) == exercise(rust, mode)
        assert exercise(ref, mode, missing=True) == exercise(rust, mode, missing=True)
        print('PASS alias', mode, 'cold, warm and missing key')
