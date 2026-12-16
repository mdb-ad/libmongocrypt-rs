"""Mock the driver I/O around automatic CSFLE and compare traces byte for byte."""
import ctypes as c

from bson import BSON, Binary as BinData
from interop import Binary, Lib, REFERENCE, ROOT
from schema_probe import bind, client, DATA, read

SCHEMA = read(DATA / 'schema-broker/schemaMap.json')
INFO = read(DATA / 'schema-broker/collinfo-jsonSchema.json')
UUID = BinData(b'a' * 16, 4)
KEY = BSON.encode({**BSON(read(DATA / 'keys/12345678123498761234123456789012-local-document.json')).decode(), '_id': UUID})
CMD = {'insert': 'coll', 'documents': [{'encrypted': 'phase three'}], '$db': 'db'}


def marking(**selector):
    return BinData(b'\0' + BSON.encode({'a': 1, **selector, 'v': 'phase three'}), 6)


def reply(*marks):
    return BSON.encode({'schemaRequiresEncryption': True, 'hasEncryptedPlaceholders': True,
                        'result': {'insert': 'coll', 'documents': [{'encrypted': m} for m in marks]}})


def drive(lib, handle, command=CMD, info=INFO, marked=None, keys=(KEY,)):
    d = lib.dll
    ctx = d.mongocrypt_ctx_new(handle)
    assert ctx
    calls = []
    try:
        ok = d.mongocrypt_ctx_encrypt_init(ctx, b'db', -1, lib.data_binary(BSON.encode(command)))
        calls.append(('init', ok))
        for _ in range(7):
            if not ok:
                calls.append(('status', lib.status(ctx, calls[-1][0])))
                return calls
            state = d.mongocrypt_ctx_state(ctx)
            calls.append(('state', state))
            out = Binary()
            if state == 5:
                assert d.mongocrypt_ctx_finalize(ctx, c.byref(out))
                calls.append(('final', c.string_at(out.data, out.len)))
                assert d.mongocrypt_ctx_state(ctx) == 6
                return calls
            assert d.mongocrypt_ctx_mongo_op(ctx, c.byref(out))
            calls.append(('op', c.string_at(out.data, out.len)))
            replies = {1: [info], 2: [marked or reply(marking(ki=UUID))], 3: keys}[state]
            for value in replies:
                ok = d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(value))
                calls.append(('feed', ok))
                if not ok:
                    break
            if ok:
                ok = d.mongocrypt_ctx_mongo_done(ctx)
                calls.append(('done', ok))
        raise AssertionError('context did not terminate')
    finally:
        d.mongocrypt_ctx_destroy(ctx)


def exercise(lib):
    bind(lib)
    traces = {}
    with client(lib) as handle:
        traces['remote'] = drive(lib, handle)
        traces['warm'] = drive(lib, handle)
        traces['ping'] = drive(lib, handle, command={'ping': 1})
    with client(lib, SCHEMA) as handle:
        traces['missing'] = drive(lib, handle, keys=[])
        traces['local'] = drive(lib, handle)
        traces['no work'] = drive(lib, handle, marked=BSON.encode({'schemaRequiresEncryption': False}))
    with client(lib) as handle:
        traces['view'] = drive(lib, handle, info=BSON.encode({'name': 'coll', 'type': 'view'}))
    with client(lib) as handle:
        key = BSON(KEY).decode()
        key.update(_id=BinData(b'b' * 16, 4), keyAltNames=['second'])
        traces['multiple'] = drive(lib, handle, marked=reply(marking(ki=UUID), marking(ka='second')),
                                   keys=[KEY, BSON.encode(key)])
    for name, calls in traces.items():
        assert calls[-1][0] == ('status' if name in ('view', 'missing') else 'final'), (name, calls)
    assert [v for op, v in traces['warm'] if op == 'state'] == [2, 5]
    assert traces['no work'][-1][1] == BSON.encode(CMD)
    assert traces['local'][-1] == traces['remote'][-1] == traces['warm'][-1]
    results = BSON(traces['multiple'][-1][1]).decode()['documents']
    assert [v['encrypted'][1:17] for v in results] == [bytes(UUID), b'b' * 16]
    return traces


if __name__ == '__main__':
    reference = exercise(Lib(REFERENCE))
    candidate = exercise(Lib(ROOT / 'install'))
    for name, expected in reference.items():
        assert candidate[name] == expected, (name, candidate[name], expected)
    print('PASS automatic CSFLE traces:', ', '.join(reference))
