"""Compare maintenance states, filters, errors and complete BSON with the pinned C library."""
import ctypes as c

from bson import BSON, json_util
from bson.codec_options import DatetimeConversion

from interop import Binary, Lib, REFERENCE, ROOT, read_output
from schema_probe import DATA, bind, read


def client(lib, config=None, bypass=False):
    d = lib.dll
    handle = d.mongocrypt_new()
    assert d.mongocrypt_setopt_kms_provider_local(handle, lib.data_binary(bytes(96)))
    if config is not None:
        assert d.mongocrypt_setopt_encrypted_field_config_map(handle, lib.data_binary(config))
    if bypass:
        d.mongocrypt_setopt_bypass_query_analysis(handle)
    assert d.mongocrypt_init(handle)
    return handle


def run(lib, handle, command, info, keys):
    d = lib.dll
    ctx = d.mongocrypt_ctx_new(handle)
    trace = []
    try:
        ok = d.mongocrypt_ctx_encrypt_init(ctx, b'db', -1, lib.data_binary(command))
        if not ok:
            return trace, lib.status(ctx, 'init')
        for _ in range(3):
            state = d.mongocrypt_ctx_state(ctx)
            trace.append(state)
            if state == 5:
                return trace, read_output(lib, ctx)
            assert state in (1, 3), f'unexpected state {state}: maintenance must skip query analysis'
            op = Binary()
            assert d.mongocrypt_ctx_mongo_op(ctx, c.byref(op))
            trace.append(c.string_at(op.data, op.len))
            for doc in ([info] if state == 1 else keys):
                if not d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(doc)):
                    return trace, lib.status(ctx, 'feed')
            if not d.mongocrypt_ctx_mongo_done(ctx):
                return trace, lib.status(ctx, 'done')
        raise AssertionError('maintenance never reached READY')
    finally:
        d.mongocrypt_ctx_destroy(ctx)


def compare(libs, cmd, info, keys, expected, *, config=None, bypass=False, alias=False):
    results = []
    for lib in libs:
        handle = client(lib, config, bypass)
        try:
            trace, result = run(lib, handle, cmd, info, keys)
            if expected is None:
                assert isinstance(result, dict), 'expected maintenance failure'
            else:
                assert result == expected, f'wrong maintenance command from {lib.version()}'
                # The pinned C build unexpectedly requests markings on warm alias
                # hits. Check the candidate independently against the cold output.
                if not alias or 'rust.experimental' in lib.version():
                    assert run(lib, handle, cmd, info, []) == ([5], expected), 'warm schema or key cache missed'
            results.append((trace, result))
        finally:
            lib.dll.mongocrypt_destroy(handle)
    assert results[0] == results[1], 'reference and candidate traces differ'


def main():
    libs = Lib(REFERENCE), Lib(ROOT / 'install')
    for lib in libs:
        bind(lib)
    for op in ('compact', 'cleanup'):
        root = DATA / op
        for folder in sorted(root.iterdir()):
            info = read(folder / 'collinfo.json')
            cmd = read((folder if (folder / 'cmd.json').exists() else root / 'success') / 'cmd.json')
            config = BSON(info).decode()['options']['encryptedFields']
            ids = dict.fromkeys(f['keyId'] for f in config['fields'] if 'keyId' in f)
            keys = [read(DATA / f'keys/{k.hex().upper()}-local-document.json') for k in ids]
            expected = None if folder.name == 'missing-key-id' else read(folder / 'encrypted-payload.json')
            compare(libs, cmd, info, keys, expected)
            if (folder / 'encrypted-field-config-map.json').exists():
                local = read(folder / 'encrypted-field-config-map.json')
                compare(libs, cmd, info, keys, expected, config=local, bypass=True)
            if folder.name == 'success':
                compare(libs, cmd, info, keys[:-1], None)
            print('PASS', op, folder.name)

        folder = DATA / 'qe_keyAltName' / op
        config = {'fields': [{'path': 'secret', 'bsonType': 'string', 'keyAltName': 'keyDocumentName'}]}
        opts = json_util.JSONOptions(datetime_conversion=DatetimeConversion.DATETIME_AUTO)
        key = BSON.encode(json_util.loads((folder / 'key-document.json').read_text(), json_options=opts))
        compare(libs, read(folder / 'cmd.json'), None, [key], read(folder / 'cmd-to-mongod.json'),
                config=BSON.encode({'db.coll': config}), alias=True)
        if op == 'compact':
            # The field map sent to the server must replace aliases with UUIDs,
            # even when the input map omitted the state collection names.
            cmd = read(folder / 'cmd.json')
            for kind, typ in [('range', 'int'), ('prefix', 'string')]:
                field = {'keyAltName': 'keyDocumentName', 'path': 'score', 'bsonType': typ,
                         'queries': {'queryType': kind}}
                local = BSON.encode({'db.coll': {'fields': [field]}})
                handle = client(libs[0], local)
                try:
                    _, expected = run(libs[0], handle, cmd, None, [key])
                finally:
                    libs[0].dll.mongocrypt_destroy(handle)
                resolved = BSON(expected).decode()['encryptionInformation']['schema']['db.coll']['fields'][0]
                assert 'keyId' in resolved and 'keyAltName' not in resolved
                compare(libs, cmd, None, [key], expected, config=local, alias=True)
        print('PASS', op, 'keyAltName')


if __name__ == '__main__':
    main()
