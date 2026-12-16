"""Replay CSFLE command fixtures against both library images, including state 8."""
import ctypes as c
from contextlib import contextmanager

from bson import BSON, json_util
from interop import Binary, Lib, REFERENCE, ROOT

DATA = REFERENCE.parent / 'test/data'
PTR = c.c_void_p
BIN = c.POINTER(Binary)


def read(path):
    return BSON.encode(json_util.loads(path.read_text()))


def bind(lib):
    d = lib.dll
    for method, result, args in [
        ('ctx_encrypt_init', c.c_bool, [c.c_char_p, c.c_int, BIN]),
        ('ctx_mongo_db', c.c_char_p, []),
        ('setopt_schema_map', c.c_bool, [BIN]),
        ('setopt_encrypted_field_config_map', c.c_bool, [BIN]),
        ('setopt_use_need_mongo_collinfo_with_db_state', None, []),
        ('setopt_enable_multiple_collinfo', c.c_bool, []),
        ('setopt_bypass_query_analysis', None, []),
        ('status', c.c_bool, [PTR]),
    ]:
        fn = getattr(d, 'mongocrypt_' + method)
        fn.restype = result
        fn.argtypes = [PTR, *args]


@contextmanager
def client(lib, schema=None, conflict=False, bypass=False, with_db=True, efc=None):
    d = lib.dll
    crypt = d.mongocrypt_new()
    try:
        assert d.mongocrypt_setopt_kms_provider_local(crypt, lib.data_binary(bytes(96)))
        assert d.mongocrypt_setopt_enable_multiple_collinfo(crypt)
        if with_db:
            d.mongocrypt_setopt_use_need_mongo_collinfo_with_db_state(crypt)
        if bypass:
            d.mongocrypt_setopt_bypass_query_analysis(crypt)
        if schema:
            assert d.mongocrypt_setopt_schema_map(crypt, lib.data_binary(schema))
        if efc:
            assert d.mongocrypt_setopt_encrypted_field_config_map(crypt, lib.data_binary(efc))
        if conflict:
            ef = BSON.encode({'db.coll': {'fields': []}})
            assert d.mongocrypt_setopt_encrypted_field_config_map(crypt, lib.data_binary(ef))
            assert not d.mongocrypt_init(crypt)
            status = d.mongocrypt_status_new()
            try:
                assert not d.mongocrypt_status(crypt, status)
                yield d.mongocrypt_status_message(status, None)
            finally:
                d.mongocrypt_status_destroy(status)
        else:
            assert d.mongocrypt_init(crypt)
            yield crypt
    finally:
        d.mongocrypt_destroy(crypt)


def replay(lib, folder, *, bypass=False, with_db=True, version=26, until_analysis=False):
    directory = DATA / folder
    cmd = read(directory / 'cmd.json')
    schema = next((read(f) for f in directory.glob('schema*json')), None)
    db = b'admin' if folder.startswith('bulkWrite') else b'db'
    responses = sorted(directory.glob('coll[Ii]nfo*.json'))
    events = []
    d = lib.dll
    with client(lib, schema, bypass=bypass, with_db=with_db) as crypt:
        ctx = d.mongocrypt_ctx_new(crypt)
        try:
            ok = d.mongocrypt_ctx_encrypt_init(ctx, db, -1, lib.data_binary(cmd))
            for _ in range(8):
                if not ok:
                    events.append(lib.status(ctx, 'analysis'))
                    return events
                state = d.mongocrypt_ctx_state(ctx)
                events.append(state)
                out = Binary()
                if state == 5:
                    assert d.mongocrypt_ctx_finalize(ctx, c.byref(out))
                    final = c.string_at(out.data, out.len)
                    expected = directory / 'encrypted-payload.json'
                    assert final == (read(expected) if expected.exists() else cmd), folder
                    assert d.mongocrypt_ctx_state(ctx) == 6
                    return events + [final, 6]
                if state == 8:
                    assert d.mongocrypt_ctx_mongo_db(ctx) == b'db'
                assert d.mongocrypt_ctx_mongo_op(ctx, c.byref(out))
                query = c.string_at(out.data, out.len)
                events.append(query)
                if state in (1, 8):
                    replies = [read(f) for f in responses]
                elif state == 2 and 'isMaster' in BSON(query).decode():
                    handshake = directory / 'mongocryptd-ismaster.json'
                    replies = [read(handshake) if handshake.exists() else BSON.encode({'maxWireVersion': version})]
                elif state == 2:
                    expected = directory / 'cmd-to-mongocryptd.json'
                    if expected.exists():
                        assert query == read(expected), (folder, BSON(query).decode())
                    if until_analysis:
                        return events
                    reply = directory / 'mongocryptd-reply.json'
                    replies = [read(reply) if reply.exists() else BSON.encode({'schemaRequiresEncryption': False})]
                elif state == 3:
                    replies = [read(DATA / 'keys/12345678123498761234123456789012-local-document.json')]
                else:
                    raise AssertionError((folder, state))
                ok = all(d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(r)) for r in replies)
                ok = ok and d.mongocrypt_ctx_mongo_done(ctx)
            raise AssertionError('state machine failed to terminate')
        finally:
            d.mongocrypt_ctx_destroy(ctx)


def main():
    ref, rust = Lib(REFERENCE), Lib(ROOT / 'install')
    for lib in (ref, rust):
        bind(lib)
    cases = ['dollardb/preserved_fle1', 'fle1-explain/with-mongocryptd', 'fle1-collMod',
             'bulkWrite/unencrypted']
    cases += ['fle1-create/' + case for case in ('with-cmd-schema', 'with-schema', 'without-schema', 'old-mongocryptd')]
    cases += ['lookup/csfle' + suffix for suffix in ('', '-self', '-nested', '-facet', '-unionWith', '-schemaMap',
                                                   '-only-schemaMap', '-sibling', '-view', '-mismatch')]
    for folder in cases:
        expected = replay(ref, folder)
        actual = replay(rust, folder)
        assert actual == expected, (folder, actual, expected)
        assert isinstance(actual[-1], dict) == folder.endswith(('-view', '-mismatch')), folder
    for folder, opts in [('lookup/csfle', {'version': 25}), ('bulkWrite/unencrypted', {'with_db': False}),
                         ('lookup/csfle', {'bypass': True})]:
        assert replay(rust, folder, **opts) == replay(ref, folder, **opts), (folder, opts)
    schema = read(DATA / 'schema-broker/schemaMap.json')
    with client(ref, schema, conflict=True) as a, client(rust, schema, conflict=True) as b:
        assert a == b and b'db.coll' in b
    print(f'PASS {len(cases)} command fixtures, old analyzer, cross-DB opt-in, bypass and schema conflict')


if __name__ == '__main__':
    main()
