"""Replay the C driver's kms/callback test and cross-read local keys offline."""
import ctypes as c

from bson import BSON

from aws_probe import BIN, PTR, PLAIN, bind, client, context
from interop import ALGORITHM_DETERMINISTIC, Lib, REFERENCE, ROOT, read_output


def provide(lib, ctx, opts):
    d = lib.dll
    assert d.mongocrypt_ctx_state(ctx) == 7
    return d.mongocrypt_ctx_provide_kms_providers(ctx, lib.data_binary(BSON.encode(opts)))


def create(lib, opts):
    d = lib.dll
    with client(lib, 'local', demand=True) as handle:
        # A successful callback must not configure subsequent operations.
        for supplied in ({}, opts, {}):
            with context(lib, handle) as ctx:
                master = lib.data_binary(BSON.encode({'provider': 'local'}))
                assert d.mongocrypt_ctx_setopt_key_encryption_key(ctx, master)
                assert d.mongocrypt_ctx_datakey_init(ctx)
                if not supplied:
                    assert not provide(lib, ctx, supplied)
                    assert d.mongocrypt_ctx_state(ctx) == 0
                    status = lib.status(ctx, 'provide')
                    assert status['code'] == 1 and status['message'] == 'no kms provider set'
                else:
                    assert provide(lib, ctx, supplied)
                    assert d.mongocrypt_ctx_state(ctx) == 5
                    doc = BSON(read_output(lib, ctx)).decode()
        return doc


def use(lib, opts, doc, *, rewrap=False):
    d = lib.dll
    with client(lib, 'local', demand=True) as handle, context(lib, handle) as ctx:
        if rewrap:
            assert d.mongocrypt_ctx_rewrap_many_datakey_init(ctx, lib.data_binary(BSON.encode({})))
        else:
            assert d.mongocrypt_ctx_setopt_key_id(ctx, lib.data_binary(doc['_id']))
            assert d.mongocrypt_ctx_setopt_algorithm(ctx, ALGORITHM_DETERMINISTIC.encode(), -1)
            assert d.mongocrypt_ctx_explicit_encrypt_init(ctx, lib.data_binary(PLAIN))
        assert provide(lib, ctx, opts)
        assert d.mongocrypt_ctx_state(ctx) == 3
        assert d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(BSON.encode(doc)))
        assert d.mongocrypt_ctx_mongo_done(ctx)
        assert d.mongocrypt_ctx_state(ctx) == 5
        return BSON(read_output(lib, ctx)).decode()['v']


if __name__ == '__main__':
    ref, rust = Lib(REFERENCE), Lib(ROOT / 'install')
    opts = {'local': {'key': bytes(96)}}
    for lib in (ref, rust):
        bind(lib)
        fn = lib.dll.mongocrypt_ctx_rewrap_many_datakey_init
        fn.restype, fn.argtypes = c.c_bool, [PTR, BIN]
    for writer, reader in ((ref, rust), (rust, ref)):
        doc = create(writer, opts)
        ciphertext = use(reader, opts, doc)
        [update] = use(reader, opts, doc, rewrap=True)
        assert update['keyMaterial'] != doc['keyMaterial']
        assert use(writer, opts, {**doc, **update}) == ciphertext
    print('PASS local callback errors, per-operation credentials, cold cross-reads and rewrap')
