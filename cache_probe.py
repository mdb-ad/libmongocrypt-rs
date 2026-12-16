"""Concurrent local vault operations through independent public ABI contexts."""
import ctypes as c
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Barrier

from bson import BSON

from interop import ALGORITHM_DETERMINISTIC, Binary, Lib, REFERENCE, ROOT, read_output
from qe_probe import INDEX, KEYS, USER, bind
from schema_probe import BIN, PTR

ALIAS = 'color'
VALUE = BSON.encode({'v': 'shared-handle test'})
DOCS = {uid: BSON.encode(dict(BSON(doc).decode(), keyAltNames=[ALIAS]))
        for uid, doc in KEYS.items()}


@contextmanager
def client(lib, ttl=0):
    d = lib.dll
    handle = d.mongocrypt_new()
    try:
        assert d.mongocrypt_setopt_kms_provider_local(handle, lib.data_binary(bytes(96)))
        assert d.mongocrypt_setopt_key_expiration(handle, ttl)
        assert d.mongocrypt_init(handle)
        yield handle
    finally:
        d.mongocrypt_destroy(handle)


@contextmanager
def encrypt(lib, handle, selector):
    d = lib.dll
    ctx = d.mongocrypt_ctx_new(handle)
    try:
        if selector == ALIAS:
            name = BSON.encode({'keyAltName': selector})
            assert d.mongocrypt_ctx_setopt_key_alt_name(ctx, lib.data_binary(name))
        else:
            assert d.mongocrypt_ctx_setopt_key_id(ctx, lib.data_binary(selector))
        assert d.mongocrypt_ctx_setopt_algorithm(ctx, ALGORITHM_DETERMINISTIC.encode(), -1)
        assert d.mongocrypt_ctx_explicit_encrypt_init(ctx, lib.data_binary(VALUE))
        yield ctx
    finally:
        d.mongocrypt_ctx_destroy(ctx)


def request(lib, ctx):
    assert lib.dll.mongocrypt_ctx_state(ctx) == 3
    view = Binary()
    assert lib.dll.mongocrypt_ctx_mongo_op(ctx, c.byref(view))
    return c.string_at(view.data, view.len)


def supply(lib, ctx, uid):
    assert lib.dll.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(DOCS[uid])), lib.status(ctx, 'feed')
    assert lib.dll.mongocrypt_ctx_mongo_done(ctx), lib.status(ctx, 'done')
    assert lib.dll.mongocrypt_ctx_state(ctx) == 5


def warm(lib, handle, selector):
    with encrypt(lib, handle, selector) as ctx:
        assert lib.dll.mongocrypt_ctx_state(ctx) == 5
        return read_output(lib, ctx)


def cold_wave(lib, uid):
    # No feed can start until *all* workers have observed a miss. ctypes
    # releases the GIL during calls. No context is shared across workers.
    barrier = Barrier(8, timeout=10)
    with client(lib) as handle:
        def worker(i):
            selector = ALIAS if i % 2 else uid
            with encrypt(lib, handle, selector) as ctx:
                query = request(lib, ctx)
                barrier.wait()
                supply(lib, ctx, uid)
                result = read_output(lib, ctx)
            assert warm(lib, handle, selector) == result
            return query, result

        with ThreadPoolExecutor(8) as pool:
            pairs = list(pool.map(worker, range(8)))
        assert len({query for query, _ in pairs}) == 2
        assert len({result for _, result in pairs}) == 1
        return pairs


def rotate(lib, expected):
    with client(lib) as handle, client(lib) as isolated:
        with encrypt(lib, handle, USER) as first:
            request(lib, first)
            supply(lib, first, USER)
        with encrypt(lib, handle, ALIAS) as active:
            assert lib.dll.mongocrypt_ctx_state(active) == 5
            with encrypt(lib, handle, INDEX) as update:
                request(lib, update)
                supply(lib, update, INDEX)
            assert warm(lib, handle, ALIAS) == expected[INDEX]
            assert read_output(lib, active) == expected[USER]
        with encrypt(lib, handle, USER) as evicted, encrypt(lib, isolated, ALIAS) as separate:
            return request(lib, evicted), request(lib, separate)


def expiry(lib, expected):
    with client(lib, ttl=25) as handle, encrypt(lib, handle, ALIAS) as active:
        request(lib, active)
        supply(lib, active, USER)
        # Exercise the public wall-clock option; the Rust tests separately
        # advance a logical clock for deterministic eviction interleavings.
        time.sleep(0.05)
        with encrypt(lib, handle, ALIAS) as replacement:
            query = request(lib, replacement)
            supply(lib, replacement, INDEX)
            assert read_output(lib, replacement) == expected[INDEX]
        assert read_output(lib, active) == expected[USER]
        return query


def failed_batch(lib, expected):
    d = lib.dll
    batch = BSON.encode({'values': [BSON(expected[k]).decode()['v'] for k in (USER, INDEX)]})
    with client(lib) as handle:
        ctx = d.mongocrypt_ctx_new(handle)
        try:
            assert d.mongocrypt_ctx_decrypt_init(ctx, lib.data_binary(batch))
            query = request(lib, ctx)
            assert d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(DOCS[USER]))
            with encrypt(lib, handle, USER) as observer:
                during = d.mongocrypt_ctx_state(observer)
            assert not d.mongocrypt_ctx_mongo_done(ctx)
            status = lib.status(ctx, 'done')
            assert 'not all keys' in status['message'] and d.mongocrypt_ctx_state(ctx) == 0
        finally:
            d.mongocrypt_ctx_destroy(ctx)
        with encrypt(lib, handle, USER) as retry:
            after = d.mongocrypt_ctx_state(retry)
            if after == 3:
                request(lib, retry)
                supply(lib, retry, USER)
            assert read_output(lib, retry) == expected[USER]
        return query, status, (during, after)


def main():
    ref, rust = Lib(REFERENCE), Lib(ROOT / 'install')
    for lib in (ref, rust):
        bind(lib)
        for name, arg in [('mongocrypt_ctx_setopt_key_alt_name', BIN),
                          ('mongocrypt_setopt_key_expiration', c.c_uint64)]:
            fn = getattr(lib.dll, name)
            fn.argtypes, fn.restype = [PTR, arg], c.c_bool
        print(lib.dll._name, lib.version())
    expected = {}
    for uid in (USER, INDEX):
        wave = cold_wave(ref, uid)
        assert cold_wave(rust, uid) == wave
        expected[uid] = wave[0][1]
    assert expected[USER] != expected[INDEX]
    print('PASS two waves of eight simultaneous cold UUID/alias misses and warm hits')
    assert rotate(ref, expected) == rotate(rust, expected)
    print('PASS alias reassignment, UUID eviction, active snapshots and client isolation')
    assert expiry(ref, expected) == expiry(rust, expected)
    print('PASS expiration and replacement while another context is READY')
    c_result, rust_result = (failed_batch(lib, expected) for lib in (ref, rust))
    assert c_result[:2] == rust_result[:2]
    assert c_result[2] == (5, 5) and rust_result[2] == (3, 3), (c_result[2], rust_result[2])
    print('PASS incomplete batch fails on both; C publishes each valid key, Rust waits for the complete round')


if __name__ == '__main__':
    main()
