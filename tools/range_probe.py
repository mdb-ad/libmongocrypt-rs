"""Local-key range v2: differential checks against the pinned C implementation."""
import datetime
import ctypes as c
import hashlib
import hmac
import json

from bson import BSON, Binary, Decimal128, Int64
from bson.codec_options import CodecOptions, DatetimeConversion
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from interop import Binary as View, read_output
from qe_probe import DATA, INDEX, KEYS, Lib, REFERENCE, ROOT, bind, payload, run, wrap_fixture_key
from schema_probe import read

CODEC = CodecOptions(datetime_conversion=DatetimeConversion.DATETIME_AUTO)


def automatic(lib, folder):
    d = lib.dll
    handle = d.mongocrypt_new()
    try:
        assert d.mongocrypt_setopt_kms_provider_local(handle, lib.data_binary(bytes(96)))
        assert d.mongocrypt_setopt_encrypted_field_config_map(
            handle, lib.data_binary(read(folder / 'encrypted-field-map.json')))
        assert d.mongocrypt_init(handle)
        ctx = d.mongocrypt_ctx_new(handle)
        try:
            assert d.mongocrypt_ctx_encrypt_init(ctx, b'db', -1, lib.data_binary(read(folder / 'cmd.json')))
            requests = []
            for state in (2, 3):
                assert d.mongocrypt_ctx_state(ctx) == state
                view = View()
                assert d.mongocrypt_ctx_mongo_op(ctx, c.byref(view))
                requests.append(c.string_at(view.data, view.len))
                replies = [read(folder / 'mongocryptd-reply.json')] if state == 2 else KEYS.values()
                for reply in replies:
                    assert d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(reply)), lib.status(ctx, 'feed')
                assert d.mongocrypt_ctx_mongo_done(ctx), lib.status(ctx, 'done')
            return requests, read_output(lib, ctx)
        finally:
            d.mongocrypt_ctx_destroy(ctx)
    finally:
        d.mongocrypt_destroy(handle)


def check_automatic(ref, rust):
    for name in ['int32', 'int64', 'date', 'double', 'double-precision', 'decimal128', 'decimal128-precision']:
        for op in ('insert', 'find'):
            folder = DATA / f'fle2-{op}-range/{name}-v2'
            c_trace, expected = automatic(ref, folder)
            trace, actual = automatic(rust, folder)
            assert trace == c_trace, folder
            if op == 'find':
                assert actual == expected, folder
            else:
                def normalized(output):
                    cmd = BSON(output).decode(CODEC)
                    field = cmd['documents'][0].pop('encrypted')
                    assert field[0] == 11
                    return BSON.encode(cmd), encrypted_edges(BSON(field[1:]).decode(CODEC))
                assert normalized(actual) == normalized(expected), folder
    print('PASS 14 reference range insert/find command fixtures')


def encrypted_edges(doc):
    # Verify the encrypted compaction tokens independently rather than ignoring
    # their randomized IVs. Every entry carries the ESC token and a leaf flag.
    key = bytes.fromhex((DATA / f'keys/{INDEX.hex().upper()}-key-material.txt').read_text())
    def derive(key, n):
        return hmac.digest(key, n.to_bytes(8, 'little'), hashlib.sha256)
    ecoc = derive(derive(key[64:], 1), 4)
    leaves = 0
    for entry in [doc, *doc['g']]:
        ciphertext = entry['p']
        decryptor = Cipher(algorithms.AES(ecoc), modes.CTR(ciphertext[:16])).decryptor()
        plain = decryptor.update(ciphertext[16:]) + decryptor.finalize()
        assert len(plain) == 33 and plain[:32] == entry['s'] and plain[32] in (0, 1)
        if entry is doc:
            assert plain[32] == 0
        leaves += plain[32]
        entry['p'] = plain
    assert leaves == 1
    del doc['v']  # randomized value checked separately by cross-decryption
    return BSON.encode(doc)


def check(ref, rust, opts, value, low, high):
    def encrypt(lib, msg, query):
        return run(lib, BSON.encode({'v': msg}), b'Range', 0, query, range_opts=BSON.encode(opts))
    trace, c = encrypt(ref, value, False)
    candidate_trace, r = encrypt(rust, value, False)
    assert trace == candidate_trace and encrypted_edges(payload(c)) == encrypted_edges(payload(r))
    assert run(ref, r)[1] == run(rust, c)[1] == BSON.encode({'v': value})
    cases = [
        [{'amount': {'$gte': low}}, {'amount': {'$lt': high}}],
        [{'amount': {'$lte': high}}, {'amount': {'$gt': low}}],
        [{'amount': {'$gte': low}}],
        [{'$gt': ['$amount', low]}, {'$lte': ['$amount', high]}],
    ]
    for clauses in cases:
        expr = {'$and': clauses}
        # Both libraries see exactly the same expression sequence, so the
        # atomic payload IDs, the optional stub and all token bytes must agree.
        assert encrypt(ref, expr, True) == encrypt(rust, expr, True), (opts, expr)


def check_diagnostics(ref, rust, opts, val):
    # Compare the entire status and key-vault trace, not just errorContains.
    for op, value in [('$gt', 200), ('$lt', -100), ('$gte', 201), ('$lte', -101),
                      (None, 201), (None, -101)]:
        arg = {'$and': [{'amount': {op: val(value)}}]} if op else val(value)
        msg = BSON.encode({'v': arg})
        expected, actual = [run(lib, msg, b'Range', 0, bool(op), failure=True,
                                range_opts=BSON.encode(opts)) for lib in (ref, rust)]
        assert expected == actual, (op, opts, expected[1], actual[1])


def main():
    ref, rust = Lib(REFERENCE), Lib(ROOT / 'install')
    for lib in (ref, rust):
        bind(lib)
    def date(n):
        return datetime.datetime(2025, 1, 1) + datetime.timedelta(milliseconds=n)
    for cast in (int, Int64, date, float, Decimal128):
        for precision in ([None, 2] if cast in (float, Decimal128) else [None]):
            def val(n):
                return cast(str(n)) if cast is Decimal128 else cast(n)
            opts = {'sparsity': Int64(2), 'trimFactor': 1}
            if cast not in (float, Decimal128) or precision is not None:
                opts.update(min=val(-100), max=val(200))
            if precision is not None:
                opts['precision'] = precision
            sample = -1.234 if cast in (float, Decimal128) else -1
            check(ref, rust, opts, val(sample), val(-30), val(12))
            if 'min' in opts:
                check_diagnostics(ref, rust, opts, val)
            print('PASS range insert + 4 expression forms:', cast.__name__, 'precision:', precision)
    print('PASS 30 exact range diagnostics for integer, date, double and Decimal128 bounds')
    check(ref, rust, {'min': 0, 'max': 200}, 27, 23, 35)
    check(ref, rust, {'min': 0, 'max': 200, 'sparsity': Int64(1), 'trimFactor': 0}, 27, 23, 35)
    fixture = json.loads((DATA / 'iev-v2/FLECrudTest-insertOneRangeV2.json').read_text())
    keys = {}
    for name in ['S_Key', 'K_Key']:
        uid = Binary(bytes.fromhex(fixture[name + 'Id']), 4)
        keys[uid] = wrap_fixture_key(ref, fixture[name], uid)
    msg = BSON.encode({'v': Binary(bytes.fromhex(fixture['payload']), 6)})
    trace, out = run(ref, msg, keys=keys)
    assert trace[::2] == [3, 3, 5] and out[7:-1] == bytes.fromhex(fixture['bson_value'])
    assert run(rust, msg, keys=keys) == (trace, out)
    print('PASS default and zero trim, tag 15 server vector with two different keys')
    check_automatic(ref, rust)


if __name__ == '__main__':
    main()
