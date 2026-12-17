"""Differential QE text (String algorithm) tests against the pinned C image.

Offline explicit encryption of strings with prefix/suffix/substring query
support via mongocrypt_ctx_setopt_algorithm_text. No server required.

Coverage:
* exact find payload bytes for prefix/suffix/substring against the
  fle2-explicit fixtures (find payloads are fully deterministic: they use
  only token derivations, no randomness),
* insert payloads: ordered deterministic token sets (d/s/l derivations and
  the ordered token lists inside the parsed-tokens subdocument) must match
  between C and candidate, while the randomized encrypted components
  (per-token 'p' fields, top-level 'p'/'v') must differ between the two
  independent library runs,
* tag 17 stored values from the iev-v2 FLECrudTest text fixtures, wrapped
  with the reference local provider (wrap_fixture_key) and decrypted with
  the distinct S_Key/K_Key requiring two vault rounds,
* Unicode case folding and diacritic edge cases (precomposed vs combining
  diacritics, sharp-s case folding) with caseSensitive/diacriticSensitive
  both ways,
* error parity for missing text options and out-of-bounds query lengths.

Usage:
    build/py312/bin/python tools/text_probe.py [CANDIDATE_PREFIX]

CANDIDATE_PREFIX defaults to the sibling install/ directory (the Rust
candidate). Pass the C reference prefix (../libmongocrypt/install) to run
the C image as its own candidate and validate the harness.
"""
import ctypes as c
import json
import hmac
import sys

from bson import BSON, Binary as BinData
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from interop import Binary, Lib, REFERENCE, ROOT, read_output
from qe_probe import USER, KEYS, bind as bind_qe, wrap_fixture_key, run as decrypt
from schema_probe import DATA, client, read

ALGORITHM = b'String'
TEXT = {'prefix': {'strMinQueryLength': 1, 'strMaxQueryLength': 100},
        'suffix': {'strMinQueryLength': 1, 'strMaxQueryLength': 100},
        'substring': {'strMaxLength': 100, 'strMinQueryLength': 1,
                      'strMaxQueryLength': 100}}


def bind(lib):
    bind_qe(lib)
    d = lib.dll
    d.mongocrypt_ctx_setopt_algorithm_text.argtypes = [c.c_void_p, c.POINTER(Binary)]
    d.mongocrypt_ctx_setopt_algorithm_text.restype = c.c_bool


def run(lib, msg, *, text_opts=None, query_type=None, contention=1, keys=KEYS,
        encrypt=True, auto=False, failure=False):
    """Record the state machine trace and final output, mirroring qe_probe.run."""
    d = lib.dll
    trace = []
    with client(lib) as handle:
        ctx = d.mongocrypt_ctx_new(handle)
        try:
            if encrypt:
                assert d.mongocrypt_ctx_setopt_key_id(ctx, lib.data_binary(USER))
                assert d.mongocrypt_ctx_setopt_algorithm(ctx, ALGORITHM, -1)
                if contention is not None:
                    assert d.mongocrypt_ctx_setopt_contention_factor(ctx, contention)
                if text_opts is not None:
                    assert d.mongocrypt_ctx_setopt_algorithm_text(ctx, lib.data_binary(text_opts))
                if query_type:
                    assert d.mongocrypt_ctx_setopt_query_type(ctx, query_type, -1)
                ok = d.mongocrypt_ctx_explicit_encrypt_init(ctx, lib.data_binary(msg))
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
                ids = BSON(c.string_at(op.data, op.len)).decode()['$or'][0]['_id']['$in']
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


# ---------------------------------------------------------------------------
# Payload inspection helpers
# ---------------------------------------------------------------------------

def payload(doc, tag):
    """Decode the text ciphertext stored under {'v': BinData(subtype 6)}."""
    value = BSON(doc).decode()['v']
    assert value.subtype == 6 and value[0] == tag, (value.subtype, value[0])
    return BSON(value[1:]).decode()


def insert_view(doc):
    """Verify metadata, preserving token order, multiplicity and group boundaries."""
    p = payload(doc, 11)
    root = bytes.fromhex((DATA / f'keys/{p["u"].hex().upper()}-key-material.txt').read_text())[64:]
    def derive(key, n):
        return hmac.digest(key, n.to_bytes(8, 'little'), 'sha256')
    ecoc = derive(derive(root, 1), 4)
    assert p['e'] == derive(root, 3)
    assert p['d'] == p['s'] == p['l'] == bytes(32)
    b = p['b']
    groups = b['s'] + b['u'] + b['p']
    randomized = [p.pop('v')]
    for entry in [p, b['e'], *groups]:
        ciphertext = entry['p']
        randomized.append(ciphertext)
        decryptor = Cipher(algorithms.AES(ecoc), modes.CTR(ciphertext[:16])).decryptor()
        clear = decryptor.update(ciphertext[16:]) + decryptor.finalize()
        count = len(groups) + 1 if entry is b['e'] else 0
        assert clear == entry['s'] + count.to_bytes(3, 'little')
        entry['p'] = clear
    return p, randomized


def run_insert(lib, msg, opts, want_k):
    """Encrypt until the randomized 'k' bit matches *want_k*."""
    for _ in range(50):
        _, result = run(lib, msg, text_opts=opts, keys={USER: KEYS[USER]})
        det, rnd = insert_view(result)
        if det['k'] == want_k:
            return det, rnd, result
    raise AssertionError('randomized k never matched %r' % (want_k,))


# ---------------------------------------------------------------------------
# Test groups
# ---------------------------------------------------------------------------

def find_fixtures(ref, cand):
    """Exact find payload bytes against the fle2-explicit fixtures."""
    cases = [(b'prefix', 'prefix', 'find-prefix.json'),
             (b'suffix', 'suffix', 'find-suffix.json'),
             (b'substring', 'substring', 'find-substring.json')]
    for query_type, key, fixture in cases:
        opts = BSON.encode({'caseSensitive': True, 'diacriticSensitive': True,
                            key: TEXT[key]})
        msg = BSON.encode({'v': 'abc'})
        args = {'text_opts': opts, 'query_type': query_type, 'keys': {USER: KEYS[USER]}}
        trace, result = run(ref, msg, **args)
        assert result == read(DATA / f'fle2-explicit/{fixture}'), fixture
        assert run(cand, msg, **args) == (trace, result), fixture
        # Prefix query on a field indexed with prefix+suffix (same fixture).
        if key == 'prefix':
            both = BSON.encode({'caseSensitive': True, 'diacriticSensitive': True,
                                'prefix': TEXT['prefix'], 'suffix': TEXT['suffix']})
            assert run(ref, msg, text_opts=both, query_type=query_type,
                       keys={USER: KEYS[USER]})[1] == result
            assert run(cand, msg, text_opts=both, query_type=query_type,
                       keys={USER: KEYS[USER]}) == (trace, result)
    print('PASS find text payloads: exact bytes match fixtures, C vs candidate')


def insert_fixtures(ref, cand):
    """Deterministic token sets match, randomized components differ."""
    cases = [('prefix', 'insert-prefix.json'), ('suffix', 'insert-suffix.json'),
             ('substring', 'insert-substring.json'),
             ('prefix+suffix', 'insert-prefix-suffix.json'),
             ('casef+diacf', 'insert-casef-diacf.json')]
    for key, fixture in cases:
        opt_key = 'prefix' if key == 'casef+diacf' else key
        body = {'caseSensitive': True, 'diacriticSensitive': True}
        if opt_key == 'prefix+suffix':
            body['prefix'], body['suffix'] = TEXT['prefix'], TEXT['suffix']
        else:
            body[opt_key] = TEXT[opt_key]
        opts = BSON.encode(body)
        msg = BSON.encode({'v': 'abc'})
        fixture_det, _ = insert_view(read(DATA / f'fle2-explicit/{fixture}'))
        ref_det, ref_rnd, c = run_insert(ref, msg, opts, fixture_det['k'])
        cand_det, cand_rnd, r = run_insert(cand, msg, opts, fixture_det['k'])
        assert BSON.encode(ref_det) == BSON.encode(cand_det) == BSON.encode(fixture_det), fixture
        assert all(a != b for a, b in zip(ref_rnd, cand_rnd)), fixture
        assert decrypt(ref, r)[1] == decrypt(cand, c)[1] == msg
        print(f'PASS insert text {key}: ordered token sets match fixture and candidate, randomized parts differ')
    for value in ('aaaa', 'banana', 'CafÉ\u0301🌍', 'abcdefghijk', '猫猫猫猫'):
        msg = BSON.encode({'v': value})
        opts = BSON.encode({'caseSensitive': False, 'diacriticSensitive': False,
                            'substring': {'strMinQueryLength': 2, 'strMaxQueryLength': 5, 'strMaxLength': 24}})
        c, r = (run(lib, msg, text_opts=opts, contention=0)[1] for lib in (ref, cand))
        assert BSON.encode(insert_view(c)[0]) == BSON.encode(insert_view(r)[0]), value
        assert decrypt(ref, r)[1] == decrypt(cand, c)[1] == msg
    print('PASS folded, repeated and multibyte substrings, exact metadata, and cross-decryption')


def unicode_edges(ref, cand):
    """Case folding, diacritic folding and normalization via find payloads.

    Find text payloads are fully deterministic, so folding behavior shows
    up as exact byte equality/inequality between query payloads.
    """
    def find(text, case, diac):
        opts = BSON.encode({'caseSensitive': case, 'diacriticSensitive': diac,
                            'prefix': TEXT['prefix']})
        msg = BSON.encode({'v': text})
        trace, result = run(ref, msg, text_opts=opts, query_type=b'prefix', keys=KEYS)
        assert run(cand, msg, text_opts=opts, query_type=b'prefix',
                   keys=KEYS) == (trace, result), (text, 'candidate mismatch')
        return result

    for case, diac in [(True, True), (False, False)]:
        sensitive = case and diac
        # Diacritics: combining vs precomposed forms only fold together when
        # diacritic-insensitive (no standalone NFC normalization).
        nfc, nfd = 'caf\u00e9', 'cafe\u0301'
        assert (find(nfc, case, diac) == find(nfd, case, diac)) != sensitive
        assert (find('cafe', case, diac) == find(nfc, case, diac)) != sensitive
        # Case folding: case-insensitive queries fold upper to lower.
        assert (find('abc', case, diac) == find('ABC', case, diac)) != sensitive
        # Greek capital omega vs small omega folds when case-insensitive.
        assert (find('\u03c9', case, diac) == find('\u03a9', case, diac)) != sensitive
        # Sharp-s only full-casefolds: simple folding never equates them.
        assert find('strasse', case, diac) != find('stra\u00dfe', case, diac)
    print('PASS unicode case folding and diacritic folding edges, C vs candidate')


def text_rounds(ref, cand):
    """Tag 17 stored values from iev-v2, wrapped keys, two vault rounds."""
    for name in ('FLECrudTest-insertOneText', 'FLECrudTest-insertOneTextLarge'):
        fixture = json.loads((DATA / f'iev-v2/{name}.json').read_text())
        keys = {}
        for key in ('S_Key', 'K_Key'):
            uid = BinData(bytes.fromhex(fixture[key + 'Id']), 4)
            keys[uid] = wrap_fixture_key(ref, fixture[key], uid)
        blob = BinData(bytes.fromhex(fixture['payload']), 6)
        assert blob[0] == 17, name
        # fixture['bson_value'] hex is the plaintext 'secret' cstring doc.
        assert bytes.fromhex(fixture['bson_value'])[4:] == b'secret\x00'
        for auto in (False, True):
            msg = BSON.encode({'v': [blob, blob] if auto else blob})
            trace, result = run(ref, msg, encrypt=False, auto=auto, keys=keys)
            assert trace == [3, 3, 5], (name, trace)
            assert BSON(result).decode()['v'] == (['secret', 'secret'] if auto else 'secret')

            assert run(cand, msg, encrypt=False, auto=auto, keys=keys) == (trace, result)
            missing = {k: v for k, v in keys.items() if k == BinData(bytes.fromhex(fixture['S_KeyId']), 4)}
            assert run(ref, msg, encrypt=False, auto=auto, keys=missing, failure=True) == \
                run(cand, msg, encrypt=False, auto=auto, keys=missing, failure=True)
    print('PASS tag 17 stored values: wrapped S/K keys, two vault rounds, missing key errors')


def errors(ref, cand):
    """Error parity for text option misuse."""
    msg = BSON.encode({'v': 'abc'})
    text = BSON.encode({'caseSensitive': True, 'diacriticSensitive': True,
                        'prefix': TEXT['prefix']})
    # Prefix query without setopt_algorithm_text.
    args = {'query_type': b'prefix', 'keys': {USER: KEYS[USER]}}
    assert run(ref, msg, failure=True, **args) == run(cand, msg, failure=True, **args)
    # Text opts set but no query type on find... insert still fine; check
    # out-of-bounds query length (below strMinQueryLength) is rejected with
    # identical statuses by both images.
    short = BSON.encode({'v': ''})
    args = {'text_opts': text, 'query_type': b'prefix', 'keys': {USER: KEYS[USER]}}
    ref_status = run(ref, short, failure=True, **args)
    assert ref_status == run(cand, short, failure=True, **args)
    bounded = BSON.encode({'caseSensitive': False, 'diacriticSensitive': False,
                           'prefix': {'strMinQueryLength': 2, 'strMaxQueryLength': 4}})
    for value in ('a\u0301','12345'):
        msg = BSON.encode({'v': value})
        params = dict(failure=True, text_opts=bounded, query_type=b'prefix')
        assert run(ref, msg, **params) == run(cand, msg, **params)
    # Boundaries: exactly min and max query lengths succeed.
    for value in ('a', 'x' * 100):
        bound = BSON.encode({'v': value})
        trace, result = run(ref, bound, **args)
        assert run(cand, bound, **args) == (trace, result)
    print('PASS error parity: missing text opts, query length bounds')


def schema_versions(lib):
    from maintenance_probe import client as configured
    d = lib.dll
    for suffix in ('', '-with-str-encode-version'):
        folder = DATA / ('fle2-text-search-create-encrypted-collection' + suffix)
        handle = configured(lib, read(folder / 'encrypted-field-config-map.json'))
        ctx = d.mongocrypt_ctx_new(handle)
        try:
            assert d.mongocrypt_ctx_encrypt_init(ctx, b'db', -1, lib.data_binary(read(folder / 'cmd.json')))
            for request, response in [(BSON.encode({'isMaster': 1}), BSON.encode({'maxWireVersion': 27})),
                    (read(folder / 'cmd-to-mongocryptd.json'), read(folder / 'mongocryptd-reply.json'))]:
                assert d.mongocrypt_ctx_state(ctx) == 2
                view = Binary()
                assert d.mongocrypt_ctx_mongo_op(ctx, c.byref(view))
                assert c.string_at(view.data, view.len) == request
                assert d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(response))
                assert d.mongocrypt_ctx_mongo_done(ctx)
            assert read_output(lib, ctx) == read(folder / 'encrypted-payload.json')
        finally:
            d.mongocrypt_ctx_destroy(ctx)
            d.mongocrypt_destroy(handle)
    preview = DATA / 'fle2-insert-text-search-preview'
    bad = DATA / 'fle2-bad-str-encode-version'
    statuses = []
    for path in [bad / 'bad-encrypted-field-config-map.json', *sorted(preview.glob('*Preview.json'))]:
        handle = configured(lib, read(path))
        ctx = d.mongocrypt_ctx_new(handle)
        try:
            assert not d.mongocrypt_ctx_encrypt_init(ctx, b'db', -1, lib.data_binary(read(preview / 'cmd.json')))
            statuses.append(lib.status(ctx, 'init'))
        finally:
            d.mongocrypt_ctx_destroy(ctx)
            d.mongocrypt_destroy(handle)
    return statuses


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    prefix = ROOT / 'install' if not argv else ROOT / argv[0]
    ref = Lib(REFERENCE)
    cand = Lib(prefix)
    same_image = cand.path.samefile(ref.path)
    print(f'reference  {ref.path} ({ref.version()})')
    print(f'candidate  {cand.path} ({cand.version()})')
    if not same_image:
        assert 'rust.experimental' in cand.version()
    for lib in (ref, cand):
        bind(lib)
    find_fixtures(ref, cand)
    insert_fixtures(ref, cand)
    unicode_edges(ref, cand)
    text_rounds(ref, cand)
    errors(ref, cand)
    assert schema_versions(ref) == schema_versions(cand)
    print('PASS create command, default/explicit strEncodeVersion, invalid versions and preview rejection')
    mode = 'self-check' if same_image else 'differential'
    print(f'PASS text QE ({mode}): explicit String writes, prefix/suffix/substring finds')


if __name__ == '__main__':
    main()
