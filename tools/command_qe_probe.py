"""Differential QE command fixtures (lookup/qe*, lookup/mixed, bulkWrite, fle2-explain).

Replays the exact command fixtures exercised by the sibling C tests in
test/test-mongocrypt-ctx-encrypt.c (_test_encrypt_lookup, _test_bulkWrite,
_test_encrypt_fle2_explain_with_mongocryptd) against the pinned C reference
and the staged Rust candidate, comparing the full state-machine trace (every
state, every mongod/mongocryptd op, the requested db, any error status) and
the final BSON. Cross-decrypt the randomized bulkWrite value and compare
the deterministic tokens and surrounding document byte for byte.

Usage:
    python3 tools/command_qe_probe.py [CANDIDATE_PREFIX]

The candidate defaults to the sibling ``install`` directory. Pass the
reference prefix (../libmongocrypt/install) to verify the harness against
the C reference alone.
"""
import ctypes as c
import sys
from pathlib import Path

from bson import BSON, Binary as BsonBinary

from interop import Binary, Lib, REFERENCE, ROOT, ejson_to_bson
from schema_probe import DATA, client, read
from qe_probe import bind, run

WIRE = 27  # mongocryptd-ismaster-27.json: schema mixing supported (>= 8.2)
KEYS_ABCDEF = DATA / 'keys/ABCDEFAB123498761234123456789012-local-document.json'
KEYS_1234 = DATA / 'keys/12345678123498761234123456789012-local-document.json'


def keys_for(directory, folder):
    """The exact key documents fed by the sibling C tests."""
    if (directory / 'key-doc.json').exists():
        return [read(directory / 'key-doc.json')]
    if folder.startswith('bulkWrite'):
        return [ejson_to_bson(DATA / 'key-document-local.json')]
    if folder.startswith('fle2-explain'):
        return [read(KEYS_ABCDEF), read(KEYS_1234)]
    return []


def replay(lib, folder, *, wire=WIRE, efc=None, bypass=False, with_db=False):
    """Drive one fixture; return the full trace (states, ops, db, final BSON)."""
    directory = DATA / folder
    d = lib.dll
    events = []
    with client(lib, efc=read(DATA / efc) if efc else None, bypass=bypass, with_db=with_db) as crypt:
        ctx = d.mongocrypt_ctx_new(crypt)
        try:
            db = b'admin' if folder.startswith('bulkWrite') else b'db'
            ok = d.mongocrypt_ctx_encrypt_init(ctx, db, -1, lib.data_binary(read(directory / 'cmd.json')))
            if not ok:
                return events + [lib.status(ctx, 'init')]
            for _ in range(8):
                state = d.mongocrypt_ctx_state(ctx)
                events.append(state)
                out = Binary()
                if state == 5:
                    assert d.mongocrypt_ctx_finalize(ctx, c.byref(out))
                    final = c.string_at(out.data, out.len)
                    assert d.mongocrypt_ctx_state(ctx) == 6
                    return events + [final]
                if state == 8:
                    assert d.mongocrypt_ctx_mongo_db(ctx) == b'db', folder
                    events.append(b'db')
                if not d.mongocrypt_ctx_mongo_op(ctx, c.byref(out)):
                    # e.g. "not supported" mixed-schema error at wire < 27.
                    return events + [lib.status(ctx, 'mongo_op')]
                query = c.string_at(out.data, out.len)
                events.append(query)
                decoded = BSON(query).decode()
                if state in (1, 8):
                    replies = [read(f) for f in sorted(directory.glob('coll[Ii]nfo*.json'))]
                elif state == 2 and 'isMaster' in decoded:
                    replies = [read(DATA / f'mongocryptd-ismaster-{wire}.json')]
                elif state == 2:
                    reply = next((directory / name for name in ('reply-from-mongocryptd.json',
                                                                'mongocryptd-reply.json')
                                  if (directory / name).exists()), None)
                    if reply is None:
                        # Mirror C tests that stop at the mongocryptd command.
                        return events
                    replies = [read(reply)]
                elif state == 3:
                    replies = keys_for(directory, folder)
                else:
                    raise AssertionError((folder, state))
                assert all(d.mongocrypt_ctx_mongo_feed(ctx, lib.data_binary(r)) for r in replies), folder
                assert d.mongocrypt_ctx_mongo_done(ctx), folder
            raise AssertionError('state machine failed to terminate')
        finally:
            d.mongocrypt_ctx_destroy(ctx)


def normalize_bulk(raw, peer):
    cmd = BSON(raw).decode()
    document = cmd['ops'][0]['document']
    blob = document.pop('encrypted')
    assert blob.subtype == 6 and blob[0] == 11
    payload = BSON(blob[1:]).decode()
    keys = {payload['u']: ejson_to_bson(DATA / 'key-document-local.json')}
    assert run(peer, BSON.encode({'v': blob}), keys=keys)[1] == BSON.encode({'v': 123})
    del payload['v']
    for tokens in [payload, *payload['g']]:
        tokens['p'] = len(tokens['p'])  # randomized compaction-token ciphertext
    return BSON.encode(cmd), BSON.encode(payload)


def match_pattern(value, pattern):
    """_assert_match_bson subset: supports the '$$type' wildcard."""
    if isinstance(pattern, dict) and '$$type' in pattern:
        assert pattern['$$type'] == 'binData', pattern
        assert isinstance(value, BsonBinary), value
        return
    if isinstance(pattern, dict):
        assert isinstance(value, dict), (value, pattern)
        assert set(value) == set(pattern), (set(value), set(pattern))
        for k, sub in pattern.items():
            match_pattern(value[k], sub)
    elif isinstance(pattern, list):
        assert isinstance(value, list) and len(value) == len(pattern), (value, pattern)
        for v, p in zip(value, pattern):
            match_pattern(v, p)
    else:
        assert value == pattern, (value, pattern)


def final_matches_fixture(events, fixture):
    final = events[-1]
    assert isinstance(final, bytes)
    return final == read(DATA / fixture)


def compare(ref, rust, folder, **opts):
    expected = replay(ref, folder, **opts)
    actual = replay(rust, folder, **opts)
    if folder == 'bulkWrite/simple' and not opts.get('bypass'):
        assert expected[:-1] == actual[:-1]
        assert normalize_bulk(expected[-1], rust) == normalize_bulk(actual[-1], ref)
    else:
        assert actual == expected, (folder, actual, expected)
    return expected

def main():
    candidate = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'install'
    ref, rust = Lib(REFERENCE), Lib(candidate)
    for lib in (ref, rust):
        bind(lib)

    # lookup/qe*: _test_encrypt_lookup. Keys come from each fixture's key-doc.json.
    qe_cases = ['lookup/qe', 'lookup/qe-self', 'lookup/qe-with-payload']
    qe_cases.append('lookup/qe-encryptedFieldsMap')
    for folder in qe_cases:
        events = compare(ref, rust, folder, efc=('lookup/qe-encryptedFieldsMap/encryptedFieldsMap.json'
                                                 if 'encryptedFieldsMap' in folder else None))
        if (DATA / folder / 'cmd-to-mongod.json').exists():
            assert final_matches_fixture(events, f'{folder}/cmd-to-mongod.json'), folder
    print(f'PASS lookup/qe* ({len(qe_cases)} fixtures): states, ops, keys and final BSON match the C reference')

    # lookup/mixed with QE, wire 27: incompatible CSFLE+QE mixing is handed to
    # mongocryptd, which is expected to error ("Cannot specify both
    # encryptionInformation and csfleEncryptionSchemas ...").
    mixed = ['lookup/mixed/qe/csfle', 'lookup/mixed/qe/no-schema', 'lookup/mixed/qe/qe',
             'lookup/mixed/qe/non-csfle-schema', 'lookup/mixed/csfle/qe', 'lookup/mixed/no-schema/qe']
    for folder in mixed:
        events = compare(ref, rust, folder)
        target = 'cmd-to-mongod.json' if events[-2] == 5 else 'cmd-to-mongocryptd.json'
        assert final_matches_fixture(events, f'{folder}/{target}'), folder
    print(f'PASS lookup/mixed with QE ({len(mixed)} fixtures, wire {WIRE})')

    # Same mixed fixtures at wire 26: mongo_op fails with "not supported"
    # before anything is sent to mongocryptd (incompatible mixed schemas).
    for folder in ('lookup/mixed/qe/csfle', 'lookup/mixed/csfle/qe'):
        events = compare(ref, rust, folder, wire=26)
        status = events[-1]
        assert isinstance(status, dict) and 'not supported' in status['message'], (folder, status)
    print('PASS lookup/mixed incompatible schemas rejected at wire 26 with matching statuses')

    # bulkWrite/simple with local encryptedFieldsMap (no collinfo round trip).
    efc = 'bulkWrite/simple/encrypted-field-map.json'
    pattern = BSON(read(DATA / 'bulkWrite/simple/encrypted-payload-pattern.json')).decode()
    events = compare(ref, rust, 'bulkWrite/simple', efc=efc)
    match_pattern(BSON(events[-1]).decode(), pattern)
    # bulkWrite/simple with remote encryptedFields (with-db collinfo state).
    remote = compare(ref, rust, 'bulkWrite/simple', with_db=True)
    assert 8 in remote and b'db' in remote
    match_pattern(BSON(remote[-1]).decode(), pattern)
    # bulkWrite/simple with bypassQueryAnalysis: no analysis, static payload.
    bypass = compare(ref, rust, 'bulkWrite/simple', efc=efc, bypass=True)
    assert final_matches_fixture(bypass, 'bulkWrite/bypassQueryAnalysis/payload.json')
    print('PASS bulkWrite/simple: local, remote (with-db) and bypass payloads match the C reference')

    # fle2-explain/with-mongocryptd: explain with encrypted values, two keys.
    events = compare(ref, rust, 'fle2-explain/with-mongocryptd')
    assert final_matches_fixture(events, 'fle2-explain/with-mongocryptd/encrypted-payload.json')
    print('PASS fle2-explain/with-mongocryptd: final encrypted payload matches the C reference')


if __name__ == '__main__':
    main()
