"""Read historical QE ciphertexts through the public API of both libraries."""
from bson import BSON, Binary

from qe_probe import DATA, INDEX, KEYS, Lib, REFERENCE, ROOT, bind, read, run

LEGACY = {
    'InsertUpdatePayload': (4, 'value123'),
    'InsertUpdatePayload-RangeV1': (4, 123456),
    'UnindexedEncryptedValue': (6, 'value123'),
    'IndexedEqualityEncryptedValue': (7, 'value123'),
    'IndexedRangeEncryptedValue': (9, 123456),
}


def fixture(name):
    return BSON(read(DATA / 'explicit-decrypt' / f'FLE2{name}.json')).decode()['v']


def mixed():
    """One reply may contain old and current formats, plus non-value payloads."""
    query = fixture('FindEqualityPayload')
    values = [fixture(name) for name in LEGACY]
    plain = [expected for _, expected in LEGACY.values()]
    def document(items, current):
        return {'nested': [query, {'old': items, 'new': current}], 'again': items[-1], 'plain': 12}
    return (document(values, fixture('IndexedEqualityEncryptedValueV2')), document(plain, 'foo'))


def tamper(value):
    if value[0] == 4:
        doc = BSON(value[1:]).decode()
        doc['v'] = doc['v'][:-1] + bytes([doc['v'][-1] ^ 1])
        return Binary(b'\x04' + BSON.encode(doc), 6)
    changed = bytearray(value)
    # Alter the client IV, leaving the indexed envelope length and UUID intact.
    changed[18 if value[0] == 6 else 18 + 16 + 8 + 16] ^= 1
    return Binary(bytes(changed), 6)


def main():
    ref, rust = Lib(REFERENCE), Lib(ROOT / 'install')
    for lib in (ref, rust):
        bind(lib)
    first, second = (read(DATA / f'fle2-decrypt-ieev/{name}-filter.json') for name in ('first', 'second'))
    for name, (tag, plain) in LEGACY.items():
        blob = fixture(name)
        assert blob[0] == tag and blob.subtype == 6
        msg = BSON.encode({'v': blob})
        for auto in (False, True):
            doc = BSON.encode({'v': [blob, {'x': blob}]}) if auto else msg
            expected = BSON.encode({'v': [plain, {'x': plain}] if auto else plain})
            trace = [3, first, 3, second, 5] if tag in (7, 9) else [3, second, 5]
            assert run(ref, doc, auto=auto) == (trace, expected), name
            assert run(rust, doc, auto=auto) == (trace, expected), name
        missing = {INDEX: KEYS[INDEX]} if tag in (7, 9) else {}
        assert run(ref, msg, keys=missing, failure=True) == run(rust, msg, keys=missing, failure=True)
        bad = BSON.encode({'v': tamper(blob)})
        failure = run(ref, bad, failure=True)
        assert failure[1]['message'] == 'HMAC validation failure'
        assert run(rust, bad, failure=True) == failure
        # A later failure must not publish earlier plaintext from the same reply.
        batch = BSON.encode({'values': [blob, tamper(blob)]})
        assert run(rust, batch, auto=True, failure=True) == run(ref, batch, auto=True, failure=True)
        if tag == 4:
            doc = BSON(blob[1:]).decode()
            del doc['c']
            malformed = Binary(b'\x04' + BSON.encode(doc), 6)
        else:
            malformed = Binary(blob[:32], 6)
        short = BSON.encode({'v': malformed})
        assert run(rust, short, failure=True) == run(ref, short, failure=True)
        print('PASS legacy tag', tag, name, 'explicit, nested, missing key and authentication failure')

    sealed, plain = mixed()
    for lib in (ref, rust):
        trace, result = run(lib, BSON.encode(sealed), auto=True)
        assert trace[::2] == [3, 5] and result == BSON.encode(plain)
    for blob in (fixture('EncryptionPlaceholder'), fixture('FindEqualityPayload'),
                 Binary(b'\x0a', 6), Binary(b'', 6), Binary(b'\xff', 6)):
        msg = BSON.encode({'v': blob})
        assert run(ref, msg, failure=True) == run(rust, msg, failure=True)
        assert run(ref, msg, auto=True) == run(rust, msg, auto=True) == ([5], msg)
    print('PASS mixed generations, deduplicated key requests and non-ciphertext handling')
    for case in sorted((DATA / 'explicit-decrypt').glob('*.json')):
        msg = read(case)
        reject = BSON(msg).decode()['v'][0] in (0, 3, 5, 10, 12, 13, 18)
        assert run(ref, msg, failure=reject) == run(rust, msg, failure=reject), case.name
    print('PASS complete explicit-decrypt fixture directory')


if __name__ == '__main__':
    main()
