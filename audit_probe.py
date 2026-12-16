"""Supplement unified tests with pinned-C command and shared-handle checks."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from bson import BSON, json_util
from compat_audit import SPECS
from interop import Crypt, FIXTURE, ejson_to_bson, encrypt_deterministic, key_uuid, utf8_doc
from qe_probe import bind as bind_qe, run
from schema_probe import Lib, REFERENCE, ROOT, replay


def concurrent(lib):
    key, uuid = ejson_to_bson(FIXTURE), key_uuid()
    crypt = Crypt(lib)
    try:
        encrypt_deterministic(lib, crypt, utf8_doc('v', 'prime'), key, uuid)
        barrier = Barrier(8, timeout=10)

        def worker(i):
            barrier.wait()
            return [encrypt_deterministic(lib, crypt, utf8_doc('v', f'{i}:{j}'), key, uuid, warm=True)
                    for j in range(64)]

        with ThreadPoolExecutor(8) as pool:
            return list(pool.map(worker, range(8)))
    finally:
        crypt.close()


def malformed(ref, rust):
    # The official file configures AWS. Replay the exact reply documents
    # offline; none of the three cases needs to unwrap a key.
    doc = json_util.loads((SPECS / 'unified/malformedCiphertext.json').read_text())
    for case, row in zip(doc['tests'], doc['initialData'][0]['documents'], strict=True):
        op, = case['operations']
        assert op['arguments']['filter']['_id'] == row['_id']
        msg = BSON.encode(row)
        failure = 'expectError' in op
        a, b = [run(lib, msg, keys={}, auto=True, failure=failure) for lib in (ref, rust)]
        if failure:
            assert op['expectError']['errorContains'] in a[1]['message']
        else:
            assert a[1] == msg
        assert a == b, (case['description'], a, b)
        print(case['description'], 'MATCH')


if __name__ == '__main__':
    ref, rust = Lib(REFERENCE), Lib(ROOT / 'install')
    for lib in (ref, rust):
        bind_qe(lib)
        print(lib.dll._name, lib.version())
    expected = concurrent(ref)
    assert len({x for batch in expected for x in batch}) == 512
    assert concurrent(rust) == expected
    print('PASS 8 workers, 512 independent warm contexts, identical ciphertexts')
    malformed(ref, rust)
    for folder in ['lookup/qe', 'bulkWrite/simple', 'fle2-explain/with-mongocryptd']:
        target = replay(ref, folder, until_analysis=True)
        assert target[-2] == 2 and isinstance(target[-1], bytes)
        actual = replay(rust, folder, until_analysis=True)
        assert target == actual, (folder, actual)
        print(folder, 'MATCH')
