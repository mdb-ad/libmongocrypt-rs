"""Run local-only unified encryption specs with PyMongo and the Rust driver."""
import collections
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import ctypes
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / 'build'
SPECS = ROOT.parent / 'specifications/source/client-side-encryption/tests'
RUST = ROOT / 'install/lib/libmongocrypt.dylib'
SERVER = os.getenv('AUDIT_SERVER', '9.0')
BULK = 'client-bulkWrite-qe'


def providers(value):
    if isinstance(value, dict):
        return set(value.get('kmsProviders', {})).union(*(providers(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(*(providers(v) for v in value))
    return set()


def inventory(fmt):
    for path in sorted((SPECS / fmt).glob('*.json')):
        if path.match('QE-Text-*Preview.json'):
            continue
        doc = json.loads(path.read_text())
        configured = providers(doc.get('createEntities', []))
        for case in doc['tests']:
            names = {p.split(':')[0] for p in configured | providers(case)}
            group = ('local' if names == {'local'} else 'mixed' if 'local' in names
                     else 'remote' if names else 'unspecified')
            yield path, case['description'], group


def write_inventory():
    with (BUILD / 'audit-inventory.csv').open('w', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(['format', 'file', 'description', 'providers'])
        for fmt in ('legacy', 'unified'):
            counts = collections.Counter()
            for path, description, group in inventory(fmt):
                counts[group] += 1
                writer.writerow([fmt, path.name, description, group])
            print(fmt, counts, flush=True)


def image(peer):
    import pymongocrypt.binding as b
    dyld = ctypes.CDLL(None)
    dyld._dyld_get_image_name.restype = ctypes.c_char_p
    paths = [Path(os.fsdecode(dyld._dyld_get_image_name(i))).resolve()
             for i in range(dyld._dyld_image_count())]
    libs = {p for p in paths if p.name.startswith('libmongocrypt')}
    expected = RUST.resolve() if peer == 'rust' else Path(b.__file__).parent / 'libmongocrypt.dylib'
    if libs != {expected.resolve()}:
        raise RuntimeError((libs, expected))
    print(peer, b.libmongocrypt_version(), *libs, flush=True)


def run(peer, focus):
    image(peer)
    from live_qe import replica_set
    scenarios = [p for p, _, g in inventory('unified') if g == 'local'
                 and p.stem != BULK and (not focus or p.stem == focus)]
    if not scenarios:
        raise ValueError('no local scenarios selected')
    documents = {path: json.loads(path.read_text()) for path in set(scenarios)}
    with replica_set(SERVER) as (_, client):
        address = client.primary
        client.close()
        results = run_documents(peer, address, documents)
    output(peer, focus).write_text(json.dumps(results, indent=2))


def run_documents(peer, address, documents, *, describe=lambda detail: detail, progress=print):
    """Run public fixture documents; the upstream runner fills placeholders in memory."""
    sys.path.insert(0, str(BUILD / 'pymongo-4.20.3'))
    analyzer = {'9.0': 'analyzer9', '8.0': 'analyzer'}[SERVER]
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp, ExitStack() as cleanup:
        os.environ.update(DB_IP='localhost', DB_PORT=str(address[1]))
        import test
        from test.unified_format import generate_test_classes
        test.setup()
        cleanup.callback(test.teardown)
        cleanup.callback(test.client_context.client.close)
        if test.client_context.client.primary != address:
            raise RuntimeError('unexpected test server')
        directory = Path(tmp) / 'unified'
        directory.mkdir()
        for path, doc in documents.items():
            for entity in doc['createEntities']:
                opts = entity.get('client', {}).get('autoEncryptOpts')
                if opts is not None and not (opts.get('bypassQueryAnalysis') or opts.get('bypassAutoEncryption')):
                    opts.setdefault('extraOptions', {}).update(
                        cryptSharedLibPath=str(BUILD / analyzer / 'lib/mongo_crypt_v1.dylib'),
                        cryptSharedLibRequired=True, mongocryptdBypassSpawn=True)
            (directory / path.name).write_text(json.dumps(doc))
        classes = generate_test_classes(directory)
        results = {}
        for cls in sorted(classes.values(), key=lambda c: c.TEST_SPEC['description']):
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(cls)
            cases = list(suite)
            result = unittest.TestResult()
            suite.run(result)
            entries = result.skipped + result.failures + result.errors
            if result.testsRun != len(cases) or any(item not in cases for item, _ in entries):
                raise RuntimeError(result.errors, result.skipped)
            for case in cases:
                key = cls.TEST_SPEC['description'] + '/' + case._testMethodName
                results[key] = ['pass', '']
                for status, entries in [('skip', result.skipped), ('fail', result.failures + result.errors)]:
                    for item, detail in entries:
                        if item is case:
                            results[key] = [status, describe(detail)]
            progress(peer, cls.TEST_SPEC['description'], result.testsRun, len(result.skipped),
                  len(result.errors + result.failures), flush=True)
        assert len(results) == sum(len(doc['tests']) for doc in documents.values())
        return results


def output(peer, focus):
    suffix = '-' + focus if focus else ''
    if SERVER != '9.0':
        suffix += '-' + SERVER
    return BUILD / f'audit-{peer}{suffix}.json'


def compare(focus=''):
    c, rust = [json.loads(output(p, focus).read_text()) for p in ('c', 'rust')]
    if c.keys() != rust.keys():
        raise RuntimeError('different scenario sets')
    counts = collections.Counter()
    for key in sorted(c):
        pair = c[key][0], rust[key][0]
        counts[pair] += 1
        if 'fail' in pair:
            reason = (rust[key][1] or c[key][1]).strip().splitlines()[-1]
            print(*pair, key, reason[:160])
    print('PyMongo (C / Rust):', counts)
    return any(a == 'pass' and b != 'pass' for a, b in counts)


def launch(peer):
    env = os.environ.copy()
    env.pop('PYMONGOCRYPT_LIB', None)
    if peer == 'rust':
        env['PYMONGOCRYPT_LIB'] = str(RUST)
    subprocess.run([sys.executable, __file__, peer], env=env, check=True)


if __name__ == '__main__':
    focus = os.getenv('AUDIT_SPEC', '')
    if len(sys.argv) > 1:
        run(sys.argv[1], focus)
    else:
        write_inventory()
        # PyMongo rejects encrypted client.bulk_write before calling either
        # library. Run this exact file via the Rust driver's unified runner.
        if not focus or focus == BULK:
            subprocess.run([sys.executable, ROOT / 'rust_bulk.py'], check=True)
            if focus == BULK:
                sys.exit(0)
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(launch, ('c', 'rust')))
        sys.exit(compare(focus))
