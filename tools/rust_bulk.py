"""Run the Rust driver's local clientBulkWrite specifications or $lookup prose tests."""
import argparse
import json
import os
from pathlib import Path
import subprocess

from compat_audit import BULK, SERVER, SPECS
from live_qe import replica_set
from phase0 import BUILD, CC, LIB, REFERENCE, ROOT, WORK

DRIVER = WORK / 'mongo-rust-driver/driver'
FILE = BULK + '.json'


def build():
    env = dict(os.environ, MONGOCRYPT_LIB_DIR=str(REFERENCE / 'lib'), CC=CC,
               CXX=str(Path(CC).with_name('clang++')), CARGO_TARGET_DIR=str(BUILD / 'driver-tests'))
    result = subprocess.run(['cargo', 'test', '--lib', '--locked', '--features', 'in-use-encryption',
                             '--no-run', '--message-format=json'], cwd=DRIVER, env=env,
                            text=True, stdout=subprocess.PIPE, check=True)
    exe, = [msg['executable'] for msg in map(json.loads, result.stdout.splitlines())
            if msg.get('executable') and msg['target']['name'] == 'mongodb']
    return exe


def exercise(exe, prefix, lookup):
    spec = json.loads((DRIVER.parent / 'spec/client-side-encryption/unified' / FILE).read_text())
    assert spec == json.loads((SPECS / 'unified' / FILE).read_text()), 'driver and workspace specs differ'
    providers = spec['createEntities'][0]['client']['autoEncryptOpts']['kmsProviders']
    assert list(providers) == ['local']
    # The test runner eagerly constructs its entire fixture registry, even for
    # a local-only file with inline keys. Supply inert values to the registry.
    analyzer = BUILD / {'9.0': 'analyzer9', '8.0': 'analyzer'}[SERVER] / 'lib'
    env = dict(os.environ, TEST_FILE=FILE, CARGO_MANIFEST_DIR=str(DRIVER),
               DYLD_PRINT_LIBRARIES='1', DYLD_LIBRARY_PATH=os.pathsep.join(map(str, [prefix / 'lib', analyzer])),
               CRYPT_SHARED_LIB_PATH=str(analyzer / 'mongo_crypt_v1.dylib'),
               CSFLE_TLS_CERT_DIR=str(BUILD), CSFLE_LOCAL_KEY=providers['local']['key'])
    for name in ('AWS_KEY', 'AWS_SECRET', 'AZURE_TENANTID', 'AZURE_CLIENTID', 'AZURE_CLIENTSECRET',
                 'GCP_EMAIL', 'GCP_PRIVATEKEY'):
        env['FLE_' + name] = 'unused'
    if lookup:
        cases = [9] if SERVER == '8.0' else [*range(1, 9), 10]
        tests = [f'test::csfle_skip_local::prose::lookup::case_{i}' for i in cases]
    else:
        tests = ['test::csfle_skip_local::spec::run_unified']
    with replica_set(SERVER) as (uri, _):
        env['MONGODB_URI'] = uri
        result = subprocess.run([exe, *tests, '--exact', '--nocapture', '--test-threads=1'],
                                cwd=DRIVER, env=env, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=90)
    images = [line for line in result.stdout.splitlines() if '/libmongocrypt.' in line and line.endswith('.dylib')]
    log = '\n'.join(line for line in result.stdout.splitlines() if not line.startswith('dyld['))
    assert len(images) == 1 and images[0].endswith(str((prefix / 'lib' / LIB).resolve())), (images, log[-1500:])
    assert not result.returncode and f'{len(tests)} passed' in log, log[-3000:]
    if lookup:
        assert 'skipping $lookup' not in log, log[-1500:]
        print('PASS $lookup', cases, images[0], flush=True)
        return {'image': images[0], 'passed': tests}
    for case in spec['tests']:
        assert 'Executing ' + case['description'] in log, log[-1500:]
    print('PASS', FILE, len(spec['tests']), 'scenarios:', images[0], flush=True)
    return {'image': images[0], 'passed': [case['description'] for case in spec['tests']]}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lookup', action='store_true')
    lookup = parser.parse_args().lookup
    exe = build()
    results = {name: exercise(exe, prefix, lookup) for name, prefix in [('c', REFERENCE), ('rust', ROOT / 'install')]}
    suite = 'lookup' if lookup else 'bulk'
    (BUILD / f'audit-{suite}-{SERVER}.json').write_text(json.dumps(results, indent=2))
