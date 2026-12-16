"""Compile one reference client and compare independent libmongocrypt processes."""

import argparse
from collections import Counter
import difflib
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

import abi


ROOT = Path(__file__).resolve().parent
WORK = ROOT.parent
SOURCE = WORK / 'libmongocrypt'
REFERENCE = SOURCE / 'install'
BSON = WORK / 'mongo-c-driver/install'
FIXTURE = SOURCE / 'test/data/key-document-local.json'
BUILD = ROOT / 'build'
GOLD = ROOT / 'baseline' / f'{sys.platform}-{platform.machine()}'
MAC = sys.platform == 'darwin'
LIB = 'libmongocrypt.dylib' if MAC else 'libmongocrypt.so'
SONAME = 'libmongocrypt.0.dylib' if MAC else 'libmongocrypt.so.0'
SEARCH = 'DYLD_LIBRARY_PATH' if MAC else 'LD_LIBRARY_PATH'
CC = os.environ.setdefault('CC', '/opt/homebrew/opt/llvm/bin/clang' if MAC else 'clang')


def output(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def encode(obj):
    return json.dumps(obj, indent=2, sort_keys=True) + '\n'


def compare(label, expected, actual):
    if expected != actual:
        diff = difflib.unified_diff(expected.splitlines(), actual.splitlines(),
                                    fromfile='expected', tofile=label, lineterm='')
        raise ValueError('\n'.join(diff))


def compile_client(prefix, name, *extra):
    exe = BUILD / name
    subprocess.run([CC, '-std=c11', '-Wall', '-Wextra', '-Werror',
                    '-I', prefix / 'include/mongocrypt', ROOT / f'{name}.c',
                    *extra, '-o', exe], check=True)
    return exe


def inspect(prefix):
    lib = prefix / 'lib' / LIB
    if not lib.samefile(prefix / 'lib' / SONAME):
        raise ValueError(f'{LIB} and {SONAME} must identify the same library')
    raw = abi.function_manifest(prefix / 'include', lib)
    # Compare the ABI, not header line numbers, parameter names or install paths.
    result = {
        'functions': {name: record['signature'] for name, record in raw['functions'].items()},
        'callbacks': {name: record['type'] for name, record in raw['callback_typedefs'].items()},
        'enums': {name: {v['name']: int(v['value']) for v in record['enumerators']}
                  for name, record in raw['enums'].items()},
        'binary_fields': [[f['name'], f['type']] for f in raw['binary_struct_fields']],
        'symbols': raw['symbols'],
        'layout': json.loads(output(compile_client(prefix, 'layout'))),
    }
    if MAC:
        install_id = output('otool', '-D', lib).splitlines()[-1]
        compare('install ID', '@rpath/' + SONAME, install_id)
    return result


def probe(directory, expected=None):
    env = dict(os.environ, **{SEARCH: str(directory)})
    return subprocess.run([BUILD / 'probe', expected or directory / LIB, FIXTURE],
                          capture_output=True, text=True, env=env, timeout=15)


def trace(directory):
    p = probe(directory)
    if p.returncode:
        raise ValueError(f'probe exited {p.returncode}:\n{p.stdout}{p.stderr}')
    return p.stdout


def controls(first):
    # A second physical image proves the loader actually respects our selection.
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        directory = Path(tmp)
        original = REFERENCE / 'lib' / LIB
        shutil.copyfile(original, directory / SONAME)
        (directory / LIB).symlink_to(SONAME)
        compare('second reference', first, trace(directory))
        wrong = probe(directory, original)
        if wrong.returncode != 2 or 'wrong image:' not in wrong.stderr:
            raise ValueError('wrong-image control failed')
    changed = first.replace('mongocrypt_ctx_state\t3\n', 'mongocrypt_ctx_state\t5\n', 1)
    try:
        compare('changed state', changed, first)
    except ValueError:
        return
    raise ValueError('changed-state control failed')


def coverage(manifest, events):
    calls = Counter(line.split('\t', 1)[0] for line in events.splitlines()
                    if line.startswith('mongocrypt_'))
    functions = manifest['functions']
    unknown = calls.keys() - functions.keys()
    if unknown:
        raise ValueError(f'undeclared calls in trace: {sorted(unknown)}')
    symbols = output('nm', '-gu' if MAC else '-Du', BUILD / 'probe')
    imports = set(re.findall(r'\b_?(mongocrypt_\w+)', symbols))
    if imports != calls.keys():
        raise ValueError(f'probe imports and traced calls differ: {sorted(imports ^ calls.keys())}')
    print(f'{len(calls)}/{len(functions)} public functions exercised')
    return 'function\tstatus\tcalls\n' + ''.join(
        f'{name}\t{"exercised" if calls[name] else "exported"}\t{calls[name]}\n'
        for name in sorted(functions))


def compare_candidate(prefix, reference, first, partial):
    candidate = inspect(prefix)
    (BUILD / 'candidate.json').write_text(encode(candidate))
    if partial:
        # Still require the pinned header types and the C layout. Check only
        # functions actually invoked by this client for export availability.
        names = {line.split('\t', 1)[0] for line in first.splitlines()
                 if line.startswith('mongocrypt_')}
        missing = names.intersection(candidate['symbols']['missing_from_library'])
        if missing:
            raise ValueError(f'missing probe exports: {sorted(missing)}')
        for key in reference.keys() - {'symbols'}:
            compare(key, encode(reference[key]), encode(candidate[key]))
    else:
        compare('candidate ABI', encode(reference), encode(candidate))
    actual = trace(prefix / 'lib')
    (BUILD / 'candidate.tsv').write_text(actual)
    # An experimental implementation should identify itself. Keep both version
    # strings in the artifacts while comparing the rest of the protocol exactly.
    if not actual.startswith('mongocrypt_version\t') or not actual.splitlines()[0].split('\t')[1]:
        raise ValueError('candidate did not report its version')
    compare('candidate trace', first.partition('\n')[2], actual.partition('\n')[2])
    print('PASS candidate probe subset and trace' if partial else 'PASS candidate ABI and trace')


def provenance():
    cache = (SOURCE / 'cmake-build/CMakeCache.txt').read_text()
    config = (REFERENCE / 'include/mongocrypt/mongocrypt-config.h').read_text()
    lock = (WORK / 'mongo-rust-driver/Cargo.lock').read_text()
    pc = (BSON / 'lib/pkgconfig/libbson-static-1.0.pc').read_text()
    return {
        'revisions': {repo: output('git', '-C', WORK / repo, 'rev-parse', 'HEAD')
                      for repo in ['libmongocrypt', 'mongo-c-driver', 'mongo-rust-driver', 'specifications']},
        'binding': re.search(r'libmongocrypt-rust.git[^#]+#(\w+)', lock)[1],
        'compiler': output(CC, '--version').splitlines()[0],
        'libbson': re.search(r'^Version: (.+)$', pc, re.M)[1],
        'options': dict(re.findall(r'^(BUILD_VERSION|CMAKE_BUILD_TYPE|USE_SHARED_LIBBSON|MONGOCRYPT_ENABLE_DECIMAL128):\w+=(.+)$', cache, re.M)),
        'crypto': dict(re.findall(r'^#define (MONGOCRYPT_ENABLE_CRYPTO\w*) (\d+)', config, re.M)),
        'fixture_sha256': hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--freeze', action='store_true', help='replace reviewed reference snapshots')
    group.add_argument('--candidate', type=Path, help='alternate install prefix')
    parser.add_argument('--partial', action='store_true', help='check only the probe subset of candidate exports')
    args = parser.parse_args()
    if args.partial and not args.candidate:
        parser.error('--partial requires --candidate')
    BUILD.mkdir(exist_ok=True)
    compile_client(REFERENCE, 'probe', '-DBSON_STATIC', '-I', BSON / 'include/libbson-1.0',
                   '-L', REFERENCE / 'lib', '-lmongocrypt', BSON / 'lib/libbson-static-1.0.a', '-ldl')
    reference = inspect(REFERENCE)
    symbols = reference['symbols']
    if symbols['missing_from_library'] or symbols['unexpected_in_library'] or len(reference['functions']) != 80:
        raise ValueError(f'unexpected reference export set: {symbols}')
    first = trace(REFERENCE / 'lib')
    controls(first)
    meta = provenance()
    snapshots = {'abi.json': encode(reference), 'trace.tsv': first, 'reference.json': encode(meta),
                 'coverage.tsv': coverage(reference, first)}
    for name, data in snapshots.items():
        (BUILD / name).write_text(data)
    if args.freeze:
        GOLD.mkdir(parents=True, exist_ok=True)
        for name, data in snapshots.items():
            (GOLD / name).write_text(data)
    else:
        for name in ('abi.json', 'trace.tsv', 'coverage.tsv'):
            compare(name, (GOLD / name).read_text(), snapshots[name])
        pinned = json.loads((GOLD / 'reference.json').read_text())
        compare('reference revision', pinned['revisions']['libmongocrypt'], meta['revisions']['libmongocrypt'])
        # Unrelated driver checkouts may move without changing this probe.
        for field in ('fixture_sha256', 'libbson', 'options', 'crypto'):
            compare(field, encode(pinned[field]), encode(meta[field]))
    print('PASS reference replay, wrong-image rejection and changed-state rejection')
    if args.candidate:
        compare_candidate(args.candidate.resolve(), reference, first, args.partial)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
