"""Run Phase 1, the reference fixtures and local-driver tests on macOS."""
import os
import subprocess
import sys
from phase0 import ROOT, REFERENCE, BSON, BUILD, LIB, CC, SEARCH
from repo_paths import SMOKE, TOOLS


def run(*cmd, **env):
    subprocess.run(cmd, cwd=ROOT, env={**os.environ, **env}, check=True)


def driver(exe, prefix, *args):
    env = dict(os.environ, DYLD_PRINT_LIBRARIES='1')
    env[SEARCH] = os.pathsep.join(map(str, [prefix / 'lib', BSON / 'lib']))
    p = subprocess.run([exe, *args], env=env, text=True, stderr=subprocess.PIPE, timeout=60)
    expected = str((prefix / 'lib' / LIB).resolve())
    images = [line for line in p.stderr.splitlines() if '/libmongocrypt.' in line and line.endswith('.dylib')]
    if p.returncode or len(images) != 1 or not images[0].endswith(expected):
        sys.stderr.write(p.stderr)
        raise SystemExit(f'{exe}: expected only {expected}, got {images}')
    print('Verified loaded library:', expected, flush=True)


def main():
    if sys.platform != 'darwin':
        raise SystemExit('Driver image verification currently uses macOS dyld')
    run(sys.executable, TOOLS / 'phase1.py')
    run('cargo', 'test', '--locked')
    candidate = ROOT / 'install'
    python = os.getenv('PYMONGOCRYPT_PYTHON', BUILD / 'py312/bin/python')
    run(python, TOOLS / 'python_smoke.py', PYTHONPATH=str(REFERENCE.parent / 'bindings/python'),
        PYMONGOCRYPT_LIB=str(candidate / 'lib' / LIB))
    run(CC, '-Wall', '-Wextra', '-Werror', '-I', BSON / 'include/libbson-1.0',
        '-I', BSON / 'include/libmongoc-1.0', '-L', BSON / 'lib', SMOKE / 'client.c',
        '-lmongoc-1.0', '-lbson-1.0', '-o', BUILD / 'c-smoke')
    run('cargo', 'build', '--locked', '--manifest-path', SMOKE / 'Cargo.toml',
        MONGOCRYPT_LIB_DIR=str(REFERENCE / 'lib'), CARGO_TARGET_DIR=str(SMOKE / 'target'))
    for exe in (BUILD / 'c-smoke', SMOKE / 'target/debug/driver-smoke'):
        for prefix in (REFERENCE, candidate):
            driver(exe, prefix)


if __name__ == '__main__':
    main()
