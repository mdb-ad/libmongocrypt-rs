"""Stage the candidate and exercise local-key QE text on MongoDB 9.0."""
import os
from pathlib import Path
import subprocess
import sys

from phase0 import BUILD, BSON, CC, LIB, ROOT, SOURCE
from phase2 import run
from repo_paths import TOOLS


def verify_fold():
    # Link the original static implementation only into the test oracle.
    cmake = SOURCE / 'cmake-build'
    exe = BUILD / 'fold-reference'
    run(CC, '-std=c99', '-Wall', '-Wextra', '-Werror', '-O2', '-I', SOURCE / 'src',
        '-I', cmake / 'src', '-I', BSON / 'include/libbson-1.0', TOOLS / 'fold_reference.c',
        cmake / 'libmongocrypt-static.a', cmake / 'kms-message/libkms_message-static.a',
        cmake / '_mongo-c-driver/src/libbson/libbson-static-for-libmongocrypt.a',
        '-framework', 'CoreFoundation', '-framework', 'Security', '-o', exe)
    with (BUILD / 'text_fold_c_reference.txt').open('wb') as output:
        subprocess.run([exe], stdout=output, check=True)
    run('cargo', 'test', '--locked', 'text_fold', '--', '--ignored')


def main():
    python = os.getenv('PYMONGOCRYPT_PYTHON', BUILD / 'py312/bin/python')
    analyzer = Path(os.getenv('CRYPT_SHARED_TEXT', BUILD / 'analyzer9/lib/mongo_crypt_v1.dylib')).resolve()
    if not analyzer.is_file():
        raise SystemExit('Set CRYPT_SHARED_TEXT to the MongoDB 9.0 analyzer; see docs/COMPATIBILITY.md')
    run(sys.executable, TOOLS / 'phase1.py')
    run('cargo', 'test', '--locked')
    verify_fold()
    run(python, TOOLS / 'text_probe.py')
    run(python, TOOLS / 'live_text.py', PYMONGOCRYPT_LIB=str(ROOT / 'install/lib' / LIB), CRYPT_SHARED=str(analyzer))


if __name__ == '__main__':
    main()
