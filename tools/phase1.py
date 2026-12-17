"""Build and test the experimental shared library in an isolated prefix."""
import os
import shutil
import subprocess
import sys

from phase0 import ROOT, REFERENCE, LIB, SONAME, CC
from repo_paths import TOOLS


def main():
    prefix = ROOT / 'install'
    lib = prefix / 'lib'
    lib.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / 'target'), CC=CC)
    subprocess.run(['cargo', 'build', '--locked'], cwd=ROOT, env=env, check=True)
    shutil.copytree(REFERENCE / 'include/mongocrypt', prefix / 'include/mongocrypt', dirs_exist_ok=True)
    shutil.copy2(ROOT / 'target/debug' / LIB, lib / SONAME)
    (lib / LIB).unlink(missing_ok=True)
    (lib / LIB).symlink_to(SONAME)
    subprocess.run([sys.executable, TOOLS / 'phase0.py', '--candidate', prefix], check=True)
    subprocess.run([sys.executable, TOOLS / 'interop.py', prefix], check=True)


if __name__ == '__main__':
    main()
