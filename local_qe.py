"""Stage the Rust library and run the offline and replica-set QE trials."""
import os
from pathlib import Path
import sys

from phase0 import BUILD, LIB, ROOT
from phase2 import run


def main():
    python = os.getenv('PYMONGOCRYPT_PYTHON', BUILD / 'py312/bin/python')
    analyzer = Path(os.getenv('CRYPT_SHARED', BUILD / 'analyzer/lib/mongo_crypt_v1.dylib')).resolve()
    if not analyzer.is_file():
        raise SystemExit('Set CRYPT_SHARED to mongo_crypt_v1.dylib; see README.md')
    run(sys.executable, 'phase1.py')
    run('cargo', 'test', '--locked')
    run(python, 'qe_probe.py')
    run(python, 'alias_probe.py')
    run(python, 'command_qe_probe.py')
    run(python, 'legacy_probe.py')
    run(python, 'range_probe.py')
    run(python, 'maintenance_probe.py')
    for script in ('live_qe.py', 'live_legacy.py', 'live_range.py', 'live_maintenance.py'):
        run(python, script, PYMONGOCRYPT_LIB=str(ROOT / 'install/lib' / LIB), CRYPT_SHARED=str(analyzer))


if __name__ == '__main__':
    main()
