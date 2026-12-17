"""Stage the Rust library and run the offline and replica-set QE trials."""
import os
from pathlib import Path
import sys

from phase0 import BUILD, LIB, ROOT
from phase2 import run
from repo_paths import TOOLS


def main():
    python = os.getenv('PYMONGOCRYPT_PYTHON', BUILD / 'py312/bin/python')
    analyzer = Path(os.getenv('CRYPT_SHARED', BUILD / 'analyzer/lib/mongo_crypt_v1.dylib')).resolve()
    if not analyzer.is_file():
        raise SystemExit('Set CRYPT_SHARED to mongo_crypt_v1.dylib; see docs/COMPATIBILITY.md')
    run(sys.executable, TOOLS / 'phase1.py')
    run('cargo', 'test', '--locked')
    for script in ('qe_probe.py', 'alias_probe.py', 'command_qe_probe.py',
                   'legacy_probe.py', 'range_probe.py', 'maintenance_probe.py'):
        run(python, TOOLS / script)
    for script in ('live_qe.py', 'live_legacy.py', 'live_range.py', 'live_maintenance.py'):
        run(python, TOOLS / script, PYMONGOCRYPT_LIB=str(ROOT / 'install/lib' / LIB), CRYPT_SHARED=str(analyzer))


if __name__ == '__main__':
    main()
