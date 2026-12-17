"""Run local driver integrations, automatic CSFLE replays and real query analysis."""
import os
from pathlib import Path

import phase2
from repo_paths import TOOLS
from phase0 import BUILD, ROOT, LIB


def main():
    analyzer = Path(os.getenv('CRYPT_SHARED', BUILD / 'analyzer/lib/mongo_crypt_v1.dylib')).resolve()
    if not analyzer.is_file():
        raise SystemExit('Set CRYPT_SHARED to a real mongo_crypt_v1.dylib; see docs/COMPATIBILITY.md')
    python = os.getenv('PYMONGOCRYPT_PYTHON', BUILD / 'py312/bin/python')
    phase2.main()
    phase2.run(python, TOOLS / 'auto_probe.py')
    phase2.run(python, TOOLS / 'schema_probe.py')
    phase2.run(python, TOOLS / 'live_auto.py', PYMONGOCRYPT_LIB=str(ROOT / 'install/lib' / LIB),
               CRYPT_SHARED=str(analyzer))


if __name__ == '__main__':
    main()
