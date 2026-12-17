# Development tools

Run these from the repository root. See [compatibility and setup](../docs/COMPATIBILITY.md)
for the sibling checkouts, pinned C reference, Python environment and server versions.

| Purpose | Entry points |
|---|---|
| Build, stage and compare the Rust library with the frozen C ABI and traces | `python3 tools/phase1.py` |
| Check individual features offline | `build/py312/bin/python tools/aws_probe.py`, other `*_probe.py` scripts |
| Run local driver and query tests | `phase2.py`, `phase3.py`, `local_qe.py`, `local_text.py` |
| Run unified specifications | `compat_audit.py`, `rust_bulk.py` |
| Exercise remote providers | `live_aws.py` for cloud services, `live_kmip.py` for the local KMIP server |
| Regenerate the checked-in Unicode folding tables | `python3 tools/gen_text_fold.py` |

`baseline/` holds frozen reference data. The C probes and `driver-smoke/` clients are
test-only. Generated output goes under `build/`, `install/` and Cargo target directories.
The [formal models](../verification/) have their own verification instructions.
