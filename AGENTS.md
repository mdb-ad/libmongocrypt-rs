# libmongocrypt-rs workspace conventions

- Make a local Git commit after each verified milestone. Keep generated build/install trees and credentials out of Git.
- For cloud integration, use `build/py312/bin/python tools/live_aws.py` from this directory (`--azure` or `--gcp` for OAuth providers). Only source the workspace `secrets-export.sh` in the test worker. Do not read or print the script, credentials, or signed requests.
- Exclude the obsolete 8.x text-preview cases from compatibility audits.
