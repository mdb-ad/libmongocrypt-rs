"""Run native C and Rust driver smoke clients with the local Evergreen KMIP fixture."""
import os
import subprocess

from kmip_server import server
from live_qe import replica_set
from phase0 import BSON, BUILD, CC, REFERENCE, ROOT
from phase2 import driver


def main():
    smoke = ROOT / 'driver-smoke'
    target = BUILD / 'kmip-native'
    subprocess.run([CC, '-std=c11', '-Wall', '-Wextra', '-Werror', '-I', BSON / 'include/libbson-1.0',
                    '-I', BSON / 'include/libmongoc-1.0', '-L', BSON / 'lib', smoke / 'client.c',
                    '-lmongoc-1.0', '-lbson-1.0', '-o', BUILD / 'kmip-c-smoke'], check=True)
    subprocess.run(['cargo', 'build', '--locked', '--features', 'kmip'], cwd=smoke, check=True,
                   env=dict(os.environ, MONGOCRYPT_LIB_DIR=str(REFERENCE / 'lib'),
                            CARGO_TARGET_DIR=str(target), CC=CC))
    with server() as (endpoint, tls), replica_set('9.0') as (uri, _):
        for exe in (BUILD / 'kmip-c-smoke', target / 'debug/driver-smoke'):
            for prefix in (REFERENCE, ROOT / 'install'):
                for mode in ('false', 'true'):
                    print(exe.name, 'delegated:', mode, flush=True)
                    driver(exe, prefix, '--kmip', uri, endpoint, tls['kmip']['tlsCAFile'],
                           tls['kmip']['tlsCertificateKeyFile'], mode)


if __name__ == '__main__':
    main()
