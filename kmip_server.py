"""Local KMIP KMS test server for libmongocrypt-rs trials.

Runs the drivers-evergreen-tools csfle mock KMIP endpoint (pykmip) with the
real test TLS certificates, a disposable key-material database copied from the
checked-in ``pykmip.db.bak`` fixture, and an ephemeral loopback port. Nothing
in the sibling repositories is modified and the server process, database copy
and log are all cleaned up on exit.

Reproducible setup (macOS, run from ``~/mongo``):

1. Python with the ``kmip`` package (server side only). The csfle virtualenv
   created by the drivers-evergreen-tools helpers is used automatically:

   .. code-block:: sh

       bash -c 'source drivers-evergreen-tools/.evergreen/csfle/activate-kmstlsvenv.sh'

   The server subprocess is always launched with
   ``drivers-evergreen-tools/.venv/bin/python`` regardless of the current
   interpreter, so only that one venv needs the ``kmip`` package.

2. TLS certificates: generated test credentials from
   ``drivers-evergreen-tools/.evergreen/x509gen/`` (``ca.pem`` for the server
   trust anchor and client ``tlsCertificateKeyFile``, ``server.pem`` as the
   server identity). Regenerate with the repo's ``x509gen`` script if absent.

3. Client side uses the bundled C reference or staged Rust stack: run this module with the
   project test interpreter that has PyMongo and PyMongoCrypt installed, with
   the local libmongocrypt staged:

   .. code-block:: sh

      PYMONGOCRYPT_LIB="$PWD/install/lib/libmongocrypt.dylib" \\
          build/py312/bin/python kmip_server.py

The automatic-encryption leg needs a real ``crypt_shared`` analyzer; set
``CRYPT_SHARED`` (default: ``build/analyzer/lib/mongo_crypt_v1.dylib``).

Usage from other scripts::

    from kmip_server import server

    with server() as (endpoint, tls_options):
        providers = {'kmip': {'endpoint': endpoint}}
        # tls_options values are PyMongo KMS TLS options keyed by provider:
        # {'kmip': {'tlsCAFile': ..., 'tlsCertificateKeyFile': ...}}
        ...
"""
import logging
import os
import shutil
import socket
import subprocess
import time
import tempfile
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DRIVERS_TOOLS = ROOT.parent / 'drivers-evergreen-tools'
X509 = DRIVERS_TOOLS / '.evergreen' / 'x509gen'
CSFLE = DRIVERS_TOOLS / '.evergreen' / 'csfle'
HOSTNAME = 'localhost'
RUNNER = """
import runpy, ssl, sys
# Some recent Python builds dropped the legacy constant used by PyKMIP.
if not hasattr(ssl, 'PROTOCOL_TLSv1_2'):
    ssl.PROTOCOL_TLSv1_2 = ssl.PROTOCOL_TLS
sys.argv.pop(0)
runpy.run_path(sys.argv[0], run_name='__main__')
"""


def venv_python():
    """Interpreter of the csfle virtualenv, which provides the kmip package."""
    python = DRIVERS_TOOLS / '.venv' / 'bin' / 'python'
    if not python.exists():
        raise RuntimeError('missing ' + str(python) +
                           '; run drivers-evergreen-tools/.evergreen/csfle/'
                           'activate-kmstlsvenv.sh once to create it')
    return python


@contextmanager
def server():
    """Yield ``(endpoint, tls_options)`` for a throwaway pykmip KMIP server.

    ``endpoint`` is ``localhost:<port>`` and ``tls_options`` is a PyMongo
    KMS TLS mapping keyed by provider:
    ``{'kmip': {'tlsCAFile': ..., 'tlsCertificateKeyFile': ...}}``.
    """
    ca_file = X509 / 'ca.pem'
    server_cert = X509 / 'server.pem'
    client_cert = X509 / 'client.pem'
    for path in (ca_file, server_cert, client_cert):
        if not path.exists():
            raise RuntimeError(f'missing test certificate {path}')
    seed = CSFLE / 'pykmip.db.bak'
    if not seed.exists():
        raise RuntimeError(f'missing KMIP seed database {seed}')
    with socket.socket() as sock:  # pick an ephemeral loopback port
        sock.bind((HOSTNAME, 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(dir=ROOT / 'build') as scratch:
        # Evergreen derives its writable paths from __file__. Run a private
        # copy of the unmodified server so parallel trials cannot share keys.
        sandbox = Path(scratch) / '.evergreen/csfle'
        sandbox.mkdir(parents=True)
        shutil.copy(seed, sandbox)
        script = shutil.copy(CSFLE / 'kms_kmip_server.py', sandbox)
        proc = subprocess.Popen(
            [str(venv_python()), '-c', RUNNER, script, '--port', str(port), '--ca_file', str(ca_file),
             '--cert_file', str(server_cert)], cwd=scratch,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 15
            while True:
                if proc.poll() is not None:
                    raise RuntimeError('Evergreen KMIP server exited during startup')
                try:
                    with socket.create_connection((HOSTNAME, port), timeout=1):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError('Evergreen KMIP server did not start') from None
                    time.sleep(0.05)
            yield f'{HOSTNAME}:{port}', {'kmip': {
                'tlsCAFile': str(ca_file),
                'tlsCertificateKeyFile': str(client_cert)}}
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def main():
    from bson import Binary
    from pymongo import MongoClient
    from pymongo.encryption import Algorithm, ClientEncryption
    from pymongo.encryption_options import AutoEncryptionOpts
    from pymongocrypt.binding import libmongocrypt_version
    from live_qe import replica_set

    analyzer = os.environ.setdefault(
        'CRYPT_SHARED', str(ROOT / 'build/analyzer/lib/mongo_crypt_v1.dylib'))
    vault = 'kmipTrial.keys'
    with server() as (endpoint, tls_options), replica_set() as (uri, plain):
        providers = {'kmip': {'endpoint': endpoint}}
        with ClientEncryption(providers, vault, plain, plain.codec_options,
                              kms_tls_options=tls_options) as enc:
            key = enc.create_data_key('kmip')
            print('PASS created KMIP data key on', endpoint)
            token = enc.encrypt('cold start', Algorithm.UNINDEXED, key_id=key)
            assert enc.decrypt(token) == 'cold start'
            print('PASS explicit encryption round trip through KMIP key')
        # Cold automatic encryption: fresh client, key material fetched from
        # the KMIP provider on first use.
        schema = {'bsonType': 'object', 'properties': {
            'secret': {'encrypt': {'bsonType': 'string', 'keyId': [key],
                                   'algorithm': 'AEAD_AES_256_CBC_HMAC_SHA_512-Random'}}}}
        opts = AutoEncryptionOpts(providers, vault, key_vault_client=plain,
                                  schema_map={'kmipTrial.records': schema},
                                  kms_tls_options=tls_options,
                                  crypt_shared_lib_path=analyzer,
                                  crypt_shared_lib_required=True,
                                  mongocryptd_bypass_spawn=True)
        with MongoClient(uri, auto_encryption_opts=opts) as encrypted:
            encrypted.kmipTrial.records.drop()
            encrypted.kmipTrial.records.insert_one({'_id': 0, 'secret': 'private'})
        row = plain.kmipTrial.records.find_one({'_id': 0})
        assert isinstance(row['secret'], Binary) and row['secret'].subtype == 6
        with ClientEncryption(providers, vault, plain, plain.codec_options,
                              kms_tls_options=tls_options) as enc:
            assert enc.decrypt(row['secret']) == 'private'
        plain.kmipTrial.records.drop()
        plain.kmipTrial.keys.drop()
    print('PASS automatic encryption with KMIP-managed key on',
          libmongocrypt_version())


if __name__ == '__main__':
    logging.basicConfig(level=logging.ERROR)
    main()
