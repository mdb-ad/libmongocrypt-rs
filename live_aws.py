"""Opt-in AWS test. Source the workspace test environment only in driver workers."""
import os
import re
import subprocess
import sys

from compat_audit import ROOT, RUST, image
from phase0 import BSON, BUILD, CC, LIB, REFERENCE

# Public test fixture used by _make_kms_masterkey in the C driver test suite.
MASTER = {'region': 'us-east-1',
          'key': 'arn:aws:kms:us-east-1:579766882180:key/89fcc2c4-08b0-4bd9-9f25-e30687b580d0'}


def aws_fixture():
    profile = os.environ
    access = profile.get('MONGOC_TEST_AWS_ACCESS_KEY_ID') or profile.get('FLE_AWS_KEY')
    secret = profile.get('MONGOC_TEST_AWS_SECRET_ACCESS_KEY') or profile.get('FLE_AWS_SECRET')
    if not access or not secret:
        raise SystemExit('C driver AWS test variables are not configured')
    aws = {'accessKeyId': access, 'secretAccessKey': secret}
    if profile.get('MONGOC_TEST_AWS_SESSION_TOKEN'):
        aws['sessionToken'] = profile['MONGOC_TEST_AWS_SESSION_TOKEN']
    return aws


def worker(peer, uri, operation):
    from pymongo import MongoClient
    from pymongo.encryption import Algorithm, ClientEncryption

    image(peer)
    aws = aws_fixture()
    providers = {'aws': aws, 'local': {'key': bytes(range(96))}}
    with MongoClient(uri, timeoutMS=30000) as plain:
        def fresh():
            return ClientEncryption(providers, 'awsTrial.keys', plain, plain.codec_options)

        records = plain.awsTrial.samples
        if operation == 'write':
            with fresh() as enc:
                uid = enc.create_data_key('aws', master_key=MASTER.copy(), key_alt_names=[peer])
                assert plain.awsTrial.keys.find_one(uid)['masterKey']['key'] == MASTER['key']
            with fresh() as enc:
                value = enc.encrypt('interop', Algorithm.AEAD_AES_256_CBC_HMAC_SHA_512_Deterministic,
                                    key_alt_name=peer)
                assert enc.encrypt('interop', Algorithm.AEAD_AES_256_CBC_HMAC_SHA_512_Deterministic,
                                   key_id=uid) == value
                records.insert_one({'_id': peer, 'value': value, 'uid': uid})
        else:
            other = 'rust' if peer == 'c' else 'c'
            sample = records.find_one(other)
            with fresh() as enc:
                assert enc.decrypt(sample['value']) == 'interop'
            if operation == 'rewrap':
                for name, key in [('local', None), ('aws', MASTER.copy())]:
                    with fresh() as enc:
                        enc.rewrap_many_data_key({'_id': sample['uid']}, provider=name, master_key=key)
                    assert plain.awsTrial.keys.find_one(sample['uid'])['masterKey']['provider'] == name
                    with fresh() as enc:
                        assert enc.decrypt(sample['value']) == 'interop'
    print('PASS live AWS', peer, operation, flush=True)


def native(uri, prefix, script, driver, exe):
    # macOS removes DYLD_* on entry to /bin/zsh. Set them in the worker.
    script += 'export DYLD_LIBRARY_PATH="$1" DYLD_PRINT_LIBRARIES=1\nshift\nexec "$@"'
    paths = os.pathsep.join(map(str, [prefix / 'lib', BSON / 'lib']))
    result = subprocess.run(['/bin/zsh', '-f', '-c', script, 'aws-test', paths, exe, '--aws', uri, MASTER['key']],
                            cwd=ROOT.parent, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=90)
    images = [line for line in result.stderr.splitlines() if '/libmongocrypt.' in line and line.endswith('.dylib')]
    if result.returncode or len(images) != 1 or not images[0].endswith(str((prefix / 'lib' / LIB).resolve())):
        failure = re.search(r'AWS smoke failed at line \d+ \(domain \d+, code \d+\)', result.stderr)
        raise SystemExit(failure[0] if failure else f'{driver} AWS smoke failed or wrong image (exit {result.returncode})')
    print('PASS native', driver, 'AWS smoke:', prefix, flush=True)


def main():
    from live_qe import replica_set
    subprocess.run([CC, '-std=c11', '-Wall', '-Wextra', '-Werror', '-I', BSON / 'include/libbson-1.0',
                    '-I', BSON / 'include/libmongoc-1.0', '-L', BSON / 'lib', ROOT / 'driver-smoke/client.c',
                    '-lmongoc-1.0', '-lbson-1.0', '-o', BUILD / 'aws-c-smoke'], check=True)
    smoke = ROOT / 'driver-smoke'
    subprocess.run(['cargo', 'build', '--locked'], cwd=smoke, check=True,
                   env=dict(os.environ, MONGOCRYPT_LIB_DIR=str(REFERENCE / 'lib'),
                            CARGO_TARGET_DIR=str(smoke / 'target'), CC=CC))
    # The server never receives the sourced environment. Neither credentials
    # nor signed requests are passed in argv, written to disk or logged.
    with replica_set() as (uri, _):
        script = 'set +x\nsource ./secrets-export.sh >/dev/null 2>&1 || exit 2\n'
        for driver, exe in [('libmongoc', BUILD / 'aws-c-smoke'), ('Rust driver', smoke / 'target/debug/driver-smoke')]:
            for prefix in (REFERENCE, ROOT / 'install'):
                native(uri, prefix, script, driver, exe)
        for peer, operation in [('rust', 'write'), ('c', 'read'), ('c', 'write'), ('rust', 'rewrap')]:
            env = os.environ.copy()
            env.pop('PYMONGOCRYPT_LIB', None)
            if peer == 'rust':
                env['PYMONGOCRYPT_LIB'] = str(RUST)
            rc = subprocess.run(['/bin/zsh', '-f', '-c', script + 'exec "$@"', 'aws-test', sys.executable,
                                 __file__, peer, uri, operation], cwd=ROOT.parent, env=env,
                                timeout=110).returncode
            if rc:
                raise SystemExit(f'AWS {peer} {operation} failed (exit {rc})')


if __name__ == '__main__':
    if sys.argv[1:] in (['--audit'], ['--corpus'], ['--azure'], ['--gcp']):
        from aws_audit import audit
        audit(sys.argv[1][2:])
    elif len(sys.argv) == 1:
        main()
    else:
        try:
            worker(*sys.argv[1:])
        except Exception as exc:
            # A binding exception may contain an entire KMS response. Return
            # only a fixed diagnostic category and source location.
            import traceback
            line = next(f.lineno for f in reversed(traceback.extract_tb(exc.__traceback__))
                        if f.filename == __file__)
            category = next((reason for reason in ('AccessDenied', 'InvalidSignature', 'ExpiredToken',
                              'InvalidClientTokenId', 'UnrecognizedClient', 'InvalidCiphertext',
                              'NotFoundException', 'certificate verify failed', 'timed out',
                              'nodename nor servname', 'Connection refused', 'HTTP status=403',
                              'HTTP status=400') if reason in str(exc)), 'details suppressed')
            raise SystemExit(f'{type(exc).__name__} at live_aws.py:{line}: {category}') from None
