"""Opt-in AWS test. Source the workspace test environment only in driver workers."""
import os
import subprocess
import sys

from compat_audit import ROOT, RUST, image

# Public test fixture used by _make_kms_masterkey in the C driver test suite.
MASTER = {'region': 'us-east-1',
          'key': 'arn:aws:kms:us-east-1:579766882180:key/89fcc2c4-08b0-4bd9-9f25-e30687b580d0'}


def worker(peer, uri, operation):
    from pymongo import MongoClient
    from pymongo.encryption import Algorithm, ClientEncryption

    image(peer)
    profile = os.environ
    access = profile.get('MONGOC_TEST_AWS_ACCESS_KEY_ID') or profile.get('FLE_AWS_KEY')
    secret = profile.get('MONGOC_TEST_AWS_SECRET_ACCESS_KEY') or profile.get('FLE_AWS_SECRET')
    if not access or not secret:
        raise SystemExit('C driver AWS test variables are not configured')
    aws = {'accessKeyId': access, 'secretAccessKey': secret}
    if profile.get('MONGOC_TEST_AWS_SESSION_TOKEN'):
        aws['sessionToken'] = profile['MONGOC_TEST_AWS_SESSION_TOKEN']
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


def main():
    from live_qe import replica_set
    # The server never receives the sourced environment. Neither credentials
    # nor signed requests are passed in argv, written to disk or logged.
    with replica_set() as (uri, _):
        for peer, operation in [('rust', 'write'), ('c', 'read'), ('c', 'write'), ('rust', 'rewrap')]:
            env = os.environ.copy()
            env.pop('PYMONGOCRYPT_LIB', None)
            if peer == 'rust':
                env['PYMONGOCRYPT_LIB'] = str(RUST)
            script = 'set +x\nsource ./secrets-export.sh >/dev/null 2>&1 || exit 2\nexec "$@"'
            rc = subprocess.run(['/bin/zsh', '-f', '-c', script, 'aws-test', sys.executable,
                                 __file__, peer, uri, operation], cwd=ROOT.parent, env=env,
                                timeout=110).returncode
            if rc:
                raise SystemExit(f'AWS {peer} {operation} failed (exit {rc})')


if __name__ == '__main__':
    if len(sys.argv) == 1:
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
