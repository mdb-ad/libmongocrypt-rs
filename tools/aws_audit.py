"""Paired, opt-in AWS specification runs. Start via live_aws.py --audit."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout, redirect_stderr
import json
import os
import re
import subprocess
import sys

from compat_audit import BUILD, ROOT, RUST, SERVER, SPECS, image, providers, run_documents
from live_aws import aws_fixture


def configure():
    credentials = aws_fixture()
    os.environ.update(FLE_AWS_KEY=credentials['accessKeyId'], FLE_AWS_SECRET=credentials['secretAccessKey'])
    for name, source in [('FLE_AWS_KEY2', 'MONGOC_TEST_AWSNAME2_ACCESS_KEY_ID'),
                         ('FLE_AWS_SECRET2', 'MONGOC_TEST_AWSNAME2_SECRET_ACCESS_KEY')]:
        if os.getenv(source):
            os.environ[name] = os.environ[source]
    for field in ('ACCESS_KEY_ID', 'SECRET_ACCESS_KEY', 'SESSION_TOKEN'):
        if os.getenv('MONGOC_TEST_AWS_TEMP_' + field):
            os.environ['CSFLE_AWS_TEMP_' + field] = os.environ['MONGOC_TEST_AWS_TEMP_' + field]
    return credentials


def select(focus):
    selected, skipped, projected = {}, {}, []
    second = bool(os.getenv('FLE_AWS_KEY2') and os.getenv('FLE_AWS_SECRET2'))
    for path in sorted((SPECS / 'unified').glob('*.json')):
        if focus and path.stem != focus:
            continue
        doc = json.loads(path.read_text())
        names = {p.split(':')[0] for p in providers(doc)}
        if 'aws' not in names:
            continue
        if path.stem == 'awsTemporary' and not all(os.getenv('CSFLE_AWS_TEMP_' + field)
                for field in ('ACCESS_KEY_ID', 'SECRET_ACCESS_KEY', 'SESSION_TOKEN')):
            for case in doc['tests']:
                skipped[path.stem + '/' + case['description']] = ['skip', 'temporary fixture unavailable']
            continue
        if names - {'local', 'aws'}:
            # Only include mixed-file operations whose filter cannot select a
            # key requiring Azure, GCP or KMIP. Retain all data and assertions.
            cases = []
            for case in doc['tests']:
                op = case['operations'][0]
                args = op.get('arguments', {})
                target = args.get('kmsProvider') or args.get('opts', {}).get('provider', '')
                if target.split(':')[0] not in ('local', 'aws'):
                    continue
                if op['name'] == 'rewrapManyDataKey':
                    selector = args['filter'].get('keyAltNames')
                    isolated = selector in ('no_matching_keys', {'$eq': 'aws:name1_key'}, {'$eq': 'local:name1_key'})
                    failure = path.stem in ('rewrapManyDataKey-decrypt_failure', 'rewrapManyDataKey-encrypt_failure')
                    if not (isolated or failure):
                        continue
                elif op['name'] != 'createDataKey':
                    continue
                if target == 'aws:name2' and not second:
                    skipped[path.stem + '/' + case['description']] = ['skip', 'second AWS fixture unavailable']
                    continue
                cases.append(case)
            if not cases:
                continue
            doc['tests'] = cases
            for entity in doc['createEntities']:
                opts = entity.get('clientEncryption', {}).get('clientEncryptionOpts')
                if opts:
                    opts['kmsProviders'] = {k: v for k, v in opts['kmsProviders'].items()
                                            if k.split(':')[0] in ('aws', 'local')
                                            and (k != 'aws:name2' or second)}
            projected.append(doc['description'])
        selected[path] = doc
    return selected, skipped, projected


def describe(detail):
    # Never persist exception text, request/response material or entity contents.
    reasons = ['SERVER-39395', 'SERVER-40829', 'symbol type', 'must contain',
               'AKV10032', 'AKV10022', 'AKV10025', 'AKV10003', 'AKV100', 'invalid_token',
               'AADSTS7000222', 'AADSTS7000215', 'AADSTS', 'invalid_client', 'invalid_grant',
               'Unauthorized', 'Forbidden', 'AccessDenied', 'PERMISSION_DENIED', 'UNAUTHENTICATED',
               'certificate verify failed', 'CERTIFICATE_VERIFY_FAILED', 'nodename nor servname',
               'Connection refused', 'Connection reset', 'Network is unreachable', 'name resolution',
               'KMS request failed', 'KMS response parser', 'HTTP status=401', 'HTTP status=404',
               'OAuth response invalid', 'authentication failed', 'error constructing KMS message',
               'AccessDenied', 'ExpiredToken', 'InvalidSignature', 'InvalidCiphertext', 'NotFoundException',
               'UnrecognizedClient', 'server version', 'runOnRequirements', 'unsupported operation',
               'timed out', 'HTTP status=400', 'HTTP status=403', 'not all keys', 'malformed ciphertext',
               'unsupported command', 'errorContains', 'not found in', 'did not raise', 'mapReduce',
               'configureFailPoint', 'invalid marking', 'unsupported', 'invalid BSON', 'unexpected key']
    frames = re.findall(r'File "[^"\n]*/(\w+\.py)", line (\d+)', detail)
    location = ':'.join(frames[-1]) if frames else 'runner'
    return location + ' ' + next((s for s in reasons if s.lower() in detail.lower()), 'unclassified')


def rust_case(peer, uri, exe, path, description, fixture):
    """Run a case unsupported by PyMongo, forwarding only its own fixture."""
    from phase0 import LIB, REFERENCE
    from rust_bulk import DRIVER
    vendor = DRIVER.parent / 'spec/client-side-encryption/unified' / path.name
    assert json.loads(vendor.read_text()) == json.loads(path.read_text())
    prefix = REFERENCE if peer == 'c' else ROOT / 'install'
    analyzer = BUILD / {'9.0': 'analyzer9', '8.0': 'analyzer'}[SERVER] / 'lib'
    env = dict(PATH=os.environ['PATH'], HOME=os.environ['HOME'], MONGODB_URI=uri,
               TEST_FILE=path.name, TEST_DESCRIPTION=description, CARGO_MANIFEST_DIR=str(DRIVER),
               DYLD_PRINT_LIBRARIES='1', DYLD_LIBRARY_PATH=str(prefix / 'lib'),
               CRYPT_SHARED_LIB_PATH=str(analyzer / 'mongo_crypt_v1.dylib'),
               CSFLE_LOCAL_KEY='A' * 128, CSFLE_TLS_CERT_DIR=str(BUILD), LOG_UNCAPTURED=os.devnull)
    for field in ('AWS_KEY','AWS_SECRET','AZURE_TENANTID', 'AZURE_CLIENTID', 'AZURE_CLIENTSECRET', 'GCP_EMAIL', 'GCP_PRIVATEKEY'):
        env['FLE_' + field] = 'unused'
    env.update(fixture)
    result = subprocess.run([exe, 'test::csfle_skip_local::spec::run_unified', '--exact', '--nocapture'],
                            cwd=DRIVER, env=env, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=60)
    images = [s for s in result.stdout.splitlines() if '/libmongocrypt.' in s and s.endswith('.dylib')]
    assert len(images) == 1 and images[0].endswith(str((prefix / 'lib' / LIB).resolve()))
    assert 'Executing ' + description in result.stdout
    if result.returncode or '1 passed' not in result.stdout:
        return ['fail', describe(result.stdout)]
    return ['pass', 'Rust driver']


def worker(peer, uri, mode, exe):
    from pymongo.uri_parser import parse_uri
    image(peer)
    if mode in ('azure', 'gcp'):
        from cloud_audit import exercise
        return exercise(mode, uri, describe, lambda path, desc, fixture: rust_case(peer, uri, exe, path, desc, fixture))
    aws = configure()
    if mode == 'corpus':
        from aws_corpus import exercise
        from cloud_audit import corpus_providers
        return exercise(uri, aws, corpus_providers(filter(None, os.getenv('CORPUS_OAUTH', '').split(','))))
    docs, skipped, projected = select(os.getenv('AUDIT_SPEC'))
    if not docs and not skipped:
        raise ValueError('empty selection')
    results = run_documents(peer, parse_uri(uri)['nodelist'][0], docs, describe=describe,
                            progress=lambda *args, **kwargs: None) if docs else {}
    symbol = 'types/test_type=symbol'
    if symbol in results and results[symbol][0] == 'skip':
        results[symbol] = rust_case(peer, uri, exe, SPECS / 'unified/types.json', 'type=symbol',
                                    {k: os.environ[k] for k in ('FLE_AWS_KEY', 'FLE_AWS_SECRET')})
    return {'cases': {**results, **skipped}, 'projected': projected}


def summary(c, rust):
    assert c['cases'].keys() == rust['cases'].keys() and c['projected'] == rust['projected']
    counts = Counter()
    for key, (a, why) in c['cases'].items():
        b, reason = rust['cases'][key]
        group = 'projected' if key.split('/')[0] in c['projected'] else 'original'
        counts[group, a, b] += 1
        if (a, b) != ('pass', 'pass'):
            print(a, b, key, why, reason)
    print('C / Rust:', counts, flush=True)
    return any(a == 'pass' and b != 'pass' for _, a, b in counts)


def launch(peer, mode, exe):
    from live_qe import replica_set
    env = os.environ.copy()
    env.pop('PYMONGOCRYPT_LIB', None)
    if peer == 'rust':
        env['PYMONGOCRYPT_LIB'] = str(RUST)
    with replica_set(SERVER, test_commands=True) as (uri, _):
        script = 'set +x\nsource ./secrets-export.sh >/dev/null 2>&1 || exit 2\nexec "$@"'
        proc = subprocess.run(['/bin/zsh', '-f', '-c', script, 'aws-audit', sys.executable,
                               __file__, peer, uri, mode, exe], env=env, cwd=ROOT.parent, timeout=480,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    if proc.returncode:
        if proc.returncode == 3:
            error = json.loads(proc.stdout)
            raise SystemExit(f'{peer}: {error}')
        raise SystemExit(f'{peer} {mode} worker failed (exit {proc.returncode})')
    return json.loads(proc.stdout)


def audit(mode):
    focus = os.getenv('AUDIT_SPEC', '')
    if mode == 'corpus':
        names = sorted(set(filter(None, os.getenv('CORPUS_OAUTH', '').split(','))))
        if not set(names) <= {'azure', 'gcp'}:
            raise SystemExit('CORPUS_OAUTH supports azure,gcp')
        focus = '-'.join(names)
    if focus and not re.fullmatch(r'[\w-]+', focus):
        raise SystemExit('expected a fixture stem')
    exe = ''
    if (mode == 'audit' and focus in ('', 'types')) or (mode in ('azure', 'gcp') and focus in ('', 'accessToken-' + mode)):
        from rust_bulk import build
        exe = build()
    with ThreadPoolExecutor(2) as pool:
        c, rust = pool.map(lambda p: launch(p, mode, exe), ('c', 'rust'))
    group = mode if mode in ('azure', 'gcp') else 'aws-' + mode
    output = BUILD / f'{group}-{SERVER}{"-" + focus if focus else ""}.json'
    output.write_text(json.dumps({'c': c, 'rust': rust}, indent=2))
    if mode == 'corpus':
        print('C / Rust corpus:', c, rust)
        assert c == rust
        return
    if summary(c, rust):
        raise SystemExit(1)


if __name__ == '__main__':
    try:
        with open(os.devnull, 'w') as sink, redirect_stdout(sink), redirect_stderr(sink):
            result = worker(*sys.argv[1:])
    except Exception as exc:
        import traceback
        print(json.dumps({'type': type(exc).__name__, 'reason': describe(traceback.format_exc()),
                          'lines': [f.lineno for f in traceback.extract_tb(exc.__traceback__)
                                    if f.filename.endswith('aws_corpus.py')]}))
        sys.exit(3)
    print(json.dumps(result))
