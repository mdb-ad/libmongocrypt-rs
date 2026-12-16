"""PyMongoCrypt AWS state-machine checks with a synthetic, in-memory KMS."""
import base64
import json
import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from bson import BSON
from pymongocrypt.options import MongoCryptOptions
from pymongocrypt.synchronous.explicit_encrypter import ExplicitEncrypter
from pymongocrypt.synchronous.state_machine import run_state_machine

from compat_audit import image
from python_smoke import DET, Vault

MASTER = {'region': 'us-east-1', 'key': 'alias/demo'}
CREDS = {'accessKeyId': 'synthetic', 'secretAccessKey': 'test-only', 'sessionToken': 'session'}
PROVIDERS = {'local': {'key': bytes(96)}, 'aws': CREDS, 'aws:other': CREDS}


class Mock(Vault):
    def __init__(self):
        super().__init__()
        self.wrapped = {}

    def kms_request(self, kms):
        assert kms.endpoint == 'kms.us-east-1.amazonaws.com:443'
        assert kms.kms_provider in ('aws', 'aws:other')
        headers, raw = kms.message.split(b'\r\n\r\n', 1)
        assert b'Authorization: AWS4-HMAC-SHA256' in headers
        fields = dict((k.lower(), v.strip()) for k, v in (line.split(b':', 1) for line in headers.split(b'\r\n')[1:]))
        assert fields[b'x-amz-security-token'] == b'session'
        request = json.loads(raw)
        if 'Plaintext' in request:
            assert request['KeyId'] == MASTER['key']
            assert len(base64.b64decode(request['Plaintext'])) == 96
            blob = base64.b64encode(os.urandom(160)).decode()
            self.wrapped[blob] = request['Plaintext']
            body = {'CiphertextBlob': blob}
        else:
            body = {'Plaintext': self.wrapped[request['CiphertextBlob']]}
        data = json.dumps(body).encode()
        response = b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(data) + data
        while response:
            take = min(13, kms.bytes_needed)
            assert take > 0
            kms.feed(response[:take])
            response = response[take:]
        assert not kms.bytes_needed


def exercise():
    vault = Mock()
    opts = MongoCryptOptions(PROVIDERS)
    enc = ExplicitEncrypter(vault, opts)
    ids = [enc.create_data_key(p, master_key=MASTER.copy()) for p in ('aws', 'aws:other')]
    ids.append(enc.create_data_key('local'))
    values = [BSON.encode({'v': i}) for i in range(3)]
    encrypted = [enc.encrypt(v, DET, key_id=k) for k, v in zip(ids, values)]
    enc.close()

    enc = ExplicitEncrypter(vault, opts)
    batch = BSON.encode({'values': [BSON(v).decode()['v'] for v in encrypted]})
    with enc.mongocrypt.decryption_context(batch) as ctx:
        for key in vault.fetch_keys(ctx.mongo_operation()):
            ctx.add_mongo_operation_result(key)
        ctx.complete_mongo_operation()
        requests = list(ctx.kms_contexts())
        assert len(requests) == 2
        barrier = Barrier(2, timeout=5)

        def respond(kms):
            with kms:
                barrier.wait()
                vault.kms_request(kms)

        with ThreadPoolExecutor(2) as pool:
            list(pool.map(respond, reversed(requests)))
        ctx.complete_kms()
        assert BSON(run_state_machine(ctx, vault)).decode() == {'values': [0, 1, 2]}
    enc.close()
    for target in ('aws:other', 'local', 'aws'):
        enc = ExplicitEncrypter(vault, opts)
        master = MASTER.copy() if target != 'local' else None
        updates = BSON(enc.rewrap_many_data_key({}, target, master)).decode()['v']
        assert {doc['_id'] for doc in updates} == set(ids)
        for doc in updates:
            assert doc['masterKey']['provider'] == target
            vault.docs[doc['_id']].update(doc)
        enc.close()
        enc = ExplicitEncrypter(vault, opts)
        assert [enc.decrypt(v) for v in encrypted] == values
        enc.close()
    print('PASS PyMongoCrypt: mixed vault, concurrent AWS decrypt, named and local rewrap, cold reads')


if __name__ == '__main__':
    image('rust' if os.getenv('PYMONGOCRYPT_LIB') else 'c')
    exercise()
