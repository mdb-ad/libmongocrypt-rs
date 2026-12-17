"""Driver callback exercises for Azure/GCP, entirely synthetic and offline."""
import base64
import json
import os
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from bson import BSON
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pymongocrypt.options import MongoCryptOptions
from pymongocrypt.synchronous.explicit_encrypter import ExplicitEncrypter
from pymongocrypt.synchronous.state_machine import run_state_machine

from compat_audit import image
from python_smoke import DET, Vault

AZURE = {'tenantId': 'tenant', 'clientId': 'client', 'clientSecret': 'synthetic'}
VAULT = {'keyVaultEndpoint': 'demo.vault.azure.net', 'keyName': 'demo'}
GCP_KEY = {'projectId': 'demo', 'location': 'global', 'keyRing': 'ring', 'keyName': 'key'}


class Cloud(Vault):
    def __init__(self):
        super().__init__()
        self.auth = Counter()
        self.wrapped = {}

    def kms_request(self, kms):
        name = kms.kms_provider
        head, raw = kms.message.split(b'\r\n\r\n', 1)
        path = head.split(b' ')[1]
        if path.endswith(b'/token'):
            self.auth[name] += 1
            result = {'expires_in': 3600, 'access_token': name.replace(':', '-')}
        else:
            assert b'Bearer ' + name.replace(':', '-').encode() in head
            request = json.loads(raw)
            if b'/wrapkey?' in path:
                blob = os.urandom(256)
                self.wrapped[blob] = base64.urlsafe_b64decode(request['value'] + '==')
                result = {'value': base64.urlsafe_b64encode(blob).decode().rstrip('=')}
            elif b'/unwrapkey?' in path:
                blob = base64.urlsafe_b64decode(request['value'] + '==')
                result = {'value': base64.urlsafe_b64encode(self.wrapped[blob]).decode()}
            elif path.endswith(b':encrypt'):
                blob = os.urandom(160)
                self.wrapped[blob] = base64.b64decode(request['plaintext'])
                result = {'ciphertext': base64.b64encode(blob).decode()}
            else:
                assert path.endswith(b':decrypt')
                blob = base64.b64decode(request['ciphertext'])
                result = {'plaintext': base64.b64encode(self.wrapped[blob]).decode()}
        data = json.dumps(result).encode()
        response = b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(data) + data
        while response:
            take = min(17, kms.bytes_needed)
            assert take > 0
            kms.feed(response[:take])
            response = response[take:]
        assert kms.bytes_needed == 0


def exercise():
    vault = Cloud()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    gcp = {'email': 'test@example.com', 'privateKey': der}
    providers = {'azure': AZURE, 'azure:other': AZURE, 'gcp': gcp,
                 'gcp:other': dict(gcp, privateKey=base64.b64encode(der).decode())}
    masters = {'azure': VAULT, 'azure:other': VAULT, 'gcp': GCP_KEY, 'gcp:other': GCP_KEY}
    opts = MongoCryptOptions(providers)
    enc = ExplicitEncrypter(vault, opts)
    encrypted = []
    for name, master in masters.items():
        for i in range(2):
            uid = enc.create_data_key(name, master_key=master.copy())
            value = enc.encrypt(BSON.encode({'v': i}), DET, key_id=uid)
            encrypted.append(BSON(value).decode()['v'])
    assert vault.auth == {name: 1 for name in masters}
    enc.close()
    batch = BSON.encode({'values': encrypted})
    enc = ExplicitEncrypter(vault, opts)
    with enc.mongocrypt.decryption_context(batch) as ctx:
        for key in vault.fetch_keys(ctx.mongo_operation()):
            ctx.add_mongo_operation_result(key)
        ctx.complete_mongo_operation()
        # One authorization per provider, then one unwrap per data key. Issue
        # every child before feeding any, and deliberately reverse their order.
        for count in (len(masters), len(encrypted)):
            children = list(ctx.kms_contexts())
            assert len(children) == count
            barrier = Barrier(count, timeout=10)

            def respond(child):
                with child:
                    barrier.wait()
                    vault.kms_request(child)

            with ThreadPoolExecutor(count) as pool:
                list(pool.map(respond, reversed(children)))
            ctx.complete_kms()
        result = run_state_machine(ctx, vault)
    assert BSON(result).decode()['values'] == [0, 1] * len(masters)
    assert vault.auth == {name: 2 for name in masters}
    enc.close()
    print('PASS two cold keys per provider, OAuth reuse, named isolation and nested decrypt:', list(masters))
    for provider in ('azure', 'gcp'):
        enc = ExplicitEncrypter(vault, opts)
        updates = BSON(enc.rewrap_many_data_key({}, provider, masters[provider].copy())).decode()['v']
        assert {update['_id'] for update in updates} == set(vault.docs)
        for update in updates:
            assert update['masterKey']['provider'] == provider
            vault.docs[update['_id']].update(update)
        enc.close()
        enc = ExplicitEncrypter(vault, opts)
        with enc.mongocrypt.decryption_context(batch) as ctx:
            assert run_state_machine(ctx, vault) == result
        enc.close()
        print('PASS rewrap all keys to', provider, 'and cold decrypt')


if __name__ == '__main__':
    image('rust' if os.getenv('PYMONGOCRYPT_LIB') else 'c')
    exercise()
