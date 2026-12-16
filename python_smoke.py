"""Exercise the unmodified PyMongoCrypt binding and cross-read local C keys."""
import base64
from pathlib import Path

from bson import BSON, json_util
from pymongocrypt import crypto
from pymongocrypt.binding import libmongocrypt_version, lib, ffi
from pymongocrypt.binary import MongoCryptBinaryIn, MongoCryptBinaryOut
from pymongocrypt.options import MongoCryptOptions
from pymongocrypt.synchronous.explicit_encrypter import ExplicitEncrypter
from pymongocrypt.synchronous.state_machine import MongoCryptCallback, run_state_machine

from interop import Crypt, Lib, REFERENCE, decrypt_explicit

DATA = Path(__file__).resolve().parent.parent / 'libmongocrypt/test/data'
DET = 'AEAD_AES_256_CBC_HMAC_SHA_512-Deterministic'
RANDOM = 'AEAD_AES_256_CBC_HMAC_SHA_512-Random'


class Vault(MongoCryptCallback):
    def __init__(self):
        self.docs = {}
        self.fetches = 0

    def fetch_keys(self, query):
        self.fetches += 1
        query = BSON(query).decode()
        for key, doc in self.docs.items():
            if '$or' in query:
                ids, names = query['$or']
                if key not in ids['_id']['$in'] and not set(doc.get('keyAltNames', [])).intersection(names['keyAltNames']['$in']):
                    continue
            elif query and query != {'_id': key}:
                continue
            yield BSON.encode(doc)

    def insert_data_key(self, data_key):
        doc = BSON(data_key).decode()
        self.docs[doc['_id']] = doc
        return doc['_id']

    def unexpected(self, *args):
        raise AssertionError('unexpected external I/O')

    kms_request = collection_info = mark_command = unexpected
    bson_encode = staticmethod(BSON.encode)

    def close(self):
        pass


def fixture(name):
    return BSON.encode(json_util.loads((DATA / name).read_text()))


def callback_test():
    """Install the binding's real CFFI hooks; inject both short writes and errors."""
    @ffi.callback('mongocrypt_random_fn')
    def fail(ctx, out, size, status):
        lib.mongocrypt_status_set(status, 1, 42, b'test entropy failure', -1)
        return False

    @ffi.callback('mongocrypt_crypto_fn')
    def short(ctx, key, iv, data, out, written, status):
        written[0] = 1
        return True

    for mode in ('ok', 'failure', 'short'):
        handle = lib.mongocrypt_new()
        try:
            with MongoCryptBinaryIn(BSON.encode({'local': {'key': bytes(96)}})) as providers:
                assert lib.mongocrypt_setopt_kms_providers(handle, providers.bin)
            assert lib.mongocrypt_setopt_crypto_hooks(
                handle, short if mode == 'short' else crypto.aes_256_cbc_encrypt,
                crypto.aes_256_cbc_decrypt, fail if mode == 'failure' else crypto.secure_random,
                crypto.hmac_sha_512, crypto.hmac_sha_256, crypto.sha_256, ffi.NULL)
            assert lib.mongocrypt_init(handle)
            ctx = lib.mongocrypt_ctx_new(handle)
            try:
                with MongoCryptBinaryIn(BSON.encode({'provider':'local'})) as key:
                    assert lib.mongocrypt_ctx_setopt_key_encryption_key(ctx, key.bin)
                ok = lib.mongocrypt_ctx_datakey_init(ctx)
                if mode == 'ok':
                    assert ok
                    with MongoCryptBinaryOut() as out:
                        assert lib.mongocrypt_ctx_finalize(ctx, out.bin)
                        assert len(BSON(out.to_bytes()).decode()['keyMaterial']) == 160
                else:
                    assert not ok
                    status = lib.mongocrypt_status_new()
                    try:
                        assert not lib.mongocrypt_ctx_status(ctx, status)
                        if mode == 'failure':
                            assert lib.mongocrypt_status_code(status) == 42
                            assert ffi.string(lib.mongocrypt_status_message(status, ffi.NULL)) == b'test entropy failure'
                    finally:
                        lib.mongocrypt_status_destroy(status)
            finally:
                lib.mongocrypt_ctx_destroy(ctx)
        finally:
            lib.mongocrypt_destroy(handle)
    print('PASS crypto callbacks: key wrap, short-write rejection, error propagation')


def main():
    print('PyMongoCrypt loaded', libmongocrypt_version())
    callback_test()
    vault = Vault()
    opts = MongoCryptOptions({'local': {'key': bytes(96)},
                              'local:new': {'key': base64.b64encode(bytes(range(96))).decode()}},
                             key_expiration_ms=0)
    enc = ExplicitEncrypter(vault, opts)
    plain = BSON.encode({'v': 'client-encryption'})
    first = enc.create_data_key('local', key_alt_names=['alpha', 'beta'], key_material=bytes(range(96)))
    second = enc.create_data_key('local')
    assert first.subtype == 4 and first[6] >> 4 == 4 and first[8] >> 6 == 2
    assert len(vault.docs[first]['keyMaterial']) == 160
    ct = enc.encrypt(plain, DET, key_alt_name='alpha')
    assert enc.encrypt(plain, DET, key_id=first) == ct
    assert enc.encrypt(plain, DET, key_alt_name='beta') == ct and vault.fetches == 1
    rnd = enc.encrypt(plain, RANDOM, key_id=second)
    assert rnd != enc.encrypt(plain, RANDOM, key_id=second)
    assert enc.decrypt(rnd) == plain
    ref = Lib(REFERENCE)
    for key, ciphertext in [(first, ct), (second, rnd)]:
        c = Crypt(ref)
        try:
            assert decrypt_explicit(ref, c, ciphertext, BSON.encode(vault.docs[key])) == plain
        finally:
            c.close()
    enc.close()

    # Automatic reply decryption: two cold keys, nested arrays, repeated value.
    enc = ExplicitEncrypter(vault, opts)
    left, right = (BSON(b).decode()['v'] for b in (ct, rnd))
    reply = BSON.encode({'results': [left, {'nested': right}, left], 'ok': 1})
    with enc.mongocrypt.decryption_context(reply) as ctx:
        decoded = run_state_machine(ctx, vault)
    assert decoded == BSON.encode({'results': ['client-encryption', {'nested': 'client-encryption'}, 'client-encryption'], 'ok': 1})
    assert enc.rewrap_many_data_key({'_id': 'absent'}) is None
    updates = BSON(enc.rewrap_many_data_key({}, 'local:new')).decode()['v']
    assert {d['_id'] for d in updates} == {first, second}
    for update in updates:
        assert set(update) == {'_id', 'keyMaterial', 'masterKey'}
        assert update['masterKey'] == {'provider': 'local:new'}
        vault.docs[update['_id']].update(update)
    enc.close()
    enc = ExplicitEncrypter(vault, opts)
    assert enc.decrypt(ct) == enc.decrypt(rnd) == plain
    vault.insert_data_key(fixture('keys/ABCDEFAB123498761234123456789012-local-document.json'))
    for kind in ['Deterministic', 'Random']:
        value = fixture(f'explicit-decrypt/FLE1{kind}EncryptedValue.json')
        assert enc.decrypt(value) == BSON.encode({'v': 'foo'})
    local = vault.insert_data_key(fixture('rmd/key-document-local.json'))
    result = BSON(enc.rewrap_many_data_key({'_id': local})).decode()['v']
    assert len(result) == 1 and result[0]['_id'] == local
    enc.close()
    print('PASS PyMongoCrypt: local key creation, C cross-read, alias cache, nested decrypt, rewrap and FLE1 fixtures')


if __name__ == '__main__':
    main()
