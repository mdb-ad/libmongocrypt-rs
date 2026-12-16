#!/usr/bin/env python3
"""Differential explicit-deterministic interop test: C reference vs. candidate.

Loads two libmongocrypt shared libraries with ctypes (Python 3.9 stdlib
only), then drives the same explicit-deterministic encrypt/decrypt
protocol through each with the *public* API surface exercised by
probe.c (28 functions):

    mongocrypt_version, mongocrypt_new, mongocrypt_init,
    mongocrypt_destroy, mongocrypt_setopt_kms_provider_local,
    mongocrypt_status_new, mongocrypt_status_destroy,
    mongocrypt_status_ok, mongocrypt_status_type,
    mongocrypt_status_code, mongocrypt_status_message,
    mongocrypt_ctx_new, mongocrypt_ctx_destroy, mongocrypt_ctx_status,
    mongocrypt_binary_new, mongocrypt_binary_new_from_data,
    mongocrypt_binary_destroy, mongocrypt_binary_data,
    mongocrypt_binary_len, mongocrypt_ctx_setopt_key_id,
    mongocrypt_ctx_setopt_algorithm, mongocrypt_ctx_explicit_encrypt_init,
    mongocrypt_ctx_explicit_decrypt_init, mongocrypt_ctx_state,
    mongocrypt_ctx_mongo_op, mongocrypt_ctx_mongo_feed,
    mongocrypt_ctx_mongo_done, mongocrypt_ctx_finalize

Checks (using libmongocrypt/test/data/key-document-local.json, serialized
to BSON with the stdlib, and a plaintext distinct from "hello"):

* cold and warm deterministic encryption produces byte-identical
  ciphertext within each library,
* C and candidate ciphertexts are byte-identical (cold and warm),
* cross decryption both directions (C ciphertext -> candidate, candidate
  ciphertext -> C) recovers the plaintext exactly,
* missing algorithm, bad key id length and duplicate algorithm error
  statuses match the C reference exactly (type, code, message),
* tampered authentication tag is rejected by both libraries with equal
  statuses.

The exact C error statuses and the failing command are printed for the
report. No network, no server, no non-stdlib imports.

Usage:
    python3 interop.py [CANDIDATE_PREFIX]

CANDIDATE_PREFIX defaults to the sibling ``install`` directory of this
script (../libmongocrypt-rs/install). Pass the C reference prefix
(../libmongocrypt/install) to use the reference as its own candidate.
"""

import argparse
import base64
import ctypes
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parent
SOURCE = WORK / 'libmongocrypt'
REFERENCE = SOURCE / 'install'
FIXTURE = SOURCE / 'test/data/key-document-local.json'
MAC = sys.platform == 'darwin'
LIB = 'libmongocrypt.dylib' if MAC else 'libmongocrypt.so'

ALGORITHM_DETERMINISTIC = 'AEAD_AES_256_CBC_HMAC_SHA_512-Deterministic'
PLAINTEXT = 'interop differential: not hello'

# mongocrypt_ctx_state_t
CTX_ERROR = 0
CTX_NEED_MONGO_KEYS = 3
CTX_READY = 5
CTX_DONE = 6


# ---------------------------------------------------------------------------
# Minimal BSON writer (stdlib only). Produces raw BSON bytes directly; no
# JSON/extension round trips.
# ---------------------------------------------------------------------------

def _cstring(value):
    encoded = value.encode('utf-8')
    return encoded + b'\x00'


def _i32(value):
    return struct.pack('<i', value)


def _i64(value):
    return struct.pack('<q', value)


def _doc(elements):
    """Serialize an ordered list of (type, name, payload) to BSON."""
    body = b''.join(bytes([etype]) + _cstring(name) + payload
                    for etype, name, payload in elements)
    return _i32(len(body) + 5) + body + b'\x00'


def _enc(value):
    """Encode one EJSON value; returns (bson_type, payload)."""
    if isinstance(value, str):
        encoded = value.encode('utf-8')
        return 0x02, _i32(len(encoded) + 1) + encoded + b'\x00'
    if isinstance(value, bool):
        return 0x08, bytes([1 if value else 0])
    if isinstance(value, dict):
        if '$binary' in value:
            spec = value['$binary']
            data = base64.b64decode(spec['base64'])
            subtype = int(spec['subType'], 16)
            return 0x05, _i32(len(data)) + bytes([subtype]) + data
        if '$date' in value:
            return 0x09, _i64(int(value['$date']['$numberLong']))
        if '$numberInt' in value:
            return 0x10, _i32(int(value['$numberInt']))
        if '$numberLong' in value:
            return 0x12, _i64(int(value['$numberLong']))
        return 0x03, _enc_doc(value)
    raise ValueError('unsupported EJSON value: %r' % (value,))


def _enc_doc(mapping):
    return _doc([(etype, name, payload)
                 for name, (etype, payload) in
                 ((k, _enc(v)) for k, v in mapping.items())])


def ejson_to_bson(path):
    """Load an EJSON file (e.g. key-document-local.json) as raw BSON."""
    return _enc_doc(json.loads(Path(path).read_text()))


def utf8_doc(name, value):
    """Raw BSON for {"<name>": "<value>"} in one shot."""
    return _doc([(0x02, name, _enc(value)[1])])


# ---------------------------------------------------------------------------
# ctypes bindings for the 28 public functions used by probe.c
# ---------------------------------------------------------------------------

class Binary(ctypes.Structure):
    """The public mongocrypt_binary_t struct: layout is public."""
    _fields_ = [('data', ctypes.c_void_p),
                ('len', ctypes.c_uint32)]


class Lib:
    """One loaded library image plus thin typed wrappers."""

    def __init__(self, prefix):
        self.prefix = Path(prefix)
        self.path = self.prefix / 'lib' / LIB
        if not self.path.is_file():
            raise FileNotFoundError('library not found: %s' % self.path)
        self.dll = ctypes.CDLL(str(self.path))
        self._bind()

    def _bind(self):
        d = self.dll
        binary_p = ctypes.POINTER(Binary)
        void_p = ctypes.c_void_p
        d.mongocrypt_version.restype = ctypes.c_char_p
        d.mongocrypt_version.argtypes = [ctypes.POINTER(ctypes.c_uint32)]
        d.mongocrypt_new.restype = void_p
        d.mongocrypt_new.argtypes = []
        d.mongocrypt_destroy.restype = None
        d.mongocrypt_destroy.argtypes = [void_p]
        d.mongocrypt_init.restype = ctypes.c_bool
        d.mongocrypt_init.argtypes = [void_p]
        d.mongocrypt_setopt_kms_provider_local.restype = ctypes.c_bool
        d.mongocrypt_setopt_kms_provider_local.argtypes = [void_p, binary_p]
        d.mongocrypt_status_new.restype = void_p
        d.mongocrypt_status_new.argtypes = []
        d.mongocrypt_status_destroy.restype = None
        d.mongocrypt_status_destroy.argtypes = [void_p]
        d.mongocrypt_status_ok.restype = ctypes.c_bool
        d.mongocrypt_status_ok.argtypes = [void_p]
        d.mongocrypt_status_type.restype = ctypes.c_int
        d.mongocrypt_status_type.argtypes = [void_p]
        d.mongocrypt_status_code.restype = ctypes.c_uint32
        d.mongocrypt_status_code.argtypes = [void_p]
        d.mongocrypt_status_message.restype = ctypes.c_char_p
        d.mongocrypt_status_message.argtypes = [void_p,
                                                ctypes.POINTER(ctypes.c_uint32)]
        d.mongocrypt_ctx_new.restype = void_p
        d.mongocrypt_ctx_new.argtypes = [void_p]
        d.mongocrypt_ctx_destroy.restype = None
        d.mongocrypt_ctx_destroy.argtypes = [void_p]
        d.mongocrypt_ctx_status.restype = ctypes.c_bool
        d.mongocrypt_ctx_status.argtypes = [void_p, void_p]
        d.mongocrypt_binary_new.restype = binary_p
        d.mongocrypt_binary_new.argtypes = []
        d.mongocrypt_binary_new_from_data.restype = binary_p
        d.mongocrypt_binary_new_from_data.argtypes = [
            ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32]
        d.mongocrypt_binary_destroy.restype = None
        d.mongocrypt_binary_destroy.argtypes = [binary_p]
        d.mongocrypt_binary_data.restype = void_p
        d.mongocrypt_binary_data.argtypes = [binary_p]
        d.mongocrypt_binary_len.restype = ctypes.c_uint32
        d.mongocrypt_binary_len.argtypes = [binary_p]
        d.mongocrypt_ctx_setopt_key_id.restype = ctypes.c_bool
        d.mongocrypt_ctx_setopt_key_id.argtypes = [void_p, binary_p]
        d.mongocrypt_ctx_setopt_algorithm.restype = ctypes.c_bool
        d.mongocrypt_ctx_setopt_algorithm.argtypes = [void_p,
                                                      ctypes.c_char_p,
                                                      ctypes.c_int]
        d.mongocrypt_ctx_explicit_encrypt_init.restype = ctypes.c_bool
        d.mongocrypt_ctx_explicit_encrypt_init.argtypes = [void_p, binary_p]
        d.mongocrypt_ctx_explicit_decrypt_init.restype = ctypes.c_bool
        d.mongocrypt_ctx_explicit_decrypt_init.argtypes = [void_p, binary_p]
        d.mongocrypt_ctx_state.restype = ctypes.c_int
        d.mongocrypt_ctx_state.argtypes = [void_p]
        d.mongocrypt_ctx_mongo_op.restype = ctypes.c_bool
        d.mongocrypt_ctx_mongo_op.argtypes = [void_p, binary_p]
        d.mongocrypt_ctx_mongo_feed.restype = ctypes.c_bool
        d.mongocrypt_ctx_mongo_feed.argtypes = [void_p, binary_p]
        d.mongocrypt_ctx_mongo_done.restype = ctypes.c_bool
        d.mongocrypt_ctx_mongo_done.argtypes = [void_p]
        d.mongocrypt_ctx_finalize.restype = ctypes.c_bool
        d.mongocrypt_ctx_finalize.argtypes = [void_p, binary_p]

    # -- small helpers ------------------------------------------------------

    def version(self):
        return self.dll.mongocrypt_version(None).decode('utf-8')

    def data_binary(self, data):
        """Non-owning mongocrypt_binary_t view over *data* (bytes)."""
        buf = ctypes.create_string_buffer(bytes(data), len(data))
        return ctypes.pointer(Binary(ctypes.cast(buf, ctypes.c_void_p), len(data)))

    def status(self, handle, command):
        """Collect (type, code, message) from a crypt/ctx *handle*."""
        status = self.dll.mongocrypt_status_new()
        ok = self.dll.mongocrypt_ctx_status(handle, status)
        # mongocrypt_ctx_status returns true iff the status is ok; an
        # error status is expected here.
        if ok:
            self.dll.mongocrypt_status_destroy(status)
            raise AssertionError('status unexpectedly ok after %s' % command)
        if self.dll.mongocrypt_status_ok(status):
            self.dll.mongocrypt_status_destroy(status)
            raise AssertionError('status unexpectedly ok after %s' % command)
        stype = self.dll.mongocrypt_status_type(status)
        code = self.dll.mongocrypt_status_code(status)
        length = ctypes.c_uint32(0)
        message = self.dll.mongocrypt_status_message(status,
                                                     ctypes.byref(length))
        text = message.decode('utf-8') if message else ''
        if len(text.encode('utf-8')) != length.value:
            self.dll.mongocrypt_status_destroy(status)
            raise AssertionError('status message length mismatch (%s)'
                                 % command)
        self.dll.mongocrypt_status_destroy(status)
        return {'command': command, 'type': stype, 'code': code,
                'message': text}


# ---------------------------------------------------------------------------
# Protocol drivers
# ---------------------------------------------------------------------------

def require(condition, message):
    if not condition:
        raise AssertionError(message)


class Crypt:
    """Client handle with a fresh 96-byte zero local KMS key."""

    def __init__(self, lib):
        self.lib = lib
        self.handle = lib.dll.mongocrypt_new()
        require(bool(self.handle), 'mongocrypt_new returned NULL')
        key = (ctypes.c_uint8 * 96)()
        key_bin = lib.data_binary(bytes(key))
        require(lib.dll.mongocrypt_setopt_kms_provider_local(
            self.handle, key_bin), 'mongocrypt_setopt_kms_provider_local')
        require(lib.dll.mongocrypt_init(self.handle), 'mongocrypt_init')

    def close(self):
        if self.handle:
            self.lib.dll.mongocrypt_destroy(self.handle)
            self.handle = None


def context(lib, crypt):
    ctx = lib.dll.mongocrypt_ctx_new(crypt.handle)
    require(bool(ctx), 'mongocrypt_ctx_new returned NULL')
    return ctx


def read_output(lib, ctx):
    """finalize() and copy the output view before it can be invalidated."""
    out = lib.dll.mongocrypt_binary_new()
    require(out, 'mongocrypt_binary_new returned NULL')
    require(lib.dll.mongocrypt_ctx_finalize(ctx, out),
            'mongocrypt_ctx_finalize')
    require(lib.dll.mongocrypt_ctx_state(ctx) == CTX_DONE,
            'context state after finalize is not DONE')
    length = lib.dll.mongocrypt_binary_len(out)
    data = lib.dll.mongocrypt_binary_data(out)
    require(bool(data) and length > 0, 'finalize produced empty output')
    result = ctypes.string_at(data, length)
    lib.dll.mongocrypt_binary_destroy(out)
    return result


def key_uuid():
    """Pull the UUID (_id) out of the key document fixture."""
    fixture = json.loads(FIXTURE.read_text())
    return base64.b64decode(fixture['_id']['$binary']['base64'])


def encrypt_deterministic(lib, crypt, plaintext_bson, key_bson, uuid, warm=False):
    ctx = context(lib, crypt)
    try:
        uuid_bin = lib.data_binary(uuid)
        require(lib.dll.mongocrypt_ctx_setopt_key_id(ctx, uuid_bin),
                'mongocrypt_ctx_setopt_key_id')
        require(lib.dll.mongocrypt_ctx_setopt_algorithm(
            ctx, ALGORITHM_DETERMINISTIC.encode(), -1),
            'mongocrypt_ctx_setopt_algorithm')
        plain_bin = lib.data_binary(plaintext_bson)
        require(lib.dll.mongocrypt_ctx_explicit_encrypt_init(ctx, plain_bin),
                'mongocrypt_ctx_explicit_encrypt_init')
        state = lib.dll.mongocrypt_ctx_state(ctx)
        if warm:
            require(state == CTX_READY, 'expected warm cache hit')
            return read_output(lib, ctx)
        require(state == CTX_NEED_MONGO_KEYS,
                'expected NEED_MONGO_KEYS, got state %d' % state)
        op = Binary()
        require(lib.dll.mongocrypt_ctx_mongo_op(ctx, ctypes.byref(op)),
                'mongocrypt_ctx_mongo_op')
        key_bin = lib.data_binary(key_bson)
        require(lib.dll.mongocrypt_ctx_mongo_feed(ctx, key_bin),
                'mongocrypt_ctx_mongo_feed')
        require(lib.dll.mongocrypt_ctx_mongo_done(ctx),
                'mongocrypt_ctx_mongo_done')
        state = lib.dll.mongocrypt_ctx_state(ctx)
        require(state == CTX_READY, 'expected READY, got state %d' % state)
        return read_output(lib, ctx)
    finally:
        lib.dll.mongocrypt_ctx_destroy(ctx)


def decrypt_explicit(lib, crypt, ciphertext, key_bson, retain_filter=False):
    ctx = context(lib, crypt)
    try:
        ct_bin = lib.data_binary(ciphertext)
        require(lib.dll.mongocrypt_ctx_explicit_decrypt_init(ctx, ct_bin),
                'mongocrypt_ctx_explicit_decrypt_init')
        state = lib.dll.mongocrypt_ctx_state(ctx)
        require(state == CTX_NEED_MONGO_KEYS,
                'expected NEED_MONGO_KEYS, got state %d' % state)
        op = Binary()
        require(lib.dll.mongocrypt_ctx_mongo_op(ctx, ctypes.byref(op)),
                'mongocrypt_ctx_mongo_op')
        saved = ctypes.string_at(op.data, op.len)
        key_bin = lib.data_binary(key_bson)
        require(lib.dll.mongocrypt_ctx_mongo_feed(ctx, key_bin),
                'mongocrypt_ctx_mongo_feed')
        require(lib.dll.mongocrypt_ctx_mongo_done(ctx),
                'mongocrypt_ctx_mongo_done')
        state = lib.dll.mongocrypt_ctx_state(ctx)
        require(state == CTX_READY, 'expected READY, got state %d' % state)
        result = read_output(lib, ctx)
        if retain_filter:
            require(ctypes.string_at(op.data, op.len) == saved,
                    'candidate invalidated the key filter before context destruction')
        return result
    finally:
        lib.dll.mongocrypt_ctx_destroy(ctx)


def attempt(lib, crypt, action):
    """Run *action*(ctx) which is expected to fail; return the status."""
    ctx = context(lib, crypt)
    try:
        ok = action.run(ctx)
        require(not ok, 'expected failure did not occur')
        # Read the original error before querying state: C overwrites errors
        # on uninitialized contexts when state() is called.
        status = lib.status(ctx, action.command)
        require(lib.dll.mongocrypt_ctx_state(ctx) == CTX_ERROR,
                'expected ERROR state after failure')
        return status
    finally:
        lib.dll.mongocrypt_ctx_destroy(ctx)


class Action:
    """A named expected-failing operation on a fresh context."""

    def __init__(self, command, run):
        self.command = command
        self.run = run


def error_cases(lib, crypt, plaintext_bson, uuid):
    """Exercise the three setopt/init error scenarios."""
    results = {}

    # 1. Missing algorithm: key id set, no mongocrypt_ctx_setopt_algorithm.
    def missing_algorithm(ctx):
        uuid_bin = lib.data_binary(uuid)
        lib.dll.mongocrypt_ctx_setopt_key_id(ctx, uuid_bin)
        plain_bin = lib.data_binary(plaintext_bson)
        return lib.dll.mongocrypt_ctx_explicit_encrypt_init(ctx, plain_bin)
    missing_algorithm = Action('mongocrypt_ctx_explicit_encrypt_init '
                               '(no algorithm set)', missing_algorithm)
    results['missing algorithm'] = attempt(lib, crypt, missing_algorithm)

    # 2. Bad key id length: 15 bytes instead of 16.
    def bad_key_id(ctx):
        short = lib.data_binary(uuid[:-1])
        return lib.dll.mongocrypt_ctx_setopt_key_id(ctx, short)
    bad_key_id = Action('mongocrypt_ctx_setopt_key_id (15-byte id)',
                        bad_key_id)
    results['bad key id length'] = attempt(lib, crypt, bad_key_id)

    # 3. Duplicate algorithm: a second setopt_algorithm call must fail.
    def duplicate_algorithm(ctx):
        first = lib.dll.mongocrypt_ctx_setopt_algorithm(
            ctx, ALGORITHM_DETERMINISTIC.encode(), -1)
        require(first, 'first mongocrypt_ctx_setopt_algorithm unexpectedly '
                       'failed')
        return lib.dll.mongocrypt_ctx_setopt_algorithm(
            ctx, ALGORITHM_DETERMINISTIC.encode(), -1)
    duplicate_algorithm = Action('mongocrypt_ctx_setopt_algorithm '
                                 '(called twice)', duplicate_algorithm)
    results['duplicate algorithm'] = attempt(lib, crypt, duplicate_algorithm)
    return results


def tamper_tag(lib, crypt, ciphertext):
    """Flip the last byte (inside the truncated HMAC-512 tag) and decrypt."""
    tampered = bytearray(ciphertext)
    tampered[-2] ^= 0xFF  # -1 is the BSON terminator, not part of the tag.
    ctx = context(lib, crypt)
    try:
        ct_bin = lib.data_binary(bytes(tampered))
        init_ok = lib.dll.mongocrypt_ctx_explicit_decrypt_init(ctx, ct_bin)
        require(init_ok, 'tag mutation must leave the BSON structurally valid')
        require(lib.dll.mongocrypt_ctx_state(ctx) == CTX_READY,
                'expected READY before finalize with tampered tag')
        out = lib.dll.mongocrypt_binary_new()
        finalize_ok = lib.dll.mongocrypt_ctx_finalize(ctx, out)
        require(not out.contents.data and not out.contents.len, 'plaintext released on failure')
        lib.dll.mongocrypt_binary_destroy(out)
        require(not finalize_ok, 'finalize accepted a tampered tag')
        return lib.status(ctx, 'mongocrypt_ctx_finalize (tampered tag)')
    finally:
        lib.dll.mongocrypt_ctx_destroy(ctx)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def exercise(lib, plaintext_bson, key_bson, uuid):
    """Full protocol on one library; returns a comparable result dict."""
    report = {'version': lib.version()}

    crypt = Crypt(lib)
    cold = encrypt_deterministic(lib, crypt, plaintext_bson, key_bson, uuid)
    warm = encrypt_deterministic(lib, crypt, plaintext_bson, key_bson, uuid, warm=True)
    report['cold ciphertext'] = cold.hex()
    report['warm ciphertext'] = warm.hex()
    report['errors'] = error_cases(lib, crypt, plaintext_bson, uuid)
    report['tampered tag'] = tamper_tag(lib, crypt, cold)
    crypt.close()

    require(cold == warm, 'warm ciphertext differs from cold ciphertext')

    # Fresh handle decrypts its own ciphertext (cold decrypt path).
    crypt = Crypt(lib)
    decoded = decrypt_explicit(lib, crypt, cold, key_bson)
    crypt.close()
    require(decoded == plaintext_bson, 'self-decryption mismatch')

    report['decrypt self'] = 'ok'
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='C vs. candidate explicit-deterministic interop test '
                    '(stdlib ctypes, offline).')
    parser.add_argument('candidate', nargs='?', type=Path,
                        default=ROOT / 'install',
                        help='candidate install prefix (default: the '
                             'sibling install/ directory of this script); '
                             'pass %s to use the C reference as the '
                             'candidate' % REFERENCE)
    args = parser.parse_args(argv)

    candidate = Lib(args.candidate)
    reference = Lib(REFERENCE)

    key_bson = ejson_to_bson(FIXTURE)
    uuid = key_uuid()
    plain_bson = utf8_doc('v', PLAINTEXT)

    print('reference  %s (%s)' % (reference.path, reference.version()))
    print('candidate  %s (%s)' % (candidate.path, candidate.version()))
    print('plaintext  %r' % PLAINTEXT)
    print('key doc    %s' % FIXTURE)

    ref = exercise(reference, plain_bson, key_bson, uuid)
    cand = exercise(candidate, plain_bson, key_bson, uuid)

    # Deterministic ciphertext must be byte-identical across libraries.
    for case in ('cold ciphertext', 'warm ciphertext'):
        require(ref[case] == cand[case],
                '%s differs between C and candidate' % case)
    require(ref['errors'] == cand['errors'],
            'error statuses differ between C and candidate:\n'
            '  C:         %r\n  candidate: %r'
            % (ref['errors'], cand['errors']))
    require(ref['tampered tag'] == cand['tampered tag'],
            'tampered-tag statuses differ between C and candidate')

    # Cross decryption, both directions, on fresh handles.
    ref_ct = bytes.fromhex(ref['cold ciphertext'])
    cand_ct = bytes.fromhex(cand['cold ciphertext'])

    crypt = Crypt(candidate)
    decoded = decrypt_explicit(candidate, crypt, ref_ct, key_bson,
                               retain_filter=not candidate.path.samefile(reference.path))
    crypt.close()
    require(decoded == plain_bson, 'candidate failed to decrypt C ciphertext')

    crypt = Crypt(reference)
    decoded = decrypt_explicit(reference, crypt, cand_ct, key_bson)
    crypt.close()
    require(decoded == plain_bson, 'C failed to decrypt candidate ciphertext')

    # Vary both UUID and raw value type. The UUID is part of the authenticated
    # header, while the local wrapped key has no associated data.
    alt_id = bytes(range(16))
    alt_key = key_bson.replace(uuid, alt_id, 1)
    for sample in [utf8_doc('v', 'π' * 5 + 'x'), _doc([(16, 'v', _i32(-42))]),
                   _doc([(18, 'v', _i64(2**55))]), _doc([(5, 'v', _i32(3) + b'\0a\0b')])]:
        results = []
        for lib in (reference, candidate):
            crypt = Crypt(lib)
            try:
                results.append(encrypt_deterministic(lib, crypt, sample, alt_key, alt_id))
            finally:
                crypt.close()
        require(results[0] == results[1], 'alternate UUID or BSON type mismatch')
        crypt = Crypt(candidate)
        try:
            require(decrypt_explicit(candidate, crypt, results[0], alt_key) == sample,
                    'raw BSON type changed during decryption')
        finally:
            crypt.close()

    print('\nC error statuses (exact):')
    for case, info in sorted(ref['errors'].items()):
        print('  [%s] command=%s type=%d code=%u message=%r'
              % (case, info['command'], info['type'], info['code'],
                 info['message']))
    print('  [tampered tag] command=%s type=%d code=%u message=%r'
          % (ref['tampered tag']['command'], ref['tampered tag']['type'],
             ref['tampered tag']['code'], ref['tampered tag']['message']))

    print('\nPASS deterministic interop: identical cold/warm ciphertext, '
          'cross decryption both directions, error and tamper parity '
          '(C <-> candidate)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
