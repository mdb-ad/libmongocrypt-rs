# libmongocrypt-rs — experimental Rust CSFLE and Queryable Encryption

The [rewrite plan](PLAN.md) starts with a reproducible C reference. The checked baseline targets macOS arm64 and the sibling `libmongocrypt` checkout at `aacbe565987aae3df8a8ddd3db0c4b83bf3868cd`.

See the [driver compatibility audit](COMPATIBILITY.md) for unified specification results, remaining differences and reproduction commands.

## AWS KMS

AWS and named AWS providers can wrap and unwrap data keys, including a session token and custom HTTPS endpoint. A client with `aws: {}` must opt into `NEED_KMS_CREDENTIALS` (7); the driver supplies credentials for the operation. Key creation, key-vault reads and rewrap-many use `NEED_KMS` (4). The driver owns TLS, networking, credential acquisition and sleeping. Native KMS children have separate parsers and stable request buffers; the driver must finish feeding them before `kms_done` or destroying the parent. AWS-to-AWS rewrap decrypts all source keys before starting the target round.

`src/provider.rs` parses configuration, `src/engine/remote.rs` coordinates rounds and `src/kms.rs` handles responses and retries. `src/kms_message.rs` uses the sibling build's static `libkms_message-static.a` for request construction, signing and HTTP parsing. Build the sibling library first (`just build-libmongocrypt` at the workspace root). The staged macOS library does not dynamically depend on libmongocrypt, libbson or kms-message. The AWS signer uses the native kms-message crypto backend; custom driver SHA hooks for signing are not implemented.

After staging with `python3 phase1.py`, use the Phase 2 Python environment from this directory:

```sh
# No network or live credentials required
build/py312/bin/python aws_probe.py
build/py312/bin/python mock_aws.py
PYMONGOCRYPT_LIB="$PWD/install/lib/libmongocrypt.dylib" build/py312/bin/python mock_aws.py

# Opt-in: calls Encrypt and Decrypt on the C driver test environment's existing AWS key
build/py312/bin/python live_aws.py

# Broader live checks using the upstream test runner prepared in COMPATIBILITY.md
build/py312/bin/python live_aws.py --audit
AUDIT_SPEC=awsTemporary build/py312/bin/python live_aws.py --audit
build/py312/bin/python live_aws.py --corpus
```

The live runner builds C and Rust driver clients, starts a disposable local MongoDB 8.0 replica set and sources the workspace `secrets-export.sh` only inside individual driver workers. PyMongo also exchanges ciphertext between library images and tests AWS → local → AWS rewrap with fresh clients. The test creates MongoDB data keys in the disposable vault, not AWS master keys. See [the audit](COMPATIBILITY.md) for the tested combinations and [the verification notes](verification/README.md) for the bounded protocol model.

`--audit` and `--corpus` use separate MongoDB 9.0 replica sets per image by default. They record only scenario outcomes, fixed diagnostic categories and counts in `build/aws-*.json`. `--audit` includes the temporary-credential and second named AWS fixtures when available. It reports operations selected from mixed-provider files separately from original scenarios. `--corpus` uses the AWS and local key fixtures with both remote and local schemas.

## Azure Key Vault and Google Cloud KMS

`src/oauth.rs` implements Azure client credentials, GCP service accounts with DER or base64 private keys, direct access tokens and named providers. The driver performs OAuth and key operations as separate `NEED_KMS` rounds. A batch requests one token per missing provider/scope pair. Cached grants expire five seconds early; an operation retains its selected token while preparing requests. On-demand credentials supplied in state 7 remain private to the context. GCP supports a driver-installed RSA signing hook as well as native RS256 signing.

After staging, from `libmongocrypt-rs/`:

```sh
# Offline: pinned C transcripts, JWT verification and concurrent mixed-key workflows
build/py312/bin/python oauth_probe.py
build/py312/bin/python mock_cloud.py
PYMONGOCRYPT_LIB="$PWD/install/lib/libmongocrypt.dylib" build/py312/bin/python mock_cloud.py

# Live: isolated C/Rust workers with the C driver test fixtures
build/py312/bin/python live_aws.py --azure
build/py312/bin/python live_aws.py --gcp
CORPUS_OAUTH=gcp build/py312/bin/python live_aws.py --corpus
```

The live audit uses the Rust driver for `accessToken` cases because PyMongoCrypt 1.21.4 requires client credentials or a service account. If the supplied GCP token has expired, install `google-auth[requests]` in the test interpreter and run `FRESH_GCP_TOKEN=1 build/py312/bin/python live_aws.py --gcp` to request a new Cloud KMS-scoped fixture inside each worker. `CORPUS_OAUTH` accepts `azure`, `gcp` or both, in addition to the default AWS/local keys. The comparison reports shared failures as well as differences. **Live Azure success is pending:** the test vault rejected the issuer for both libraries (`AKV10032`). See [the audit](COMPATIBILITY.md).

## KMIP (local Evergreen test server)

`src/kmip.rs` writes and reads binary TTLV in safe Rust. Non-delegated keys use Register → Activate → Get, followed by local authenticated wrapping with the 96-byte SecretData. Delegated keys use Create → Activate → Encrypt and store the 16-byte IV followed by the ciphertext. A supplied `keyId` skips registration/creation and activation. Cold reads use Get or Decrypt, respectively. The master key's endpoint overrides the provider endpoint; the default port is 5696. The driver handles mutual TLS. As in pinned C, KMIP network failures do not trigger automatic retries.

From `libmongocrypt-rs/` after staging with `python3 phase1.py`, use the Python environment from Phase 2. For live tests install the Evergreen server dependencies once and have the test CA, client and server PEMs in `../drivers-evergreen-tools/.evergreen/x509gen/`:

```sh
bash -c 'source ../drivers-evergreen-tools/.evergreen/csfle/activate-kmstlsvenv.sh'
build/py312/bin/python kmip_probe.py     # public ABI, no server required
build/py312/bin/python live_kmip.py      # PyMongo cross-reads, rewrap, unified cases and corpus
build/py312/bin/python kmip_native.py    # C and Rust drivers, both images and modes
```

`live_kmip.py` uses the PyMongo unified runner described in [COMPATIBILITY.md](COMPATIBILITY.md). `kmip_native.py` builds the Rust smoke client with its optional `kmip` feature (OpenSSL TLS). `kmip_server.py` runs a private copy of Evergreen's `kms_kmip_server.py` and its seed database, using loopback and a temporary working directory. Neither cloud credentials nor a persistent database are needed.

## Shared-handle cache lifecycle

Each key round reads one cache snapshot under the client mutex. Verified keys from a complete round are published together with one timestamp. Active contexts retain their key material when entries expire or an alias moves to another UUID. A zero TTL disables key expiry. On incomplete rounds Rust may issue an extra vault request compared with C; see the audit above.

After staging, run `build/py312/bin/python cache_probe.py` for cold misses, eviction and failure behavior against pinned C, and `build/py312/bin/python audit_probe.py` for concurrent warm operations. The [verification notes](verification/README.md) cover Loom, TLC and concurrent analyzer tests.

## Local-key QE trial

With the Phase 3 Python environment, `crypt_shared` and `mongodb-binaries/8.0/bin/mongod` available, run from the workspace root:

```sh
source workspace.env
python3 libmongocrypt-rs/local_qe.py
```

Each live trial starts a disposable, loopback-only single-node replica set on an ephemeral port under `build/`, then stops it and removes its data. It does not require the workspace standalone. `live_qe.py` and `live_range.py` use the staged Rust library via PyMongo and a separate peer using PyMongoCrypt's bundled C image. They check both directions of equality and integer range queries against shared collections, ciphertext at rest, negative matches, updates and deletes. Tested with MongoDB 8.0.40, crypt_shared 8.0.12 and C peer 1.21.3. Only synthetic local provider keys are used.

For offline checks after staging, run `build/py312/bin/python qe_probe.py` from this directory. The probe uses the pinned sibling C library and reference fixtures. It compares tokens and query BSON, cross-decrypts randomized writes, and checks two separate vault requests for an indexed value whose user and index UUIDs differ. The second request must be satisfied before plaintext can be returned.

The supported QE v2 slice is unindexed values (16), equality/range/text inserts and updates (11), equality finds (12), range finds (13), text finds (18), and stored indexed equality (14), range (15) and text (17) values. This includes explicit API calls, automatic analysis, reply decryption, compaction and cleanup. Encrypted field aliases are resolved before query analysis, including collection creation. `alias_probe.py` covers cold, warm, bypass and missing-key paths. See `src/qe.rs`, `src/qe_tokens.rs` and `src/engine.rs`.

### Multi-collection and nested QE commands

`src/command.rs` assembles per-namespace schemas for `$lookup` pipelines. Multiple schemas require driver opt-in and an 8.1+ analyzer. With 8.2+ analyzers JSON validators can accompany QE schemas; the analyzer still rejects mixing CSFLE encryption rules with QE. A namespace without a schema receives default state collection names and an empty `fields` array.

Encrypted `bulkWrite` supports one namespace, matching C. Its metadata goes inside `nsInfo[0]`. Remote discovery uses `NEED_MONGO_COLLINFO_WITH_DB` for the target database while the command runs on `admin`. `explain` sends top-level metadata to mongocryptd but nests it inside the explained command for crypt_shared and the server. Server-bound metadata is rebuilt from the resolved schemas.

From `libmongocrypt-rs/` after staging:

```sh
build/py312/bin/python command_qe_probe.py     # pinned C fixture replay; also in local_qe.py
build/py312/bin/python live_commands.py        # PyMongo, MongoDB 9.0 and crypt_shared 9.0
build/py312/bin/python rust_bulk.py            # Rust driver unified clientBulkWrite
build/py312/bin/python rust_bulk.py --lookup   # Rust driver lookup prose cases on 9.0
AUDIT_SERVER=8.0 build/py312/bin/python rust_bulk.py --lookup  # older analyzer rejection
```

### Legacy QE decryption

Historical QE v1 values are read-only. Explicit and automatic decryption support insert/update payloads (4, including RangeV1), unindexed values (6), indexed equality (7) and indexed range (9). New QE writes use v2. Automatic reply processing preserves non-value subtype-6 data such as find payloads and placeholders; explicit decryption rejects those tags. The client cipher is selected from the tag, never by retrying a failed authentication with another cipher.

`local_qe.py` runs both legacy checks. For a focused run from `libmongocrypt-rs/` after staging, with the Phase 3 Python environment:

```sh
build/py312/bin/python legacy_probe.py
PYMONGOCRYPT_LIB="$PWD/install/lib/libmongocrypt.dylib" build/py312/bin/python live_legacy.py
```

`legacy_probe.py` compares the full `explicit-decrypt` fixture directory with the pinned C library, including the two vault filters for indexed legacy values. It also exercises mixed-generation documents, missing keys, malformed payloads and authentication failures. `live_legacy.py` stores historical ciphertexts unchanged in an ordinary collection on a temporary MongoDB 8.0 replica set. PyMongo reads them through explicit decryption and automatic reply decryption with outgoing encryption disabled. Neither test needs a legacy server or an analyzer.

### String queries (MongoDB 9.0)

The non-preview `String` algorithm uses a separate MongoDB 9.0 runner. It needs the workspace `mongodb-binaries/9.0/bin/mongod`, the reference static build and the Phase 3 Python environment (tested with PyMongo 4.20.3 and PyMongoCrypt 1.21.4). From the workspace root:

```sh
source workspace.env
python3 drivers-evergreen-tools/.evergreen/mongodl.py --component crypt_shared --version 9.0.9 --out libmongocrypt-rs/build/analyzer9 --cache-dir libmongocrypt-rs/build/downloads
python3 libmongocrypt-rs/local_text.py
```

Alternatively set `CRYPT_SHARED_TEXT` to an existing 9.0 analyzer. `live_text.py` uses a disposable 9.0.9 replica set, explicit `StringOpts`, automatic `$encStrStartsWith`, `$encStrEndsWith` and `$encStrContains`, and a separate C peer querying the same encrypted collection. Substring indexes use `strMaxLength` and cannot share a field with prefix or suffix. Prefix and suffix can be combined. The live test uses a maximum substring query length of six, the limit enforced by this server.

`src/text.rs` parses explicit options and analyzer placeholders, validates folded query lengths and builds token sets. `src/text_sets.rs` deduplicates substrings in the C reference's wire order and pads to a count based on the original BSON byte length. The stored value retains the original string. `strEncodeVersion` defaults to 1 for text configurations. The trial rejects preview names and limits token expansion to a BSON-sized budget.

For just the staged offline differential, run `build/py312/bin/python text_probe.py` from this directory. It checks deterministic query bytes, ordered insert tokens, independently decrypted compaction metadata, Unicode cases, collection creation and two-round decryption. The full runner also builds `verification/fold_reference.c` and runs the otherwise ignored Unicode test against the pinned C folding implementation for every Unicode scalar and three flag combinations. The C oracle is test-only. Regenerate `src/text_fold_data.rs` with `python3 gen_text_fold.py` when changing the pinned Unicode tables.

### Compaction and cleanup

`src/maintenance.rs` resolves the encrypted field configuration and key selectors without calling the query analyzer. Both commands derive one ECOC token per field path. Range and text configurations additionally use anchor padding tokens; only compaction of those configurations includes `encryptionInformation`. Alternate names in that document are resolved to UUIDs from the same key snapshot used to generate tokens.

`local_qe.py` includes `maintenance_probe.py` (offline C comparison) and `live_maintenance.py` (disposable MongoDB 8.0 replica set). The offline cases compare full BSON, key filters, and errors including missing IDs and incomplete key sets. The pinned C build unexpectedly enters markings on a warm local alias hit; the candidate instead returns READY with the same command as on the cold path. The live test checks equality and range results across updates, deletes, compaction, cleanup with records still present, new writes, and cleanup after deleting all records. It checks the pending ECOC entries drain, not that ESC has an exact count: aggregated state can remain.

### Range v2

`src/range.rs` handles explicit `Range` options, one- and two-sided `$and` expressions (match and aggregation), and analyzer placeholders. Explicit operations must use the same BSON types, bounds, precision, sparsity, trim factor and maximum contention as the collection's `encryptedFields.fields[].queries` configuration. The live integer trial uses `[-100, 100]`, sparsity 2, trim factor 1, and contention 2. It also tests automatic queries on Int64, date, double and Decimal128 collections.

Run `build/py312/bin/python range_probe.py` from this directory for the offline range differential. It compares deterministic find payloads byte for byte and checks randomized writes by cross-decryption and independent decryption of each compaction token, including its leaf flag. The probe also replays 14 analyzer fixtures and an indexed range server value with distinct index and user keys. Floating point and Decimal128 are checked both with and without precision. The Decimal128 implementation uses integer BID arithmetic; the tests do not establish all extreme rounding cases. The experimental minimum-cover generator rejects covers larger than 131,072 prefixes.

## Phase 3: automatic CSFLE

With the Phase 2 prerequisites below (including local mongod), install PyMongoCrypt in the test environment and provide a real MongoDB `crypt_shared` analyzer. From the workspace root:

```sh
source workspace.env
libmongocrypt-rs/build/py312/bin/python -m pip install pymongocrypt
python3 drivers-evergreen-tools/.evergreen/mongodl.py --component crypt_shared --version 8.0.12 --out libmongocrypt-rs/build/analyzer --cache-dir libmongocrypt-rs/build/downloads
python3 libmongocrypt-rs/phase3.py
```

Alternatively set `CRYPT_SHARED` to the absolute analyzer path. `phase3.py` runs the previous stages, compares C and Rust automatic-encryption traces and command fixtures, then runs `live_auto.py` with the installed PyMongo and PyMongoCrypt releases. The live test uses a unique local database, checks stored ciphertext with a separate client, tests encrypted reads/writes, and drops that database in `finally`. It requires the analyzer and disables daemon spawning. For just the offline replays, run `auto_probe.py` and `schema_probe.py` using the test interpreter after staging the candidate.

`src/command.rs` implements namespace selection, schema precedence, cache and state transitions; `src/marking.rs` consumes CSFLE placeholders and resolves each key by UUID or alias. `src/shared.rs` loads `mongo_crypt_v1` and creates per-command analyzers. The driver-mediated `mongocryptd` path is tested with recorded and synthetic replies. See [verification/README.md](verification/README.md) for the TLA+ model and TLC run.

**Compatibility boundary:** all 80 pinned public names are exported. Local, AWS, Azure, GCP and KMIP provider paths are implemented. Export parity does not establish full behavioral or platform compatibility.

## Phase 2: driver integration

The local CSFLE slice supports deterministic and randomized explicit encryption, explicit and nested reply decryption, local and named-local providers, key creation with optional supplied material, UUID and alternate-name lookup, configurable key expiration and local rewrap-many. `src/keys.rs` handles key documents and the broker. `src/automatic.rs` walks raw BSON replies. `src/ffi.rs` and `src/hooks.rs` contain the unsafe boundaries. The Rust library does not link the C implementation or libbson.

From the workspace root, use stable Rust, the Phase 0 prerequisites below and a running local mongod (`just start` if needed). One-time Python setup with Python 3.11+:

```sh
python3.12 -m venv libmongocrypt-rs/build/py312
libmongocrypt-rs/build/py312/bin/python -m pip install -r libmongocrypt/bindings/python/requirements.txt pymongo
```

Run the whole suite (or set `PYMONGOCRYPT_PYTHON` to another prepared interpreter):

```sh
source workspace.env
python3 libmongocrypt-rs/phase2.py
```

- The runner builds the candidate, replays Phase 1, runs Rust tests including all 17 reference cache scenarios with synthetic local wraps and the McGrew vector, then exercises the sibling PyMongoCrypt source using an in-memory key vault. Python checks real CFFI crypto callbacks, callback failures, both FLE1 ciphertext fixtures, C reads of candidate-generated keys, nested decryption and rewrap to a second provider.
- `driver-smoke/` contains two small clients using the installed C driver and the sibling Rust driver with `in-use-encryption`. Each executable runs against both library images; the runner verifies the resolved paths via dyld. They use `driver_smoke.key_vault` and remove their test keys on success. The C driver checks empty rewrap and a fresh-client read after rewrap. The Rust driver checkout lacks a rewrap API.
- The target ABI is 1.21.x. The candidate reports `1.21.5-dev0+rust.experimental.0.1.0`, accepted by both the Rust driver's SemVer parser and PyMongoCrypt's PEP 440 parser. The pinned C build's Git-describe version is not PEP 440 compatible; reference cross-reads use its C ABI directly.

The active crypto hooks are CBC, CTR, HMAC-SHA-512, HMAC-SHA-256 and random. The candidate is for isolated testing.

## Phase 1: build and verify the Rust candidate offline

From the workspace root with stable Rust and the Phase 0 prerequisites below:

```sh
source workspace.env
python3 libmongocrypt-rs/phase1.py
cargo test --locked --manifest-path libmongocrypt-rs/Cargo.toml
```

`phase1.py` builds the Rust `cdylib`, stages it under `libmongocrypt-rs/install/` with the reference headers for compilation, checks the full Phase 0 ABI manifest and probe trace, and runs `interop.py` to exchange ciphertext in both directions. See `build/candidate.json` for the inspected symbols and layout.

### Kani pilot

From `libmongocrypt-rs/`, with Kani 0.68.0 installed, run `kani src/bounds.rs`. To reproduce the local setup:

```sh
cargo install --root "$PWD/build/kani" kani-verifier --version 0.68.0 --locked
export KANI_HOME="$PWD/build/kani/home"
build/kani/bin/kani setup
build/kani/bin/kani src/bounds.rs
build/kani/bin/kani src/range_tree.rs
```

On arm64 macOS, Kani 0.68.0 / CBMC 6.11.0 verified seven loop-free length harnesses (134 checks and fourteen cover goals), including KMIP TTLV padding, the legacy indexed envelope's 64-bit length prefix and the variable metadata suffixes of tags 15 and 17. `src/range_tree.rs` independently verifies one minimum-cover traversal step for arbitrary aligned 128-bit blocks: skipping cannot discard a match, emitted blocks lie inside the query, and splitting yields disjoint children that exactly partition the parent. All three branches were reachable. The Rust property test checks actual insert-edge/query-cover intersections exhaustively on small domains. This is not an end-to-end proof of range queries, BSON parsing, cryptography or FFI.

## Phase 0 reference runner

From the workspace root, with Python 3.9+, Homebrew LLVM, the installed 1.x C driver and libmongocrypt (`just build-libmongocrypt` then `just build-c-driver` if needed):

```sh
source workspace.env
python3 libmongocrypt-rs/phase0.py
```

No server, analyzer, cloud account or Rust toolchain is needed. Paths resolve relative to the script. The runner uses the sibling checkouts and CMake build cache for provenance. Outputs go to `libmongocrypt-rs/build/`.

To compare another install with the same public headers and shared-library naming:

```sh
python3 libmongocrypt-rs/phase0.py --candidate /path/to/install
```

Add `--partial` to check an early candidate against just the probe's function subset and layout. It must still provide the public headers and library links. The candidate version string is recorded separately and may differ. All other trace bytes must match. A partial pass is not full ABI parity.

The public C client is compiled **once** against the reference and linked with static libbson 1.x. Each run gets its own process and library search path. `dladdr` plus file identity checks verify the actual resolved library. The runner copies the reference to a temporary prefix, checks that its trace matches, then deliberately supplies the wrong image identity and mutates an expected state. Both errors must be detected. A separate layout helper is compiled for each header set; symbol names alone cannot validate signatures or calling conventions.

## Reading the evidence

- `baseline/darwin-arm64/abi.json` records header declarations, exports and the compiled C layout. A signature is evidence about the supplied header; native symbol tables do not encode C function types.
- `coverage.tsv` counts calls by public function and distinguishes exercised from exported-only entries. The runner checks the set against the probe's undefined symbols. No function is marked conformant from these scenarios alone.
- `trace.tsv` contains ordered public calls and observed values. `filter` and `result` are complete BSON in hex; `mongocrypt_status_message` is the exact message in hex. `ok` denotes a non-null pointer. Addresses are never compared. The fixture is the public synthetic `test/data/key-document-local.json`, with the reference suite's 96 zero bytes as local provider material.
- `reference.json` records revisions, build options, compiler, libbson and fixture digest. The local `build/` snapshots are regenerated for comparison. Use `--freeze` only for an intentional baseline update and review all diffs together.

| Case | Observed state numbers | Check |
| --- | --- | --- |
| Cold explicit encryption | 3 → 5 → 6 | Key filter, feed, deterministic ciphertext |
| Warm explicit encryption | 5 → 6 | Same handle, no key request, identical BSON |
| Explicit decryption | 3 → 5 → 6 | Fresh handle, original `{v: "hello"}` BSON |
| Missing key | 3 → 0 | Empty key response, client status type/code/message |

The probe consumes the key filter at `mongo_op` return. During development a later comparison after decrypt finalization did not reproduce the original filter bytes with the reference build. Keep the header's documented lifetime as a separate candidate requirement; do not encode that observation as desired behavior. Final BSON is read after destroying its non-owning view and before destroying its parent context.

Passing Phase 0 covers the four scenarios only. Phase 1 additionally checks cross-library ciphertext exchange, option errors, authentication failure, alternate UUIDs, raw BSON types and the candidate's retained filter lifetime.
