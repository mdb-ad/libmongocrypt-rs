# Driver compatibility audit

The [development tools](../tools/) run from the repository root. See
[Reproduce](#reproduce-from-libmongocrypt-rs) for setup and commands.

Snapshot: macOS arm64, `specifications` at `eb2ee1e529cf1c2fbf8bd54c32dc32c644306d0d`.
The live comparison uses PyMongo 4.20.3's synchronous unified runner with PyMongoCrypt 1.21.4,
plus the unmodified Rust driver for `client-bulkWrite-qe.json`.
Separate processes verify the loaded dyld images: bundled C 1.21.3 and staged Rust
`1.21.5-dev0+rust.experimental.0.1.0`. The pinned sibling C build's git-describe version
is incompatible with PyMongoCrypt's version parser; the Rust driver and direct probes use that build.

## AWS KMS milestone (separate from the local-key counts)

* The full Phase 0 comparison passed: 80/80 public names, no extra `kms_*` exports, matching
  header/layout manifest and probe behavior. The sibling C `example-state-machine` loaded
  the candidate and decrypted the mocked AWS fixture to `hello`.
* `aws_probe.py` uses synthetic credentials and independently recomputes SigV4 for Encrypt
  and Decrypt. Default, named, session-token, legacy custom-endpoint and on-demand paths
  matched pinned C. The probe checks request contents, streaming byte counts, retry delay
  bounds, network retry exhaustion, HTTP 400, incomplete responses, wrong key length and
  deterministic ciphertext. `mock_aws.py` checks concurrent child feeds and mixed-provider
  rewrap with the PyMongoCrypt binding.
* `live_aws.py` passed against the C driver's AWS test key in `us-east-1` with a disposable
  MongoDB 8.0.40 vault. Both native C and Rust drivers ran on the pinned and replacement
  libraries with dyld image checks. PyMongo exchanged ciphertext in both directions with
  bundled C 1.21.3 and Rust, including rewrap and cold decryption.
* `aws_probe.py` also checks 14 exact option validation statuses, including missing credentials,
  an empty named provider, unexpected fields, missing master key fields and malformed endpoints.
  Alternate endpoints, on-demand credential delivery and fault injection use synthetic inputs.
  AWS signing uses native kms-message crypto;
  custom signing hooks, unrestricted endpoint syntax and exact malformed-body diagnostics
  remain outside the verified set.

### AWS unified and corpus audit

Use `build/py312/bin/python tools/live_aws.py --audit` after the runner setup below. Each peer
has a fresh MongoDB 9.0.9 replica set with test commands enabled for timeout cases. The
server starts before any test credentials are sourced. The runner populates credentials
through in-memory fixture placeholders. Only fixed diagnostic categories are saved, never
raw KMS responses, driver traces or credential values.

| Selection | Both pass | Both skip | Both fail | Different outcomes |
|---|---:|---:|---:|---:|
| Original scenarios | 105 | 5 | 1 | 0 |
| Provider-restricted variants | 14 | 0 | 0 | 0 |

The run included valid and invalid temporary credentials and rewrap from `aws:name1`
to `aws:name2`. The 119 passes measure driver scenarios, not the number of KMS calls.

The original group consists of 110 AWS-only scenarios plus `localKMS` (which configures
both AWS and local). PyMongo skips BSON Symbol, so `types/test_type=symbol` runs through
the Rust driver with the pinned and staged libraries. The runner verifies that the vendored
file is identical to the workspace file and that the intended test executed. Four aggregate
and count scenarios have upstream `skipReason` directives (SERVER-39395 and SERVER-40829).
The old-server QE collection test requires MongoDB 6.0–6.3. PyMongo lacks `mapReduce` and
marks that case as an expected failure. `audit_probe.py` separately verifies the exact
unsupported-command error through the ABI, outside the unified count.

For mixed files, `aws_audit.py` removes unused Azure, GCP and KMIP provider registrations
and selects 14 operations that only need AWS or local keys. The runner retains initial
documents, operation arguments, event assertions and expected outcomes. These cases cover
creation, aliases, custom material, no-match rewrap, named-provider rewrap, and errors in
both decrypt and encrypt phases. They are provider-restricted variants, not full passes of
the multi-provider files. Missing temporary or second-account fixtures are recorded as skips.

`build/py312/bin/python tools/live_aws.py --corpus` passed for both library images using each
schema source. Each pass covers the same **278 distinct fields** (122 AWS, 156 local),
excluding BSON Symbol and DBPointer because PyMongo converts those wire types. Of the 278,
84 use automatic encryption, 138 use successful explicit encryption and 56 must reject
explicit encryption and remain unchanged. All 77 deterministic ciphertexts matched the
official encrypted fixture; all 145 randomized ciphertexts differed and decrypted to the
expected values. Each whole document also round-tripped through automatic decryption.

## Azure and GCP audit

The paired runs use the same MongoDB 9.0.9 and crypt_shared 9.0.9 setup. PyMongo runs
service-credential cases and the unmodified Rust driver runs the two `accessToken`
scenarios per provider. Three cases per provider are original files. Three more are
provider-restricted variants: create a data key, create with a named provider, and expect
an error rewrapping with an invalid target. These results are separate from AWS and local.

| Provider | Both pass | Both fail | Different outcomes |
|---|---:|---:|---:|
| GCP, fresh token fixture | 6 | 0 | 0 |
| Azure | 1 | 5 | 0 |

The GCP service-account path worked, including fresh JWT signing. A later rerun with the
static access-token fixture produced HTTP 401 on both images. The two token tests passed
again using `FRESH_GCP_TOKEN=1`. The optional three-provider corpus passed for all **400
distinct fields** under both schema sources (156 local, 122 AWS, 122 GCP). This extends
the 278-field corpus above; the counts overlap. Per schema, 107 deterministic ciphertexts
matched, 209 randomized values differed and decrypted correctly, and 84 disallowed
explicit values were rejected and passed through unchanged.

Azure Key Vault returned HTTP 401 `AKV10032` (invalid issuer) for both the C and Rust
libraries with client credentials and supplied bearer tokens. Only the expected rewrap
failure case passed; it cannot establish successful Azure connectivity. Retest with a
fixture authorized for the vault's tenant before claiming live Azure interoperability.

Offline `oauth_probe.py` compares pinned-C key documents, cold decrypts, versioned keys,
custom endpoints, named providers, rotating on-demand credentials, nine option errors and
retry exhaustion. It independently verifies each synthetic GCP RS256 JWT. `mock_cloud.py`
checks token reuse, multi-key reply decryption and rewrap to Azure and GCP. The [model](../verification/README.md)
checks two concurrent contexts. The Rust cache additionally separates scopes within a
provider. Non-success OAuth and key responses retain selected protocol codes rather than
echoing arbitrary response bodies, so full error-message parity is not claimed.

## KMIP audit

`kmip_probe.py` reads the TTLV arrays from the pinned `test/test-mongocrypt-kms-ctx.c`.
It compares Register, Create, Activate, Get, Encrypt and Decrypt requests, including
the IV/ciphertext split. Only the fresh Register secret is masked; the ID fields of
independent activation and encryption fixtures are adjusted to the Create reply's ID.
Both libraries agree on split-feed byte counts, supplied identifiers, named providers,
endpoint precedence, on-demand configuration, operation failures, invalid lengths and
non-retryable network errors. The [verification notes](../verification/README.md) cover
the bounded Kani and TLC checks.

The local `drivers-evergreen-tools` PyKMIP server ran over mutual TLS alongside a
disposable MongoDB 9.0.9 replica set. The native C and Rust drivers passed all eight
combinations of driver, library image and delegated mode. The PyMongo trial exercised
the bundled C and Rust libraries against the same vault, with eight data keys across
both wrapping modes and both supplied and generated identifiers. Rust rewrapped the
vault through local, KMIP and delegated named KMIP targets. Fresh clients decrypted
the original ciphertext after each step, including a final read with C.

Both original `kmipKMS` unified cases and three KMIP-only selections from `createDataKey`
and `namedKMS-createDataKey` passed on both images. The KMIP/local corpus passed under
local and remote schemas: 122 KMIP and 156 local fields, 77 deterministic matches,
145 randomized round trips and 56 expected rejections per schema. The local fields
overlap the other corpus runs. Results are stored under `build/kmip-{c,rust}.json`.
The server is a local test implementation; these results do not cover every vendor's KMIP server.

## Local-key selection

| JSON corpus | Files | Scenarios | Local only | Mixed | Remote only | Unspecified |
|---|---:|---:|---:|---:|---:|---:|
| Unified (in scope) | 122 | 424 | 270 | 36 | 118 | 0 |
| Legacy | 99 | 344 | 230 | 1 | 112 | 1 |

Count `kmsProviders` configured on entities and individual tests, including named providers.
These are configuration counts, not counts of network calls. For example, `localKMS` also
configures AWS, and some local-only key-management tests just read vault documents.
Run the 77 in-scope local-only unified files unchanged except for analyzer connection options on
clients doing query analysis. Preserve expected events, results, errors, setup and server gates.
Legacy is inventory only; it overlaps unified. Prose tests are recorded separately.

* Rust driver: `spec/client-side-encryption/unified` matches all 125 JSON files after parsing.
  `driver/src/test/csfle/spec.rs` skips `timeoutMS` and three text preview files, plus five KMIP
  tests without `openssl-tls`. Encryption tests require `in-use-encryption`.
* C driver 1.x: `src/libmongoc/tests/json/client_side_encryption/unified` has 120 files / 421 tests.
  It omits the same four files and `unsupportedCommand`. The `tests` arrays differ in
  `fle2v2-CreateCollection` and `fle2v2-validatorAndPartialFieldExpression`.
  `src/libmongoc/tests/unified/runner.c` gates encryption tests on the driver's CSFLE environment.
  These are checkout comparisons; each live comparison uses the same driver for both libraries.

## Live results

MongoDB 9.0.9 and crypt_shared 9.0.9, separate disposable replica sets:

| C | Rust | Cases | Interpretation |
|---|---|---:|---|
| Pass | Pass | 266 | PyMongo: includes text, maintenance, key cache and bypass query analysis |
| Pass | Pass | 2 | Rust driver: client bulk replacement and multiple-replacement rejection |
| Pass | Fail | 0 | All 27 initial differences resolved |
| Skip | Skip | 2 | Wrong-type tests run on MongoDB 8.0 below |

On MongoDB 8.0.40 with analyzer 8.0.12 both `fle2v2-Rangev2-WrongType` cases passed on both
images. Across both servers, 270 of 270 in-scope local-only scenarios passed with Rust and C.
PyMongo rejects automatic encryption in `MongoClient.bulk_write` before analysis. `rust_bulk.py`
checks that the Rust driver's vendored file matches the workspace JSON and that both cases actually
execute. This measures the selected driver
scenarios, not the fraction of the library implemented.

### Resolved differences

1. **Alias translation (2).** `fle2v2-InsertFind-keyAltName`: resolve `fields.keyAltName`
   before analysis, including `create.encryptedFields`. Keep UUIDs pinned to the operation
   and leave the cached schema unresolved. `alias_probe.py` checks exact vault filters,
   analyzer requests, create output, mixed selectors, missing keys and cache hits. On a warm
   bypass hit the pinned C image unexpectedly requests markings; Rust honors bypass and
   the probe verifies the warm result against the cold one.
2. **Outgoing command shape (4).** `fle2v2-EncryptedFieldsMap-defaults` now receives
   `encryptionInformation` on insert with an existing tag 5 payload. `src/command.rs` detects
   legacy insert/find tags 4, 5 and 10 as well as 11–13 and 18. `src/marking.rs` keeps QE
   analyzer results even without placeholders, preserving `{"$eq": 1}` normalization in
   `fle2v2-FindOneAndUpdate`, `fle2v2-Update` and `fle2v2-InsertFind-Unindexed`.
3. **Range diagnostics (21).** Date, Int, Long, DoublePrecision and DecimalPrecision now
   report the correct excluded-bound errors for `find` and `aggregate` (20), plus the
   out-of-range DecimalPrecision insert (1). `range_probe.py` additionally compares 30
   explicit failure traces and full statuses, including formatted bounds, to pinned C.

### Supplemental direct checks (outside the counts)

`audit_probe.py` compares the pinned C `1.21.4-1-gaacbe565` to Rust through the public ABI.

* `command_qe_probe.py` compares 16 traces covering QE joins, mixed schemas, wire versions
  26 and 27, local/remote/bypassed bulk writes, and explain. It compares full BSON for
  deterministic outputs and cross-decrypts the randomized bulk insert while comparing its
  deterministic tokens. Incompatible CSFLE/QE cases stop at the analyzer request on wire 27.
* `live_commands.py` runs joins, bulk writes through `admin.command`, and indexed explain
  with execution statistics against both libraries. The Rust driver's ten `$lookup` prose
  tests pass with both images: cases 1–8 and 10 on 9.0, case 9 on 8.0.
* `malformedCiphertext` normally configures AWS. Replaying only its three reply documents
  with an empty vault now matches all three traces, including `malformed ciphertext, too small`
  at init with type/code 1/1. FLE1 needs its 18-byte header plus at least one body byte.
* Eight workers sharing one primed handle per image produced 512 distinct, byte-identical
  deterministic ciphertext pairs using independent contexts. `cache_probe.py` adds two
  synchronized eight-worker cold starts, mixing UUID and alternate-name lookups. Filters,
  ciphertext, alias reassignment, old-UUID eviction, per-client isolation and replacement
  during an active READY operation matched C.
* **Known difference on incomplete key rounds:** after feeding one authenticated local key
  for a two-key request, C makes it available immediately. Another context requesting that
  key reaches READY both before and after the first context fails `mongo_done`. Rust waits
  for the entire round before publishing, so both observations instead require a vault
  lookup. Both implementations reject the incomplete operation with the same status. Rust
  retries produce the same ciphertext after the key is supplied. See the [concurrency
  checks](../verification/README.md) for the modeled contract and limits.

## Reproduce from `libmongocrypt-rs/`

Build the sibling C reference first (`just build-libmongocrypt` from the workspace root).
The live tests use MongoDB 8.0 and 9.0 under `../mongodb-binaries/` and matching
`crypt_shared` images under `build/analyzer/lib/` and `build/analyzer9/lib/`.
Stage the Rust library and install the matching upstream runner under ignored `build/`:

```sh
python3 tools/phase1.py
python3.12 -m venv build/py312
build/py312/bin/python -m pip install 'pymongo[encryption]==4.20.3' 'pymongocrypt==1.21.4' pytest parameterized
curl -fsSL https://files.pythonhosted.org/packages/source/p/pymongo/pymongo-4.20.3.tar.gz -o build/pymongo.tar.gz
echo '2dc2e0ac5a1ee464889d22673c63942dcd5bc41ce231c7d5e29208efcc9ea450  build/pymongo.tar.gz' | shasum -a 256 -c -
tar -xzf build/pymongo.tar.gz -C build pymongo-4.20.3/test
build/py312/bin/python tools/compat_audit.py
AUDIT_SERVER=8.0 AUDIT_SPEC=fle2v2-Rangev2-WrongType build/py312/bin/python tools/compat_audit.py
build/py312/bin/python tools/audit_probe.py
build/py312/bin/python tools/cache_probe.py
build/py312/bin/python tools/command_qe_probe.py
build/py312/bin/python tools/live_commands.py
build/py312/bin/python tools/rust_bulk.py --lookup
AUDIT_SERVER=8.0 build/py312/bin/python tools/rust_bulk.py --lookup
build/py312/bin/python tools/alias_probe.py
build/py312/bin/python tools/range_probe.py
```

`compat_audit.py` writes `build/audit-inventory.csv` for both corpora and
`build/audit-{c,rust}.json` with PyMongo per-case outcomes and tracebacks. The Rust driver
binary is built under `build/driver-tests`; `build/audit-bulk-9.0.json` records the two
loaded images and executed scenarios. Run only these with `AUDIT_SPEC=client-bulkWrite-qe`.
Focused runs use a separate suffix; set `AUDIT_SPEC` to a file stem. The comparison exits
1 when a PyMongo C pass becomes a Rust failure or skip. The Rust driver and direct probes
fail on an unexpected result, missing execution, or mismatched fixture.
