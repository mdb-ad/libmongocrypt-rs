# Automatic CSFLE, QE alias resolution and indexed QE read model

`CsfleEngine.tla` models two successive operations and two possible keys. It checks local or remote schema resolution, explicit bypass, shared analysis versus a driver-mediated markings reply, empty results, partial and complete vault batches, aborts, and cache retention/expiry. The model tracks **required**, **received** and **resolved** separately. Only a complete key round can publish new entries to the next context's cache.

`Select` models any alias keys required by encrypted fields before analysis or bypass. `AliasKeys` must complete before entering analysis. `Plan` retains those resolved keys while adding any requests from placeholders. `alias_probe.py` checks concrete sequences with the pinned C library.

`IndexedRead` models discovering user keys after opening the server envelope. The initial index keys may already be cached. `Open` adds the newly discovered user keys, and only unresolved ones need a second vault round. `qe_probe.py` compares concrete two-round traces with the C reference, including failure when the second key is missing.

`Safety` checks that ready/done requires every requested key and either completed planning or bypass; only the daemon path enters markings, and only done releases output. `Progress` checks that active operations eventually reach done or error, assuming weak fairness of the combined driver/engine step. It does not assume new operations arrive. This is a bounded protocol model, not a refinement proof of the Rust implementation. It abstracts away bytes, cryptography, namespace identity, handshake versions, cross-DB options, actual time, threads, and remote KMS. `auto_probe.py` and `schema_probe.py` check concrete public API behavior separately.

From `libmongocrypt-rs/verification` with Java on PATH:

```sh
mkdir -p ../build
curl -fsSL -o ../build/tla2tools.jar https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar
shasum -a 256 ../build/tla2tools.jar
java -XX:+UseParallelGC -cp ../build/tla2tools.jar tlc2.TLC -metadir ../build/tlc CsfleEngine.tla
```

TLC 1.8.0 (`23fd7a13617b05a86f2ed3de0d86776968fa1f4096bbff2f5db98190728d091d`), Homebrew OpenJDK 27 on macOS arm64: 3,805 states generated, 1,175 distinct, depth 15, empty queue. No invariant or temporal-property violations.

## Shared cache and analyzer lifecycle

From `libmongocrypt-rs/` with the workspace compiler environment:

```sh
RUSTFLAGS='--cfg cache_loom' cargo test --locked --lib cache_loom
cargo test --locked --lib concurrent_real_analyzer -- --ignored
build/py312/bin/python tools/cache_probe.py
```

The test-only `cache_loom` switch replaces the engine's key-cache mutex with Loom's mutex.
Three models exercise `Context::request_keys`, `Broker::feed` with synthetic authenticated
entries, and `Context::done` under two-worker schedules. They check alias replacement after
overlapping misses, atomic publication and expiry of a pair, and failure racing a successful
commit. These tests use normal `Arc` ownership and model the cache lock, not atomic reference
counts, native callbacks, cryptography, or the C ABI. Use the indicated test filter so the
instrumented mutex runs inside `loom::model`.

Ordinary Rust tests age a schema, refresh it on a second thread while retaining the first
command's analysis view, and exercise the reference analyzer stub. The separate ignored test
uses `build/analyzer9/lib/mongo_crypt_v1.dylib`. Four workers hold overlapping analyzer
references and issue independent queries; the slot must empty after their last release and
support a subsequent load. The C API still requires exclusive destruction of each handle.

`CacheLifecycle.tla` models three one-shot contexts competing for one pair of selectors. Each
cold writer tags its batch with its identity. Readers must obtain either a complete, published
pair or a miss. Expiration can evict the pair; it must never change a pinned snapshot. The
model permits incomplete and aborted batches and checks eventual termination under weak
fairness. Its all-or-nothing pair models keys from one round, not arbitrary cache contents.

```sh
cd verification
java -XX:+UseParallelGC -cp ../build/tla2tools.jar tlc2.TLC -metadir ../build/tlc-cache CacheLifecycle.tla
```

TLC generated 8,343 states, 2,681 distinct, depth 17. Safety, snapshot stability and progress
passed. This models Rust's complete-round publication rule; the [ABI probe](../tools/cache_probe.py)
separately records the pinned C implementation's earlier visibility of individual keys.

## AWS KMS fan-out and retries

`AwsKms.tla` models an AWS-to-AWS rewrap with two children per round, static or
driver-supplied credentials, partial feeds, out-of-order completion, and up to three
retries per child. The parent cannot start encryption before all source keys decrypt,
or publish results before all target wraps complete. The model checks progress under
weak fairness with finite chunk sequences. It abstracts away signing, response bytes,
wall-clock jitter, and native pointer lifetimes.

```sh
cd verification
java -XX:+UseParallelGC -cp ../build/tla2tools.jar tlc2.TLC -metadir ../build/tlc-aws AwsKms.tla
```

TLC generated 2,659 states, 1,128 distinct, depth 25. Safety, the round barrier and
progress passed. `aws_probe.py` and `mock_aws.py` exercise the concrete C ABI separately.

## Concurrent OAuth cache

`OAuth.tla` explores two contexts with either shared or distinct provider identities.
It models independently completed token acquisitions, failure, expiry, and use of a pinned
token. A cache hit cannot switch provider or generation while the operation is using it.
The model abstracts each provider/scope pair to one identity; the Rust tests additionally
check scope separation and the five-second early eviction margin.

```sh
cd verification
java -XX:+UseParallelGC -cp ../build/tla2tools.jar tlc2.TLC -metadir ../build/tlc-oauth OAuth.tla
```

TLC explored 922 generated states, 384 distinct states, depth 9. Provider isolation,
snapshot stability and progress under weak fairness passed. This is a bounded control-flow
check, not a proof of token authenticity, the underlying crypto or HTTP behavior.

## KMIP framing and multi-step rewrap

`Kmip.tla` models a two-key rewrap. The model explores all 64 combinations of
source delegation, target delegation and supplied target IDs. Responses to each
round can arrive in either order. Register and Create assign identifiers, Activate
makes an assigned key usable, and a supplied identifier bypasses both steps.
Get on a target represents fetching the wrapping key and wrapping locally;
Encrypt delegates that operation. Network failure aborts rather than replaying
the request. The model checks that neither a partially received batch nor an
inactive key can advance to publication, and checks progress under weak fairness.

```sh
cd verification
java -XX:+UseParallelGC -cp ../build/tla2tools.jar tlc2.TLC -metadir ../build/tlc-kmip Kmip.tla
```

TLC generated 2,784 states, 1,728 distinct, depth 14. Safety, the round barrier
and progress passed. Separately, `kani src/bounds.rs --harness ttlv_size_is_exact`
checks the Rust TTLV length helper for arbitrary 32-bit lengths and available
buffer sizes. The helper accounts for the eight-byte header and up to seven
bytes of padding, and rejects sizes exceeding the enclosing structure. All 14
checks and two cover goals passed. These checks do not prove the entire parser,
TLS implementation or cryptographic operations.
