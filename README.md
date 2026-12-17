# libmongocrypt-rs

An experimental Rust implementation of MongoDB’s `libmongocrypt`. It exposes the same C interface so existing drivers can use Client-Side Field Level Encryption (CSFLE) and Queryable Encryption without changing how they call the library.

## Architecture

**The library decides what work is needed. The driver performs the I/O.** Each operation has its own [state machine](src/engine.rs). When it needs a collection schema, a key document, or a response from a key management service (KMS), it returns a request to the driver. The driver sends the request and feeds the response back. Once the operation reaches `READY`, the driver can finalize it to obtain the BSON result.

For example, decrypting an indexed value can take two key lookups. The first key opens an outer envelope that reveals the second key’s identifier. Only then can the library request the key that decrypts the value. Either lookup can be satisfied from the cache.

- **Shared client, independent operations.** A thread-safe client holds configuration and caches for schemas, keys, and OAuth tokens. Each operation retains the keys it acquired, even if another operation refreshes the cache. The [key broker](src/keys.rs) publishes newly fetched keys only after a complete round succeeds.
- **Commands and cryptography.** The [command layer](src/command.rs) obtains encryption instructions from `crypt_shared` or `mongocryptd`. Rust code rewrites BSON, constructs encrypted values and query tokens, and authenticates ciphertext before returning plaintext. The [crypto backend](src/crypto.rs) uses RustCrypto or driver callbacks.
- **Key management.** Local keys are wrapped in process. [Remote operations](src/engine/remote.rs) can issue several independent requests at once. AWS, Azure, and GCP use a small `kms-message` C adapter for HTTP and signing. [KMIP](src/kmip.rs) uses a Rust binary codec. The driver owns sockets, TLS, and retry timing.

The crate [denies unsafe Rust by default](src/lib.rs). Exceptions are confined to the C interface, driver callbacks, dynamic analyzer loading, and the `kms-message` adapter.

## What we verify

| Tool | Question it checks |
|---|---|
| [Kani](src/bounds.rs) | Can length arithmetic overflow or select bytes outside a buffer? Can a [range-query traversal step](src/range_tree.rs) skip a match or split a range incorrectly? |
| [TLA+ and TLC](verification/README.md) | Can an operation finish with missing keys, publish a partial batch, or use a key before activation? Under the models’ fairness assumptions, does it eventually succeed or fail? |
| [Loom](src/engine/cache_loom.rs) | Can concurrent cache reads, expiry, alias reassignment, or failed fetches expose inconsistent keys under the thread schedules explored? |

These checks cover selected Rust functions and bounded models. They do not prove the entire library, its cryptographic primitives, or the C boundary correct. [Compatibility tests](docs/COMPATIBILITY.md) provide separate evidence by comparing requests, state transitions, errors, and ciphertext with the C implementation and exchanging encrypted data through real MongoDB drivers.
