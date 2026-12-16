//! Narrow safe wrapper over the static `kms-message` C library built as part
//! of the sibling libmongocrypt checkout. Two capabilities are exposed:
//!
//! - `sign` / `Signing`: build a signed AWS KMS HTTP request (encrypt or
//!   decrypt) exactly like libmongocrypt's `mongocrypt-kms-ctx.c` does,
//! - `Parser`: incremental HTTP response parser matching
//!   `mongocrypt_kms_ctx_bytes_needed` / `_feed` semantics.
//!
//! Secrets (access key id, secret key, session token) live in NUL-terminated
//! byte buffers wrapped in `Zeroizing` and are never copied into errors or
//! logs.

use crate::crypto::{Backend, MacOp};
use crate::oauth::{CloudKey, Identity, host};
use crate::{Bytes, Result};
use std::ffi::{c_char, c_void};
use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

// ---------------------------------------------------------------------------
// FFI declarations (kms-message/src/kms_message/*.h)
// ---------------------------------------------------------------------------

type KmsRequest = *mut core::ffi::c_void;
type KmsRequestOpt = *mut core::ffi::c_void;
type KmsResponse = *mut core::ffi::c_void;
type KmsResponseParser = *mut core::ffi::c_void;

const MAX_CHUNK: i32 = 1024;

unsafe extern "C" {
    fn kms_request_opt_set_crypto_hook_sign_rsaes_pkcs1_v1_5(
        opt: KmsRequestOpt,
        callback: unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            usize,
            *const c_char,
            usize,
            *mut u8,
        ) -> bool,
        ctx: *mut c_void,
    );
    fn kms_gcp_request_oauth_new(
        host: *const c_char,
        email: *const c_char,
        audience: *const c_char,
        scope: *const c_char,
        key: *const c_char,
        len: usize,
        opt: KmsRequestOpt,
    ) -> KmsRequest;
    fn kms_gcp_request_encrypt_new(
        host: *const c_char,
        token: *const c_char,
        project: *const c_char,
        location: *const c_char,
        ring: *const c_char,
        key: *const c_char,
        version: *const c_char,
        data: *const u8,
        len: usize,
        opt: KmsRequestOpt,
    ) -> KmsRequest;
    fn kms_gcp_request_decrypt_new(
        host: *const c_char,
        token: *const c_char,
        project: *const c_char,
        location: *const c_char,
        ring: *const c_char,
        key: *const c_char,
        data: *const u8,
        len: usize,
        opt: KmsRequestOpt,
    ) -> KmsRequest;
    fn kms_message_init() -> i32;
    fn kms_message_cleanup();

    fn kms_request_opt_new() -> KmsRequestOpt;
    fn kms_request_opt_destroy(opt: KmsRequestOpt);
    fn kms_request_opt_set_connection_close(opt: KmsRequestOpt, connection_close: bool);
    fn kms_request_opt_set_provider(opt: KmsRequestOpt, provider: usize) -> bool;
    fn kms_request_get_error(request: KmsRequest) -> *const c_char;
    fn kms_request_to_string(request: KmsRequest) -> *mut c_char;
    fn kms_azure_request_oauth_new(
        host: *const c_char,
        scope: *const c_char,
        tenant: *const c_char,
        client: *const c_char,
        secret: *const c_char,
        opt: KmsRequestOpt,
    ) -> KmsRequest;
    fn kms_azure_request_wrapkey_new(
        host: *const c_char,
        token: *const c_char,
        key: *const c_char,
        version: *const c_char,
        data: *const u8,
        len: usize,
        opt: KmsRequestOpt,
    ) -> KmsRequest;
    fn kms_azure_request_unwrapkey_new(
        host: *const c_char,
        token: *const c_char,
        key: *const c_char,
        version: *const c_char,
        data: *const u8,
        len: usize,
        opt: KmsRequestOpt,
    ) -> KmsRequest;

    fn kms_encrypt_request_new(
        plaintext: *const u8,
        plaintext_length: usize,
        key_id: *const core::ffi::c_char,
        opt: KmsRequestOpt,
    ) -> KmsRequest;
    fn kms_decrypt_request_new(
        ciphertext_blob: *const u8,
        len: usize,
        opt: KmsRequestOpt,
    ) -> KmsRequest;

    fn kms_request_destroy(request: KmsRequest);
    fn kms_request_set_service(request: KmsRequest, service: *const core::ffi::c_char) -> bool;
    fn kms_request_set_region(request: KmsRequest, region: *const core::ffi::c_char) -> bool;
    fn kms_request_set_access_key_id(request: KmsRequest, akid: *const core::ffi::c_char) -> bool;
    fn kms_request_set_secret_key(request: KmsRequest, key: *const core::ffi::c_char) -> bool;
    fn kms_request_add_header_field(
        request: KmsRequest,
        field_name: *const core::ffi::c_char,
        value: *const core::ffi::c_char,
    ) -> bool;
    fn kms_request_get_signed(request: KmsRequest) -> *mut core::ffi::c_char;
    fn kms_request_free_string(ptr: *mut core::ffi::c_char);

    fn kms_response_parser_new() -> KmsResponseParser;
    fn kms_response_parser_wants_bytes(parser: KmsResponseParser, max: i32) -> i32;
    fn kms_response_parser_feed(parser: KmsResponseParser, buf: *mut u8, len: u32) -> bool;
    fn kms_response_parser_get_response(parser: KmsResponseParser) -> KmsResponse;
    fn kms_response_parser_destroy(parser: KmsResponseParser);

    fn kms_response_get_status(response: KmsResponse) -> i32;
    fn kms_response_get_body(response: KmsResponse, len: *mut usize) -> *const core::ffi::c_char;
    fn kms_response_destroy(response: KmsResponse);
}

// ---------------------------------------------------------------------------
// Global init / cleanup refcount.
//
// kms_message_init installs crypto hooks on first use and kms_message_cleanup
// releases them. They must be balanced. A mutex-guarded refcount serializes
// init/cleanup so a concurrent acquire can never race with cleanup; the same
// reference count protects every signing call and live parser.
// ---------------------------------------------------------------------------

static GLOBAL: Mutex<Option<usize>> = Mutex::new(None);

fn global_acquire() -> Result<()> {
    let mut guard = GLOBAL
        .lock()
        .map_err(|_| "kms_message global state mutex poisoned")?;
    if let Some(n) = *guard {
        *guard = Some(n + 1);
        return Ok(());
    }
    // SAFETY: no arguments; returns 0 on success.
    if unsafe { kms_message_init() } != 0 {
        return Err("kms_message_init failed");
    }
    *guard = Some(1);
    Ok(())
}

fn global_release() {
    let mut guard = match GLOBAL.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    if let Some(n) = *guard {
        if n <= 1 {
            *guard = None;
            // SAFETY: balances the init call made when the count reached 1.
            unsafe { kms_message_cleanup() };
        } else {
            *guard = Some(n - 1);
        }
    }
}

/// NUL-terminated C string copy of a secret, zeroized on drop. `CString` is
/// not used because it does not zeroize.
struct Secret(Vec<u8>);

impl Secret {
    fn new(value: &str, what: &'static str) -> Result<Self> {
        if value.as_bytes().contains(&0) {
            return Err(what);
        }
        let mut bytes = Vec::with_capacity(value.len() + 1);
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
        Ok(Secret(bytes))
    }

    // SAFETY at call sites: the buffer is NUL-terminated and lives as long as
    // the borrow.
    fn as_ptr(&self) -> *const core::ffi::c_char {
        self.0.as_ptr().cast()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

// ---------------------------------------------------------------------------
// Request signing
// ---------------------------------------------------------------------------

/// AWS credentials and targeting for a KMS request.
pub struct Signing<'a> {
    pub access: &'a str,
    pub secret: &'a str,
    pub token: Option<&'a str>,
    pub region: &'a str,
    /// Optional endpoint override; becomes the signed `Host` header.
    pub host: Option<&'a str>,
}

/// Build the signed HTTP request bytes for an AWS KMS `Encrypt` (when
/// `key_id` is `Some`) or `Decrypt` (when `key_id` is `None`) call, matching
/// the options and headers libmongocrypt sets in C.
pub fn sign(options: Signing<'_>, key_id: Option<&str>, data: &[u8]) -> Result<Bytes> {
    global_acquire()?;
    let result = sign_inner(options, key_id, data);
    global_release();
    result
}

fn sign_inner(options: Signing<'_>, key_id: Option<&str>, data: &[u8]) -> Result<Bytes> {
    // Temporary C copies of secrets are zeroized on drop.
    let access = Secret::new(options.access, "NUL byte in access key id")?;
    let secret = Secret::new(options.secret, "NUL byte in secret key")?;
    let token = match options.token {
        Some(t) => Some(Secret::new(t, "NUL byte in session token")?),
        None => None,
    };
    let region = Secret::new(options.region, "NUL byte in region")?;
    let host = match options.host {
        Some(h) => Some(Secret::new(h, "NUL byte in host")?),
        None => None,
    };
    let key_id = match key_id {
        Some(k) => Some(Secret::new(k, "NUL byte in key id")?),
        None => None,
    };

    // SAFETY: all pointers come from live NUL-terminated buffers above; opt
    // and request are destroyed on every path below.
    unsafe {
        let opt = kms_request_opt_new();
        if opt.is_null() {
            return Err("kms_request_opt_new failed");
        }
        kms_request_opt_set_connection_close(opt, true);

        let request = match key_id {
            Some(kid) => kms_encrypt_request_new(data.as_ptr(), data.len(), kid.as_ptr(), opt),
            None => kms_decrypt_request_new(data.as_ptr(), data.len(), opt),
        };
        if request.is_null() {
            kms_request_opt_destroy(opt);
            return Err("failed to create KMS request");
        }

        let result = finish_request(
            request,
            &access,
            &secret,
            token.as_ref(),
            &region,
            host.as_ref(),
        );
        kms_request_destroy(request);
        kms_request_opt_destroy(opt);
        result
    }
}

/// Set the AWS signing options and headers (service, region, credentials,
/// session token, optional Host override), then serialize the request.
fn finish_request(
    request: KmsRequest,
    access: &Secret,
    secret: &Secret,
    token: Option<&Secret>,
    region: &Secret,
    host: Option<&Secret>,
) -> Result<Bytes> {
    // SAFETY: `request` is a live KMS request; all pointers come from live
    // NUL-terminated buffers.
    unsafe {
        if !kms_request_set_service(request, c"kms".as_ptr())
            || !kms_request_set_region(request, region.as_ptr())
            || !kms_request_set_access_key_id(request, access.as_ptr())
            || !kms_request_set_secret_key(request, secret.as_ptr())
        {
            return Err("failed to set AWS signing option on KMS request");
        }
        if let Some(t) = token
            && !kms_request_add_header_field(request, c"X-Amz-Security-Token".as_ptr(), t.as_ptr())
        {
            return Err("failed to add X-Amz-Security-Token header to KMS request");
        }
        if let Some(h) = host
            && !kms_request_add_header_field(request, c"Host".as_ptr(), h.as_ptr())
        {
            return Err("failed to override Host header on KMS request");
        }
        // to_bytes produces an unsigned request. get_signed instead transfers
        // a separate NUL-terminated allocation to the caller.
        copy_message(kms_request_get_signed(request))
    }
}

// SAFETY: bytes must be an owned string returned by kms-message, or null.
unsafe fn copy_message(bytes: *mut c_char) -> Result<Bytes> {
    if bytes.is_null() {
        return Err("failed to serialize KMS request");
    }
    unsafe {
        let len = std::ffi::CStr::from_ptr(bytes).to_bytes().len();
        let out = std::slice::from_raw_parts_mut(bytes.cast::<u8>(), len);
        let owned = Bytes::new(out.to_vec());
        out.zeroize();
        kms_request_free_string(bytes);
        Ok(owned)
    }
}

fn param(s: &str) -> Result<Secret> {
    Secret::new(s, "invalid KMS request parameter")
}

type Message = std::result::Result<Bytes, String>;

fn request(
    provider: usize,
    operation: &str,
    build: impl FnOnce(KmsRequestOpt) -> KmsRequest,
) -> Message {
    global_acquire()?;
    // SAFETY: options and request are local to this synchronous call. Check
    // construction errors before serialization, without echoing secret data.
    let result = unsafe {
        let opt = kms_request_opt_new();
        if opt.is_null() {
            global_release();
            return Err("kms_request_opt_new failed".into());
        }
        kms_request_opt_set_connection_close(opt, true);
        let req = if kms_request_opt_set_provider(opt, provider) {
            build(opt)
        } else {
            std::ptr::null_mut()
        };
        kms_request_opt_destroy(opt);
        let result = if req.is_null() {
            Err(format!("error constructing {operation} message"))
        } else if let Some(error) = std::ptr::NonNull::new(kms_request_get_error(req).cast_mut()) {
            // Only surface fixed diagnostics or identifier *names*, never
            // a failed request, client secret or JWT signing input.
            let detail = std::ffi::CStr::from_ptr(error.as_ptr()).to_string_lossy();
            let safe = detail == "Failed to create GCP oauth request signature"
                || detail.starts_with("Invalid character in ")
                || detail.starts_with("Invalid Azure KMS identifier:")
                || detail.starts_with("Invalid GCP KMS key identifier:");
            if safe {
                Err(format!("error constructing {operation} message: {detail}"))
            } else {
                Err(format!("error constructing {operation} message"))
            }
        } else {
            copy_message(kms_request_to_string(req)).map_err(String::from)
        };
        if !req.is_null() {
            kms_request_destroy(req);
        }
        result
    };
    global_release();
    result
}

const AZURE: usize = 1;
const GCP: usize = 2;

unsafe extern "C" fn rsa(
    ctx: *mut c_void,
    key: *const c_char,
    key_len: usize,
    input: *const c_char,
    len: usize,
    out: *mut u8,
) -> bool {
    // SAFETY: kms_gcp_request_oauth_new invokes this synchronously, with our
    // borrowed MacOp, the DER key, the JWT signing input and a 256-byte output
    // (KMS_SIGN_RSAES_PKCS1_V1_5_OUTLEN). Never unwind through C.
    std::panic::catch_unwind(|| unsafe {
        let sign = &*ctx.cast::<MacOp>();
        sign(
            std::slice::from_raw_parts(key.cast(), key_len),
            std::slice::from_raw_parts(input.cast(), len),
            std::slice::from_raw_parts_mut(out, 256),
        )
        .is_ok()
    })
    .unwrap_or(false)
}

pub fn authenticate(identity: &Identity, domain: &str, backend: &Backend) -> Message {
    let hostname = param(host(identity.authority()?))?;
    match identity {
        Identity::Gcp {
            email, private_key, ..
        } => {
            let audience = param(&format!("https://{}/token", host(identity.authority()?)))?;
            let scope = param(&format!("https://www.{domain}/auth/cloudkms"))?;
            let email = param(email)?;
            // SAFETY: options, callback and parameters all outlive the native
            // constructor. The private key is binary and length-delimited.
            request(GCP, "KMS", |opt| unsafe {
                if let Some(signer) = backend.rsa_signer() {
                    kms_request_opt_set_crypto_hook_sign_rsaes_pkcs1_v1_5(
                        opt,
                        rsa,
                        std::ptr::from_ref(signer).cast_mut().cast(),
                    );
                }
                kms_gcp_request_oauth_new(
                    hostname.as_ptr(),
                    email.as_ptr(),
                    audience.as_ptr(),
                    scope.as_ptr(),
                    private_key.as_ptr().cast(),
                    private_key.len(),
                    opt,
                )
            })
        }
        Identity::Bearer(_) => Err("unexpected OAuth request".into()),
        Identity::Azure {
            tenant,
            client,
            secret,
            ..
        } => {
            let scope = param(&format!("https%3A%2F%2F{domain}%2F.default"))?;
            let (tenant, client, secret) = (param(tenant)?, param(client)?, param(secret)?);
            // SAFETY: all strings remain live through request serialization.
            request(AZURE, "KMS", |opt| unsafe {
                kms_azure_request_oauth_new(
                    hostname.as_ptr(),
                    scope.as_ptr(),
                    tenant.as_ptr(),
                    client.as_ptr(),
                    secret.as_ptr(),
                    opt,
                )
            })
        }
    }
}

pub fn cloud_key(target: &CloudKey, token: &str, encrypt: bool, data: &[u8]) -> Message {
    let hostname = param(host(target.authority()))?;
    let token = param(token)?;
    match target {
        CloudKey::Gcp {
            project,
            location,
            ring,
            key,
            version,
            ..
        } => {
            let (project, location, ring, key) =
                (param(project)?, param(location)?, param(ring)?, param(key)?);
            let version = version.as_deref().map(param).transpose()?;
            // SAFETY: all inputs are live for the synchronous call; decrypt
            // addresses a CryptoKey, only encrypt may target a specific version.
            request(
                GCP,
                if encrypt {
                    "GCP KMS encrypt"
                } else {
                    "GCP KMS decrypt"
                },
                |opt| unsafe {
                    if encrypt {
                        kms_gcp_request_encrypt_new(
                            hostname.as_ptr(),
                            token.as_ptr(),
                            project.as_ptr(),
                            location.as_ptr(),
                            ring.as_ptr(),
                            key.as_ptr(),
                            version.as_ref().map_or(std::ptr::null(), Secret::as_ptr),
                            data.as_ptr(),
                            data.len(),
                            opt,
                        )
                    } else {
                        kms_gcp_request_decrypt_new(
                            hostname.as_ptr(),
                            token.as_ptr(),
                            project.as_ptr(),
                            location.as_ptr(),
                            ring.as_ptr(),
                            key.as_ptr(),
                            data.as_ptr(),
                            data.len(),
                            opt,
                        )
                    }
                },
            )
        }
        CloudKey::Azure { key, version, .. } => {
            let key = param(key)?;
            let version = version.as_deref().map(param).transpose()?;
            let f = if encrypt {
                kms_azure_request_wrapkey_new
            } else {
                kms_azure_request_unwrapkey_new
            };
            // SAFETY: input buffers outlive the request; null denotes no key version.
            request(
                AZURE,
                if encrypt {
                    "KMS wrapkey"
                } else {
                    "KMS unwrapkey"
                },
                |opt| unsafe {
                    f(
                        hostname.as_ptr(),
                        token.as_ptr(),
                        key.as_ptr(),
                        version.as_ref().map_or(std::ptr::null(), Secret::as_ptr),
                        data.as_ptr(),
                        data.len(),
                        opt,
                    )
                },
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Response parser
// ---------------------------------------------------------------------------

/// Incremental parser for KMS HTTP responses. Not `Clone` and not `Sync`: the
/// wrapped parser must not be shared or used from more than one thread.
pub struct Parser {
    raw: KmsResponseParser,
}

// SAFETY: the raw parser is only reached through `&mut self` methods, so a
// `Parser` value moving between threads never causes concurrent C access.
unsafe impl Send for Parser {}

impl Parser {
    pub fn new() -> Result<Self> {
        global_acquire()?;
        // SAFETY: no arguments; null checked below.
        let raw = unsafe { kms_response_parser_new() };
        if raw.is_null() {
            global_release();
            return Err("kms_response_parser_new failed");
        }
        Ok(Parser { raw })
    }

    /// Bytes the parser wants next, mirroring C's
    /// `mongocrypt_kms_ctx_bytes_needed`: 0 means the response is complete
    /// (or an error is pending).
    pub fn needed(&self) -> u32 {
        // SAFETY: parser is live and this call only reads state.
        let want = unsafe { kms_response_parser_wants_bytes(self.raw, MAX_CHUNK) };
        if want <= 0 { 0 } else { want as u32 }
    }

    /// Feed response bytes. Returns `Ok(Some((status, body)))` once the
    /// response is complete, `Ok(None)` while more bytes are needed.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Option<(i32, Bytes)>> {
        if bytes.is_empty() {
            return Err("argument 'bytes' cannot be empty");
        }
        let needed = self.needed();
        if needed == 0 {
            return Err("KMS response parser already complete");
        }
        if bytes.len() > needed as usize {
            return Err("KMS response fed too much data");
        }
        // SAFETY: parser is live; buf has exactly bytes.len() readable bytes.
        // kms_response_parser_feed does not retain the buffer.
        let mut chunk = Bytes::new(bytes.to_vec());
        let ok =
            unsafe { kms_response_parser_feed(self.raw, chunk.as_mut_ptr(), bytes.len() as u32) };
        if !ok {
            return Err("KMS response parser error");
        }
        if self.needed() != 0 {
            return Ok(None);
        }
        // SAFETY: parser is complete; the returned response is destroyed below.
        let response = unsafe { kms_response_parser_get_response(self.raw) };
        if response.is_null() {
            return Err("KMS response parser produced no response");
        }
        let result = unsafe {
            let status = kms_response_get_status(response);
            let mut len: usize = 0;
            let body = kms_response_get_body(response, &mut len);
            let mut owned = Vec::with_capacity(len);
            if !body.is_null() && len > 0 {
                // SAFETY: kms_response_get_body yields `len` readable bytes.
                owned.extend_from_slice(std::slice::from_raw_parts(body.cast(), len));
            }
            Ok((status, Zeroizing::new(owned)))
        };
        // SAFETY: response came from the parser and has not been freed.
        unsafe { kms_response_destroy(response) };
        result.map(Some)
    }
}

impl Drop for Parser {
    fn drop(&mut self) {
        // SAFETY: parser was created in new() and destroyed exactly once.
        unsafe { kms_response_parser_destroy(self.raw) };
        global_release();
    }
}
