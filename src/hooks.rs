//! C ABI setters that install embedder crypto callbacks onto the backend.
//!
//! The raw C callbacks and their `ctx` pointer are wrapped here, in the one
//! callback boundary, into safe operations held by
//! `crypto::Backend`. C supplies readable input spans and writable,
//! non-aliasing output slots for the duration of a callback call only.
use crate::crypto::{
    Backend, CbcOp, Core, CryptoFn, HashFn, HashOp, HmacFn, MacOp, RandomFn, RandomOp,
};
use crate::ffi::{self, Binary, Crypt, Status};
use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
};

// No Rust unwinding across the C boundary. The default is false.
macro_rules! export {
    (fn $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty $body:block) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn $name($($arg:$ty),*) -> $ret {
            catch_unwind(AssertUnwindSafe(|| $body)).unwrap_or_default()
        }
    };
}

// Callbacks are synchronous. Transfer their owned status to the enclosing FFI
// call without storing foreign error data on the shared client or backend.
thread_local! {
    static FAILURE: std::cell::Cell<Option<Status>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn take_failure() -> Option<Status> {
    FAILURE.take()
}

fn hook_error(status: &Status) -> &'static str {
    FAILURE.set(status.0.as_ref().map(|_| status.clone()));
    "crypto hook failure"
}

fn view(bytes: &[u8]) -> Binary {
    Binary {
        data: bytes.as_ptr().cast_mut().cast(),
        len: bytes.len() as u32,
    }
}

fn view_mut(bytes: &mut [u8]) -> Binary {
    Binary {
        data: bytes.as_mut_ptr().cast(),
        len: bytes.len() as u32,
    }
}

// SAFETY: the embedder's `ctx` is opaque caller data; the C API documents
// that it stays valid for the crypt's lifetime and that hooks may be invoked
// from any thread. Preserve the opaque pointer's provenance across calls.
#[derive(Clone, Copy)]
struct Ctx(*mut c_void);
unsafe impl Send for Ctx {}
unsafe impl Sync for Ctx {}

impl Ctx {
    fn ptr(self) -> *mut c_void {
        self.0
    }
}

// SAFETY: each wrapper marshals borrowed spans into `mongocrypt_binary_t`
// views, calls the C callback with the embedder's `ctx`, and translates
// failure plus the reported status into a crate error.
unsafe fn wrap_cbc(f: CryptoFn, ctx: *mut c_void) -> CbcOp {
    let ctx = Ctx(ctx);
    Arc::new(move |key, iv, input, out| unsafe {
        let mut status = Status::default();
        let mut written: u32 = 0;
        let (mut key_b, mut iv_b, mut in_b, mut out_b) =
            (view(key), view(iv), view(input), view_mut(out));
        let ok = (f)(
            ctx.ptr(),
            &mut key_b,
            &mut iv_b,
            &mut in_b,
            &mut out_b,
            &mut written,
            &mut status,
        );
        if ok && written as usize == out.len() {
            Ok(())
        } else {
            Err(hook_error(&status))
        }
    })
}

unsafe fn wrap_mac(f: HmacFn, ctx: *mut c_void) -> MacOp {
    let ctx = Ctx(ctx);
    Arc::new(move |key, input, out| unsafe {
        let mut status = Status::default();
        let (mut key_b, mut in_b, mut out_b) = (view(key), view(input), view_mut(out));
        let ok = (f)(ctx.ptr(), &mut key_b, &mut in_b, &mut out_b, &mut status);
        if ok { Ok(()) } else { Err(hook_error(&status)) }
    })
}

unsafe fn wrap_hash(f: HashFn, ctx: *mut c_void) -> HashOp {
    let ctx = Ctx(ctx);
    Arc::new(move |input, out| unsafe {
        let mut status = Status::default();
        let (mut in_b, mut out_b) = (view(input), view_mut(out));
        let ok = (f)(ctx.ptr(), &mut in_b, &mut out_b, &mut status);
        if ok { Ok(()) } else { Err(hook_error(&status)) }
    })
}

unsafe fn wrap_random(f: RandomFn, ctx: *mut c_void) -> RandomOp {
    let ctx = Ctx(ctx);
    Arc::new(move |out| unsafe {
        let mut status = Status::default();
        let mut out_b = view_mut(out);
        let ok = (f)(ctx.ptr(), &mut out_b, out.len() as u32, &mut status);
        if ok { Ok(()) } else { Err(hook_error(&status)) }
    })
}

export! {fn mongocrypt_setopt_crypto_hooks(
    p: *mut Crypt,
    aes_256_cbc_encrypt: Option<CryptoFn>,
    aes_256_cbc_decrypt: Option<CryptoFn>,
    random: Option<RandomFn>,
    hmac_sha_512: Option<HmacFn>,
    hmac_sha_256: Option<HmacFn>,
    sha_256: Option<HashFn>,
    ctx: *mut c_void
) -> bool {
    unsafe {ffi::configure(p, |backend: &mut Backend| {
        let Some(cbc_encrypt) = aes_256_cbc_encrypt else {return Err("crypto hooks must be non-NULL")};
        let Some(cbc_decrypt) = aes_256_cbc_decrypt else {return Err("crypto hooks must be non-NULL")};
        let Some(random) = random else {return Err("crypto hooks must be non-NULL")};
        let Some(hmac_sha_512) = hmac_sha_512 else {return Err("crypto hooks must be non-NULL")};
        let Some(hmac_sha_256) = hmac_sha_256 else {return Err("hmac_sha_256 not set")};
        let Some(sha_256) = sha_256 else {return Err("sha_256 not set")};
        // SAFETY: the callbacks outlive the crypt and are only invoked with
        // valid spans for the duration of one call.
        backend.install(Core {
            cbc_encrypt: Some(wrap_cbc(cbc_encrypt, ctx)),
            cbc_decrypt: Some(wrap_cbc(cbc_decrypt, ctx)),
            hmac_sha_512: Some(wrap_mac(hmac_sha_512, ctx)),
            hmac_sha_256: Some(wrap_mac(hmac_sha_256,ctx)),
            sha_256: Some(wrap_hash(sha_256,ctx)),
            random: Some(wrap_random(random, ctx)),
            ..Core::default()
        });
        Ok(())
    })}
}}

export! {fn mongocrypt_setopt_aes_256_ctr(
    p: *mut Crypt,
    aes_256_ctr_encrypt: Option<CryptoFn>,
    aes_256_ctr_decrypt: Option<CryptoFn>,
    ctx: *mut c_void
) -> bool {
    unsafe {ffi::configure(p, |backend: &mut Backend| {
        let Some(ctr_encrypt) = aes_256_ctr_encrypt else {return Err("crypto hooks must be non-NULL")};
        let Some(ctr_decrypt) = aes_256_ctr_decrypt else {return Err("crypto hooks must be non-NULL")};
        backend.update(|core| {
            // SAFETY: see the wrapper contracts above.
            core.ctr_encrypt = Some(wrap_cbc(ctr_encrypt, ctx));
            core.ctr_decrypt = Some(wrap_cbc(ctr_decrypt, ctx));
        });
        Ok(())
    })}
}}

export! {fn mongocrypt_setopt_aes_256_ecb(p: *mut Crypt, aes_256_ecb_encrypt: Option<CryptoFn>, ctx: *mut c_void) -> bool {
    unsafe {ffi::configure(p, |backend: &mut Backend| {
        let Some(ecb_encrypt) = aes_256_ecb_encrypt else {return Err("crypto hook must be non-NULL")};
        backend.update(|core| {
            // SAFETY: see the wrapper contracts above.
            core.ecb_encrypt = Some(wrap_cbc(ecb_encrypt, ctx));
        });
        Ok(())
    })}
}}

export! {fn mongocrypt_setopt_crypto_hook_sign_rsaes_pkcs1_v1_5(
    p: *mut Crypt,
    sign_rsaes_pkcs1_v1_5: Option<HmacFn>,
    sign_ctx: *mut c_void
) -> bool {
    unsafe {ffi::configure(p, |backend: &mut Backend| {
        let Some(sign) = sign_rsaes_pkcs1_v1_5 else {return Err("crypto hook must be non-NULL")};
        backend.update(|core| {
            // SAFETY: see the wrapper contracts above.
            core.sign_rsaes_pkcs1_v1_5 = Some(wrap_mac(sign, sign_ctx));
        });
        Ok(())
    })}
}}
