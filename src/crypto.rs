//! FLE1 uses three distinct 32-byte keys and the left half of HMAC-SHA-512.
//!
//! [`Backend`] is the single crypto entry point for the engine. Its operations
//! run either on the built-in Rust primitives or, when the embedder installed
//! callbacks via the C ABI (see `hooks.rs`), on those callbacks instead. The
//! C callbacks are wrapped in safe operations inside a shared [`Core`], so this
//! module never touches raw pointers itself.
use crate::{Bytes, Key, Result, bounds};
use aes::{
    Aes256,
    cipher::{
        Block, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit,
        block_padding::{Padding, Pkcs7},
    },
};
use ctr::{Ctr128BE, cipher::StreamCipher};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Sha256, Sha512};
use std::{ffi::c_void, sync::Arc};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

// Raw C ABI callback types, mirrored from the public mongocrypt.h header.
pub(crate) type CryptoFn = unsafe extern "C" fn(
    *mut c_void,
    *mut crate::ffi::Binary,
    *mut crate::ffi::Binary,
    *mut crate::ffi::Binary,
    *mut crate::ffi::Binary,
    *mut u32,
    *mut crate::ffi::Status,
) -> bool;
pub(crate) type HmacFn = unsafe extern "C" fn(
    *mut c_void,
    *mut crate::ffi::Binary,
    *mut crate::ffi::Binary,
    *mut crate::ffi::Binary,
    *mut crate::ffi::Status,
) -> bool;
pub(crate) type HashFn = unsafe extern "C" fn(
    *mut c_void,
    *mut crate::ffi::Binary,
    *mut crate::ffi::Binary,
    *mut crate::ffi::Status,
) -> bool;
pub(crate) type RandomFn = unsafe extern "C" fn(
    *mut c_void,
    *mut crate::ffi::Binary,
    u32,
    *mut crate::ffi::Status,
) -> bool;

// Safe operations installed by hooks.rs over the raw C callbacks.
pub(crate) type CbcOp = Arc<dyn Fn(&[u8], &[u8], &[u8], &mut [u8]) -> Result<()> + Send + Sync>;
pub(crate) type MacOp = Arc<dyn Fn(&[u8], &[u8], &mut [u8]) -> Result<()> + Send + Sync>;
pub(crate) type HashOp = Arc<dyn Fn(&[u8], &mut [u8]) -> Result<()> + Send + Sync>;
pub(crate) type RandomOp = Arc<dyn Fn(&mut [u8]) -> Result<()> + Send + Sync>;

/// The set of crypto callbacks. Shared behind an [`Arc`] because every backend
/// operation borrows the backend immutably, from any thread.
#[derive(Clone, Default)]
pub(crate) struct Core {
    pub(crate) cbc_encrypt: Option<CbcOp>,
    pub(crate) cbc_decrypt: Option<CbcOp>,
    pub(crate) hmac_sha_512: Option<MacOp>,
    pub(crate) hmac_sha_256: Option<MacOp>,
    #[allow(dead_code)]
    pub(crate) sha_256: Option<HashOp>,
    pub(crate) random: Option<RandomOp>,
    pub(crate) ctr_encrypt: Option<CbcOp>,
    pub(crate) ctr_decrypt: Option<CbcOp>,
    #[allow(dead_code)]
    pub(crate) ecb_encrypt: Option<CbcOp>,
    pub(crate) sign_rsaes_pkcs1_v1_5: Option<MacOp>,
}

/// Cloneable, thread-safe crypto backend: built-in primitives by default,
/// embedder callbacks when installed.
#[derive(Clone, Default)]
pub(crate) struct Backend(Arc<Core>);

impl Backend {
    pub(crate) fn rsa_signer(&self) -> Option<&MacOp> {
        self.0.sign_rsaes_pkcs1_v1_5.as_ref()
    }
    /// Replace the entire callback set (used by `mongocrypt_setopt_crypto_hooks`).
    pub(crate) fn install(&mut self, core: Core) {
        self.0 = Arc::new(core);
    }

    /// Mutate the callback set, preserving previously installed hooks (used by
    /// the individual hook setters). Absent callbacks fall back to built-ins.
    pub(crate) fn update(&mut self, f: impl FnOnce(&mut Core)) {
        let mut core = (*self.0).clone();
        f(&mut core);
        self.0 = Arc::new(core);
    }

    /// FLE1 blob: `aad || iv || ciphertext || MAC[..32]`. Key wrapping is the
    /// same construction with empty associated data. The IV is derived from
    /// HMAC over the plaintext, or fresh entropy when `random` is set.
    pub(crate) fn encrypt(
        &self,
        key: &Key,
        aad: &[u8],
        plain: &[u8],
        random: bool,
    ) -> Result<Vec<u8>> {
        let size = bounds::padded(plain.len()).ok_or("plaintext too long")?;
        let mut iv = [0u8; 16];
        if random {
            self.random(&mut iv)?;
        } else {
            let derived = self.mac(
                &key[64..],
                &[aad, &(8 * aad.len() as u64).to_be_bytes(), plain],
            )?;
            iv.copy_from_slice(&derived[..16]);
        }
        // PKCS#7 always adds padding, even when the input is block aligned.
        let pos = plain.len() % 16;
        let mut padded = Zeroizing::new(vec![0u8; size]);
        padded[..plain.len()].copy_from_slice(plain);
        Pkcs7::raw_pad(&mut padded[size - 16..], pos);
        let mut blob = Vec::with_capacity(aad.len() + 16 + size + 32);
        blob.extend_from_slice(aad);
        blob.extend_from_slice(&iv);
        let body = blob.len();
        blob.resize(body + size, 0);
        self.cbc_encrypt(&key[32..64], &iv, &padded, &mut blob[body..])?;
        let auth = self.tag(key, aad, &blob[body - 16..])?;
        blob.extend_from_slice(&auth[..32]);
        Ok(blob)
    }

    /// Inverse of [`Backend::encrypt`]: authenticates `aad || iv || cipher`,
    /// then unpads before releasing plaintext.
    pub(crate) fn decrypt(&self, key: &Key, aad: &[u8], input: &[u8]) -> Result<Bytes> {
        if input.len() < 64 || !input.len().is_multiple_of(16) {
            return Err("invalid ciphertext length");
        }
        let (body, auth) = input.split_at(input.len() - 32);
        if !bool::from(self.tag(key, aad, body)?[..32].ct_eq(auth)) {
            return Err("HMAC validation failure");
        }
        let (iv, encrypted) = body.split_at(16);
        let mut buf = Bytes::new(encrypted.to_vec());
        self.cbc_decrypt(&key[32..64], iv, &mut buf)?;
        unpad(&mut buf)?;
        Ok(buf)
    }

    /// Fill `buf` with cryptographically secure random bytes.
    pub(crate) fn random(&self, buf: &mut [u8]) -> Result<()> {
        match self.0.random.as_ref() {
            Some(op) => op(buf),
            // SAFETY is delegated to the getrandom crate; failure is loss of
            // entropy, never predictable output.
            None => getrandom::fill(buf).map_err(|_| "entropy source failure"),
        }
    }

    /// HMAC-SHA-256 over `data` under `key`, honoring the `hmac_sha_256`
    /// hook when installed.
    pub(crate) fn hmac256(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
        match self.0.hmac_sha_256.as_ref() {
            Some(op) => {
                let mut out = [0u8; 32];
                op(key, data, &mut out)?;
                Ok(out)
            }
            None => {
                let mut h = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
                    .expect("HMAC accepts all key sizes");
                h.update(data);
                Ok(h.finalize().into_bytes().into())
            }
        }
    }

    /// Raw AES-256-CTR keystream application: no IV prefix and no
    /// authentication. CTR is symmetric, so `decrypt` only selects which
    /// hook (if any) is consulted.
    pub(crate) fn ctr(
        &self,
        key: &[u8; 32],
        iv: &[u8; 16],
        input: &[u8],
        decrypt: bool,
    ) -> Result<Bytes> {
        let mut out = Bytes::new(input.to_vec());
        let hook = if decrypt {
            self.0.ctr_decrypt.as_ref()
        } else {
            self.0.ctr_encrypt.as_ref()
        };
        match hook {
            Some(op) => op(key, iv, input, &mut out)?,
            None => {
                let mut cipher =
                    Ctr128BE::<Aes256>::new_from_slices(key, iv).map_err(|_| "invalid key")?;
                cipher.apply_keystream(&mut out);
            }
        }
        Ok(out)
    }

    /// QE v2 payload: `iv || CBC ciphertext || HMAC-SHA-256[..32]`. Unlike
    /// FLE1, no AAD prefix and no AL length suffix are emitted, and the
    /// 96-byte QE key splits as `key[..32]` for AES-256-CBC and
    /// `key[32..64]` for the MAC.
    pub(crate) fn qe_encrypt(&self, key: &Key, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        if plain.is_empty() {
            return Err("input plaintext too small");
        }
        let size = bounds::padded(plain.len()).ok_or("plaintext too long")?;
        let mut iv = [0u8; 16];
        self.random(&mut iv)?;
        // PKCS#7 always adds padding, even when the input is block aligned.
        let mut padded = Zeroizing::new(vec![0u8; size]);
        padded[..plain.len()].copy_from_slice(plain);
        Pkcs7::raw_pad(&mut padded[size - 16..], plain.len() % 16);
        let mut blob = Vec::with_capacity(16 + size + 32);
        blob.extend_from_slice(&iv);
        let body = blob.len();
        blob.resize(body + size, 0);
        self.cbc_encrypt(&key[..32], &iv, &padded, &mut blob[body..])?;
        let tag = self.qe_tag(&key[32..64], aad, &blob)?;
        blob.extend_from_slice(&tag[..32]);
        Ok(blob)
    }

    // Both generations authenticate the same framing before decryption.
    fn authenticated_qe_body<'a>(
        &self,
        key: &Key,
        aad: &[u8],
        input: &'a [u8],
    ) -> Result<(&'a [u8; 16], &'a [u8])> {
        if input.len() < 49 {
            return Err("input ciphertext too small. Must be more than 49 bytes");
        }
        let (body, auth) = input.split_at(input.len() - 32);
        if !bool::from(self.qe_tag(&key[32..64], aad, body)?[..32].ct_eq(auth)) {
            return Err("HMAC validation failure");
        }
        body.split_first_chunk::<16>()
            .ok_or("invalid ciphertext length")
    }

    /// Legacy QE uses AES-CTR without padding; even a single byte is valid.
    pub(crate) fn qe_legacy_decrypt(&self, key: &Key, aad: &[u8], input: &[u8]) -> Result<Bytes> {
        let (iv, encrypted) = self.authenticated_qe_body(key, aad, input)?;
        let aes_key = key[..32].try_into().expect("fixed size DEK");
        self.ctr(aes_key, iv, encrypted, true)
    }

    pub(crate) fn qe_decrypt(&self, key: &Key, aad: &[u8], input: &[u8]) -> Result<Bytes> {
        if input.len() < 64 || !input.len().is_multiple_of(16) {
            return Err("invalid ciphertext length");
        }
        let (iv, encrypted) = self.authenticated_qe_body(key, aad, input)?;
        let mut buf = Bytes::new(encrypted.to_vec());
        self.cbc_decrypt(&key[..32], iv, &mut buf)?;
        unpad(&mut buf)?;
        Ok(buf)
    }

    /// QE v1/v2 MAC: `HMAC-SHA-256(Km, aad || iv || ciphertext)`.
    fn qe_tag(&self, mac_key: &[u8], aad: &[u8], iv_and_ciphertext: &[u8]) -> Result<[u8; 32]> {
        let mut data = Zeroizing::new(Vec::with_capacity(aad.len() + iv_and_ciphertext.len()));
        data.extend_from_slice(aad);
        data.extend_from_slice(iv_and_ciphertext);
        self.hmac256(mac_key, &data)
    }

    fn tag(&self, key: &Key, aad: &[u8], body: &[u8]) -> Result<[u8; 64]> {
        self.mac(
            &key[..32],
            &[aad, body, &(8 * aad.len() as u64).to_be_bytes()],
        )
    }

    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Result<[u8; 64]> {
        match self.0.hmac_sha_512.as_ref() {
            Some(op) => {
                let mut input =
                    Zeroizing::new(Vec::with_capacity(parts.iter().map(|p| p.len()).sum()));
                for part in parts {
                    input.extend_from_slice(part);
                }
                let mut out = [0u8; 64];
                op(key, &input, &mut out)?;
                Ok(out)
            }
            None => {
                let mut h = <Hmac<Sha512> as KeyInit>::new_from_slice(key)
                    .expect("HMAC accepts all key sizes");
                for part in parts {
                    h.update(part);
                }
                Ok(h.finalize().into_bytes().into())
            }
        }
    }

    /// AES-256-CBC encryption of already padded `input` into `out`.
    fn cbc_encrypt(&self, key: &[u8], iv: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
        if !input.len().is_multiple_of(16) || out.len() < input.len() {
            return Err("invalid ciphertext length");
        }
        match self.0.cbc_encrypt.as_ref() {
            Some(op) => op(key, iv, input, out),
            None => {
                let mut enc = cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
                    .map_err(|_| "invalid key")?;
                for (chunk, dst) in input
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .zip(out.as_chunks_mut::<16>().0)
                {
                    let mut block = Block::<Aes256>::from(*chunk);
                    enc.encrypt_block(&mut block);
                    dst.copy_from_slice(&block);
                }
                Ok(())
            }
        }
    }

    /// AES-256-CBC decryption in place; padding is validated by the caller.
    fn cbc_decrypt(&self, key: &[u8], iv: &[u8], buf: &mut [u8]) -> Result<()> {
        if !buf.len().is_multiple_of(16) {
            return Err("invalid ciphertext length");
        }
        match self.0.cbc_decrypt.as_ref() {
            Some(op) => {
                let mut plain = Zeroizing::new(vec![0u8; buf.len()]);
                op(key, iv, buf, &mut plain)?;
                buf.copy_from_slice(&plain);
                Ok(())
            }
            None => {
                let mut dec = cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
                    .map_err(|_| "invalid key")?;
                for chunk in buf.as_chunks_mut::<16>().0 {
                    let mut block = Block::<Aes256>::from(*chunk);
                    dec.decrypt_block(&mut block);
                    chunk.copy_from_slice(&block);
                }
                Ok(())
            }
        }
    }
}

fn unpad(buf: &mut Vec<u8>) -> Result<()> {
    if buf.len() < 16 || !buf.len().is_multiple_of(16) {
        return Err("invalid padding");
    }
    let tail = &buf[buf.len() - 16..];
    // raw_unpad validates the PKCS#7 trailer of the final block.
    let msg = Pkcs7::raw_unpad(tail).map_err(|_| "invalid padding")?;
    buf.truncate(buf.len() - 16 + msg.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticates_entire_header_iv_ciphertext_and_tag() {
        let backend = Backend::default();
        let key = Key::new(std::array::from_fn(|n| n as u8));
        let header = [1; 18];
        let mut blob = backend
            .encrypt(&key, &header, b"0123456789abcdef", false)
            .unwrap();
        for i in 0..blob.len() {
            blob[i] ^= 1;
            let (aad, body) = blob.split_at(18);
            assert_eq!(
                backend.decrypt(&key, aad, body).unwrap_err(),
                "HMAC validation failure"
            );
            blob[i] ^= 1;
        }
        for n in 0..blob.len() - 18 {
            assert!(backend.decrypt(&key, &header, &blob[18..18 + n]).is_err());
        }
    }

    #[test]
    fn wraps_key_material_with_random_iv_and_empty_aad() {
        let backend = Backend::default();
        let key = Key::new(std::array::from_fn(|n| n as u8));
        let dek = [7u8; 96];
        let wrapped = backend.encrypt(&key, &[], &dek, true).unwrap();
        assert_eq!(wrapped.len(), 160);
        // Randomized IV: two encryptions of the same input differ.
        assert_ne!(wrapped, backend.encrypt(&key, &[], &dek, true).unwrap());
        assert_eq!(
            backend.decrypt(&key, &[], &wrapped).unwrap().as_slice(),
            &dek
        );
        // The deterministic IV path round trips independently.
        let deterministic = backend.encrypt(&key, &[], &dek, false).unwrap();
        assert_eq!(
            backend
                .decrypt(&key, &[], &deterministic)
                .unwrap()
                .as_slice(),
            &dek
        );
        // Wrong associated data must fail authentication.
        assert_eq!(
            backend.decrypt(&key, b"x", &wrapped).unwrap_err(),
            "HMAC validation failure"
        );
    }

    fn unhex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|n| u8::from_str_radix(&hex[n..n + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn legacy_qe_aead_vectors() {
        for data in [
            include_str!("../../libmongocrypt/test/data/roundtrip/fle2aead-fixed.json"),
            include_str!("../../libmongocrypt/test/data/roundtrip/fle2aead-generated.json"),
            include_str!("../../libmongocrypt/test/data/roundtrip/fle2aead-decrypt.json"),
        ] {
            let vectors: Vec<serde_json::Value> = serde_json::from_str(data).unwrap();
            for v in vectors {
                if v.get("ciphertext").is_none() {
                    continue;
                }
                let decode = |field: &str| unhex(v[field].as_str().unwrap());
                let key = Key::new(decode("key").try_into().unwrap());
                let result = Backend::default().qe_legacy_decrypt(
                    &key,
                    &decode("aad"),
                    &decode("ciphertext"),
                );
                if let Some(err) = v["decrypt_error"].as_str() {
                    assert!(result.unwrap_err().contains(err));
                } else {
                    assert_eq!(*result.unwrap(), decode("plaintext"), "{}", v["name"]);
                }
            }
        }
    }

    #[test]
    fn qe_encrypt_reproduces_fle2v2_aead_fixed_reference_vectors() {
        let vectors: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../libmongocrypt/test/data/roundtrip/fle2v2-aead-fixed.json"
        ))
        .unwrap();
        for v in vectors {
            let decode = |field: &str| unhex(v[field].as_str().unwrap());
            let mut backend = Backend::default();
            let iv = decode("iv");
            backend.update(|core| {
                core.random = Some(Arc::new(move |out| {
                    out.copy_from_slice(&iv);
                    Ok(())
                }))
            });
            let key = Key::new(decode("key").try_into().unwrap());
            let aad = decode("aad");
            let plain = decode("plaintext");
            let result = backend.qe_encrypt(&key, &aad, &plain);
            if let Some(err) = v["encrypt_error"].as_str() {
                assert_eq!(result.unwrap_err(), err);
                continue;
            }
            let expected = decode("ciphertext");
            assert_eq!(result.unwrap(), expected);
            assert_eq!(*backend.qe_decrypt(&key, &aad, &expected).unwrap(), plain);
        }
    }

    #[test]
    fn qe_roundtrips_and_authenticates_aad() {
        let backend = Backend::default();
        let key = Key::new(std::array::from_fn(|n| (n * 7) as u8));
        let aad = [3u8; 21];
        for len in [1, 6, 16, 17, 63, 256] {
            let plain: Vec<u8> = (0..len).map(|n| n as u8).collect();
            let blob = backend.qe_encrypt(&key, &aad, &plain).unwrap();
            assert_eq!(blob.len(), 16 + bounds::padded(len).unwrap() + 32);
            assert_eq!(
                backend.qe_decrypt(&key, &aad, &blob).unwrap().as_slice(),
                plain.as_slice()
            );
            // AAD participates in the MAC but is not part of the payload.
            assert_eq!(
                backend.qe_decrypt(&key, b"other", &blob).unwrap_err(),
                "HMAC validation failure"
            );
        }
        // Empty plaintext is rejected, matching the C implementation.
        assert_eq!(
            backend.qe_encrypt(&key, &aad, &[]).unwrap_err(),
            "input plaintext too small"
        );
    }

    #[test]
    fn ctr_matches_nist_aes256_vector_and_roundtrips() {
        let backend = Backend::default();
        // NIST SP 800-38A style AES-256-CTR, two full blocks.
        let key: [u8; 32] = std::array::from_fn(|n| {
            unhex("603deb1016ca8de29be9e2e38ce8f3a17b4b3171c8e06a6d21dc78d0dfa3f4ea")[n]
        });
        let iv: [u8; 16] = std::array::from_fn(|n| unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")[n]);
        let plain = unhex(concat!(
            "6bc1bee2299f49e42d8f10b7bfbd5b28",
            "ae2d8a571e03ac9c9eb76fac45af8e51"
        ));
        let expected = unhex(concat!(
            "3f37e08d9531ea47a128b200b694bb39",
            "bc1d9b82423bf412e988265267315a68"
        ));
        assert_eq!(
            backend.ctr(&key, &iv, &plain, false).unwrap().as_slice(),
            expected.as_slice()
        );
        // Raw CTR carries no IV prefix or tag.
        assert_eq!(
            backend.ctr(&key, &iv, &expected, true).unwrap().as_slice(),
            plain.as_slice()
        );
        // Streaming length preservation.
        for len in [1, 15, 16, 17, 100] {
            let msg: Vec<u8> = (0..len).map(|n| n as u8).collect();
            let enc = backend.ctr(&key, &iv, &msg, false).unwrap();
            assert_eq!(enc.len(), len);
            assert_eq!(
                backend.ctr(&key, &iv, &enc, true).unwrap().as_slice(),
                msg.as_slice()
            );
        }
    }
}
