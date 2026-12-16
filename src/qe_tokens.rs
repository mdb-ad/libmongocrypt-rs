//! QE tokens sent by the v2 client, before server-side derivations.
use crate::{Key, Result, crypto::Backend};
use zeroize::Zeroizing;

pub struct Tokens {
    pub d: [u8; 32],
    pub s: [u8; 32],
    pub l: [u8; 32],
    pub e: [u8; 32],
    pub ecoc: Zeroizing<[u8; 32]>,
}

pub fn server_key(index: &Key, backend: &Backend) -> Result<[u8; 32]> {
    backend.hmac256(&index[64..], &3u64.to_le_bytes())
}

type Secret = Zeroizing<[u8; 32]>;

fn collection_key(index: &Key, backend: &Backend) -> Result<Secret> {
    backend
        .hmac256(&index[64..], &1u64.to_le_bytes())
        .map(Zeroizing::new)
}

fn ecoc(collection: &Secret, backend: &Backend) -> Result<Secret> {
    backend
        .hmac256(&collection[..], &4u64.to_le_bytes())
        .map(Zeroizing::new)
}

pub fn maintenance(
    index: &Key,
    padded: bool,
    backend: &Backend,
) -> Result<(Secret, Option<Secret>)> {
    let collection = collection_key(index, backend)?;
    let token = ecoc(&collection, backend)?;
    let anchor = if padded {
        let esc = Zeroizing::new(backend.hmac256(&collection[..], &2u64.to_le_bytes())?);
        // AnchorPaddingTokenRoot uses a domain separator of exactly 17 zero bytes.
        Some(Zeroizing::new(backend.hmac256(&esc[..], &[0; 17])?))
    } else {
        None
    };
    Ok((token, anchor))
}

impl Tokens {
    pub fn text_header(index: &Key, backend: &Backend) -> Result<Self> {
        let collection = collection_key(index, backend)?;
        Ok(Self {
            d: [0; 32],
            s: [0; 32],
            l: [0; 32],
            e: server_key(index, backend)?,
            ecoc: ecoc(&collection, backend)?,
        })
    }

    pub fn derive(
        index: &Key,
        value: &[u8],
        contention: Option<u64>,
        backend: &Backend,
    ) -> Result<Self> {
        let root = &index[64..];
        let collection = collection_key(index, backend)?;
        let server = Zeroizing::new(backend.hmac256(root, &2u64.to_le_bytes())?);
        let derive = |label: u64| {
            let base = Zeroizing::new(backend.hmac256(&collection[..], &label.to_le_bytes())?);
            let data = backend.hmac256(&base[..], value)?;
            match contention {
                Some(k) => backend.hmac256(&data, &k.to_le_bytes()),
                None => Ok(data),
            }
        };
        Ok(Self {
            d: derive(1)?,
            s: derive(2)?,
            l: backend.hmac256(&server[..], value)?,
            e: server_key(index, backend)?,
            ecoc: ecoc(&collection, backend)?,
        })
    }
}

/// Per-kind roots shared by all strings in one token set. The server token
/// never uses the contention factor. An insert with k=0 differs from a find.
pub struct TextRoots {
    edc: Secret,
    esc: Secret,
    server: Secret,
}

impl TextRoots {
    pub fn new(index: &Key, kind: crate::text::Kind, backend: &Backend) -> Result<Self> {
        let label = (kind as u64).to_le_bytes();
        let collection = collection_key(index, backend)?;
        let derive = |root: &[u8], n: u64| -> Result<Secret> {
            let base = Zeroizing::new(backend.hmac256(root, &n.to_le_bytes())?);
            Ok(Zeroizing::new(backend.hmac256(&base[..], &label)?))
        };
        Ok(Self {
            edc: derive(&collection[..], 1)?,
            esc: derive(&collection[..], 2)?,
            server: derive(&index[64..], 2)?,
        })
    }

    pub fn derive(&self, value: &[u8], k: Option<u64>, backend: &Backend) -> Result<[[u8; 32]; 3]> {
        let derive = |root: &Secret| {
            let token = Zeroizing::new(backend.hmac256(&root[..], value)?);
            match k {
                Some(n) => backend.hmac256(&token[..], &n.to_le_bytes()),
                None => Ok(*token),
            }
        };
        Ok([
            derive(&self.edc)?,
            derive(&self.esc)?,
            backend.hmac256(&self.server[..], value)?,
        ])
    }
}

#[test]
fn reference_equality_tokens() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../libmongocrypt/test/data/tokens/mc.json")).unwrap();
    let hex = |field: &str| -> [u8; 32] {
        let s = fixture[field].as_str().unwrap();
        std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    };
    let mut key = Key::new([0; 96]);
    key[64..].copy_from_slice(&hex("root"));
    let (token, anchor) = maintenance(&key, true, &Backend::default()).unwrap();
    assert_eq!(*token, hex("ECOCToken"));
    assert_eq!(*anchor.unwrap(), hex("AnchorPaddingTokenRoot"));
    for (k, suffix) in [
        (None, ""),
        (fixture["contentionFactor"].as_u64(), "AndContentionFactor"),
    ] {
        let t = Tokens::derive(&key, &hex("value"), k, &Backend::default()).unwrap();
        assert_eq!(t.d, hex(&format!("EDCDerivedFromDataToken{suffix}")));
        assert_eq!(t.s, hex(&format!("ESCDerivedFromDataToken{suffix}")));
        assert_eq!(t.e, hex("serverDataEncryptionLevel1Token"));
        assert_eq!(t.l, hex("serverDerivedFromDataToken"));
        assert_eq!(*t.ecoc, hex("ECOCToken"));
    }
}
