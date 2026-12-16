//! Queryable Encryption v2 writes and reads, plus read-only QE v1 support.
use crate::{
    Bytes, Id, Key, Result,
    crypto::Backend,
    keys::{self, Broker, Request},
    qe_tokens::{self, Tokens},
    range, text, wire,
};
use bson::{Binary, RawDocument, rawdoc, spec::BinarySubtype};
use zeroize::Zeroizing;

const INVALID: &str = "invalid Queryable Encryption payload";

pub enum Mode {
    Unindexed,
    Insert(i64),
    Find(i64),
    RangeInsert(i64, Box<range::Params>),
    RangeFind(i64, Box<range::Find>),
    Expression(i64, Box<range::Params>),
    TextInsert(i64, Box<text::Params>),
    TextFind(i64, Box<text::Params>, text::Kind),
}

pub struct Encrypt {
    pub user: Id,
    pub index: Id,
    mode: Mode,
    kind: u8,
    value: Bytes,
}

pub(crate) fn binary(bytes: impl Into<Vec<u8>>) -> Binary {
    Binary {
        subtype: BinarySubtype::Generic,
        bytes: bytes.into(),
    }
}

// Range inserts add one encrypted metadata byte to distinguish leaf tokens.
pub(crate) fn encrypted_tokens(
    tokens: &Tokens,
    leaf: Option<bool>,
    backend: &Backend,
) -> Result<Binary> {
    let flag = [u8::from(leaf.unwrap_or(false))];
    compaction_token(
        &tokens.ecoc,
        &tokens.s,
        &flag[..usize::from(leaf.is_some())],
        backend,
    )
}

pub(crate) fn compaction_token(
    ecoc: &[u8; 32],
    esc: &[u8; 32],
    metadata: &[u8],
    backend: &Backend,
) -> Result<Binary> {
    let mut iv = [0; 16];
    backend.random(&mut iv)?;
    let mut input = Zeroizing::new([0; 35]);
    input[..32].copy_from_slice(esc);
    let len = 32 + metadata.len();
    input[32..len].copy_from_slice(metadata);
    let mut p = iv.to_vec();
    p.extend_from_slice(&backend.ctr(ecoc, &iv, &input[..len], false)?);
    Ok(binary(p))
}

fn uuid(doc: &RawDocument, name: &str) -> Result<Id> {
    let value = doc.get_binary(name).map_err(|_| INVALID)?;
    if value.subtype != BinarySubtype::Uuid {
        return Err(INVALID);
    }
    value.bytes.try_into().map_err(|_| INVALID)
}

fn choose(backend: &Backend, max: i64) -> Result<u64> {
    if max == 0 {
        return Ok(0);
    }
    let bound = max as u64 + 1;
    // Reject the incomplete residue classes at the bottom of the u64 domain.
    let threshold = bound.wrapping_neg() % bound;
    for _ in 0..128 {
        let mut bytes = [0; 8];
        backend.random(&mut bytes)?;
        let sample = u64::from_le_bytes(bytes);
        if sample >= threshold {
            return Ok(sample % bound);
        }
    }
    Err("failed to sample contention factor")
}

impl Encrypt {
    pub fn new(user: Id, index: Id, mode: Mode, input: &[u8]) -> Result<Self> {
        if let Mode::Find(max)
        | Mode::Insert(max)
        | Mode::RangeInsert(max, _)
        | Mode::RangeFind(max, _)
        | Mode::TextInsert(max, _)
        | Mode::TextFind(max, _, _)
        | Mode::Expression(max, _) = mode
            && !(0..i64::MAX).contains(&max)
        {
            return Err("invalid contention factor");
        }
        let (kind, raw) = wire::value(input)?;
        if matches!(mode, Mode::TextInsert(..) | Mode::TextFind(..)) && kind != 2 {
            return Err("unsupported BSON type for text search");
        }
        if !matches!(kind,1..=5|7..=9|11..=19) {
            return Err("BSON type invalid for encryption");
        }
        if kind == 5 && raw.get(4) == Some(&6) {
            return Err("BSON binary subtype 6 is invalid for encryption");
        }
        Ok(Self {
            user,
            index,
            mode,
            kind,
            value: Bytes::new(raw.to_vec()),
        })
    }

    pub fn placeholder(input: &[u8]) -> Result<Self> {
        let doc = keys::document(input)?;
        let t = doc.get_i32("t").map_err(|_| INVALID)?;
        let a = doc.get_i32("a").map_err(|_| INVALID)?;
        let cm = doc.get_i64("cm").map_err(|_| INVALID)?;
        let mut v = doc.get("v").map_err(|_| INVALID)?.ok_or(INVALID)?;
        let mode = match (t, a) {
            (1, 1) => Mode::Unindexed,
            (1, 2) => Mode::Insert(cm),
            (2, 2) => Mode::Find(cm),
            (1, 3) => {
                let insert = v.as_document().ok_or(INVALID)?;
                let opts =
                    range::Params::parse(insert, doc.get_i64("s").map_err(|_| INVALID)?, false)?;
                v = insert.get("v").map_err(|_| INVALID)?.ok_or(INVALID)?;
                Mode::RangeInsert(cm, Box::new(opts))
            }
            (2, 3) => Mode::RangeFind(
                cm,
                Box::new(range::Find::parse(
                    v.as_document().ok_or(INVALID)?,
                    doc.get_i64("s").map_err(|_| INVALID)?,
                )?),
            ),
            (1 | 2, 4) => {
                let spec = v.as_document().ok_or(INVALID)?;
                let params = Box::new(text::Params::placeholder(spec)?);
                v = spec.get("v").map_err(|_| INVALID)?.ok_or(INVALID)?;
                if t == 1 {
                    Mode::TextInsert(cm, params)
                } else {
                    let kind = params.query_kind()?;
                    Mode::TextFind(cm, params, kind)
                }
            }
            _ => return Err("unsupported QE placeholder"),
        };
        let wrapped = Bytes::new(rawdoc! {"v":v}.into_bytes());
        Self::new(uuid(doc, "ku")?, uuid(doc, "ki")?, mode, &wrapped)
    }

    pub fn finish(&self, broker: &Broker, backend: &Backend) -> std::result::Result<Bytes, String> {
        let (_, user) = broker.resolve(&Request::Id(self.user))?;
        let (_, index) = broker.resolve(&Request::Id(self.index))?;
        let mut blob = Vec::new();
        match &self.mode {
            Mode::Expression(cm, opts) => {
                return range::expression(&self.value, **opts, index, *cm, backend);
            }
            Mode::RangeFind(cm, find) => {
                let payload = find.payload(index, *cm, backend)?;
                return Ok(Bytes::new(rawdoc! {"v":payload}.into_bytes()));
            }
            Mode::Unindexed => {
                blob.push(16);
                blob.extend_from_slice(&self.user);
                blob.push(self.kind);
                let encrypted = backend.qe_encrypt(user, &blob, &self.value)?;
                blob.extend_from_slice(&encrypted);
            }
            Mode::Find(max) => {
                let tokens = Tokens::derive(index, &self.value, None, backend)?;
                let doc = rawdoc! {"d":binary(tokens.d),"s":binary(tokens.s),"l":binary(tokens.l),"cm":*max};
                blob.push(12);
                blob.extend_from_slice(doc.as_bytes());
            }
            Mode::TextFind(max, params, kind) => {
                let doc = params.find(&self.value, *kind, index, *max, backend)?;
                blob.push(18);
                blob.extend_from_slice(doc.as_bytes());
            }
            Mode::Insert(max) | Mode::RangeInsert(max, _) | Mode::TextInsert(max, _) => {
                let k = choose(backend, *max)?;
                let (tokens, p) = if matches!(self.mode, Mode::TextInsert(..)) {
                    // String inserts carry actual tokens in `b`, zeroes in the
                    // legacy top-level d/s/l slots, and a zero msize in p.
                    let tokens = Tokens::text_header(index, backend)?;
                    let p = compaction_token(&tokens.ecoc, &tokens.s, &[0; 3], backend)?;
                    (tokens, p)
                } else {
                    let tokens = Tokens::derive(index, &self.value, Some(k), backend)?;
                    let p = encrypted_tokens(
                        &tokens,
                        matches!(self.mode, Mode::RangeInsert(..)).then_some(false),
                        backend,
                    )?;
                    (tokens, p)
                };
                let mut v = self.user.to_vec();
                v.extend_from_slice(&backend.qe_encrypt(user, &self.user, &self.value)?);
                let id = Binary {
                    subtype: BinarySubtype::Uuid,
                    bytes: self.index.to_vec(),
                };
                let mut doc = rawdoc! {"d":binary(tokens.d),"s":binary(tokens.s),"p":p,"u":id,
                "t":i32::from(self.kind),"v":binary(v),"e":binary(tokens.e),"l":binary(tokens.l),"k":k as i64};
                if let Mode::RangeInsert(_, opts) = &self.mode {
                    opts.append_edges(
                        &mut doc,
                        &wire::wrap_plain(self.kind, &self.value)?,
                        index,
                        k,
                        backend,
                    )?;
                }
                if let Mode::TextInsert(_, params) = &self.mode {
                    let sets = params.insert(&self.value, index, &tokens.ecoc, k, backend)?;
                    doc.append(bson::cstr!("b"), sets);
                }
                blob.push(11);
                blob.extend_from_slice(doc.as_bytes());
            }
        }
        let bin = Binary {
            subtype: BinarySubtype::Encrypted,
            bytes: blob,
        };
        Ok(Bytes::new(rawdoc! {"v":bin}.into_bytes()))
    }
}

// The wire tag selects the client cipher. Both generations use CTR for the
// outer indexed envelope, but their inner framing and client ciphers differ.
#[derive(Clone, Copy, PartialEq)]
pub enum ValueCipher {
    LegacyCtr,
    Cbc,
}

pub enum Decrypt {
    // The server envelope reveals a second key UUID, not yet plaintext.
    Server {
        cipher: ValueCipher,
        kind: u8,
        body: Vec<u8>,
    },
    Client {
        cipher: ValueCipher,
        kind: u8,
        aad: Vec<u8>,
        body: Vec<u8>,
    },
}

impl Decrypt {
    fn client(cipher: ValueCipher, kind: u8, v: &[u8]) -> Result<(Id, Self)> {
        if cipher == ValueCipher::Cbc && (v.len() < 80 || !v.len().is_multiple_of(16)) {
            return Err(INVALID);
        }
        let (id, body) = v
            .split_at_checked(16)
            .ok_or("failed to create userKeyId buffer")?;
        Ok((
            id.try_into().map_err(|_| INVALID)?,
            Self::Client {
                cipher,
                kind,
                aad: id.to_vec(),
                body: body.to_vec(),
            },
        ))
    }

    pub fn parse(blob: &[u8]) -> Result<(Id, Self)> {
        use ValueCipher::{Cbc, LegacyCtr};
        let tag = *blob.first().ok_or(INVALID)?;
        let cipher = match tag {
            4 | 6 | 7 | 9 => LegacyCtr,
            11 | 14..=17 => Cbc,
            _ => return Err(INVALID),
        };
        match tag {
            4 | 11 => {
                let doc = keys::document(&blob[1..])?;
                // V1 used an ECC token (`c`); v2 has `l` and `k` instead.
                // The optional range edges are not part of the client value.
                let token = if cipher == LegacyCtr { "c" } else { "l" };
                if cipher == LegacyCtr {
                    for (name, err) in [
                        ("d", "Missing field 'd' in payload"),
                        ("s", "Missing field 's' in payload"),
                        ("c", "Missing field 'c' in payload"),
                        ("p", "Missing field 'p' in payload"),
                        ("u", "Missing field 'u' in payload"),
                        ("t", "Missing field 't' in payload"),
                        ("v", "Missing field 'v' in payload"),
                        ("e", "Missing field 'e' in payload"),
                    ] {
                        doc.get(name).map_err(|_| INVALID)?.ok_or(err)?;
                    }
                }
                uuid(doc, "u")?;
                for field in ["d", "s", "p", "e", token, "v"] {
                    let bin = doc.get_binary(field).map_err(|_| INVALID)?;
                    if bin.subtype != BinarySubtype::Generic
                        || (cipher == Cbc && !matches!(field, "p" | "v") && bin.bytes.len() != 32)
                    {
                        return Err(INVALID);
                    }
                }
                let kind =
                    u8::try_from(doc.get_i32("t").map_err(|_| INVALID)?).map_err(|_| INVALID)?;
                if cipher == Cbc && doc.get_i64("k").map_err(|_| INVALID)? < 0 {
                    return Err(INVALID);
                }
                Self::client(
                    cipher,
                    kind,
                    doc.get_binary("v").map_err(|_| INVALID)?.bytes,
                )
            }
            6 | 16 if blob.len() >= 18 && (cipher == LegacyCtr || blob.len() >= 82) => {
                let id = blob[1..17].try_into().map_err(|_| INVALID)?;
                Ok((
                    id,
                    Self::Client {
                        cipher,
                        kind: blob[17],
                        aad: blob[..18].to_vec(),
                        body: blob[18..].to_vec(),
                    },
                ))
            }
            7 | 9 | 14 | 15 | 17 if blob.len() >= 18 => {
                // V1 places the metadata *inside* the encrypted envelope. V2
                // leaves a suffix outside it, with tag-specific metadata counts.
                let range = match tag {
                    7 | 9 => Some(18..blob.len()),
                    14 => crate::bounds::equality_body(blob.len()),
                    15 => crate::bounds::range_body(blob.len(), *blob.get(18).ok_or(INVALID)?),
                    17 if blob.len() >= 30 => {
                        let count = |at: usize| {
                            u32::from_le_bytes(
                                blob[at..at + 4].try_into().expect("checked text header"),
                            )
                        };
                        crate::bounds::text_body(blob.len(), count(18), count(22), count(26))
                    }
                    _ => None,
                }
                .ok_or(INVALID)?;
                let id = blob[1..17].try_into().map_err(|_| INVALID)?;
                Ok((
                    id,
                    Self::Server {
                        cipher,
                        kind: blob[17],
                        body: blob[range].to_vec(),
                    },
                ))
            }
            _ => Err(INVALID),
        }
    }

    pub fn open_server(&mut self, index: &Key, backend: &Backend) -> Result<Id> {
        let Self::Server { cipher, kind, body } = self else {
            return Err(INVALID);
        };
        let token = Zeroizing::new(qe_tokens::server_key(index, backend)?);
        if body.len() < 17 {
            return Err("input ciphertext too small. Must be more than 17 bytes");
        }
        let (iv, encrypted) = body.split_first_chunk::<16>().ok_or(INVALID)?;
        let inner = backend.ctr(&token, iv, encrypted, true)?;
        let value = match cipher {
            ValueCipher::Cbc => inner.as_slice(),
            ValueCipher::LegacyCtr => {
                let declared = u64::from_le_bytes(*inner.first_chunk::<8>().ok_or(INVALID)?);
                let range = crate::bounds::legacy_client(inner.len(), declared).ok_or(INVALID)?;
                &inner[range]
            }
        };
        let (id, client) = Self::client(*cipher, *kind, value)?;
        *self = client;
        Ok(id)
    }

    pub fn finish(&self, user: &Key, backend: &Backend) -> Result<Bytes> {
        let Self::Client {
            cipher,
            kind,
            aad,
            body,
        } = self
        else {
            return Err("unresolved indexed value");
        };
        let value = match cipher {
            ValueCipher::LegacyCtr => backend.qe_legacy_decrypt(user, aad, body)?,
            ValueCipher::Cbc => backend.qe_decrypt(user, aad, body)?,
        };
        wire::wrap_plain(*kind, &value)
    }
}
