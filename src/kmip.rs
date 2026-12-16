//! Single-batch KMIP 1.0/1.2, encoded as big-endian tag/type/length/value.
//! The driver owns TLS. No HTTP framing or cloud retry semantics apply here.
use crate::{Bytes, Result, bounds::ttlv_size};

const LIMIT: usize = 16 * 1024 * 1024;
const INVALID: &str = "invalid KMIP response";
const STRUCT: u8 = 1;
const INT: u8 = 2;
const ENUM: u8 = 5;
const BOOL: u8 = 6;
const TEXT: u8 = 7;
const BYTES: u8 = 8;

// Standard KMIP tags share the leading 0x42 byte.
const BATCH: u16 = 0x0f;
const ID: u16 = 0x94;
const DATA: u16 = 0xc2;
const IV: u16 = 0x3d;
const SECRET: u16 = 0x85;
const BLOCK: u16 = 0x40;
const VALUE: u16 = 0x45;
const MATERIAL: u16 = 0x43;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Op {
    Create = 1,
    Register = 3,
    Get = 10,
    Activate = 18,
    Encrypt = 31,
    Decrypt = 32,
}

struct Writer(Bytes);
impl Writer {
    fn header(&mut self, tag: u16, kind: u8, len: u32) {
        self.0.push(0x42);
        self.0.extend_from_slice(&tag.to_be_bytes());
        self.0.push(kind);
        self.0.extend_from_slice(&len.to_be_bytes());
    }
    fn structure(&mut self, tag: u16, body: impl FnOnce(&mut Self)) {
        self.header(tag, STRUCT, 0);
        let start = self.0.len();
        body(self);
        let len = (self.0.len() - start) as u32;
        self.0[start - 4..start].copy_from_slice(&len.to_be_bytes());
    }
    fn item(&mut self, tag: u16, kind: u8, data: &[u8]) {
        self.header(tag, kind, data.len() as u32);
        self.0.extend_from_slice(data);
        let end = self.0.len().next_multiple_of(8);
        self.0.resize(end, 0);
    }
    fn number(&mut self, tag: u16, kind: u8, n: u32) {
        self.item(tag, kind, &n.to_be_bytes());
    }
    fn attribute(&mut self, name: &str, kind: u8, n: u32) {
        self.structure(0x08, |w| {
            w.item(0x0a, TEXT, name.as_bytes());
            w.number(0x0b, kind, n);
        });
    }
}

impl Op {
    pub fn request(self, id: Option<&str>, data: &[u8]) -> Result<Bytes> {
        let id = id.unwrap_or_default();
        if !matches!(self, Self::Register | Self::Create) && id.is_empty() {
            return Err("KMIP key malformed, no keyId present");
        }
        if self == Self::Register && data.len() != 96 {
            return Err("expected SecretData length of 96");
        }
        let (iv, data) = if self == Self::Decrypt {
            data.split_at_checked(16)
                .ok_or("Error getting IV from key material")?
        } else {
            (&[][..], data)
        };
        // All structures have fixed overhead < 512. Bound before casts, and
        // reserve once so growing the request cannot leave secret copies.
        let capacity = id
            .len()
            .checked_add(data.len())
            .filter(|n| *n <= LIMIT - 512)
            .ok_or("KMIP request too large")?
            + 512;
        let mut writer = Writer(Bytes::new(Vec::with_capacity(capacity)));
        let minor = if matches!(self, Self::Create | Self::Encrypt | Self::Decrypt) {
            2
        } else {
            0
        };
        writer.structure(0x78, |w| {
            w.structure(0x77, |w| {
                w.structure(0x69, |w| {
                    w.number(0x6a, INT, 1);
                    w.number(0x6b, INT, minor);
                });
                w.number(0x0d, INT, 1);
            });
            w.structure(BATCH, |w| {
                w.number(0x5c, ENUM, self as u32);
                w.structure(0x79, |w| match self {
                    Self::Register => {
                        w.number(0x57, ENUM, 7); // SecretData
                        w.structure(0x91, |w| w.attribute("Cryptographic Usage Mask", INT, 0));
                        w.structure(SECRET, |w| {
                            w.number(0x86, ENUM, 2); // Seed
                            w.structure(BLOCK, |w| {
                                w.number(0x42, ENUM, 2); // Opaque
                                w.structure(VALUE, |w| w.item(MATERIAL, BYTES, data));
                            });
                        });
                    }
                    Self::Create => {
                        w.number(0x57, ENUM, 2); // SymmetricKey
                        w.structure(0x91, |w| {
                            w.attribute("Cryptographic Algorithm", ENUM, 3);
                            w.attribute("Cryptographic Length", INT, 256);
                            w.attribute("Cryptographic Usage Mask", INT, 4 | 8);
                        });
                    }
                    Self::Activate | Self::Get => w.item(ID, TEXT, id.as_bytes()),
                    Self::Encrypt | Self::Decrypt => {
                        w.item(ID, TEXT, id.as_bytes());
                        w.structure(0x2b, |w| {
                            w.number(0x11, ENUM, 1); // CBC
                            w.number(0x5f, ENUM, 3); // PKCS5
                            w.number(0x28, ENUM, 3); // AES
                            if self == Self::Encrypt {
                                w.item(0xc5, BOOL, &1u64.to_be_bytes());
                            }
                        });
                        w.item(DATA, BYTES, data);
                        if self == Self::Decrypt {
                            w.item(IV, BYTES, iv);
                        }
                    }
                });
            });
        });
        Ok(writer.0)
    }
}

// Traverse only the fixed paths required for this operation. No recursive
// descent through unknown tags, and no allocations from nested lengths.
#[derive(Clone, Copy)]
struct Fields<'a>(&'a [u8]);
impl<'a> Fields<'a> {
    fn find(self, tag: u16, kind: u8) -> Result<Option<&'a [u8]>> {
        let mut bytes = self.0;
        let mut found = None;
        while !bytes.is_empty() {
            let header = bytes.first_chunk::<8>().ok_or(INVALID)?;
            let len = u32::from_be_bytes(header[4..].try_into().map_err(|_| INVALID)?);
            let size = ttlv_size(bytes.len(), len).ok_or(INVALID)?;
            let (item, rest) = bytes.split_at(size);
            bytes = rest;
            if header[0] == 0x42 && header[1..3] == tag.to_be_bytes() {
                if found.is_some() || header[3] != kind {
                    return Err(INVALID);
                }
                found = Some(&item[8..8 + len as usize]);
            }
        }
        Ok(found)
    }
    fn value(self, tag: u16, kind: u8) -> Result<&'a [u8]> {
        self.find(tag, kind)?.ok_or(INVALID)
    }
    fn nested(self, tag: u16) -> Result<Self> {
        Ok(Self(self.value(tag, STRUCT)?))
    }
    fn number(self, tag: u16) -> Result<Option<u32>> {
        self.find(tag, ENUM)?
            .map(|bytes| Ok(u32::from_be_bytes(bytes.try_into().map_err(|_| INVALID)?)))
            .transpose()
    }
}

pub struct Parser {
    op: Op,
    bytes: Bytes,
    total: usize,
}

impl Parser {
    pub fn op(&self) -> Op {
        self.op
    }
    pub fn new(op: Op) -> Self {
        Self {
            op,
            bytes: Bytes::default(),
            total: 8,
        }
    }
    pub fn needed(&self) -> u32 {
        (self.total - self.bytes.len()).min(1024) as u32
    }
    pub fn feed(&mut self, chunk: &[u8]) -> std::result::Result<Option<Bytes>, String> {
        if chunk.is_empty() {
            return Err("argument 'bytes' cannot be empty".into());
        }
        if chunk.len() > self.needed() as usize {
            return Err("KMS response fed too much data".into());
        }
        self.bytes.extend_from_slice(chunk);
        if self.bytes.len() == 8 {
            if self.bytes[..4] != [0x42, 0, 0x7b, STRUCT] {
                return Err(INVALID.into());
            }
            let len = u32::from_be_bytes(self.bytes[4..].try_into().map_err(|_| INVALID)?);
            // The outer frame length is exact. Match C's incremental reads
            // even for an incomplete final item; Fields validates padding
            // once the declared number of bytes has arrived.
            if len as usize > LIMIT - 8 {
                return Err(
                    "KMS response parser error with error: 'KMS KMIP response too large'".into(),
                );
            }
            self.total = 8 + len as usize;
            self.bytes.reserve_exact(self.total - 8);
        }
        if self.needed() != 0 {
            return Ok(None);
        }
        let batch = Fields(
            Fields(&self.bytes[8..])
                .find(BATCH, STRUCT)?
                .ok_or_else(|| {
                    format!(
                        "Error getting {} response: unable to find tag: BatchItem",
                        self.op.result_name()
                    )
                })?,
        );
        let status = batch.number(0x7f)?.ok_or(INVALID)?;
        if status != 0 {
            return Err(self.op.error(batch, status)?);
        }
        let payload = batch.nested(0x7c)?;
        let data = match self.op {
            Op::Create | Op::Register | Op::Activate => {
                let id = payload.value(ID, TEXT)?;
                if id.is_empty() || id.contains(&0) || std::str::from_utf8(id).is_err() {
                    return Err("invalid KMIP UniqueIdentifier".into());
                }
                id
            }
            Op::Get => payload
                .nested(SECRET)?
                .nested(BLOCK)?
                .nested(VALUE)?
                .value(MATERIAL, BYTES)?,
            Op::Decrypt => payload.value(DATA, BYTES)?,
            Op::Encrypt => {
                let iv = payload.value(IV, BYTES)?;
                if iv.len() != 16 {
                    return Err(format!(
                        "KMIP IV response has unexpected length: {}",
                        iv.len()
                    ));
                }
                let ciphertext = payload.value(DATA, BYTES)?;
                let mut result = Bytes::new(Vec::with_capacity(16 + ciphertext.len()));
                result.extend_from_slice(iv);
                result.extend_from_slice(ciphertext);
                return Ok(Some(result));
            }
        };
        Ok(Some(Bytes::new(data.to_vec())))
    }
}

impl Op {
    fn result_name(self) -> &'static str {
        // Retain the spelling used in the reference's public diagnostics.
        match self {
            Self::Register | Self::Activate => "UniqueIdentifer from KMIP Register",
            Self::Create => "UniqueIdentifer from KMIP Create",
            Self::Get => "SecretData from KMIP Get",
            Self::Encrypt => "data from KMIP Encrypt",
            Self::Decrypt => "data from KMIP Decrypt",
        }
    }
    fn error(self, batch: Fields<'_>, status: u32) -> Result<String> {
        let reason = batch.number(0x7e)?.unwrap_or(0);
        let message = std::str::from_utf8(batch.find(0x7d, TEXT)?.unwrap_or_default())
            .map_err(|_| INVALID)?;
        let operation = self.result_name();
        let status_name = match status {
            1 => "Operation Failed",
            2 => "Operation Pending",
            3 => "Operation Undone",
            _ => "Unknown KMIP result status",
        };
        let reason_name = match reason {
            1 => "Item Not Found",
            2 => "Response Too Large",
            3 => "Authentication Not Successful",
            4 => "Invalid Message",
            5 => "Operation Not Supported",
            6 => "Missing Data",
            7 => "Invalid Field",
            8 => "Feature Not Supported",
            9 => "Operation Canceled By Requester",
            10 => "Cryptographic Failure",
            11 => "Illegal Operation",
            12 => "Permission Denied",
            13 => "Object archived",
            14 => "Index Out of Bounds",
            15 => "Application Namespace Not Supported",
            16 => "Key Format Type Not Supported",
            17 => "Key Compression Type Not Supported",
            18 => "Encoding Option Error",
            19 => "Key Value Not Present",
            20 => "Attestation Required",
            21 => "Attestation Failed",
            22 => "Sensitive",
            23 => "Not Extractable",
            24 => "Object Already Exists",
            256 => "General Failure",
            _ => "Unknown KMIP result reason",
        };
        let message: String = message.chars().take(1024).collect();
        Ok(format!(
            "Error getting {operation} response: KMIP response error. Result Status ({status}): {status_name}. Result Reason ({reason}): {reason_name}. Result Message: {message}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(iv_len: usize) -> Bytes {
        let mut w = Writer(Bytes::default());
        w.structure(0x7b, |w| {
            w.structure(BATCH, |w| {
                w.number(0x7f, ENUM, 0);
                w.structure(0x7c, |w| {
                    w.item(DATA, BYTES, &[7; 112]);
                    w.item(IV, BYTES, &vec![2; iv_len]);
                });
            })
        });
        w.0
    }

    #[test]
    fn incremental_iv_and_ciphertext() {
        let raw = response(16);
        let mut parser = Parser::new(Op::Encrypt);
        for (i, byte) in raw.iter().enumerate() {
            assert_eq!(
                parser.needed() as usize,
                if i < 8 { 8 - i } else { raw.len() - i }
            );
            let result = parser.feed(&[*byte]).unwrap();
            if i + 1 == raw.len() {
                let result = result.unwrap();
                assert_eq!(&result[..16], &[2; 16]);
                assert_eq!(&result[16..], &[7; 112]);
            } else {
                assert!(result.is_none());
            }
        }
        assert_eq!(parser.needed(), 0);
    }

    #[test]
    fn invalid_lengths_rejected() {
        let mut raw = response(15);
        let mut parser = Parser::new(Op::Encrypt);
        parser.feed(&raw[..8]).unwrap();
        assert!(parser.feed(&raw[8..]).unwrap_err().contains("IV response"));
        raw[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
        let mut parser = Parser::new(Op::Encrypt);
        parser.feed(&raw[..8]).unwrap();
        assert!(parser.feed(&raw[8..]).is_err());
        raw[4..8].copy_from_slice(&(LIMIT as u32).to_be_bytes());
        assert!(Parser::new(Op::Get).feed(&raw[..8]).is_err());
        assert!(Op::Decrypt.request(Some("key"), &[0; 15]).is_err());
    }
}
