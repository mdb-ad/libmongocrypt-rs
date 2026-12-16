use crate::{Bytes, Id, Key, Result, crypto};
use bson::{Binary, RawDocument, rawdoc, spec::BinarySubtype};

const BAD_VALUE: &str = "invalid msg, must contain 'v'";

// For a single-field {v: ...} wrapper the raw value starts after length, type
// and 'v\0'. Validate the element before extracting its original wire bytes.
pub fn value(bytes: &[u8]) -> Result<(u8, &[u8])> {
    let doc = RawDocument::from_bytes(bytes).map_err(|_| BAD_VALUE)?;
    let mut iter = doc.iter();
    let (key, _) = iter.next().ok_or(BAD_VALUE)?.map_err(|_| BAD_VALUE)?;
    if key.as_str() != "v" || iter.next().is_some() {
        return Err(BAD_VALUE);
    }
    Ok((bytes[4], &bytes[7..bytes.len() - 1]))
}

pub enum Operation {
    Qe(crate::qe::Decrypt),
    Encrypt { header: [u8; 18], plain: Bytes },
    Decrypt { header: [u8; 18], body: Vec<u8> },
}

// Query payloads, placeholders and reserved tags are not encrypted values.
// Explicit decrypt rejects them; automatic reply traversal preserves them.
pub fn decryptable(tag: u8) -> bool {
    matches!(tag, 1 | 2 | 4 | 6 | 7 | 9 | 11 | 14..=17)
}

impl Operation {
    pub fn encrypt(id: Id, input: &[u8], random: bool) -> Result<Self> {
        let (kind, raw) = value(input)?;
        match kind {
            5 if raw.get(4) == Some(&6) => {
                return Err("BSON binary subtype 6 is invalid for encryption");
            }
            1 | 3 | 4 | 8 | 15 | 19 if !random => {
                return Err("BSON type invalid for deterministic encryption");
            }
            1..=5 | 7..=9 | 11..=19 => (),
            _ => return Err("BSON type invalid for encryption"),
        }
        let mut header = [1; 18];
        header[0] = if random { 2 } else { 1 };
        header[1..17].copy_from_slice(&id);
        header[17] = kind;
        Ok(Self::Encrypt {
            header,
            plain: Bytes::new(raw.to_vec()),
        })
    }

    pub fn decrypt_blob(blob: &[u8]) -> Result<(Id, Self)> {
        if !matches!(blob.first(), Some(1 | 2)) {
            let (id, op) = crate::qe::Decrypt::parse(blob)?;
            return Ok((id, Self::Qe(op)));
        }
        // C requires at least 19 bytes: an 18-byte header plus a non-empty
        // ciphertext (see _mongocrypt_ciphertext_parse_unowned).
        let (header, body) = blob
            .split_first_chunk::<18>()
            .ok_or("malformed ciphertext, too small")?;
        if body.is_empty() {
            return Err("malformed ciphertext, too small");
        }
        let id = header[1..17].try_into().map_err(|_| BAD_VALUE)?;
        Ok((
            id,
            Self::Decrypt {
                header: *header,
                body: body.to_vec(),
            },
        ))
    }

    pub fn resolve_id(&mut self, id: Id) {
        if let Self::Encrypt { header, .. } = self {
            header[1..17].copy_from_slice(&id);
        }
    }

    pub fn finish(&self, key: &Key, backend: &crypto::Backend) -> Result<Bytes> {
        match self {
            Self::Qe(op) => op.finish(key, backend),
            Self::Encrypt { header, plain } => {
                let bytes = backend.encrypt(key, header, plain, header[0] == 2)?;
                let bin = Binary {
                    subtype: BinarySubtype::Encrypted,
                    bytes,
                };
                Ok(Bytes::new(rawdoc! {"v": bin}.into_bytes()))
            }
            Self::Decrypt { header, body } => {
                let raw = backend.decrypt(key, header, body)?;
                wrap_plain(header[17], &raw)
            }
        }
    }
}

pub fn wrap_plain(kind: u8, raw: &[u8]) -> Result<Bytes> {
    let len = i32::try_from(raw.len() + 8).map_err(|_| BAD_VALUE)?;
    let mut out = Bytes::new(Vec::with_capacity(len as usize));
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&[kind, b'v', 0]);
    out.extend_from_slice(raw);
    out.push(0);
    value(&out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decrypt_blob_rejects_truncated_fle1_ciphertext() {
        // C: _mongocrypt_ciphertext_parse_unowned requires at least 19 bytes
        // (subtype + 16-byte key id + original type + >0 ciphertext) and
        // reports "malformed ciphertext, too small".
        for tag in [1, 2] {
            let blob = [tag; 19];
            for len in 1..19 {
                assert_eq!(
                    Operation::decrypt_blob(&blob[..len]).err(),
                    Some("malformed ciphertext, too small")
                );
            }
            assert!(matches!(
                Operation::decrypt_blob(&blob),
                Ok((_, Operation::Decrypt { .. }))
            ));
        }
    }
}
