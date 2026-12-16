//! Automatic decryption of nested encrypted values in raw BSON documents.
//!
//! Replace CSFLE and both QE generations, preserving non-value subtype 6
//! payloads, field order, duplicate names and all untouched bytes.

use crate::{
    Bytes, Id, Key, Result,
    crypto::Backend,
    wire::{Operation, decryptable},
};
use bson::{RawDocument, spec::BinarySubtype};
use std::{collections::HashMap, sync::Arc};

pub(crate) struct Automatic {
    input: Bytes,
    ids: Vec<Id>,
    values: Vec<(Id, Operation)>,
}

const BAD_INPUT: &str = "invalid document for automatic decryption";
const MISSING_KEY: &str = "no key found for decryption";

impl Automatic {
    pub fn parse(input: &[u8]) -> Result<Self> {
        RawDocument::from_bytes(input).map_err(|_| BAD_INPUT)?;
        let mut values = Vec::new();
        collect(input, &mut values, 0)?;
        let mut ids = Vec::new();
        for (id, _) in &values {
            if !ids.contains(id) {
                ids.push(*id);
            }
        }
        Ok(Self {
            input: Bytes::new(input.to_vec()),
            ids,
            values,
        })
    }

    pub fn ids(&self) -> &[Id] {
        &self.ids
    }

    pub fn open_servers(
        &mut self,
        keys: &HashMap<Id, Arc<Key>>,
        backend: &Backend,
    ) -> Result<Vec<Id>> {
        let mut missing = vec![];
        for (id, op) in &mut self.values {
            if let Operation::Qe(qe @ crate::qe::Decrypt::Server { .. }) = op {
                *id = qe.open_server(keys.get(id).ok_or(MISSING_KEY)?, backend)?;
                if !keys.contains_key(id) && !missing.contains(id) {
                    missing.push(*id);
                }
            }
        }
        Ok(missing)
    }

    pub fn finish(&self, keys: &HashMap<Id, Arc<Key>>, backend: &Backend) -> Result<Bytes> {
        let mut out = Bytes::new(Vec::with_capacity(self.input.len()));
        let mut values = self.values.iter();
        rewrite(&self.input, &mut out, &mut |value| {
            if !is_ciphertext(value) {
                return Ok(None);
            }
            let (id, op) = values.next().ok_or(BAD_INPUT)?;
            let key = keys.get(id).ok_or(MISSING_KEY)?;
            op.finish(key, backend).map(Some)
        })?;
        Ok(out)
    }
}

// Use the BSON crate for validation and element sizing. Keep original slices so
// that duplicate fields, numeric widths and all unmodified values survive.
pub(crate) type Element<'a> = (u8, &'a [u8], &'a [u8]);
pub(crate) fn elements(bytes: &[u8]) -> Result<impl Iterator<Item = Result<Element<'_>>>> {
    let doc = RawDocument::from_bytes(bytes).map_err(|_| BAD_INPUT)?;
    let mut pos = 4;
    Ok(doc.iter_elements().map(move |element| {
        let element = element.map_err(|_| BAD_INPUT)?;
        element.value().map_err(|_| BAD_INPUT)?;
        let start = pos;
        let offset = start + element.key().as_str().len() + 2;
        let range =
            crate::bounds::span(bytes.len() - 1, offset, element.size()).ok_or(BAD_INPUT)?;
        pos = range.end;
        Ok((bytes[start], &bytes[start..pos], &bytes[range]))
    }))
}

fn is_ciphertext(value: &[u8]) -> bool {
    value.get(4) == Some(&u8::from(BinarySubtype::Encrypted))
        && value.get(5).copied().is_some_and(decryptable)
}

fn collect(bytes: &[u8], values: &mut Vec<(Id, Operation)>, depth: usize) -> Result<()> {
    if depth > 100 {
        return Err(BAD_INPUT);
    }
    for item in elements(bytes)? {
        let (kind, _, value) = item?;
        match kind {
            3 | 4 => {
                collect(value, values, depth + 1)?;
            }
            5 if is_ciphertext(value) => {
                values.push(Operation::decrypt_blob(&value[5..])?);
            }
            _ => (),
        }
    }
    Ok(())
}

// Both callers validate the tree and bound recursion before rewriting. The
// callback returns a single-field {v: ...} wrapper or None to preserve a value.
pub(crate) fn rewrite<E: From<&'static str>>(
    bytes: &[u8],
    out: &mut Vec<u8>,
    replace: &mut impl FnMut(&[u8]) -> std::result::Result<Option<Bytes>, E>,
) -> std::result::Result<(), E> {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    for item in elements(bytes)? {
        let (kind, element, value) = item?;
        match kind {
            3 | 4 => {
                out.push(kind);
                out.extend_from_slice(&element[1..element.len() - value.len()]);
                rewrite(value, out, replace)?;
            }
            5 if value.get(4) == Some(&u8::from(BinarySubtype::Encrypted)) => {
                let Some(plain) = replace(value)? else {
                    out.extend_from_slice(element);
                    continue;
                };
                let plain = plain.as_slice();
                if plain.len() < 9 {
                    return Err(BAD_INPUT.into());
                }
                // Replace the binary element's type byte and value with the
                // plaintext's, keeping the original key.
                out.push(plain[4]);
                out.extend_from_slice(&element[1..element.len() - value.len()]);
                out.extend_from_slice(&plain[7..plain.len() - 1]);
            }
            _ => out.extend_from_slice(element),
        }
    }
    out.push(0);
    let total = i32::try_from(out.len() - start).map_err(|_| BAD_INPUT)?;
    out[start..start + 4].copy_from_slice(&total.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bson::{Binary, rawdoc};

    fn parse(input: &[u8]) -> Result<Automatic> {
        Automatic::parse(input)
    }

    fn key() -> Arc<Key> {
        Arc::new(Key::new(std::array::from_fn(|n| (n % 251) as u8)))
    }

    fn sealed(id: Id, plain: &RawDocument, random: bool) -> Binary {
        let op = Operation::encrypt(id, plain.as_bytes(), random).unwrap();
        let out = op.finish(&key(), &Backend::default()).unwrap();
        let len = u32::from_le_bytes(out[..4].try_into().unwrap()) as usize;
        Binary {
            subtype: BinarySubtype::Encrypted,
            bytes: out[12..len - 1].to_vec(),
        }
    }

    fn keys(entries: &[(Id, &Arc<Key>)]) -> HashMap<Id, Arc<Key>> {
        entries
            .iter()
            .map(|(id, key)| (*id, Arc::clone(key)))
            .collect()
    }

    #[test]
    fn decrypts_nested_values_and_preserves_untouched_bytes() {
        let (id1, id2) = ([1; 16], [2; 16]);
        let input = rawdoc! {
            "plain": "abc",
            "dup": "keep",
            "secret": sealed(id1, &rawdoc! {"v": "hunter2"}, false),
            "nested": {
                "dup": sealed(id1, &rawdoc! {"v": "hunter2"}, false),
                "arr": [
                    1,
                    sealed(id2, &rawdoc! {"v": 7}, false),
                    { "more": sealed(id1, &rawdoc! {"v": "yes"}, false) },
                ],
                "random": sealed(id2, &rawdoc! {"v": { "x": "y" }}, true),
            },
            "dup": "keep2",
            "trailing": sealed(id1, &rawdoc! {"v": "x"}, false),
        };
        let expected = rawdoc! {
            "plain": "abc",
            "dup": "keep",
            "secret": "hunter2",
            "nested": {
                "dup": "hunter2",
                "arr": [1, 7, { "more": "yes" }],
                "random": { "x": "y" },
            },
            "dup": "keep2",
            "trailing": "x",
        };
        let parsed = Automatic::parse(input.as_bytes()).unwrap();
        assert_eq!(parsed.ids(), [id1, id2]);
        let keys = keys(&[(id1, &key()), (id2, &key())]);
        let out = parsed.finish(&keys, &Backend::default()).unwrap();
        assert_eq!(out.as_slice(), expected.as_bytes());
    }

    #[test]
    fn pass_through_documents_without_encrypted_values() {
        let input = rawdoc! {
            "find": "coll",
            "filter": { "x": { "$gt": 3 } },
            "arr": [null, 1.5, [{}]],
        };
        let parsed = Automatic::parse(input.as_bytes()).unwrap();
        assert!(parsed.ids().is_empty());
        let out = parsed.finish(&HashMap::new(), &Backend::default()).unwrap();
        assert_eq!(out.as_slice(), input.as_bytes());
    }

    #[test]
    fn requires_every_referenced_key() {
        let (id1, id2) = ([1; 16], [2; 16]);
        let input = rawdoc! {
            "a": sealed(id1, &rawdoc! {"v": "one"}, false),
            "b": sealed(id2, &rawdoc! {"v": "two"}, false),
        };
        let parsed = Automatic::parse(input.as_bytes()).unwrap();
        let only_first = keys(&[(id1, &key())]);
        assert_eq!(
            parsed.finish(&only_first, &Backend::default()).unwrap_err(),
            MISSING_KEY
        );
        let empty: HashMap<Id, Arc<Key>> = HashMap::new();
        assert_eq!(
            parsed.finish(&empty, &Backend::default()).unwrap_err(),
            MISSING_KEY
        );
    }

    #[test]
    fn skips_placeholders_but_rejects_truncated_values() {
        let input = rawdoc! {
            "v": Binary { subtype: BinarySubtype::Encrypted, bytes: vec![3] },
        };
        let op = parse(input.as_bytes()).unwrap();
        assert!(op.ids().is_empty());
        assert_eq!(
            op.finish(&HashMap::new(), &Backend::default())
                .unwrap()
                .as_slice(),
            input.as_bytes()
        );
        for tag in [1, 2, 4, 6, 7, 9, 11, 14, 15, 16, 17] {
            let short = rawdoc! {"v":Binary{subtype:BinarySubtype::Encrypted,bytes:vec![tag,2,3]}};
            assert!(parse(short.as_bytes()).is_err());
        }
    }

    #[test]
    fn rejects_malformed_documents() {
        assert_eq!(parse(b"not a document").err().unwrap(), BAD_INPUT);
        assert_eq!(parse(&[5, 0, 0, 0]).err().unwrap(), BAD_INPUT);
        // A truncated nested document.
        let mut truncated = rawdoc! { "x": { "y": "z" } }.into_bytes();
        truncated.truncate(truncated.len() - 2);
        assert!(Automatic::parse(&truncated).is_err());
    }
}
