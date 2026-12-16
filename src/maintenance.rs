//! QE encryptedFields key selection and compact/cleanup token generation.
use crate::{
    Result,
    crypto::Backend,
    keys::{self, Broker, Request},
    qe_tokens,
};
use bson::{
    Binary, RawBsonRef, RawDocument, RawDocumentBuf, cstr,
    raw::{CString, RawArrayBuf},
    rawdoc,
    spec::BinarySubtype,
};
use std::collections::HashSet;

pub const COMPACT: &str = "compactStructuredEncryptionData";
pub const CLEANUP: &str = "cleanupStructuredEncryptionData";
const INVALID: &str = "invalid encrypted field config";

struct Field {
    path: CString,
    request: Request,
    padded: bool,
}

pub struct Maintenance {
    fields: Vec<Field>,
    compact: bool,
}

fn selector(field: &RawDocument) -> Result<Request> {
    let id = field.get("keyId").map_err(|_| INVALID)?;
    let alias = field.get("keyAltName").map_err(|_| INVALID)?;
    match (id, alias) {
        (Some(id), None) => {
            let id = id
                .as_binary()
                .ok_or("expected 'fields.keyId' to be type binary")?;
            let err = "unable to parse uuid key from 'fields.keyId'";
            if id.subtype != BinarySubtype::Uuid {
                return Err(err);
            }
            Ok(Request::Id(id.bytes.try_into().map_err(|_| err)?))
        }
        (None, Some(name)) => Ok(Request::Alias(
            name.as_str()
                .ok_or("expected 'fields.keyAltName' to be type UTF-8")?
                .to_owned(),
        )),
        (None, None) => Err("unable to find 'keyId' or 'keyAltName' in 'field' document"),
        (Some(_), Some(_)) => Err("only one of 'keyId' or 'keyAltName may be in 'field' document"),
    }
}

// Only aliases need keys before query analysis. UUID selectors are requested
// later, and only for fields actually used by the analyzer's placeholders.
pub fn aliases(config: &RawDocument) -> std::result::Result<Vec<Request>, String> {
    let mut requests = Vec::new();
    let mut names = HashSet::new();
    for item in config.get_array("fields").map_err(|_| INVALID)? {
        let field = item.map_err(|_| INVALID)?.as_document().ok_or(INVALID)?;
        if field.get("keyAltName").map_err(|_| INVALID)?.is_some() {
            let request = selector(keys::document(field.as_bytes())?)?;
            if let Request::Alias(name) = &request
                && !names.insert(name.clone())
            {
                return Err(format!(
                    "duplicate keyAltName '{name}' found in encrypted field config"
                ));
            }
            requests.push(request);
        }
    }
    // The broker prepends requests when building the vault filter.
    requests.reverse();
    Ok(requests)
}

impl Maintenance {
    pub fn parse(name: &str, config: &RawDocument) -> Result<Self> {
        let config = keys::document(config.as_bytes())?;
        let array = config
            .get_array("fields")
            .map_err(|_| "unable to find 'fields' in encrypted_field_config")?;
        let mut fields = Vec::new();
        let mut aliases = HashSet::new();
        let mut paths = HashSet::new();
        for value in array {
            let field = value.map_err(|_| INVALID)?.as_document().ok_or(INVALID)?;
            let field = keys::document(field.as_bytes())?;
            let request = selector(field)?;
            if let Request::Alias(alias) = &request
                && !aliases.insert(alias.clone())
            {
                return Err("duplicate keyAltName in encrypted field config");
            }
            let path = field
                .get_str("path")
                .map_err(|_| "unable to find 'path' in 'field' document")?;
            if !paths.insert(path) {
                return Err("duplicate path in encrypted field config");
            }
            let mut padded = false;
            let mut query = |q: RawBsonRef<'_>| -> Result<()> {
                let doc = q.as_document().ok_or(INVALID)?;
                let kind = doc.get_str("queryType").map_err(|_| {
                    "When parsing supported query types: Unable to find 'queryType' in query document"
                })?;
                match kind.to_ascii_lowercase().as_str() {
                    "equality" => (),
                    "range" | "prefix" | "suffix" | "substring" => padded = true,
                    _ => return Err("unsupported query type for maintenance"),
                }
                Ok(())
            };
            match field.get("queries").map_err(|_| INVALID)? {
                Some(RawBsonRef::Array(items)) => {
                    for item in items {
                        query(item.map_err(|_| INVALID)?)?;
                    }
                }
                Some(item) => query(item)?,
                None => (),
            }
            fields.push(Field {
                path: CString::try_from(path).map_err(|_| INVALID)?,
                request,
                padded,
            });
        }
        if let Some(version) = config.get("strEncodeVersion").map_err(|_| INVALID)?
            && version.as_i32() != Some(1)
        {
            return Err("unsupported strEncodeVersion");
        }
        Ok(Self {
            fields,
            compact: name == COMPACT,
        })
    }

    pub fn requests(&self) -> Vec<Request> {
        // The C parser prepends fields to a linked list. Reproduce its order
        // for both the broker's deduplicated filters and the final token map.
        self.fields
            .iter()
            .rev()
            .map(|f| f.request.clone())
            .collect()
    }

    pub fn needs_info(&self) -> bool {
        self.compact && self.fields.iter().any(|field| field.padded)
    }
}

// Keep field order and append the UUID after the other field options.
pub fn resolve_info(config: &RawDocument, broker: &Broker) -> Result<RawDocumentBuf> {
    let mut out = RawDocumentBuf::new();
    for item in config.iter() {
        let (name, value) = item.map_err(|_| INVALID)?;
        if name.as_str() != "fields" {
            out.append(name, value);
            continue;
        }
        let mut fields = RawArrayBuf::new();
        for item in value.as_array().ok_or(INVALID)? {
            let doc = item.map_err(|_| INVALID)?.as_document().ok_or(INVALID)?;
            if doc.get("keyAltName").map_err(|_| INVALID)?.is_some() {
                let (id, _) = broker.resolve(&selector(doc)?)?;
                let mut translated = RawDocumentBuf::new();
                for attribute in doc.iter() {
                    let (k, v) = attribute.map_err(|_| INVALID)?;
                    if k.as_str() != "keyAltName" {
                        translated.append(k, v);
                    }
                }
                translated.append(
                    cstr!("keyId"),
                    Binary {
                        subtype: BinarySubtype::Uuid,
                        bytes: id.to_vec(),
                    },
                );
                fields.push(translated);
            } else {
                fields.push(doc);
            }
        }
        out.append(name, fields);
    }
    Ok(out)
}

impl Maintenance {
    pub fn append_tokens(
        &self,
        out: &mut RawDocumentBuf,
        broker: &Broker,
        backend: &Backend,
    ) -> Result<()> {
        let mut tokens = RawDocumentBuf::new();
        for field in self.fields.iter().rev() {
            let (_, key) = broker.resolve(&field.request)?;
            let (ecoc, anchor) = qe_tokens::maintenance(key, field.padded, backend)?;
            let ecoc = Binary {
                subtype: BinarySubtype::Generic,
                bytes: ecoc.to_vec(),
            };
            if let Some(anchor) = anchor {
                let padding = Binary {
                    subtype: BinarySubtype::Generic,
                    bytes: anchor.to_vec(),
                };
                tokens.append(
                    &field.path,
                    rawdoc! {"ecoc":ecoc,"anchorPaddingToken":padding},
                );
            } else {
                tokens.append(&field.path, ecoc);
            }
        }
        out.append(
            if self.compact {
                cstr!("compactionTokens")
            } else {
                cstr!("cleanupTokens")
            },
            tokens,
        );
        Ok(())
    }
}
