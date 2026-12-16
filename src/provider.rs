//! Provider configuration is immutable after init. On-demand credentials belong to
//! one operation and are never stored in a key document or the client cache.
use crate::{Result, keys, oauth};
use bson::{RawDocument, RawDocumentBuf, cstr, rawdoc};
use zeroize::Zeroizing;

type Parsed<T> = std::result::Result<T, String>;

pub(crate) fn allowed(doc: &RawDocument, names: &[&str]) -> Parsed<()> {
    for item in doc.iter() {
        let name = item.map_err(|_| "invalid BSON")?.0.as_str();
        if !names.contains(&name) {
            return Err(format!("Unexpected field: '{name}'"));
        }
    }
    Ok(())
}

pub struct Credentials {
    pub access: Zeroizing<String>,
    pub secret: Zeroizing<String>,
    pub token: Option<Zeroizing<String>>,
}

fn text(value: &str, error: &'static str) -> Result<Zeroizing<String>> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(error);
    }
    Ok(Zeroizing::new(value.to_owned()))
}

impl Credentials {
    pub fn new(access: &str, secret: &str, token: Option<&str>) -> Result<Self> {
        Ok(Self {
            access: text(access, "invalid aws access key id")?,
            secret: text(secret, "invalid aws secret access key")?,
            token: token
                .map(|s| text(s, "invalid aws session token"))
                .transpose()?,
        })
    }
    pub fn parse(doc: &RawDocument) -> Parsed<Self> {
        let credentials = Self::new(
            doc.get_str("accessKeyId")
                .map_err(|_| "expected UTF-8 accessKeyId")?,
            doc.get_str("secretAccessKey")
                .map_err(|_| "expected UTF-8 secretAccessKey")?,
            doc.get("sessionToken")
                .map_err(|_| "invalid sessionToken")?
                .map(|v| v.as_str().ok_or("expected UTF-8 sessionToken"))
                .transpose()?,
        )?;
        allowed(doc, &["accessKeyId", "secretAccessKey", "sessionToken"])?;
        Ok(credentials)
    }
}

pub fn endpoint(input: &str) -> Parsed<String> {
    parse_endpoint(input, false)
}

fn parse_endpoint(input: &str, allow_single_label: bool) -> Parsed<String> {
    let invalid = "Invalid endpoint";
    let input = input.strip_prefix("https://").unwrap_or(input);
    let authority = input.strip_suffix('/').unwrap_or(input);
    let host = if let Some((host, port)) = authority.split_once(':') {
        if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().unwrap_or(0) == 0 {
            return Err(invalid.into());
        }
        host
    } else {
        authority
    };
    if host.len() > 253
        || host.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err(invalid.into());
    }
    if !allow_single_label && !host.contains('.') {
        return Err(format!(
            "Invalid endpoint, expected dot separator in host, but got: {authority}"
        ));
    }
    Ok(authority.to_owned())
}

#[derive(Clone)]
pub struct Master {
    pub name: String,
    pub target: Target,
}

#[derive(Clone)]
pub enum Target {
    Local,
    Aws(AwsKey),
    Cloud(oauth::CloudKey),
    Kmip(KmipKey),
}

#[derive(Clone)]
pub struct KmipKey {
    pub endpoint: Option<String>,
    pub id: Option<String>,
    pub delegated: bool,
}

fn kmip_endpoint(doc: &RawDocument) -> Parsed<Option<String>> {
    doc.get("endpoint")
        .map_err(|_| "invalid BSON")?
        .map(|v| parse_endpoint(v.as_str().ok_or("expected UTF-8 endpoint")?, true))
        .transpose()
}

pub fn kmip_provider(doc: &RawDocument) -> Parsed<String> {
    let authority = kmip_endpoint(doc)?.ok_or("expected endpoint endpoint")?;
    allowed(doc, &["endpoint"])?;
    Ok(authority)
}

impl KmipKey {
    fn parse(doc: &RawDocument) -> Parsed<Self> {
        let endpoint = kmip_endpoint(doc)?;
        let id = doc
            .get("keyId")
            .map_err(|_| "invalid BSON")?
            .map(|v| {
                v.as_str()
                    .filter(|id| !id.contains('\0'))
                    .map(str::to_owned)
                    .ok_or("expected UTF-8 keyId")
            })
            .transpose()?;
        let delegated = doc
            .get("delegated")
            .map_err(|_| "invalid BSON")?
            .map(|v| v.as_bool().ok_or("expected bool delegated"))
            .transpose()?
            .unwrap_or(false);
        allowed(doc, &["provider", "endpoint", "keyId", "delegated"])?;
        Ok(Self {
            endpoint,
            id,
            delegated,
        })
    }
}

#[derive(Clone)]
pub struct AwsKey {
    pub region: String,
    pub key: String,
    pub endpoint: Option<String>,
}

impl Master {
    pub fn local(name: &str) -> Self {
        Self {
            name: name.into(),
            target: Target::Local,
        }
    }
    pub fn aws(name: &str, region: &str, key: &str, endpoint: Option<String>) -> Result<Self> {
        if region.is_empty()
            || !region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("invalid region");
        }
        if key.is_empty()
            || key
                .chars()
                .any(|c| c.is_control() || matches!(c, '"' | '\\'))
        {
            return Err("invalid cmk");
        }
        Ok(Self {
            name: name.into(),
            target: Target::Aws(AwsKey {
                region: region.into(),
                key: key.into(),
                endpoint,
            }),
        })
    }
    pub fn is_local(&self) -> bool {
        matches!(self.target, Target::Local)
    }
    pub fn aws_endpoint(&mut self) -> Result<&mut Option<String>> {
        match &mut self.target {
            Target::Aws(k) => Ok(&mut k.endpoint),
            _ => Err("endpoint prohibited"),
        }
    }
    pub fn parse(bytes: &[u8]) -> Parsed<Self> {
        let doc = keys::document(bytes)?;
        let name = doc.get_str("provider").map_err(|_| "expected provider")?;
        if keys::named(name, "kmip") {
            return Ok(Self {
                name: name.into(),
                target: Target::Kmip(KmipKey::parse(doc)?),
            });
        }
        if oauth::supported(name) {
            return Ok(Self {
                name: name.into(),
                target: Target::Cloud(oauth::CloudKey::parse(name, doc)?),
            });
        }
        if !keys::named(name, "aws") {
            if !keys::named(name, "local") {
                return Err("unsupported KMS provider".into());
            }
            allowed(doc, &["provider"])?;
            return Ok(Self::local(name));
        }
        let key = doc.get_str("key").map_err(|_| "expected UTF-8 key")?;
        let region = doc.get_str("region").map_err(|_| "expected UTF-8 region")?;
        let ep = doc
            .get("endpoint")
            .map_err(|_| "invalid AWS endpoint")?
            .map(|v| endpoint(v.as_str().ok_or("expected UTF-8 endpoint")?))
            .transpose()?;
        allowed(doc, &["provider", "region", "key", "endpoint"])?;
        Ok(Self::aws(name, region, key, ep)?)
    }
    pub fn document(&self) -> RawDocumentBuf {
        let mut doc = rawdoc! {"provider":self.name.as_str()};
        if let Target::Kmip(key) = &self.target {
            if let Some(endpoint) = &key.endpoint {
                doc.append(cstr!("endpoint"), endpoint.as_str());
            }
            if key.delegated {
                doc.append(cstr!("delegated"), true);
            }
            if let Some(id) = &key.id {
                doc.append(cstr!("keyId"), id.as_str());
            }
        }
        if let Target::Cloud(key) = &self.target {
            key.append(&mut doc);
        }
        if let Target::Aws(aws) = &self.target {
            doc.append(cstr!("region"), aws.region.as_str());
            doc.append(cstr!("key"), aws.key.as_str());
            if let Some(ep) = &aws.endpoint {
                doc.append(cstr!("endpoint"), ep.as_str());
            }
        }
        doc
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kmip_master_options() {
        let doc = rawdoc! {"provider":"kmip:other","endpoint":"localhost:6000","delegated":true,"keyId":"abc"};
        assert_eq!(
            Master::parse(doc.as_bytes()).unwrap().document().as_bytes(),
            doc.as_bytes()
        );
        let doc = rawdoc! {"provider":"kmip","delegated":false,"keyId":"1"};
        assert_eq!(
            Master::parse(doc.as_bytes()).unwrap().document().as_bytes(),
            rawdoc! {"provider":"kmip","keyId":"1"}.as_bytes()
        );
        assert!(Master::parse(rawdoc! {"provider":"kmip","delegated":1}.as_bytes()).is_err());
        assert!(kmip_provider(&rawdoc! {"endpoint":"localhost"}).is_ok());
        assert!(endpoint("localhost").is_err());
    }
    #[test]
    fn named_master_roundtrip() {
        let doc = rawdoc! {"provider":"aws:blue","region":"us-east-1","key":"alias/demo","endpoint":"kms.example.com:8443"};
        assert_eq!(
            Master::parse(doc.as_bytes()).unwrap().document().as_bytes(),
            doc.as_bytes()
        );
        for bad in [
            "user@kms.example.com",
            "a.b:0",
            "a.b:99999",
            "kms.example.com/path",
            "a.b\r\nx: injected",
        ] {
            assert!(endpoint(bad).is_err());
        }
        assert!(Credentials::new("id", "test", Some("token\nextra")).is_err());
    }
}
