//! Per-client bearer cache. A request retains its snapshot independently of
//! cache eviction. Driver-provided credentials never enter this shared cache.
use crate::{
    Result, keys,
    provider::{allowed, endpoint},
};
use bson::{RawDocument, RawDocumentBuf, cstr};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub type Token = Arc<Zeroizing<String>>;

type Parsed<T> = std::result::Result<T, String>;

pub fn supported(name: &str) -> bool {
    keys::named(name, "azure")
}

fn required<'a>(doc: &'a RawDocument, field: &str) -> Parsed<&'a str> {
    doc.get_str(field)
        .map_err(|_| format!("expected UTF-8 {field}"))
}

fn optional<'a>(doc: &'a RawDocument, field: &str) -> Parsed<Option<&'a str>> {
    doc.get(field)
        .map_err(|_| "invalid BSON")?
        .map(|v| v.as_str().ok_or_else(|| format!("expected UTF-8 {field}")))
        .transpose()
}

pub enum Identity {
    Bearer(Token),
    Azure {
        tenant: String,
        client: String,
        secret: Zeroizing<String>,
        authority: String,
    },
}

impl Identity {
    pub fn parse(name: &str, doc: &RawDocument) -> Parsed<Self> {
        if let Some(value) = optional(doc, "accessToken")? {
            allowed(doc, &["accessToken"])?;
            return Ok(Self::Bearer(token(value)?));
        }
        if keys::named(name, "azure") {
            let tenant = required(doc, "tenantId")?.to_owned();
            let client = required(doc, "clientId")?.to_owned();
            let secret = Zeroizing::new(required(doc, "clientSecret")?.to_owned());
            let authority = endpoint(
                optional(doc, "identityPlatformEndpoint")?.unwrap_or("login.microsoftonline.com"),
            )?;
            allowed(
                doc,
                &[
                    "tenantId",
                    "clientId",
                    "clientSecret",
                    "identityPlatformEndpoint",
                ],
            )?;
            return Ok(Self::Azure {
                tenant,
                client,
                secret,
                authority,
            });
        }
        Err("unsupported OAuth provider".into())
    }
    pub fn authority(&self) -> Result<&str> {
        match self {
            Self::Azure { authority, .. } => Ok(authority),
            Self::Bearer(_) => Err("unexpected OAuth request"),
        }
    }
}

#[derive(Clone)]
pub enum CloudKey {
    Azure {
        vault: String,
        key: String,
        version: Option<String>,
    },
}

pub fn host(authority: &str) -> &str {
    authority.split_once(':').map_or(authority, |(h, _)| h)
}

impl CloudKey {
    pub fn parse(name: &str, doc: &RawDocument) -> Parsed<Self> {
        if keys::named(name, "azure") {
            let vault = endpoint(required(doc, "keyVaultEndpoint")?)?;
            let key = required(doc, "keyName")?.to_owned();
            let version = optional(doc, "keyVersion")?.map(str::to_owned);
            allowed(
                doc,
                &["provider", "keyVaultEndpoint", "keyName", "keyVersion"],
            )?;
            return Ok(Self::Azure {
                vault,
                key,
                version,
            });
        }
        Err("unsupported OAuth provider".into())
    }
    pub fn append(&self, doc: &mut RawDocumentBuf) {
        match self {
            Self::Azure {
                vault,
                key,
                version,
            } => {
                doc.append(cstr!("keyVaultEndpoint"), vault.as_str());
                doc.append(cstr!("keyName"), key.as_str());
                if let Some(v) = version {
                    doc.append(cstr!("keyVersion"), v.as_str());
                }
            }
        }
    }
    pub fn authority(&self) -> &str {
        match self {
            Self::Azure { vault, .. } => vault,
        }
    }
    pub fn scope(&self, provider: &str) -> Result<Scope> {
        let (_, domain) = host(self.authority())
            .split_once('.')
            .ok_or("invalid OAuth domain")?;
        Ok(Scope {
            provider: provider.into(),
            domain: domain.into(),
        })
    }
}

pub fn token(text: &str) -> Result<Token> {
    if text.is_empty() || text.chars().any(char::is_control) {
        return Err("invalid OAuth access token");
    }
    Ok(Arc::new(Zeroizing::new(text.to_owned())))
}

#[derive(Clone, Hash, Eq, PartialEq)]
pub struct Scope {
    pub provider: String,
    pub domain: String,
}

#[derive(serde::Deserialize)]
struct Reply<'a> {
    access_token: Option<&'a str>,
    expires_in: Option<i64>,
}

pub struct Grant {
    pub token: Token,
    deadline: Instant,
}

impl Grant {
    pub fn parse(body: &[u8], now: Instant) -> Result<Self> {
        let reply: Reply = serde_json::from_slice(body)
            .map_err(|_| "OAuth response invalid, no 'expires_in' field.")?;
        let value = token(
            reply
                .access_token
                .ok_or("OAuth response invalid, no 'access_token' field.")?,
        )?;
        let seconds = reply
            .expires_in
            .ok_or("OAuth response invalid, no 'expires_in' field.")?;
        // libmongocrypt evicts tokens five seconds before their advertised TTL.
        let invalid = "authentication failed, no oauth token";
        let ttl = seconds.checked_sub(5).filter(|&s| s > 0).ok_or(invalid)?;
        let deadline = now
            .checked_add(Duration::from_secs(ttl as u64))
            .ok_or(invalid)?;
        Ok(Self {
            token: value,
            deadline,
        })
    }
}

#[derive(Default)]
pub struct Cache(Mutex<HashMap<Scope, Grant>>);

impl Cache {
    pub fn get(&self, scope: &Scope, now: Instant) -> Result<Option<Token>> {
        let mut cache = self.0.lock().map_err(|_| "OAuth cache unavailable")?;
        cache.retain(|_, grant| now < grant.deadline);
        Ok(cache.get(scope).map(|grant| grant.token.clone()))
    }

    pub fn publish(&self, grants: Vec<(Scope, Grant)>) -> Result<()> {
        self.0
            .lock()
            .map_err(|_| "OAuth cache unavailable")?
            .extend(grants);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_and_scope_isolation() {
        let cache = Cache::default();
        let now = Instant::now();
        let scope = Scope {
            provider: "azure:one".into(),
            domain: "vault.azure.net".into(),
        };
        let grant = Grant::parse(br#"{"access_token":"first","expires_in":60}"#, now).unwrap();
        cache.publish(vec![(scope.clone(), grant)]).unwrap();
        let pinned = cache
            .get(&scope, now + Duration::from_secs(54))
            .unwrap()
            .unwrap();
        for other in [
            Scope {
                provider: "azure:two".into(),
                ..scope.clone()
            },
            Scope {
                domain: "vault.example".into(),
                ..scope.clone()
            },
        ] {
            assert!(cache.get(&other, now).unwrap().is_none());
        }
        assert!(
            cache
                .get(&scope, now + Duration::from_secs(55))
                .unwrap()
                .is_none()
        );
        assert_eq!(pinned.as_str(), "first");
        for ttl in [i64::MIN, -1, 0, 5, i64::MAX] {
            let body = format!(r#"{{"access_token":"bad","expires_in":{ttl}}}"#);
            assert!(Grant::parse(body.as_bytes(), now).is_err());
        }
        assert!(token("bad\r\nheader").is_err());
    }
}
