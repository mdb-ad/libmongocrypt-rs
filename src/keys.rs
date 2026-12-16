//! KMS configuration, key documents, and the per-client key cache.
use crate::{Bytes, Id, Key, Result, crypto::Backend};
use crate::{
    oauth,
    provider::{Credentials, Master},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use bson::{
    Binary, DateTime, RawDocument, cstr,
    raw::{RawArrayBuf, RawBsonRef},
    rawdoc,
    spec::BinarySubtype,
};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

pub enum Provider {
    Local(Key),
    Deferred,
    Aws(Credentials),
    Cloud(oauth::Identity),
    Kmip(String),
}
impl Provider {
    pub fn deferred(&self) -> bool {
        matches!(self, Self::Deferred)
    }
    pub fn local(&self) -> Result<&Key> {
        match self {
            Self::Local(k) => Ok(k),
            _ => Err("expected local provider"),
        }
    }
}
pub type Providers = HashMap<String, Provider>;
const BAD: &str = "invalid key document";

pub fn document(bytes: &[u8]) -> Result<&RawDocument> {
    let doc = RawDocument::from_bytes(bytes).map_err(|_| "malformed bson")?;
    let mut seen = HashSet::new();
    for item in doc.iter() {
        let (name, _) = item.map_err(|_| "malformed bson")?;
        if !seen.insert(name.as_str()) {
            return Err("duplicate field");
        }
    }
    Ok(doc)
}

pub fn named(name: &str, provider: &str) -> bool {
    name == provider
        || name.split_once(':').is_some_and(|(prefix, s)| {
            prefix == provider && {
                !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            }
        })
}

pub fn providers(bytes: &[u8]) -> std::result::Result<Providers, String> {
    let mut result = Providers::new();
    for item in document(bytes)?.iter() {
        let (name, value) = item.map_err(|_| "invalid KMS provider")?;
        let doc = value
            .as_document()
            .ok_or("expected KMS provider document")?;
        let doc = document(doc.as_bytes())?;
        if named(name.as_str(), "aws")
            || oauth::supported(name.as_str())
            || named(name.as_str(), "kmip")
        {
            let creds = if doc.iter().next().is_none() {
                if name.as_str().contains(':') {
                    return Err(format!(
                        "Unexpected empty document for named KMS provider: '{}'. On-demand credentials are not supported for named KMS providers.",
                        name.as_str()
                    ));
                }
                Provider::Deferred
            } else {
                let parsed = if named(name.as_str(), "aws") {
                    Credentials::parse(doc).map(Provider::Aws)
                } else if named(name.as_str(), "kmip") {
                    crate::provider::kmip_provider(doc).map(Provider::Kmip)
                } else {
                    oauth::Identity::parse(name.as_str(), doc).map(Provider::Cloud)
                };
                parsed
                    .map_err(|e| format!("Failed to parse KMS provider `{}`: {e}", name.as_str()))?
            };
            result.insert(name.to_string(), creds);
            continue;
        }
        if !named(name.as_str(), "local") {
            return Err("unsupported KMS provider".into());
        }
        if doc.iter().count() != 1 {
            return Err("expected only local key".into());
        }
        let mut key = Key::new([0; 96]);
        let err = "local key must be 96 bytes";
        match doc.get("key").map_err(|_| err)? {
            Some(RawBsonRef::Binary(bin)) if bin.bytes.len() == 96 => {
                key.copy_from_slice(bin.bytes)
            }
            Some(RawBsonRef::String(b64)) if STANDARD.decode_slice(b64, &mut key[..]) == Ok(96) => {
            }
            _ => return Err(err.into()),
        }
        result.insert(name.to_string(), Provider::Local(key));
    }
    Ok(result)
}

pub fn uuid(id: Id) -> Binary {
    Binary {
        subtype: BinarySubtype::Uuid,
        bytes: id.to_vec(),
    }
}

pub fn wrap(backend: &Backend, kek: &Key, material: &Key) -> Result<Binary> {
    Ok(Binary {
        subtype: BinarySubtype::Generic,
        bytes: backend.encrypt(kek, &[], &material[..], true)?,
    })
}

pub fn create(
    backend: &Backend,
    wrapped: Binary,
    names: &[String],
    master: &Master,
) -> Result<Bytes> {
    let mut id = [0; 16];
    backend.random(&mut id)?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let mut doc = rawdoc! {"_id":uuid(id)};
    if !names.is_empty() {
        doc.append(
            cstr!("keyAltNames"),
            names
                .iter()
                .rev()
                .map(String::as_str)
                .collect::<RawArrayBuf>(),
        );
    }
    let now = DateTime::now();
    doc.append(cstr!("keyMaterial"), wrapped);
    doc.append(cstr!("creationDate"), now);
    doc.append(cstr!("updateDate"), now);
    doc.append(cstr!("status"), 0);
    doc.append(cstr!("masterKey"), master.document());
    Ok(Bytes::new(doc.into_bytes()))
}

#[derive(Clone)]
pub struct Entry {
    pub id: Id,
    pub aliases: Vec<String>,
    pub key: Arc<Key>,
    pub master: Master,
}

pub struct KeyDocument {
    pub id: Id,
    pub aliases: Vec<String>,
    pub master: Master,
    pub wrapped: Vec<u8>,
}

impl KeyDocument {
    pub fn parse(input: &[u8]) -> std::result::Result<Self, String> {
        let doc = document(input)?;
        let uuid = doc.get_binary("_id").map_err(|_| BAD)?;
        if uuid.subtype != BinarySubtype::Uuid {
            return Err(BAD.into());
        }
        let id = uuid.bytes.try_into().map_err(|_| BAD)?;
        let master = doc.get_document("masterKey").map_err(|_| BAD)?;
        let master = Master::parse(master.as_bytes())?;
        for name in ["creationDate", "updateDate"] {
            doc.get_datetime(name).map_err(|_| BAD)?;
        }
        doc.get("status").map_err(|_| BAD)?.ok_or(BAD)?;
        let mut aliases = Vec::new();
        if let Some(names) = doc.get("keyAltNames").map_err(|_| BAD)? {
            for item in names.as_array().ok_or(BAD)? {
                let name = item.map_err(|_| BAD)?.as_str().ok_or(BAD)?.to_owned();
                if aliases.contains(&name) {
                    return Err("unexpected duplicate keyAltNames".into());
                }
                aliases.push(name);
            }
        }
        let wrapped = doc.get_binary("keyMaterial").map_err(|_| BAD)?;
        if wrapped.subtype != BinarySubtype::Generic
            || wrapped.bytes.is_empty()
            || (master.is_local() && wrapped.bytes.len() != 160)
        {
            return Err(BAD.into());
        }
        Ok(Self {
            id,
            aliases,
            master,
            wrapped: wrapped.bytes.to_vec(),
        })
    }

    pub fn open(self, raw: &[u8]) -> Result<Entry> {
        let key = Arc::new(Key::new(
            raw.try_into()
                .map_err(|_| "decrypted key is incorrect length")?,
        ));
        Ok(Entry {
            id: self.id,
            aliases: self.aliases,
            key,
            master: self.master,
        })
    }
}

impl Entry {
    fn intersects(&self, other: &Self) -> bool {
        self.id == other.id || self.aliases.iter().any(|a| other.aliases.contains(a))
    }
}

#[derive(Default)]
pub struct Cache(Vec<(Instant, Entry)>);

impl Cache {
    pub fn expire(&mut self, ttl: Duration) {
        self.expire_at(ttl, Instant::now());
    }
    pub(crate) fn expire_at(&mut self, ttl: Duration, now: Instant) {
        if !ttl.is_zero() {
            // C evicts only after the configured number of milliseconds.
            self.0
                .retain(|(when, _)| now.duration_since(*when).as_millis() <= ttl.as_millis());
        }
    }
    fn insert(&mut self, entry: Entry, now: Instant) {
        self.0.retain(|(_, e)| !entry.intersects(e));
        self.0.push((now, entry));
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Request {
    Id(Id),
    Alias(String),
}

impl Request {
    fn matches(&self, e: &Entry) -> bool {
        self.selects(e.id, &e.aliases)
    }
    fn selects(&self, id: Id, aliases: &[String]) -> bool {
        match self {
            Self::Id(expected) => *expected == id,
            Self::Alias(name) => aliases.contains(name),
        }
    }
}

#[derive(Default)]
pub struct Broker {
    pending: Vec<Request>,
    aliases: HashMap<String, Id>,
    pub keys: HashMap<Id, Arc<Key>>,
    pub fetched: Vec<Entry>,
}

impl Broker {
    pub fn resolve(&self, request: &Request) -> Result<(Id, &Key)> {
        let id = match request {
            Request::Id(id) => id,
            Request::Alias(name) => self.aliases.get(name).ok_or("missing key alt name")?,
        };
        Ok((*id, self.keys.get(id).ok_or("missing key")?))
    }

    pub fn request(&mut self, cache: &Cache, request: Request) {
        // An alias lookup may have already pinned this UUID for this operation.
        if let Request::Id(id) = &request
            && self.keys.contains_key(id)
        {
            return;
        }
        if let Some((_, e)) = cache.0.iter().find(|(_, e)| request.matches(e)) {
            if let Request::Alias(name) = request {
                self.aliases.insert(name, e.id);
            }
            self.keys.insert(e.id, e.key.clone());
        } else if !self.pending.contains(&request) {
            self.pending.push(request);
        }
    }

    pub fn filter(&self) -> Option<Vec<u8>> {
        if self.pending.is_empty() {
            return None;
        }
        let mut ids = RawArrayBuf::new();
        let mut names = RawArrayBuf::new();
        for request in self.pending.iter().rev() {
            match request {
                Request::Id(id) => ids.push(uuid(*id)),
                Request::Alias(name) => names.push(name.as_str()),
            }
        }
        Some(rawdoc! {"$or":[{"_id":{"$in":ids}},{"keyAltNames":{"$in":names}}]}.into_bytes())
    }

    // Validate a vault reply before exposing a KMS request to the driver.
    pub fn accept(&mut self, id: Id, aliases: &[String], any: bool) -> Result<()> {
        if self
            .fetched
            .iter()
            .any(|old| old.id == id || aliases.iter().any(|a| old.aliases.contains(a)))
        {
            return Err("keys returned have duplicate keyAltNames or _id");
        }
        if !any && !self.pending.iter().any(|r| r.selects(id, aliases)) {
            return Err("unexpected key returned");
        }
        self.pending.retain(|r| {
            if !r.selects(id, aliases) {
                return true;
            }
            if let Request::Alias(name) = r {
                self.aliases.insert(name.clone(), id);
            }
            false
        });
        Ok(())
    }

    pub fn store(&mut self, e: Entry) {
        self.keys.insert(e.id, e.key.clone());
        self.fetched.push(e);
    }

    #[cfg(test)]
    pub fn feed(&mut self, e: Entry, any: bool) -> Result<()> {
        self.accept(e.id, &e.aliases, any)?;
        self.store(e);
        Ok(())
    }

    pub fn check_complete(&self) -> Result<()> {
        if !self.pending.is_empty() {
            return Err(
                "not all keys requested were satisfied. Verify that key vault DB/collection name was correctly specified.",
            );
        }
        Ok(())
    }
    pub fn commit(&self, cache: &mut Cache) -> Result<()> {
        self.check_complete()?;
        // A complete batch becomes visible together and ages from one instant.
        let now = Instant::now();
        for entry in &self.fetched {
            cache.insert(entry.clone(), now);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn id(doc: &Value) -> Id {
        [doc["_id"].as_u64().unwrap() as u8; 16]
    }

    fn aliases(doc: &Value) -> Vec<String> {
        doc["keyAltNames"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn reference_cache_cases() {
        // Replay the reference broker's request/reply sets using synthetic local
        // wraps. The provider flag in the mixed case is irrelevant after unwrap.
        let cases: Vec<Value> = serde_json::from_str(include_str!(
            "../../libmongocrypt/test/data/cache-tests.json"
        ))
        .unwrap();
        let backend = Backend::default();
        let providers = Providers::from([("local".into(), Provider::Local(Key::new([3; 96])))]);
        let wrapped = wrap(
            &backend,
            providers["local"].local().unwrap(),
            &Key::new([1; 96]),
        )
        .unwrap();
        let entry = |v: &Value| -> std::result::Result<Entry, String> {
            let names: RawArrayBuf = aliases(v).into_iter().collect();
            let doc = rawdoc! {"_id":uuid(id(v)),"keyAltNames":names,"masterKey":{"provider":"local"},
            "creationDate":DateTime::now(),"updateDate":DateTime::now(),"status":0,"keyMaterial":wrapped.clone()};
            let doc = KeyDocument::parse(doc.as_bytes())?;
            let raw = backend.decrypt(providers["local"].local()?, &[], &doc.wrapped)?;
            Ok(doc.open(&raw)?)
        };
        for case in cases {
            let mut cache = Cache::default();
            for item in case["cached"].as_array().unwrap() {
                cache.insert(entry(item).unwrap(), Instant::now());
            }
            let mut broker = Broker::default();
            for r in case["requests"].as_array().unwrap() {
                broker.request(
                    &cache,
                    match r["keyAltName"].as_str() {
                        Some(name) => Request::Alias(name.to_owned()),
                        None => Request::Id(id(r)),
                    },
                );
            }
            let outcome = (|| -> std::result::Result<(), String> {
                for reply in case["replies"].as_array().into_iter().flatten() {
                    broker.feed(entry(reply)?, false)?;
                }
                Ok(broker.commit(&mut cache)?)
            })();
            let expected = &case["expect"];
            if let Some(msg) = expected["errmsg"].as_str() {
                assert!(outcome.unwrap_err().contains(msg), "{case}");
            } else {
                outcome.unwrap();
                let expected = expected["cached"].as_array().unwrap();
                assert_eq!(cache.0.len(), expected.len(), "{case}");
                for v in expected {
                    assert!(
                        cache
                            .0
                            .iter()
                            .any(|(_, e)| e.id == id(v) && e.aliases == aliases(v)),
                        "{case}"
                    );
                }
            }
        }
    }

    #[test]
    fn expiry_does_not_invalidate_active_requests() {
        let mut cache = Cache::default();
        let start = Instant::now();
        cache.insert(
            Entry {
                id: [8; 16],
                aliases: vec!["x".into()],
                key: Arc::new(Key::new([1; 96])),
                master: Master::local("local"),
            },
            start,
        );
        let ttl = Duration::from_millis(10);
        let expired = start + ttl + Duration::from_millis(1);
        cache.expire_at(Duration::ZERO, expired);
        cache.expire_at(ttl, start + ttl);
        let mut active = Broker::default();
        active.request(&cache, Request::Alias("x".into()));
        cache.expire_at(ttl, expired);
        let mut next = Broker::default();
        next.request(&cache, Request::Id([8; 16]));
        assert!(next.filter().is_some());
        assert!(active.keys.contains_key(&[8; 16]));
    }

    #[test]
    fn mcgrew_reference_vector() {
        let v: Value = serde_json::from_str(include_str!(
            "../../libmongocrypt/test/data/roundtrip/mcgrew.json"
        ))
        .unwrap();
        let hex = |field: &str| -> Vec<u8> {
            let s = v[0][field].as_str().unwrap();
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let key = Key::new(hex("key").try_into().unwrap());
        assert_eq!(
            *Backend::default()
                .decrypt(&key, &hex("aad"), &hex("ciphertext"))
                .unwrap(),
            hex("plaintext")
        );
    }
}
