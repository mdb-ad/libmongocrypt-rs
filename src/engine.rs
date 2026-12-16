use crate::{
    Bytes, Id, Key, Result,
    automatic::Automatic,
    command::{AnalysisConfig, Command},
    crypto::Backend,
    keys::{self, Broker, Cache, KeyDocument, Provider, Providers, Request},
    kms::Child,
    oauth,
    provider::{self, Master},
    qe,
    wire::Operation,
};
use bson::{Binary, RawDocumentBuf, raw::RawArrayBuf, rawdoc};
mod remote;
#[cfg(all(test, cache_loom))]
use loom::sync::Mutex;
use remote::{Batch, Job};
#[cfg(not(all(test, cache_loom)))]
use std::sync::Mutex;
use std::{sync::Arc, time::Duration};

#[cfg(all(test, cache_loom))]
mod cache_loom;

pub struct Client {
    pub analysis: AnalysisConfig,
    providers: Providers,
    backend: Backend,
    cache: Mutex<Cache>,
    ttl: Duration,
    pub retry: bool,
    tokens: oauth::Cache,
}

impl Client {
    pub fn new(providers: Providers, backend: Backend, ttl: u64, analysis: AnalysisConfig) -> Self {
        Self {
            analysis,
            providers,
            backend,
            cache: Mutex::default(),
            ttl: Duration::from_millis(ttl),
            retry: false,
            tokens: oauth::Cache::default(),
        }
    }
}

#[derive(Default)]
enum Phase {
    #[default]
    Options,
    Analyze(i32),
    Keys,
    Credentials,
    Kms,
    Ready,
    Done,
}
enum Work {
    Command,
    Explicit(Operation),
    Queryable(qe::Encrypt),
    Auto(Automatic),
    Create(Binary),
    Rewrap(Vec<RawDocumentBuf>),
}

#[derive(Clone, Copy, PartialEq)]
enum Index {
    Unindexed,
    Equality,
    Range,
    String,
}

#[derive(Clone, Copy, PartialEq)]
enum Query {
    Equality,
    Range,
    Text(crate::text::Kind),
}

impl Query {
    fn index(self) -> Index {
        match self {
            Self::Equality => Index::Equality,
            Self::Range => Index::Range,
            Self::Text(_) => Index::String,
        }
    }
}

#[derive(Default)]
struct Options {
    random: Option<bool>,
    indexed: Option<Index>,
    index_id: Option<Id>,
    contention: Option<i64>,
    query: Option<Query>,
    range: Option<crate::range::Params>,
    text: Option<crate::text::Params>,
    id: Option<Id>,
    names: Vec<String>,
    material: Option<Key>,
    provider: Option<Master>,
    endpoint: Option<String>,
}

pub struct Context {
    command: Option<Box<Command>>,
    pub detail: Option<String>,
    client: Arc<Client>,
    phase: Phase,
    opts: Options,
    work: Option<Work>,
    broker: Broker,
    credentials: Providers,
    batch: Batch,
    // Independent allocations: a later finalize must not invalidate mongo_op.
    filters: Vec<Vec<u8>>,
    result: Bytes,
}

impl Context {
    pub fn new(client: Arc<Client>) -> Self {
        Self {
            command: None,
            detail: None,
            client,
            phase: Phase::Options,
            opts: Options::default(),
            work: None,
            broker: Broker::default(),
            credentials: Providers::new(),
            batch: Batch::default(),
            filters: Vec::new(),
            result: Bytes::default(),
        }
    }
    pub fn state(&self) -> Result<i32> {
        match self.phase {
            Phase::Analyze(state) => Ok(state),
            Phase::Options => Err("ctx NULL or uninitialized"),
            Phase::Keys => Ok(3),
            Phase::Kms => Ok(4),
            Phase::Credentials => Ok(7),
            Phase::Ready => Ok(5),
            Phase::Done => Ok(6),
        }
    }
    fn options(&self) -> Result<()> {
        if matches!(self.phase, Phase::Options) {
            Ok(())
        } else {
            Err("cannot set options after init")
        }
    }
    pub fn set_id(&mut self, bytes: &[u8]) -> Result<()> {
        self.options()?;
        if self.opts.id.is_some() {
            return Err("option already set");
        }
        self.opts.id = Some(bytes.try_into().map_err(|_| "expected 16 byte UUID")?);
        Ok(())
    }
    pub fn set_algorithm(&mut self, algorithm: &[u8]) -> Result<()> {
        self.options()?;
        if self.opts.random.is_some() || self.opts.indexed.is_some() {
            return Err("already set algorithm");
        }
        for (name, kind) in [
            (b"Indexed".as_slice(), Index::Equality),
            (b"Unindexed", Index::Unindexed),
            (b"Range", Index::Range),
            (b"String", Index::String),
        ] {
            if algorithm.eq_ignore_ascii_case(name) {
                self.opts.indexed = Some(kind);
                return Ok(());
            }
        }
        self.opts.random = Some(
            if algorithm.eq_ignore_ascii_case(b"AEAD_AES_256_CBC_HMAC_SHA_512-Deterministic") {
                false
            } else if algorithm.eq_ignore_ascii_case(b"AEAD_AES_256_CBC_HMAC_SHA_512-Random") {
                true
            } else {
                return Err("unsupported algorithm string");
            },
        );
        Ok(())
    }
    pub fn set_alias(&mut self, input: &[u8]) -> Result<()> {
        self.options()?;
        let doc = keys::document(input)?;
        if doc.iter().count() != 1 {
            return Err("unrecognized field, only keyAltName expected");
        }
        let name = doc
            .get_str("keyAltName")
            .map_err(|_| "keyAltName expected to be UTF8")?
            .to_owned();
        if self.opts.names.contains(&name) {
            return Err("duplicate keyAltNames found");
        }
        self.opts.names.push(name);
        Ok(())
    }
    pub fn set_index(&mut self, bytes: &[u8]) -> Result<()> {
        self.options()?;
        if self.opts.index_id.is_some() {
            return Err("option already set");
        }
        self.opts.index_id = Some(bytes.try_into().map_err(|_| "expected 16 byte UUID")?);
        Ok(())
    }
    pub fn set_contention(&mut self, n: i64) -> Result<()> {
        self.options()?;
        self.opts.contention = Some(n);
        Ok(())
    }
    pub fn set_query(&mut self, query: &[u8]) -> Result<()> {
        self.options()?;
        self.opts.query = Some(if query.eq_ignore_ascii_case(b"equality") {
            Query::Equality
        } else if query.eq_ignore_ascii_case(b"range") {
            Query::Range
        } else if let Some(kind) = crate::text::Kind::query(query) {
            Query::Text(kind)
        } else {
            return Err("unsupported query type");
        });
        Ok(())
    }
    pub fn set_range(&mut self, bytes: &[u8]) -> Result<()> {
        self.options()?;
        if self.opts.range.is_some() {
            return Err("RangeOpts already set");
        }
        self.opts.range = Some(crate::range::Params::explicit(bytes)?);
        Ok(())
    }
    pub fn set_text(&mut self, bytes: &[u8]) -> Result<()> {
        self.options()?;
        if self.opts.text.is_some() {
            return Err("TextOpts already set");
        }
        self.opts.text = Some(crate::text::Params::explicit(bytes)?);
        Ok(())
    }
    fn qe_options(&self) -> bool {
        self.opts.indexed.is_some()
            || self.opts.index_id.is_some()
            || self.opts.contention.is_some()
            || self.opts.query.is_some()
            || self.opts.range.is_some()
            || self.opts.text.is_some()
    }
    pub fn set_material(&mut self, input: &[u8]) -> Result<()> {
        self.options()?;
        if self.opts.material.is_some() {
            return Err("keyMaterial already set");
        }
        let doc = keys::document(input)?;
        if doc.iter().count() != 1 {
            return Err("unrecognized field, only keyMaterial expected");
        }
        let bytes = doc
            .get_binary("keyMaterial")
            .map_err(|_| "keyMaterial must be binary data")?
            .bytes;
        self.opts.material = Some(Key::new(
            bytes
                .try_into()
                .map_err(|_| "keyMaterial should have length 96")?,
        ));
        Ok(())
    }
    pub fn set_kek(&mut self, input: &[u8]) -> Result<()> {
        let master = Master::parse(input).map_err(|e| {
            self.detail = Some(e);
            "invalid master key"
        })?;
        self.set_provider(master)
    }
    pub fn set_endpoint(&mut self, input: &str) -> Result<()> {
        self.options()?;
        let target = match &mut self.opts.provider {
            Some(master) => master.aws_endpoint()?,
            None => &mut self.opts.endpoint,
        };
        if target.is_some() {
            return Err("already set masterkey endpoint");
        }
        *target = Some(provider::endpoint(input).map_err(|e| {
            self.detail = Some(e);
            "Invalid endpoint"
        })?);
        Ok(())
    }
    pub fn set_provider(&mut self, mut master: Master) -> Result<()> {
        self.options()?;
        if self.opts.provider.is_some() {
            return Err("master key already set");
        }
        if let Some(endpoint) = self.opts.endpoint.take()
            && master.aws_endpoint()?.replace(endpoint).is_some()
        {
            return Err("already set masterkey endpoint");
        }
        self.opts.provider = Some(master);
        Ok(())
    }
    fn no_selector(&self) -> Result<()> {
        if self.opts.id.is_some() || !self.opts.names.is_empty() {
            return Err("key id and alt name prohibited");
        }
        if self.opts.random.is_some() || self.qe_options() {
            return Err("algorithm prohibited");
        }
        Ok(())
    }
    // Resolve each round against one cache snapshot. Release the mutex before
    // building BSON, calling the analyzer or invoking any driver callback.
    fn request_keys(&mut self, requests: impl IntoIterator<Item = Request>) -> Result<bool> {
        {
            let mut cache = self.client.cache.lock().map_err(|_| "cache unavailable")?;
            cache.expire(self.client.ttl);
            for request in requests {
                self.broker.request(&cache, request);
            }
        }
        if let Some(filter) = self.broker.filter() {
            self.filters.push(filter);
            self.await_keys();
            return Ok(true);
        }
        Ok(false)
    }

    fn begin(&mut self, work: Work, requests: impl IntoIterator<Item = Request>) -> Result<()> {
        self.work = Some(work);
        if self.request_keys(requests)? {
            return Ok(());
        }
        self.keys_available()
    }

    fn keys_available(&mut self) -> Result<()> {
        if let Some(cmd) = &mut self.command
            && cmd.needs_aliases()
        {
            self.broker.fetched.clear();
            cmd.resolve_aliases(&self.client.analysis, &self.broker)
                .map_err(|e| {
                    self.detail = Some(e);
                    "command analysis failed"
                })?;
            return self.advance();
        }
        // QE indexed ciphertexts reveal the user UUID only after the index
        // envelope is opened. Resolve from this operation, cache, then vault.
        if let Some(Work::Auto(doc)) = &mut self.work {
            let more = doc.open_servers(&self.broker.keys, &self.client.backend)?;
            if !more.is_empty() {
                self.broker.fetched.clear();
                if self.request_keys(more.into_iter().map(Request::Id))? {
                    return Ok(());
                }
            }
        }
        self.phase = Phase::Ready;
        Ok(())
    }
    pub fn init(&mut self, input: &[u8], decrypt: bool) -> Result<()> {
        self.init_value(input, decrypt, false)
    }
    pub fn expression(&mut self, input: &[u8]) -> Result<()> {
        self.init_value(input, false, true)
    }
    fn init_value(&mut self, input: &[u8], decrypt: bool, expression: bool) -> Result<()> {
        self.options()?;
        if self.opts.provider.is_some() || self.opts.material.is_some() {
            return Err("master key or key material prohibited");
        }
        if decrypt {
            self.no_selector()?;
            let (kind, raw) = crate::wire::value(input)?;
            if kind != 5 {
                return Err("invalid msg, 'v' must contain a binary");
            }
            let subtype = raw.get(4).ok_or("malformed bson")?;
            if *subtype != 6 {
                self.detail = Some(format!(
                    "decryption expected BSON binary subtype 6, got {subtype}"
                ));
                return Err("expected encrypted binary");
            }
            let tag = *raw
                .get(5)
                .ok_or("unsupported FLE blob subtype: expected non-empty payload")?;
            if !crate::wire::decryptable(tag) {
                self.detail = Some(format!("unsupported FLE blob subtype: {tag}"));
                return Err("unsupported FLE blob subtype");
            }
            return self.auto(input);
        }
        if expression && self.opts.query != Some(Query::Range) {
            return Err("EncryptExpression may only be used for range queries.");
        }
        if !expression && self.opts.query == Some(Query::Range) {
            return Err("Encrypt may not be used for range queries. Use EncryptExpression.");
        }
        if self.opts.range.is_some() && self.opts.indexed != Some(Index::Range) {
            return Err("range options require range algorithm");
        }
        if self.opts.text.is_some() && self.opts.indexed != Some(Index::String) {
            return Err("cannot set string opts without string index type");
        }
        if let Some(indexed) = self.opts.indexed {
            if !self.opts.names.is_empty() {
                return Err("cannot set both key alt name and index type");
            }
            let user = self
                .opts
                .id
                .ok_or("either key id or key alt name required")?;
            let index = self.opts.index_id.unwrap_or(user);
            let mode = if indexed != Index::Unindexed {
                if self
                    .opts
                    .query
                    .is_some_and(|query| query.index() != indexed)
                {
                    return Err("query type does not match index type");
                }
                let max = self.opts.contention.ok_or(if indexed == Index::Range {
                    "contention factor is required for range indexed algorithm"
                } else if indexed == Index::String {
                    "contention factor is required for string algorithm"
                } else {
                    "contention factor is required for indexed algorithm"
                })?;
                if !(0..i64::MAX).contains(&max) {
                    let reason = if max < 0 {
                        "non-negative"
                    } else {
                        "< INT64_MAX"
                    };
                    self.detail = Some(format!(
                        "Error validating contention: contention must be {reason}, got: {max}"
                    ));
                    return Err("invalid contention factor");
                }
                if indexed == Index::Range {
                    let opts = Box::new(
                        self.opts
                            .range
                            .ok_or("range opts are required for range indexed algorithm")?,
                    );
                    if expression {
                        qe::Mode::Expression(max, opts)
                    } else {
                        qe::Mode::RangeInsert(max, opts)
                    }
                } else if indexed == Index::String {
                    let opts = Box::new(
                        self.opts
                            .text
                            .ok_or("string opts are required for string algorithm")?,
                    );
                    if let Some(Query::Text(kind)) = self.opts.query {
                        qe::Mode::TextFind(max, opts, kind)
                    } else {
                        qe::Mode::TextInsert(max, opts)
                    }
                } else if self.opts.query.is_some() {
                    qe::Mode::Find(max)
                } else {
                    qe::Mode::Insert(max)
                }
            } else {
                if self.opts.contention.is_some() {
                    return Err("cannot set contention factor with no index type");
                }
                if self.opts.query.is_some() {
                    return Err("cannot set query type with no index type");
                }
                qe::Mode::Unindexed
            };
            let op = qe::Encrypt::new(user, index, mode, input)?;
            return self.begin(Work::Queryable(op), [Request::Id(user), Request::Id(index)]);
        }
        if self.opts.index_id.is_some() {
            return Err("cannot set both algorithm and index key id");
        }
        if self.opts.contention.is_some() {
            return Err("cannot set both algorithm and contention factor");
        }
        if self.opts.query.is_some() {
            return Err("cannot set both algorithm and query type");
        }
        let (request, op) = {
            let request = match (self.opts.id, self.opts.names.as_slice()) {
                (Some(id), []) => Request::Id(id),
                (None, [name]) => Request::Alias(name.clone()),
                (None, []) => return Err("either key id or key alt name required"),
                (Some(_), _) => return Err("cannot have both key id and key alt name"),
                _ => return Err("cannot have multiple key alt names"),
            };
            let random = self.opts.random.ok_or("algorithm or index type required")?;
            (
                request,
                Operation::encrypt(self.opts.id.unwrap_or_default(), input, random)?,
            )
        };
        self.begin(Work::Explicit(op), [request])
    }
    pub fn auto(&mut self, input: &[u8]) -> Result<()> {
        self.options()?;
        self.no_selector()?;
        if self.opts.provider.is_some() || self.opts.material.is_some() {
            return Err("master key or key material prohibited");
        }
        let op = Automatic::parse(input)?;
        let ids = op.ids().to_vec();
        self.begin(Work::Auto(op), ids.into_iter().map(Request::Id))
    }
    pub fn encrypt_command(&mut self, db: &str, input: &[u8]) -> Result<()> {
        self.options()?;
        self.no_selector()?;
        if self.opts.provider.is_some() || self.opts.material.is_some() {
            return Err("master key or key material prohibited");
        }
        let cmd = Command::start(db, input, &self.client.analysis).map_err(|e| {
            self.detail = Some(e);
            "command initialization failed"
        })?;
        self.command = Some(Box::new(cmd));
        self.advance()
    }
    fn advance(&mut self) -> Result<()> {
        let cmd = self.command.as_ref().ok_or("missing command")?;
        if let Some(state) = cmd.state() {
            self.phase = Phase::Analyze(state);
            Ok(())
        } else {
            self.begin(Work::Command, cmd.requests())
        }
    }
    pub fn mongo_db(&self) -> Result<&std::ffi::CStr> {
        self.command.as_ref().ok_or("wrong state")?.db()
    }
    pub fn datakey(&mut self) -> Result<()> {
        self.options()?;
        if self.opts.id.is_some() || self.opts.random.is_some() || self.qe_options() {
            return Err("unexpected data key option");
        }
        let master = self.opts.provider.as_ref().ok_or("master key required")?;
        if self
            .client
            .providers
            .get(&master.name)
            .is_some_and(Provider::deferred)
        {
            self.phase = Phase::Credentials;
            return Ok(());
        }
        self.start_create()
    }

    fn start_create(&mut self) -> Result<()> {
        let master = self.opts.provider.as_ref().ok_or("master key required")?;
        let key = if let Some(key) = self.opts.material.take() {
            key
        } else {
            let mut key = Key::new([0; 96]);
            self.client.backend.random(&mut key[..])?;
            key
        };
        if !master.is_local() {
            self.batch
                .pending
                .push(Job::Create(master.clone(), Arc::new(key)));
            self.dispatch()?;
        } else {
            let kek = self
                .client
                .providers
                .get(&master.name)
                .ok_or("unconfigured KMS provider")?
                .local()?;
            self.work = Some(Work::Create(keys::wrap(&self.client.backend, kek, &key)?));
            self.phase = Phase::Ready;
        }
        Ok(())
    }
    pub fn rewrap(&mut self, filter: &[u8]) -> Result<()> {
        self.options()?;
        self.no_selector()?;
        if self.opts.material.is_some() {
            return Err("key material prohibited");
        }
        keys::document(filter)?;
        self.filters.push(filter.to_vec());
        self.work = Some(Work::Rewrap(Vec::new()));
        self.await_keys();
        Ok(())
    }
    pub fn mongo_op(&mut self) -> Result<&[u8]> {
        if matches!(self.phase, Phase::Analyze(_)) {
            return self
                .command
                .as_mut()
                .ok_or("wrong state")?
                .mongo_op()
                .map_err(|msg| {
                    self.detail = Some(msg);
                    "command analysis failed"
                });
        }
        if !matches!(self.phase, Phase::Keys) {
            return Err("wrong state");
        }
        self.filters
            .last()
            .map(Vec::as_slice)
            .ok_or("missing filter")
    }
    pub fn feed(&mut self, input: &[u8]) -> Result<()> {
        if matches!(self.phase, Phase::Analyze(_)) {
            return self
                .command
                .as_mut()
                .ok_or("wrong state")?
                .feed(input)
                .map_err(|e| {
                    self.detail = Some(e);
                    "command response failed"
                });
        }
        if !matches!(self.phase, Phase::Keys) {
            return Err("wrong state");
        }
        let doc = KeyDocument::parse(input).map_err(|e| {
            self.detail = Some(e);
            "invalid key document"
        })?;
        if self.batch.pending.iter().any(|job| matches!(job,Job::Decrypt(old) if old.id==doc.id || old.aliases.iter().any(|a|doc.aliases.contains(a)))) {
            return Err("keys returned have duplicate keyAltNames or _id");
        }
        self.broker.accept(
            doc.id,
            &doc.aliases,
            matches!(self.work, Some(Work::Rewrap(_))),
        )?;
        if !doc.master.is_local() {
            self.provider(&doc.master.name)?;
            if let provider::Target::Kmip(key) = &doc.master.target {
                if key.id.is_none() {
                    return Err("KMIP key malformed, no keyId present");
                }
                if key.delegated && doc.wrapped.len() < 16 {
                    return Err("Error getting IV from key material");
                }
            }
            self.batch.pending.push(Job::Decrypt(doc));
        } else {
            let kek = self
                .client
                .providers
                .get(&doc.master.name)
                .ok_or("unconfigured KMS provider")?
                .local()?;
            let raw = self.client.backend.decrypt(kek, &[], &doc.wrapped)?;
            self.broker.store(doc.open(&raw)?);
        }
        Ok(())
    }
    pub fn done(&mut self) -> Result<()> {
        if matches!(self.phase, Phase::Analyze(_)) {
            self.command
                .as_mut()
                .ok_or("wrong state")?
                .done(&self.client.analysis)
                .map_err(|e| {
                    self.detail = Some(e);
                    "command analysis failed"
                })?;
            return self.advance();
        }
        if !matches!(self.phase, Phase::Keys) {
            return Err("wrong state");
        }
        self.broker.check_complete()?;
        if !self.batch.pending.is_empty() {
            // C prepends vault responses to its list of returned keys.
            self.batch.pending.reverse();
            return self.dispatch();
        }
        self.complete_keys()
    }
    fn complete_keys(&mut self) -> Result<()> {
        if matches!(self.work, Some(Work::Rewrap(_))) {
            if self.broker.fetched.is_empty() {
                self.phase = Phase::Done;
                return Ok(());
            }
            return self.start_rewrap();
        } else {
            let mut cache = self.client.cache.lock().map_err(|_| "cache unavailable")?;
            self.broker.commit(&mut cache)?;
        }
        self.keys_available()
    }
    pub fn finalize(&mut self) -> Result<&[u8]> {
        if !matches!(self.phase, Phase::Ready) {
            return Err("wrong state");
        }
        let backend = &self.client.backend;
        self.result = match self.work.take().ok_or("missing operation")? {
            Work::Command => self
                .command
                .as_mut()
                .ok_or("missing command")?
                .finish(&self.broker, backend)
                .map_err(|msg| {
                    self.detail = Some(msg);
                    "command finalization failed"
                })?,
            Work::Explicit(mut op) => {
                let (id, key) = self.broker.keys.iter().next().ok_or("missing key")?;
                op.resolve_id(*id);
                op.finish(key, backend)?
            }
            Work::Auto(op) => op.finish(&self.broker.keys, backend)?,
            Work::Queryable(op) => op.finish(&self.broker, backend).map_err(|msg| {
                self.detail = Some(msg);
                "queryable encryption failed"
            })?,
            Work::Create(wrapped) => keys::create(
                backend,
                wrapped,
                &self.opts.names,
                self.opts.provider.as_ref().ok_or("master key required")?,
            )?,
            Work::Rewrap(docs) => {
                let docs: RawArrayBuf = docs.into_iter().collect();
                Bytes::new(rawdoc! {"v":docs}.into_bytes())
            }
        };
        self.phase = Phase::Done;
        Ok(&self.result)
    }
}
