//! CSFLE command selection, schema discovery and driver-mediated query analysis.
use crate::{
    Bytes, Result,
    crypto::Backend,
    keys::{self, Broker, Request},
    maintenance::{self, CLEANUP, COMPACT, Maintenance},
    marking::Marked,
    shared::Analyzer,
};
use bson::{
    RawDocument, RawDocumentBuf, cstr,
    raw::{CString as BsonString, RawArray, RawArrayBuf},
    rawdoc,
};
use std::{
    collections::HashMap,
    ffi::{CStr, CString},
    sync::Mutex,
    time::{Duration, Instant},
};

type Analysis<T> = std::result::Result<T, String>;
const BAD: &str = "invalid BSON";
const QE: &str = "unsupported Queryable Encryption configuration";

#[derive(Default)]
pub struct Settings {
    pub paths: Vec<String>,
    pub override_path: Option<String>,
    pub bypass: bool,
    pub multiple: bool,
    pub with_db: bool,
    schemas: Option<HashMap<String, RawDocumentBuf>>,
    encrypted_fields: Option<HashMap<String, RawDocumentBuf>>,
}

impl Settings {
    pub fn set_encrypted_fields(&mut self, input: &[u8]) -> Result<()> {
        if self.encrypted_fields.is_some() {
            return Err("encrypted field config map already set");
        }
        let mut names = HashMap::new();
        for item in keys::document(input)?.iter() {
            let (ns, value) = item.map_err(|_| BAD)?;
            let ef = value
                .as_document()
                .ok_or("invalid encrypted field config")?;
            names.insert(ns.to_string(), ef.to_owned());
        }
        self.encrypted_fields = Some(names);
        Ok(())
    }
    pub fn conflict(&self) -> Option<&str> {
        let schemas = self.schemas.as_ref()?;
        self.encrypted_fields
            .as_ref()?
            .keys()
            .find(|name| schemas.contains_key(*name))
            .map(String::as_str)
    }
    pub fn set_map(&mut self, input: &[u8]) -> Result<()> {
        if self.schemas.is_some() {
            return Err("schema map already set");
        }
        let mut map = HashMap::new();
        for item in keys::document(input)?.iter() {
            let (ns, v) = item.map_err(|_| BAD)?;
            map.insert(
                ns.to_string(),
                v.as_document()
                    .ok_or("expected schema document")?
                    .to_owned(),
            );
        }
        self.schemas = Some(map);
        Ok(())
    }
}

#[derive(Clone, Default)]
struct Schema {
    json: Option<RawDocumentBuf>,
    encrypted: Option<RawDocumentBuf>,
    text_version: Option<i32>,
    local: bool,
}

impl Schema {
    fn qe(config: &RawDocument, local: bool) -> Analysis<Self> {
        Ok(Self {
            encrypted: Some(config.to_owned()),
            text_version: crate::text::encoding_version(config)?,
            local,
            json: None,
        })
    }
}

#[derive(Default)]
pub struct AnalysisConfig {
    settings: Settings,
    pub shared: Option<Analyzer>,
    cache: Mutex<HashMap<String, (Instant, Schema)>>,
}

impl AnalysisConfig {
    pub fn new(settings: Settings) -> Result<Self> {
        let shared = if settings.bypass {
            None
        } else {
            Analyzer::load(&settings.paths, settings.override_path.as_deref())?
        };
        Ok(Self {
            settings,
            shared,
            cache: Mutex::default(),
        })
    }
}

struct Collection {
    name: String,
    ns: String,
    schema: Option<Schema>,
    requested: bool,
}

impl Collection {
    fn encrypted(&self) -> Option<&RawDocument> {
        self.schema.as_ref()?.encrypted.as_deref()
    }

    fn has_qe(&self) -> bool {
        self.encrypted().is_some()
    }

    fn has_json(&self) -> bool {
        self.schema.as_ref().is_some_and(|s| s.json.is_some())
    }
}

fn without_info(input: &RawDocument) -> Result<RawDocumentBuf> {
    let mut out = RawDocumentBuf::new();
    for item in input.iter() {
        let (name, value) = item.map_err(|_| BAD)?;
        if name.as_str() != "encryptionInformation" {
            out.append(name, value);
        }
    }
    Ok(out)
}

enum Step {
    Handshake(Option<i32>),
    Info,
    Aliases(Vec<Request>),
    PrepareMarkings,
    Markings(bool),
    Complete,
}

pub struct Command {
    name: String,
    db: String,
    target_db: CString,
    original: Bytes,
    collections: Vec<Collection>,
    step: Step,
    // The C API guarantees old mongo_op views until context destruction.
    operations: Vec<Bytes>,
    marked: Option<Marked>,
    maintenance: Option<Maintenance>,
    translated_create: Option<RawDocumentBuf>,
    mixed_schemas: bool,
}

fn bypass(name: &str) -> bool {
    name.eq_ignore_ascii_case("ismaster")
        || matches!(
            name,
            "getMore"
                | "authenticate"
                | "getnonce"
                | "logout"
                | "abortTransaction"
                | "commitTransaction"
                | "endSessions"
                | "startSession"
                | "drop"
                | "dropDatabase"
                | "dropIndexes"
                | "killCursors"
                | "listCollections"
                | "listDatabases"
                | "listIndexes"
                | "renameCollection"
                | "ping"
                | "saslStart"
                | "saslContinue"
                | "killAllSessions"
                | "killSessions"
                | "killAllSessionsByPattern"
                | "refreshSessions"
                | "hello"
                | "buildInfo"
                | "buildinfo"
                | "getCmdLineOpts"
                | "getLog"
                | "createSearchIndexes"
                | "listSearchIndexes"
                | "dropSearchIndex"
                | "updateSearchIndex"
                | "serverStatus"
        )
}

fn pipeline(stages: &RawArray, names: &mut Vec<String>, depth: usize) -> Result<()> {
    if depth > 100 {
        return Err("pipeline exceeds maximum depth");
    }
    for stage in stages {
        let stage = stage
            .map_err(|_| BAD)?
            .as_document()
            .ok_or("invalid pipeline stage")?;
        let (kind, spec) = first(stage)?;
        match kind {
            "$lookup" | "$unionWith" => {
                let target = if kind == "$lookup" { "from" } else { "coll" };
                for item in spec.as_document().ok_or("invalid pipeline stage")?.iter() {
                    let (field, value) = item.map_err(|_| BAD)?;
                    if field.as_str() == target {
                        let name = value.as_str().ok_or("expected collection name")?;
                        if name.contains('\0') {
                            return Err("invalid collection name");
                        }
                        if !names.iter().any(|s| s == name) {
                            names.push(name.to_owned());
                        }
                    } else if field.as_str() == "pipeline" {
                        pipeline(
                            value.as_array().ok_or("invalid pipeline")?,
                            names,
                            depth + 1,
                        )?;
                    }
                }
            }
            "$facet" => {
                for item in spec.as_document().ok_or("invalid facet")?.iter() {
                    pipeline(
                        item.map_err(|_| BAD)?
                            .1
                            .as_array()
                            .ok_or("invalid facet pipeline")?,
                        names,
                        depth + 1,
                    )?;
                }
            }
            _ => (),
        }
    }
    Ok(())
}

fn first(doc: &RawDocument) -> Result<(&str, bson::RawBsonRef<'_>)> {
    let (name, val) = doc
        .iter()
        .next()
        .ok_or("unexpected empty BSON for command")?
        .map_err(|_| BAD)?;
    Ok((name.as_str(), val))
}

fn schema_from(doc: &RawDocument) -> Analysis<Schema> {
    if let Some(ef) = doc.get("encryptedFields").map_err(|_| BAD)? {
        return Schema::qe(ef.as_document().ok_or(QE)?, false);
    }
    let Some(v) = doc.get("validator").map_err(|_| BAD)? else {
        return Ok(Schema::default());
    };
    let validator = v.as_document().ok_or("invalid validator")?;
    let mut schema = Schema::default();
    for item in validator.iter() {
        let (field, value) = item.map_err(|_| BAD)?;
        if field.as_str() == "$jsonSchema" {
            if schema.json.is_some() {
                return Err("duplicate `$jsonSchema` fields found".into());
            }
            schema.json = Some(
                value
                    .as_document()
                    .ok_or("expected $jsonSchema document")?
                    .to_owned(),
            );
        }
    }
    Ok(schema)
}

impl Command {
    pub fn start(db: &str, input: &[u8], cfg: &AnalysisConfig) -> Analysis<Self> {
        if db.is_empty() || db.contains('\0') {
            return Err("invalid db".into());
        }
        if db.contains('.') {
            return Err("invalid db: must not contain a dot".into());
        }
        let doc = keys::document(input)?;
        let (name, val) = first(doc)?;
        let mut cmd = Self {
            name: name.into(),
            db: db.into(),
            target_db: CString::new(db).map_err(|_| "invalid db")?,
            original: Bytes::new(input.to_vec()),
            collections: vec![],
            step: Step::Complete,
            operations: vec![],
            marked: None,
            maintenance: None,
            translated_create: None,
            mixed_schemas: cfg
                .shared
                .as_ref()
                .is_some_and(|s| s.version() >= 0x0008_0002_0000_0000),
        };
        if bypass(name) {
            return Ok(cmd);
        }
        let (target, coll) = match name {
            "bulkWrite" => {
                let err = "failed to find namespace in `bulkWrite` command";
                let info = doc.get_array("nsInfo").map_err(|_| err)?;
                if info.get(1).map_err(|_| BAD)?.is_some() {
                    return Err("expected one namespace in `bulkWrite`, but found more than one. Only one namespace is supported.".into());
                }
                let ns = info
                    .get_document(0)
                    .map_err(|_| err)?
                    .get_str("ns")
                    .map_err(|_| err)?;
                let (db, coll) = ns
                    .split_once('.')
                    .ok_or("expected namespace to contain dot")?;
                cmd.target_db = CString::new(db).map_err(|_| "invalid db")?;
                (db, Some(coll))
            }
            "explain" => (
                db,
                first(val.as_document().ok_or("explain value is not a document")?)?
                    .1
                    .as_str(),
            ),
            "find" | "insert" | "update" | "delete" | "count" | "distinct" | "aggregate"
            | "findAndModify" | "create" | "createIndexes" | "collMod" | COMPACT | CLEANUP => {
                (db, val.as_str())
            }
            _ => return Err(format!("command not supported for auto encryption: {name}")),
        };
        let coll = coll.ok_or_else(|| {
            format!("non-collection command not supported for auto encryption: {name}")
        })?;
        if coll.is_empty() {
            return Err(format!("empty collection name on command: {name}"));
        }
        if target.is_empty() || coll.contains('\0') {
            return Err("invalid namespace".into());
        }
        let mut names = vec![coll.to_owned()];
        if name == "aggregate"
            && let Some(stages) = doc.get("pipeline").map_err(|_| BAD)?
        {
            pipeline(stages.as_array().ok_or("invalid pipeline")?, &mut names, 0)?;
        }
        if names.len() > 1 && !cfg.settings.multiple {
            return Err("aggregate includes a $lookup stage, but libmongocrypt is not configured to support encrypting a command with multiple collections".into());
        }
        cmd.collections = names
            .into_iter()
            .map(|name| Collection {
                ns: format!("{target}.{name}"),
                name,
                schema: None,
                requested: false,
            })
            .collect();
        if !cfg.settings.bypass
            && cfg.shared.is_none()
            && (cmd.collections.len() > 1 || matches!(name, "create" | "createIndexes"))
        {
            cmd.request(Step::Handshake(None), rawdoc! {"isMaster":1});
        } else {
            cmd.discover(cfg)?;
        }
        Ok(cmd)
    }

    fn request(&mut self, step: Step, doc: RawDocumentBuf) {
        self.operations.push(Bytes::new(doc.into_bytes()));
        self.step = step;
    }
    pub fn state(&self) -> Option<i32> {
        match self.step {
            Step::Handshake(_) | Step::PrepareMarkings | Step::Markings(_) => Some(2),
            Step::Info => Some(if self.name == "bulkWrite" { 8 } else { 1 }),
            Step::Aliases(_) | Step::Complete => None,
        }
    }
    pub fn db(&self) -> Result<&CStr> {
        if self.state() == Some(8) {
            Ok(&self.target_db)
        } else {
            Err("wrong state")
        }
    }
    pub fn mongo_op(&mut self) -> Analysis<&[u8]> {
        // mongocryptd schema errors are reported when the driver requests the
        // command, not when it finishes feeding collection information.
        if matches!(self.step, Step::PrepareMarkings) {
            let doc = self.analysis_command(false)?;
            self.request(Step::Markings(false), doc);
        }
        self.operations
            .last()
            .map(|b| b.as_slice())
            .ok_or_else(|| "wrong state".into())
    }
    pub fn requests(&self) -> Vec<Request> {
        if let Step::Aliases(requests) = &self.step {
            return requests.clone();
        }
        if let Some(plan) = &self.maintenance {
            return plan.requests();
        }
        self.marked
            .as_ref()
            .map(|m| m.requests().collect())
            .unwrap_or_default()
    }

    fn discover(&mut self, cfg: &AnalysisConfig) -> Analysis<()> {
        if self.collections.len() > 1
            && let Some(shared) = &cfg.shared
            && shared.version() < 0x0008_0001_0000_0000
        {
            return Err(format!(
                "Encrypting 'aggregate' requires multiple schemas. Detected crypt_shared with version {}, but need 8.1. Upgrade crypt_shared to 8.1 or newer.",
                shared.version_string().to_string_lossy()
            ));
        }
        let mut cache = cfg.cache.lock().map_err(|_| "schema cache unavailable")?;
        cache.retain(|_, (time, _)| time.elapsed() < Duration::from_secs(60));
        for coll in &mut self.collections {
            if let Some(ef) = cfg
                .settings
                .encrypted_fields
                .as_ref()
                .and_then(|map| map.get(&coll.ns))
            {
                coll.schema = Some(Schema::qe(ef, true)?);
                continue;
            }
            if matches!(self.name.as_str(), "create" | "collMod") {
                let schema = schema_from(keys::document(&self.original)?)?;
                if schema.json.is_some() || schema.encrypted.is_some() {
                    coll.schema = Some(schema);
                    continue;
                }
            }
            coll.schema = cfg
                .settings
                .schemas
                .as_ref()
                .and_then(|m| m.get(&coll.ns))
                .map(|s| Schema {
                    json: Some(s.clone()),
                    local: true,
                    ..Schema::default()
                })
                .or_else(|| cache.get(&coll.ns).map(|(_, s)| s.clone()))
                .or_else(|| (self.name == "create").then(Schema::default));
            coll.requested = coll.schema.is_none();
        }
        drop(cache);
        let missing: Vec<_> = self
            .collections
            .iter()
            .filter(|c| c.schema.is_none())
            .map(|c| c.name.as_str())
            .collect();
        if missing.is_empty() {
            return self.analyze(cfg);
        }
        if self.name == "bulkWrite" && !cfg.settings.with_db {
            return Err("Fetching remote collection information on separate databases is not supported. Try upgrading driver, or specify a local schemaMap or encryptedFieldsMap.".into());
        }
        let filter = if let [name] = missing.as_slice() {
            rawdoc! {"name":*name}
        } else {
            let names: RawArrayBuf = missing.into_iter().collect();
            rawdoc! {"name":{"$in":names}}
        };
        self.request(Step::Info, filter);
        Ok(())
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Analysis<()> {
        // A driver may already have a cached markings reply. Validate the
        // request even when it did not ask for a mongo_op view first.
        if matches!(self.step, Step::PrepareMarkings) {
            self.mongo_op()?;
        }
        let doc = RawDocument::from_bytes(bytes).map_err(|_| "malformed BSON")?;
        match &mut self.step {
            Step::Handshake(version) => {
                *version = Some(
                    doc.get_i32("maxWireVersion")
                        .map_err(|_| "expected 'maxWireVersion' to be int32.")?,
                )
            }
            Step::Info => {
                let db = self.target_db.to_string_lossy();
                let name = doc
                    .get_str("name")
                    .map_err(|_| format!("failed to find 'name' in collinfo in database: {db}"))?;
                let coll = self
                    .collections
                    .iter_mut()
                    .find(|c| c.name == name)
                    .ok_or_else(|| {
                        format!("got unexpected collinfo result for collection: {db}.{name}")
                    })?;
                if coll.schema.is_some() {
                    return Err(format!(
                        "unexpected duplicate collinfo result for collection: {}",
                        coll.ns
                    ));
                }
                if doc.get_str("type").ok() == Some("view") {
                    return Err(format!("cannot auto encrypt a view: {}", coll.ns));
                }
                let schema = match doc.get("options").map_err(|_| BAD)? {
                    Some(opts) => schema_from(keys::document(
                        opts.as_document()
                            .ok_or("invalid collection options")?
                            .as_bytes(),
                    )?)?,
                    None => Schema::default(),
                };
                // Validate before a remote response can be cached, and report
                // malformed field configurations from mongo_feed like C.
                if matches!(self.name.as_str(), COMPACT | CLEANUP)
                    && let Some(ef) = &schema.encrypted
                {
                    self.maintenance = Some(Maintenance::parse(&self.name, ef)?);
                }
                coll.schema = Some(schema);
            }
            Step::Markings(seen) => {
                if *seen {
                    return Err("duplicate marking reply".into());
                }
                let qe = self.collections.iter().any(Collection::has_qe);
                self.marked = Marked::parse(doc, qe)?;
                *seen = true;
            }
            Step::PrepareMarkings | Step::Aliases(_) | Step::Complete => {
                return Err("wrong state".into());
            }
        }
        Ok(())
    }

    pub fn done(&mut self, cfg: &AnalysisConfig) -> Analysis<()> {
        match self.step {
            Step::Handshake(Some(version)) => {
                self.mixed_schemas = version >= 27;
                if self.collections.len() > 1 && version < 26 {
                    return Err(format!(
                        "Encrypting 'aggregate' requires multiple schemas. Detected mongocryptd with wire version {version}, but need 26. Upgrade mongocryptd to 8.1 or newer."
                    ));
                }
                if version < 17 {
                    self.step = Step::Complete;
                    return Ok(());
                }
                self.discover(cfg)
            }
            Step::Info => {
                let mut cache = cfg.cache.lock().map_err(|_| "schema cache unavailable")?;
                for coll in &mut self.collections {
                    let schema = coll.schema.get_or_insert_with(Schema::default);
                    if coll.requested {
                        cache.insert(coll.ns.clone(), (Instant::now(), schema.clone()));
                    }
                }
                drop(cache);
                self.analyze(cfg)
            }
            Step::Markings(true) => {
                self.step = Step::Complete;
                Ok(())
            }
            Step::Handshake(None) | Step::PrepareMarkings | Step::Markings(false) => {
                Err("missing query analysis reply".into())
            }
            Step::Aliases(_) | Step::Complete => Err("wrong state".into()),
        }
    }

    fn analyze(&mut self, cfg: &AnalysisConfig) -> Analysis<()> {
        if matches!(self.name.as_str(), COMPACT | CLEANUP) {
            if self.maintenance.is_none() {
                let ef = self.collections[0].encrypted().ok_or_else(|| {
                    format!(
                        "expected to have encryptedFields for {} command but have none",
                        self.name
                    )
                })?;
                self.maintenance = Some(Maintenance::parse(&self.name, ef)?);
            }
            self.step = Step::Complete;
            return Ok(());
        }
        let mut aliases = Vec::new();
        for ef in self.collections.iter().filter_map(Collection::encrypted) {
            aliases.extend(maintenance::aliases(ef)?);
        }
        if !aliases.is_empty() {
            self.step = Step::Aliases(aliases);
            return Ok(());
        }
        self.run_analysis(cfg)
    }

    pub fn needs_aliases(&self) -> bool {
        matches!(self.step, Step::Aliases(_))
    }

    pub fn resolve_aliases(&mut self, cfg: &AnalysisConfig, broker: &Broker) -> Analysis<()> {
        // Translate only this command's copy: a later cache miss must look up
        // the alias again, not reuse a UUID stored in the schema cache.
        for coll in &mut self.collections {
            if let Some(ef) = &mut coll.schema.as_mut().ok_or(QE)?.encrypted {
                *ef = maintenance::resolve_info(ef, broker)?;
            }
        }
        if self.name == "create"
            && let Ok(config) = keys::document(&self.original)?.get_document("encryptedFields")
            && !maintenance::aliases(config)?.is_empty()
        {
            self.translated_create = Some(maintenance::resolve_info(config, broker)?);
        }
        self.run_analysis(cfg)
    }

    fn run_analysis(&mut self, cfg: &AnalysisConfig) -> Analysis<()> {
        if cfg.settings.bypass {
            self.step = Step::Complete;
            return Ok(());
        }
        if let Some(shared) = &cfg.shared {
            let doc = self.analysis_command(true)?;
            let reply = Bytes::new(shared.analyze(&self.collections[0].ns, doc.as_bytes())?);
            self.marked = Marked::parse(
                RawDocument::from_bytes(&reply).map_err(|_| BAD)?,
                self.collections.iter().any(Collection::has_qe),
            )?;
            self.step = Step::Complete;
        } else {
            self.step = Step::PrepareMarkings;
        }
        Ok(())
    }

    fn encryption_information(&self, broker: Option<&Broker>) -> Result<RawDocumentBuf> {
        let mut schemas = RawDocumentBuf::new();
        for coll in &self.collections {
            // A namespace without a schema participates with an empty fields array.
            // JSON validators instead travel in csfleEncryptionSchemas for analysis.
            if coll.has_json() {
                continue;
            }
            let mut fields = coll.encrypted().map(ToOwned::to_owned).unwrap_or_default();
            if fields.get("escCollection").map_err(|_| BAD)?.is_none() {
                fields.append(cstr!("escCollection"), format!("enxcol_.{}.esc", coll.name));
            }
            if fields.get("ecocCollection").map_err(|_| BAD)?.is_none() {
                fields.append(
                    cstr!("ecocCollection"),
                    format!("enxcol_.{}.ecoc", coll.name),
                );
            }
            if !coll.has_qe() {
                fields.append(cstr!("fields"), RawArrayBuf::new());
            }
            if let (Some(_), Some(broker)) = (&self.maintenance, broker) {
                fields = maintenance::resolve_info(&fields, broker)?;
            }
            if let Some(version) = coll.schema.as_ref().and_then(|s| s.text_version)
                && fields.get("strEncodeVersion").map_err(|_| BAD)?.is_none()
            {
                fields.append(cstr!("strEncodeVersion"), version);
            }
            schemas.append(
                BsonString::try_from(coll.ns.as_str()).map_err(|_| BAD)?,
                fields,
            );
        }
        Ok(rawdoc! {"type":1,"schema":schemas})
    }

    fn append_bulk_info(
        &self,
        out: &mut RawDocumentBuf,
        input: &RawDocument,
        analysis: bool,
    ) -> Result<()> {
        let entries = input.get_array("nsInfo").map_err(|_| BAD)?;
        if entries.get(1).map_err(|_| BAD)?.is_some() {
            return Err(
                "expected one namespace in `bulkWrite`, but found more than one. Only one namespace is supported.",
            );
        }
        let entry = entries
            .get_document(0)
            .map_err(|_| "expected one namespace in `bulkWrite`, but found zero.")?;
        if entry.get_str("ns").map_err(|_| BAD)? != self.collections[0].ns {
            return Err("unexpected bulkWrite namespace");
        }
        if analysis
            && entry
                .get("encryptionInformation")
                .map_err(|_| BAD)?
                .is_some()
        {
            return Err("unexpected `encryptionInformation` present in input `nsInfo`.");
        }
        let mut info = without_info(entry)?;
        info.append(
            cstr!("encryptionInformation"),
            self.encryption_information(None)?,
        );
        out.append(
            cstr!("nsInfo"),
            std::iter::once(info).collect::<RawArrayBuf>(),
        );
        Ok(())
    }

    fn analysis_command(&self, shared: bool) -> Analysis<RawDocumentBuf> {
        let original = keys::document(&self.original)?;
        let mut cmd = RawDocumentBuf::new();
        let first = &self.collections[0];
        let bulk = self.name == "bulkWrite" && !first.has_json();
        let qe = self.collections.iter().rfind(|c| c.has_qe());
        let json = self.collections.iter().rfind(|c| c.has_json());
        if let (Some(q), Some(j)) = (qe, json)
            && !self.mixed_schemas
        {
            return Err(format!(
                "Collection '{}' has an encryptedFields configured, but collection '{}' has a JSON schema configured. This is not supported on mongocryptd/crypt_shared versions below 8.2. To ignore the JSON schema, add an empty entry for '{}' to AutoEncryptionOpts.encryptedFieldsMap: \"{}\": {{ \"fields\": [] }}",
                q.name, j.name, j.name, j.name
            ));
        }
        for item in original.iter() {
            let (name, val) = item.map_err(|_| BAD)?;
            match name.as_str() {
                "$db" => (),
                "encryptedFields" if self.translated_create.is_some() => (),
                "explain" if self.name == "explain" && shared => {
                    let mut inner = without_info(val.as_document().ok_or(BAD)?)?;
                    if qe.is_some() {
                        inner.append(
                            cstr!("encryptionInformation"),
                            self.encryption_information(None)?,
                        );
                    }
                    inner.append(cstr!("$db"), self.db.as_str());
                    cmd.append(name, inner);
                }
                "nsInfo" if bulk => (),
                _ => cmd.append(name, val),
            }
        }
        if bulk {
            self.append_bulk_info(&mut cmd, original, true)?;
        } else if qe.is_some() && !(shared && self.name == "explain") {
            cmd.append(
                cstr!("encryptionInformation"),
                self.encryption_information(None)?,
            );
        }
        if self.collections.len() > 1 && (qe.is_none() || json.is_some()) {
            let mut schemas = RawDocumentBuf::new();
            for coll in &self.collections {
                if qe.is_some() && !coll.has_json() {
                    continue;
                }
                let schema = coll.schema.as_ref().ok_or("missing schema")?;
                let remote = !schema.local && schema.json.is_some();
                let json = schema.json.clone().unwrap_or_default();
                schemas.append(
                    BsonString::try_from(coll.ns.as_str()).map_err(|_| BAD)?,
                    rawdoc! {"jsonSchema":json,"isRemoteSchema":remote},
                );
            }
            cmd.append(cstr!("csfleEncryptionSchemas"), schemas);
        } else if !bulk && qe.is_none() {
            let schema = first.schema.as_ref().ok_or("missing schema")?;
            cmd.append(cstr!("jsonSchema"), schema.json.clone().unwrap_or_default());
            cmd.append(cstr!("isRemoteSchema"), !schema.local);
        }
        if let Some(config) = &self.translated_create {
            cmd.append(cstr!("encryptedFields"), config.as_ref());
        }
        if shared {
            cmd.append(cstr!("$db"), self.db.as_str());
        }
        Ok(cmd)
    }

    pub fn finish(&mut self, broker: &Broker, backend: &Backend) -> Analysis<Bytes> {
        let mut result = match self.marked.take() {
            Some(marked) => marked.finish(broker, backend)?,
            None if self.collections.iter().any(Collection::has_qe) => self.original.clone(),
            None => return Ok(std::mem::take(&mut self.original)),
        };
        if self.collections.iter().any(Collection::has_qe) {
            // Only send the locally resolved configuration to the server. Never
            // trust encryptionInformation echoed by the analyzer.
            let mut out = RawDocumentBuf::new();
            let mut fixed_fields = None;
            let converted = RawDocument::from_bytes(&result).map_err(|_| BAD)?;
            if self.name == "explain" {
                let mut inner = without_info(
                    converted
                        .get_document("explain")
                        .map_err(|_| "expected 'explain' to be document")?,
                )?;
                inner.append(
                    cstr!("encryptionInformation"),
                    self.encryption_information(None)?,
                );
                out.append(cstr!("explain"), inner);
            }
            for item in converted.iter() {
                let (name, val) = item.map_err(|_| BAD)?;
                if (self.name == "bulkWrite" && name.as_str() == "nsInfo")
                    || (self.name == "explain" && name.as_str() == "explain")
                {
                    continue;
                }
                if self.name == "create" && name.as_str() == "encryptedFields" {
                    let config = self
                        .translated_create
                        .as_deref()
                        .unwrap_or(val.as_document().ok_or(QE)?);
                    let version = self.collections[0]
                        .schema
                        .as_ref()
                        .and_then(|s| s.text_version);
                    if let Some(actual) = config.get("strEncodeVersion").map_err(|_| BAD)? {
                        let actual = actual
                            .as_i32()
                            .ok_or("expected 'strEncodeVersion' to be type int32")?;
                        if Some(actual) != version {
                            return Err(format!(
                                "'strEncodeVersion' of {actual} does not match efc->str_encode_version of {}",
                                version.unwrap_or(0)
                            ));
                        }
                    } else if let Some(v) = version {
                        let mut fixed = config.to_owned();
                        fixed.append(cstr!("strEncodeVersion"), v);
                        fixed_fields = Some(fixed);
                        continue;
                    }
                    out.append(name, config);
                    continue;
                }
                if name.as_str() != "encryptionInformation" {
                    out.append(name, val);
                }
            }
            if let Some(fields) = fixed_fields {
                out.append(cstr!("encryptedFields"), fields);
            }
            let send = if let Some(plan) = &self.maintenance {
                plan.needs_info()
            } else {
                match self.name.as_str() {
                    "create" | "collMod" | "createIndexes" => false,
                    "find" | "aggregate" | "distinct" | "count" | "insert" => {
                        has_qe_payload(out.as_bytes(), 0)?
                    }
                    _ => true,
                }
            };
            if self.name == "bulkWrite" {
                self.append_bulk_info(&mut out, converted, false)?;
            } else if send && self.name != "explain" {
                out.append(
                    cstr!("encryptionInformation"),
                    self.encryption_information(Some(broker))?,
                );
            }
            if let Some(plan) = &self.maintenance {
                plan.append_tokens(&mut out, broker, backend)?;
            }
            result = Bytes::new(out.into_bytes());
        }
        if keys::document(&self.original)?
            .get("$db")
            .map_err(|_| BAD)?
            .is_some()
            && RawDocument::from_bytes(&result)
                .map_err(|_| BAD)?
                .get("$db")
                .map_err(|_| BAD)?
                .is_none()
        {
            let mut doc = RawDocumentBuf::from_bytes(result.to_vec()).map_err(|_| BAD)?;
            doc.append(cstr!("$db"), self.db.as_str());
            return Ok(Bytes::new(doc.into_bytes()));
        }
        Ok(result)
    }
}

fn has_qe_payload(bytes: &[u8], depth: usize) -> Result<bool> {
    if depth > 100 {
        return Err(BAD);
    }
    for item in crate::automatic::elements(bytes)? {
        let (kind, _, value) = item?;
        match kind {
            3 | 4 if has_qe_payload(value, depth + 1)? => return Ok(true),
            5 if value.get(4) == Some(&6) && matches!(value.get(5), Some(4 | 5 | 10..=13 | 18)) => {
                return Ok(true);
            }
            _ => (),
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find() -> Vec<u8> {
        rawdoc! {"find":"coll","filter":{},"$db":"db"}.into_bytes()
    }

    fn collinfo(schema: &str) -> Vec<u8> {
        rawdoc! {"name":"coll","options":{"validator":{"$jsonSchema":{"prop":schema}}}}.into_bytes()
    }

    fn prop(view: &[u8]) -> &str {
        RawDocument::from_bytes(view)
            .unwrap()
            .get_document("jsonSchema")
            .unwrap()
            .get_str("prop")
            .unwrap()
    }

    #[test]
    fn cache_refresh_leaves_active_command_untouched() {
        let cfg = AnalysisConfig::default();
        let mut active = Command::start("db", &find(), &cfg).unwrap();
        active.feed(&collinfo("old")).unwrap();
        active.done(&cfg).unwrap();
        let view = active.mongo_op().unwrap();
        assert_eq!(prop(view), "old");

        // Age the entry and let a newer command refresh the cache while the
        // older command remains active, still using the schema it cloned.
        std::thread::scope(|scope| {
            scope.spawn(|| {
                cfg.cache.lock().unwrap().get_mut("db.coll").unwrap().0 -= Duration::from_secs(120);
                let mut newer = Command::start("db", &find(), &cfg).unwrap();
                assert_eq!(newer.state(), Some(1));
                newer.feed(&collinfo("new")).unwrap();
                newer.done(&cfg).unwrap();
                let mut hit = Command::start("db", &find(), &cfg).unwrap();
                assert_eq!(hit.state(), Some(2));
                assert_eq!(prop(hit.mongo_op().unwrap()), "new");
            });
        });

        // The active command keeps its original analysis view and state.
        assert_eq!(prop(view), "old");
        assert_eq!(active.state(), Some(2));
        assert_eq!(prop(active.mongo_op().unwrap()), "old");
    }
}
