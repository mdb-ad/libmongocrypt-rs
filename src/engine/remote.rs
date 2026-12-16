//! Driver-managed remote exchanges. Each wrap or unwrap batch may first need
//! an authentication round. Never dispatch a key job without its credentials.
use super::*;
use crate::{
    Id,
    kmip::Op,
    kms::Action,
    kms_message,
    oauth::{Grant, Identity, Scope, Token},
    provider::Target,
};
use bson::spec::BinarySubtype;
use std::{collections::HashMap, time::Instant};

pub(super) enum Job {
    Create(Master, Arc<Key>),
    Decrypt(KeyDocument),
    Rewrap(Id, Master, Arc<Key>),
}

impl Job {
    fn set_kmip_id(&mut self, id: String) -> Result<()> {
        let (Self::Create(master, _) | Self::Rewrap(_, master, _)) = self else {
            return Err("unexpected KMIP registration");
        };
        let Target::Kmip(key) = &mut master.target else {
            return Err("expected KMIP master key");
        };
        key.id = Some(id);
        Ok(())
    }
    fn parts(&self) -> (&Master, bool, &[u8]) {
        match self {
            Self::Create(master, key) | Self::Rewrap(_, master, key) => (master, true, &key[..]),
            Self::Decrypt(doc) => (&doc.master, false, &doc.wrapped),
        }
    }
}

#[derive(Default)]
pub(super) struct Batch {
    pub(super) pending: Vec<Job>,
    tokens: HashMap<Scope, Token>,
    auth: Vec<(Scope, Arc<Child>)>,
    jobs: Vec<(Arc<Child>, Job)>,
}

fn wrapped(data: crate::Bytes) -> Result<Binary> {
    if data.len() < 96 {
        return Err("key material not expected length");
    }
    Ok(Binary {
        subtype: BinarySubtype::Generic,
        bytes: data.to_vec(),
    })
}

fn update(id: Id, master: &Master, material: Binary) -> RawDocumentBuf {
    rawdoc! {"keyMaterial":material,"masterKey":master.document(),"_id":keys::uuid(id)}
}

impl Context {
    pub(super) fn provider(&self, name: &str) -> Result<&Provider> {
        self.credentials
            .get(name)
            .or_else(|| self.client.providers.get(name))
            .filter(|p| !p.deferred())
            .ok_or("unconfigured KMS provider")
    }

    pub(super) fn await_keys(&mut self) {
        self.phase = if self.credentials.is_empty()
            && self.client.providers.values().any(Provider::deferred)
        {
            Phase::Credentials
        } else {
            Phase::Keys
        };
    }

    pub fn provide(&mut self, bytes: &[u8]) -> Result<()> {
        if !matches!(self.phase, Phase::Credentials) {
            return Err("wrong state");
        }
        let providers = keys::providers(bytes).map_err(|e| {
            self.detail = Some(e);
            "invalid KMS providers"
        })?;
        if providers.is_empty()
            || providers.iter().any(|(name, p)| {
                p.deferred()
                    || !self
                        .client
                        .providers
                        .get(name)
                        .is_some_and(Provider::deferred)
            })
        {
            return Err("invalid on-demand KMS credentials");
        }
        self.credentials = providers;
        if self.work.is_none() {
            self.start_create()
        } else {
            self.phase = Phase::Keys;
            Ok(())
        }
    }

    pub(super) fn dispatch(&mut self) -> Result<()> {
        for job in &self.batch.pending {
            let (master, _, _) = job.parts();
            let Target::Cloud(key) = &master.target else {
                continue;
            };
            let scope = key.scope(&master.name)?;
            if self.batch.tokens.contains_key(&scope)
                || self.batch.auth.iter().any(|(s, _)| s == &scope)
            {
                continue;
            }
            let Provider::Cloud(identity) = self.provider(&master.name)? else {
                return Err("expected OAuth provider");
            };
            let token = match identity {
                Identity::Bearer(token) => Some(token.clone()),
                _ if self.credentials.contains_key(&master.name) => None,
                _ => self.client.tokens.get(&scope, Instant::now())?,
            };
            if let Some(token) = token {
                self.batch.tokens.insert(scope, token);
            } else {
                let message = match kms_message::authenticate(
                    identity,
                    &scope.domain,
                    &self.client.backend,
                ) {
                    Ok(message) => message,
                    Err(e) => {
                        self.detail = Some(e);
                        return Err("OAuth request construction failed");
                    }
                };
                let child = Child::request(
                    &master.name,
                    identity.authority()?,
                    message,
                    key.protocol(),
                    Action::Auth,
                    self.client.retry,
                )?;
                self.batch.auth.push((scope, Arc::new(child)));
            }
        }
        if self.batch.auth.is_empty() {
            self.issue_keys()?;
        }
        self.phase = Phase::Kms;
        Ok(())
    }

    fn issue_keys(&mut self) -> Result<()> {
        for job in std::mem::take(&mut self.batch.pending) {
            let (master, encrypt, data) = job.parts();
            let child = match (&master.target, self.provider(&master.name)?) {
                (Target::Kmip(key), Provider::Kmip(default)) => {
                    let endpoint = key.endpoint.as_deref().unwrap_or(default);
                    let id = key.id.as_deref();
                    let op = match (id, encrypt, key.delegated) {
                        (None, false, _) => return Err("KMIP key malformed, no keyId present"),
                        (None, true, false) => Op::Register,
                        (None, true, true) => Op::Create,
                        (Some(_), _, false) => Op::Get,
                        (Some(_), true, true) => Op::Encrypt,
                        (Some(_), false, true) => Op::Decrypt,
                    };
                    // The registered SecretData is a fresh KEK, never the DEK.
                    let mut secret = Key::new([0; 96]);
                    let input = match op {
                        Op::Register => {
                            self.client.backend.random(&mut secret[..])?;
                            &secret[..]
                        }
                        Op::Encrypt | Op::Decrypt => data,
                        _ => &[],
                    };
                    Child::kmip(&master.name, endpoint, op, id, input)?
                }
                (Target::Aws(_), Provider::Aws(creds)) => {
                    Child::new(master, creds, encrypt, data, self.client.retry)?
                }
                (Target::Cloud(key), Provider::Cloud(_)) => {
                    let token = self
                        .batch
                        .tokens
                        .get(&key.scope(&master.name)?)
                        .ok_or("authentication failed, no oauth token")?;
                    let message =
                        kms_message::cloud_key(key, token, encrypt, data).map_err(|e| {
                            self.detail = Some(e);
                            "KMS request construction failed"
                        })?;
                    let action = if encrypt {
                        Action::Encrypt
                    } else {
                        Action::Decrypt
                    };
                    Child::request(
                        &master.name,
                        key.authority(),
                        message,
                        key.protocol(),
                        action,
                        self.client.retry,
                    )?
                }
                _ => return Err("incompatible KMS provider"),
            };
            self.batch.jobs.push((Arc::new(child), job));
        }
        self.batch.tokens.clear();
        Ok(())
    }

    fn finish_auth(&mut self) -> Result<()> {
        let mut grants = Vec::new();
        for (scope, child) in std::mem::take(&mut self.batch.auth) {
            let body = child.result().map_err(|e| {
                self.detail = Some(e);
                "OAuth request failed"
            })?;
            let grant = Grant::parse(&body, Instant::now())?;
            self.batch.tokens.insert(scope.clone(), grant.token.clone());
            if !self.credentials.contains_key(&scope.provider) {
                grants.push((scope, grant));
            }
        }
        self.client.tokens.publish(grants)?;
        self.issue_keys()
    }

    pub fn next_kms(&self) -> Result<Option<*const Child>> {
        if !matches!(self.phase, Phase::Kms) {
            return Err("wrong state");
        }
        Ok(self
            .batch
            .auth
            .iter()
            .map(|(_, child)| child)
            .chain(self.batch.jobs.iter().map(|(child, _)| child))
            .find(|child| child.issue())
            .map(Arc::as_ptr))
    }

    pub(super) fn start_rewrap(&mut self) -> Result<()> {
        let mut docs = Vec::new();
        for entry in &self.broker.fetched {
            let master = self.opts.provider.as_ref().unwrap_or(&entry.master);
            if !master.is_local() {
                self.batch
                    .pending
                    .push(Job::Rewrap(entry.id, master.clone(), entry.key.clone()));
            } else {
                let kek = self
                    .client
                    .providers
                    .get(&master.name)
                    .ok_or("unconfigured KMS provider")?
                    .local()?;
                docs.push(update(
                    entry.id,
                    master,
                    keys::wrap(&self.client.backend, kek, &entry.key)?,
                ));
            }
        }
        self.work = Some(Work::Rewrap(docs));
        if self.batch.pending.is_empty() {
            self.phase = Phase::Ready;
        } else {
            self.dispatch()?;
        }
        Ok(())
    }

    pub fn kms_done(&mut self) -> Result<()> {
        if !matches!(self.phase, Phase::Kms) {
            return Err("wrong state");
        }
        if !self.batch.auth.is_empty() {
            return self.finish_auth();
        }
        let first = self.batch.jobs.first().ok_or("empty KMS batch")?;
        let decrypt = matches!(first.1, Job::Decrypt(_));
        // No cache publication or finalization until every response succeeded.
        for (child, mut job) in std::mem::take(&mut self.batch.jobs) {
            let data = child.result().map_err(|msg| {
                self.detail = Some(msg);
                "KMS request failed"
            })?;
            let data = match child.kmip_op()? {
                Some(Op::Register | Op::Create) => {
                    let id =
                        std::str::from_utf8(&data).map_err(|_| "invalid KMIP UniqueIdentifier")?;
                    job.set_kmip_id(id.to_owned())?;
                    let endpoint = child.endpoint.to_str().map_err(|_| "invalid endpoint")?;
                    let activate =
                        Child::kmip(&job.parts().0.name, endpoint, Op::Activate, Some(id), &[])?;
                    self.batch.jobs.push((Arc::new(activate), job));
                    continue;
                }
                Some(Op::Activate) => {
                    self.batch.pending.push(job);
                    continue;
                }
                Some(Op::Get) => {
                    let kek = Key::new(
                        data.as_slice()
                            .try_into()
                            .map_err(|_| "KMIP SecretData must be 96 bytes")?,
                    );
                    let (_, encrypt, input) = job.parts();
                    if encrypt {
                        Bytes::new(self.client.backend.encrypt(&kek, &[], input, true)?)
                    } else {
                        self.client.backend.decrypt(&kek, &[], input)?
                    }
                }
                _ => data,
            };
            match job {
                Job::Create(master, _) => {
                    self.opts.provider = Some(master);
                    self.work = Some(Work::Create(wrapped(data)?));
                }
                Job::Decrypt(doc) => self.broker.store(doc.open(&data)?),
                Job::Rewrap(id, master, _) => {
                    let Some(Work::Rewrap(docs)) = &mut self.work else {
                        return Err("wrong state");
                    };
                    docs.push(update(id, &master, wrapped(data)?));
                }
            }
        }
        // Activation and final wrap/get use distinct driver-visible rounds.
        if !self.batch.pending.is_empty() {
            self.issue_keys()?;
        }
        if !self.batch.jobs.is_empty() {
            return Ok(());
        }
        if decrypt {
            self.complete_keys()
        } else {
            self.phase = Phase::Ready;
            Ok(())
        }
    }
}
