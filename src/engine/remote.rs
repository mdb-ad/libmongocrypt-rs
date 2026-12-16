//! Driver-managed AWS exchanges. A rewrap may require two distinct rounds:
//! first decrypt all source keys, then encrypt under the target master key.
use super::*;
use crate::Id;
use bson::spec::BinarySubtype;

pub(super) enum Job {
    Create,
    Decrypt(KeyDocument),
    Rewrap(Id, Master),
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
    pub(super) fn needs_credentials(&self) -> bool {
        self.credentials.is_none()
            && matches!(self.client.providers.get("aws"), Some(Provider::Aws(None)))
    }

    pub(super) fn await_keys(&mut self) {
        self.phase = if self.needs_credentials() {
            Phase::Credentials
        } else {
            Phase::Keys
        };
    }

    pub fn provide(&mut self, bytes: &[u8]) -> Result<()> {
        if !matches!(self.phase, Phase::Credentials) {
            return Err("wrong state");
        }
        let mut providers = keys::providers(bytes).map_err(|e| {
            self.detail = Some(e);
            "invalid KMS providers"
        })?;
        let Some(Provider::Aws(Some(creds))) = providers.remove("aws") else {
            return Err("aws credentials unset");
        };
        self.credentials = Some(creds);
        if self.work.is_none() {
            self.start_create()
        } else {
            self.phase = Phase::Keys;
            Ok(())
        }
    }

    pub(super) fn aws_child(
        &self,
        master: &Master,
        encrypt: bool,
        data: &[u8],
    ) -> Result<Arc<Child>> {
        let creds = match self.client.providers.get(&master.name) {
            Some(Provider::Aws(Some(c))) => c,
            Some(Provider::Aws(None)) => {
                self.credentials.as_ref().ok_or("aws credentials unset")?
            }
            _ => return Err("unconfigured KMS provider"),
        };
        Ok(Arc::new(Child::new(
            master,
            creds,
            encrypt,
            data,
            self.client.retry,
        )?))
    }

    pub fn next_kms(&self) -> Result<Option<*const Child>> {
        if !matches!(self.phase, Phase::Kms) {
            return Err("wrong state");
        }
        Ok(self
            .jobs
            .iter()
            .find(|(child, _)| child.issue())
            .map(|(child, _)| Arc::as_ptr(child)))
    }

    pub(super) fn start_rewrap(&mut self) -> Result<()> {
        let mut docs = Vec::new();
        for entry in &self.broker.fetched {
            let master = self.opts.provider.as_ref().unwrap_or(&entry.master);
            if master.aws.is_some() {
                let child = self.aws_child(master, true, &entry.key[..])?;
                self.jobs
                    .push((child, Job::Rewrap(entry.id, master.clone())));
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
        self.phase = if self.jobs.is_empty() {
            Phase::Ready
        } else {
            Phase::Kms
        };
        Ok(())
    }

    pub fn kms_done(&mut self) -> Result<()> {
        if !matches!(self.phase, Phase::Kms) || self.jobs.is_empty() {
            return Err("wrong state");
        }
        let decrypt = matches!(self.jobs[0].1, Job::Decrypt(_));
        // No cache publication or finalization until every response succeeded.
        for (child, job) in std::mem::take(&mut self.jobs) {
            let data = child.result().map_err(|msg| {
                self.detail = Some(msg);
                "KMS request failed"
            })?;
            match job {
                Job::Create => self.work = Some(Work::Create(wrapped(data)?)),
                Job::Decrypt(doc) => self.broker.store(doc.open(&data)?),
                Job::Rewrap(id, master) => {
                    let Some(Work::Rewrap(docs)) = &mut self.work else {
                        return Err("wrong state");
                    };
                    docs.push(update(id, &master, wrapped(data)?));
                }
            }
        }
        if decrypt {
            self.complete_keys()
        } else {
            self.phase = Phase::Ready;
            Ok(())
        }
    }
}
