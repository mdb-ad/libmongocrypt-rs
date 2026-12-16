//! Parse analyzer placeholders before requesting keys. Never submit the marked
//! command itself to the server: replace every placeholder or fail the context.
use crate::{
    Bytes, Result,
    automatic::{elements, rewrite},
    crypto::Backend,
    keys::{self, Broker, Request},
    wire::Operation,
};
use bson::{RawDocument, rawdoc, spec::BinarySubtype};

pub struct Marked {
    command: Bytes,
    values: Vec<Placeholder>,
}

enum Placeholder {
    F1(Request, Operation),
    Qe(crate::qe::Encrypt),
}

impl Marked {
    pub fn parse(reply: &RawDocument, qe: bool) -> Result<Option<Self>> {
        for field in ["schemaRequiresEncryption", "hasEncryptedPlaceholders"] {
            if reply.get_bool(field).ok() == Some(false) {
                return Ok(None);
            }
        }
        let result = reply
            .get("result")
            .map_err(|_| "malformed BSON")?
            .ok_or("malformed marking, no 'result'")?
            .as_document()
            .ok_or("malformed marking, 'result' must be a document")?;
        let mut values = Vec::new();
        collect(result.as_bytes(), 0, &mut values)?;
        // A QE analyzer can normalize predicates even without marking values.
        if values.is_empty() && !qe {
            return Ok(None);
        }
        Ok(Some(Self {
            command: Bytes::new(result.as_bytes().to_vec()),
            values,
        }))
    }

    pub fn requests(&self) -> impl Iterator<Item = Request> + '_ {
        self.values
            .iter()
            .flat_map(|p| match p {
                Placeholder::F1(r, _) => [Some(r.clone()), None],
                Placeholder::Qe(q) => [Some(Request::Id(q.index)), Some(Request::Id(q.user))],
            })
            .flatten()
    }

    pub fn finish(self, broker: &Broker, backend: &Backend) -> std::result::Result<Bytes, String> {
        let mut values = self.values.into_iter();
        let mut out = Bytes::new(Vec::with_capacity(self.command.len()));
        rewrite(&self.command, &mut out, &mut |value| {
            if !matches!(value.get(5), Some(0 | 3)) {
                return Ok(None);
            }
            match values.next().ok_or("unexpected placeholder")? {
                Placeholder::F1(request, mut op) => {
                    let (id, key) = broker.resolve(&request)?;
                    op.resolve_id(id);
                    Ok(Some(op.finish(key, backend)?))
                }
                Placeholder::Qe(op) => op.finish(broker, backend).map(Some),
            }
        })?;
        if values.next().is_some() {
            return Err("unresolved placeholder".into());
        }
        Ok(out)
    }
}

fn collect(bytes: &[u8], depth: usize, out: &mut Vec<Placeholder>) -> Result<()> {
    if depth > 100 {
        return Err("marked command exceeds maximum depth");
    }
    for element in elements(bytes)? {
        let (kind, _, value) = element?;
        match kind {
            3 | 4 => collect(value, depth + 1, out)?,
            5 if value.get(4) == Some(&6) => match value.get(5) {
                Some(0) => {
                    let (request, op) = parse(&value[6..])?;
                    out.push(Placeholder::F1(request, op));
                }
                Some(3) => out.push(Placeholder::Qe(crate::qe::Encrypt::placeholder(
                    &value[6..],
                )?)),
                Some(1 | 2 | 4..=7 | 9..=18) => (),
                _ => return Err("unsupported encrypted payload in marked command"),
            },
            _ => (),
        }
    }
    Ok(())
}

fn parse(bytes: &[u8]) -> Result<(Request, Operation)> {
    let doc = keys::document(bytes)?;
    let mut request = None;
    let mut random = None;
    let mut value = None;
    for field in doc.iter() {
        let (name, v) = field.map_err(|_| "invalid marking")?;
        match name.as_str() {
            "ki" | "ka" if request.is_some() => return Err("both 'ki' and 'ka' specified"),
            "ki" => {
                let uuid = doc.get_binary("ki").map_err(|_| "key id must be a UUID")?;
                if uuid.subtype != BinarySubtype::Uuid {
                    return Err("key id must be a UUID");
                }
                request = Some(Request::Id(
                    uuid.bytes.try_into().map_err(|_| "key id must be a UUID")?,
                ));
            }
            "ka" => {
                request = Some(Request::Alias(
                    v.as_str().ok_or("key alt name must be a UTF8")?.to_owned(),
                ))
            }
            "a" => {
                random = Some(
                    match v.as_i32().ok_or("invalid marking, 'a' must be an int32")? {
                        1 => false,
                        2 => true,
                        _ => return Err("invalid algorithm value"),
                    },
                )
            }
            "v" => value = Some(Bytes::new(rawdoc! {"v":v}.into_bytes())),
            _ => return Err("unrecognized field in marking"),
        }
    }
    let input = value.ok_or("no 'v' specified")?;
    let request = request.ok_or("neither 'ki' nor 'ka' specified")?;
    let op = Operation::encrypt([0; 16], &input, random.ok_or("no 'a' specified")?)?;
    Ok((request, op))
}
