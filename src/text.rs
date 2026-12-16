//! QE String options and token sets. The original string is encrypted by the
//! common insert path; only search tokens use its folded representation.
use crate::{
    Bytes, Key, Result,
    crypto::Backend,
    keys,
    qe::{binary, compaction_token},
    qe_tokens::TextRoots,
    text_fold,
    text_sets::{self, Set},
};
use bson::{RawBsonRef, RawDocument, RawDocumentBuf, cstr, raw::RawArrayBuf, rawdoc};
use zeroize::Zeroizing;

const BAD: &str = "invalid text search specification";

/// Version 1 is the only format accepted for non-preview string indexes.
/// Older servers require the field to be omitted for unrelated QE schemas.
pub fn encoding_version(config: &RawDocument) -> std::result::Result<Option<i32>, String> {
    let mut version = match config.get("strEncodeVersion").map_err(|_| BAD)? {
        Some(v) => match v
            .as_i32()
            .ok_or("expected 'strEncodeVersion' to be type int32")?
        {
            1 => Some(1),
            n => return Err(format!("'strEncodeVersion' of {n} is not supported")),
        },
        None => None,
    };
    let Some(fields) = config.get("fields").map_err(|_| BAD)? else {
        return Ok(version);
    };
    for field in fields.as_array().ok_or(BAD)? {
        let field = field.map_err(|_| BAD)?.as_document().ok_or(BAD)?;
        let mut check = |query: RawBsonRef<'_>| -> std::result::Result<(), String> {
            let name = query
                .as_document()
                .ok_or(BAD)?
                .get_str("queryType")
                .map_err(|_| BAD)?;
            if Kind::query(name.as_bytes()).is_some() {
                version = Some(1);
            }
            for replacement in ["prefix", "suffix", "substring"] {
                let old = format!("{replacement}Preview");
                if name.eq_ignore_ascii_case(&old) {
                    let path = field.get_str("path").map_err(|_| BAD)?;
                    return Err(format!(
                        "Cannot use field '{path}' with '{old}' queries. '{old}' is unsupported. Use '{replacement}' instead."
                    ));
                }
            }
            Ok(())
        };
        match field.get("queries").map_err(|_| BAD)? {
            Some(RawBsonRef::Array(queries)) => {
                for query in queries {
                    check(query.map_err(|_| BAD)?)?;
                }
            }
            Some(q) => check(q)?,
            None => (),
        }
    }
    Ok(version)
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Kind {
    Exact = 1,
    Substring = 2,
    Suffix = 3,
    Prefix = 4,
}

impl Kind {
    pub fn query(name: &[u8]) -> Option<Self> {
        [
            (b"substring".as_slice(), Self::Substring),
            (b"suffix", Self::Suffix),
            (b"prefix", Self::Prefix),
        ]
        .into_iter()
        .find_map(|(s, k)| s.eq_ignore_ascii_case(name).then_some(k))
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub min: usize,
    pub max: usize,
    pub mlen: Option<usize>,
}

impl Limits {
    fn parse(input: &RawDocument, kind: Kind, explicit: bool) -> Result<Self> {
        let doc = keys::document(input.as_bytes())?;
        let (min_key, max_key, length_key) = if explicit {
            ("strMinQueryLength", "strMaxQueryLength", "strMaxLength")
        } else {
            ("lb", "ub", "mlen")
        };
        let positive = |name: &str| {
            doc.get_i32(name)
                .ok()
                .filter(|v| *v > 0)
                .map(|v| v as usize)
                .ok_or(BAD)
        };
        let min = positive(min_key)?;
        let max = positive(max_key)?;
        let mlen = if kind == Kind::Substring {
            Some(positive(length_key)?)
        } else {
            None
        };
        if max < min
            || mlen.is_some_and(|m| m < max)
            || doc.iter().count() != 2 + usize::from(mlen.is_some())
        {
            return Err(BAD);
        }
        Ok(Self { min, max, mlen })
    }

    fn spec(self) -> RawDocumentBuf {
        let mut doc = RawDocumentBuf::new();
        if let Some(m) = self.mlen {
            doc.append(cstr!("mlen"), m as i32);
        }
        doc.append(cstr!("ub"), self.max as i32);
        doc.append(cstr!("lb"), self.min as i32);
        doc
    }
}

#[derive(Clone, Copy)]
pub struct Params {
    case_fold: bool,
    diacritic_fold: bool,
    substring: Option<Limits>,
    suffix: Option<Limits>,
    prefix: Option<Limits>,
}

impl Params {
    pub fn explicit(bytes: &[u8]) -> Result<Self> {
        Self::parse(keys::document(bytes)?, true)
    }
    pub fn placeholder(doc: &RawDocument) -> Result<Self> {
        Self::parse(keys::document(doc.as_bytes())?, false)
    }
    fn parse(doc: &RawDocument, explicit: bool) -> Result<Self> {
        let flag = |name: &str| doc.get_bool(name).map_err(|_| BAD);
        let (case_fold, diacritic_fold) = if explicit {
            (
                !flag("caseSensitive")
                    .map_err(|_| "Error parsing TextOpts: 'caseSensitive' is required")?,
                !flag("diacriticSensitive")
                    .map_err(|_| "Error parsing TextOpts: 'diacriticSensitive' is required")?,
            )
        } else {
            (flag("casef")?, flag("diacf")?)
        };
        let limits = |key: &str, kind| -> Result<Option<Limits>> {
            doc.get(key)
                .map_err(|_| BAD)?
                .map(|v| Limits::parse(v.as_document().ok_or(BAD)?, kind, explicit))
                .transpose()
        };
        let substring = limits(
            if explicit { "substring" } else { "substr" },
            Kind::Substring,
        )?;
        let prefix = limits("prefix", Kind::Prefix)?;
        let suffix = limits("suffix", Kind::Suffix)?;
        if explicit {
            if substring.is_some() && (prefix.is_some() || suffix.is_some()) {
                return Err(
                    "Error parsing TextOpts: Cannot specify 'substring' with 'prefix' or 'suffix'",
                );
            }
            let count = [substring, prefix, suffix].iter().flatten().count();
            if count == 0 {
                return Err(
                    "Error parsing TextOpts: One of 'prefix', 'suffix', or 'substring' is required",
                );
            }
            if doc.iter().count() != count + 2 {
                return Err(BAD);
            }
        }
        Ok(Self {
            case_fold,
            diacritic_fold,
            substring,
            suffix,
            prefix,
        })
    }
    pub fn query_kind(&self) -> Result<Kind> {
        match (self.substring, self.suffix, self.prefix) {
            (Some(_), None, None) => Ok(Kind::Substring),
            (None, Some(_), None) => Ok(Kind::Suffix),
            (None, None, Some(_)) => Ok(Kind::Prefix),
            (None, None, None) => Ok(Kind::Exact),
            _ => Err(
                "Text search query specification cannot contain multiple query type specifications",
            ),
        }
    }

    fn folded(&self, raw: &[u8]) -> Result<Zeroizing<String>> {
        let s = string(raw)?;
        Ok(Zeroizing::new(text_fold::fold(
            s,
            self.case_fold,
            self.diacritic_fold,
        )))
    }

    pub fn find(
        &self,
        raw: &[u8],
        kind: Kind,
        index: &Key,
        cm: i64,
        backend: &Backend,
    ) -> std::result::Result<RawDocumentBuf, String> {
        let folded = self.folded(raw)?;
        let (name, spec, limits) = match kind {
            Kind::Exact => (cstr!("e"), cstr!(""), None),
            Kind::Substring => (cstr!("s"), cstr!("ss"), self.substring),
            Kind::Suffix => (cstr!("u"), cstr!("fs"), self.suffix),
            Kind::Prefix => (cstr!("p"), cstr!("ps"), self.prefix),
        };
        if kind != Kind::Exact {
            let limits = limits.ok_or("missing requested string query specification")?;
            let n = folded.chars().count();
            if n == 0 {
                return Err(
                    "StrQuery: string value cannot be empty for substring, suffix, or prefix queries".into(),
                );
            }
            if n < limits.min {
                return Err(format!(
                    "StrQuery: string value was shorter than the minimum query length for this field after folding -- folded codepoint len: {n}, min query len: {}",
                    limits.min
                ));
            }
            if n > limits.max {
                return Err(format!(
                    "StrQuery: string value was longer than the maximum query length for this field after folding -- folded codepoint len: {n}, max query len: {}",
                    limits.max
                ));
            }
        }
        let roots = TextRoots::new(index, kind, backend)?;
        let [d, s, l] = roots.derive(&encoded(folded.as_bytes())?, None, backend)?;
        let mut ts = RawDocumentBuf::new();
        ts.append(name, rawdoc! {"d":binary(d),"s":binary(s),"l":binary(l)});
        let mut out = rawdoc! {"ts":ts,"cm":cm,"cf":self.case_fold,"df":self.diacritic_fold};
        if let Some(limits) = limits {
            out.append(spec, limits.spec());
        }
        Ok(out)
    }

    pub fn insert(
        &self,
        raw: &[u8],
        index: &Key,
        ecoc: &[u8; 32],
        k: u64,
        backend: &Backend,
    ) -> Result<RawDocumentBuf> {
        if self.substring.is_none() && self.suffix.is_none() && self.prefix.is_none() {
            return Err(
                "FLE2TextSearchInsertSpec is missing a substring, suffix, or prefix index specification",
            );
        }
        let original = string(raw)?;
        let folded = self.folded(raw)?;
        let substr = text_sets::generate(original, &folded, Kind::Substring, self.substring)?;
        let suffix = text_sets::generate(original, &folded, Kind::Suffix, self.suffix)?;
        let prefix = text_sets::generate(original, &folded, Kind::Prefix, self.prefix)?;
        let total = 1 + substr.len() + suffix.len() + prefix.len();
        if total > 0xff_ffff || total * 180 + raw.len() > 16 * 1024 * 1024 {
            return Err("text token set exceeds BSON size limit");
        }
        let tokens = InsertTokens {
            index,
            ecoc,
            k,
            backend,
        };
        let exact = tokens.token(
            &TextRoots::new(index, Kind::Exact, backend)?,
            folded.as_bytes(),
            total as u32,
        )?;
        // Padding is a single non-UTF8 sentinel string repeated to reach the
        // required size. Reuse the entire token set, including its IV.
        let mut padding = Bytes::new(Vec::with_capacity(folded.len() + 1));
        padding.extend_from_slice(folded.as_bytes());
        padding.push(0xff);
        let s = tokens.array(Kind::Substring, substr, &padding)?;
        let u = tokens.array(Kind::Suffix, suffix, &padding)?;
        let p = tokens.array(Kind::Prefix, prefix, &padding)?;
        Ok(rawdoc! {"e":exact,"s":s,"u":u,"p":p})
    }
}

fn string(raw: &[u8]) -> Result<&str> {
    // wire::value already validated the BSON type, length and terminator.
    let s = raw.get(4..).and_then(|v| v.strip_suffix(&[0])).ok_or(BAD)?;
    if s.len() > 16 * 1024 * 1024 || s.contains(&0) {
        return Err("invalid text search string");
    }
    std::str::from_utf8(s).map_err(|_| BAD)
}

// Token inputs include the string's BSON length and trailing NUL, even for
// padding strings which cannot be represented as a Rust str.
fn encoded(value: &[u8]) -> Result<Bytes> {
    let n = i32::try_from(value.len() + 1).map_err(|_| BAD)?;
    let mut out = Bytes::new(Vec::with_capacity(value.len() + 5));
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(value);
    out.push(0);
    Ok(out)
}

struct InsertTokens<'a> {
    index: &'a Key,
    ecoc: &'a [u8; 32],
    k: u64,
    backend: &'a Backend,
}
impl InsertTokens<'_> {
    fn token(&self, roots: &TextRoots, value: &[u8], msize: u32) -> Result<RawDocumentBuf> {
        let [d, s, l] = roots.derive(&encoded(value)?, Some(self.k), self.backend)?;
        let p = compaction_token(self.ecoc, &s, &msize.to_le_bytes()[..3], self.backend)?;
        Ok(rawdoc! {"d":binary(d),"s":binary(s),"l":binary(l),"p":p})
    }
    fn array(&self, kind: Kind, set: Set<'_>, padding: &[u8]) -> Result<RawArrayBuf> {
        let mut out = RawArrayBuf::new();
        if set.len() == 0 {
            return Ok(out);
        }
        let roots = TextRoots::new(self.index, kind, self.backend)?;
        for value in set.values {
            out.push(self.token(&roots, value, 0)?);
        }
        if set.padding > 0 {
            let token = self.token(&roots, padding, 0)?;
            for _ in 0..set.padding {
                out.push(token.as_ref() as &RawDocument);
            }
        }
        Ok(out)
    }
}
