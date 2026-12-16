//! QE range v2 payloads. Explicit expressions and analyzer-generated
//! placeholders share the same interval normalization and token generation.
use crate::{
    Bytes, Key, Result,
    crypto::Backend,
    keys,
    qe::{binary, encrypted_tokens},
    qe_tokens::Tokens,
    range_decimal, range_encoding, range_prefix,
};
use bson::{
    Binary, RawBsonRef as Value, RawDocument, RawDocumentBuf, cstr,
    raw::{CString, RawArrayBuf},
    rawdoc,
    spec::BinarySubtype,
};
use std::sync::atomic::{AtomicI32, Ordering};

const INVALID: &str = "invalid range options";
const EXPR: &str = "invalid range expression";
static PAYLOAD_ID: AtomicI32 = AtomicI32::new(0);

// These five BSON types are all inline scalars. Reject borrowed data instead
// of keeping a pointer into the driver's transient range-options buffer.
type Number = Value<'static>;
type PayloadResult<T> = std::result::Result<T, String>;

fn diagnostic(v: Number) -> Result<String> {
    Ok(match v {
        Value::Int32(n) => n.to_string(),
        Value::Int64(n) => n.to_string(),
        Value::DateTime(n) => n.timestamp_millis().to_string(),
        Value::Decimal128(n) => range_decimal::diagnostic(n)?,
        Value::Double(n) if n.is_finite() => {
            // C %g uses six significant digits and switches notation based on
            // the exponent *after* rounding.
            let sci = format!("{n:.5e}");
            let (mantissa, exponent) = sci.split_once('e').ok_or(INVALID)?;
            let exp: i32 = exponent.parse().map_err(|_| INVALID)?;
            if !(-4..6).contains(&exp) {
                let m = mantissa.trim_end_matches('0').trim_end_matches('.');
                format!("{m}e{exp:+03}")
            } else {
                let fixed = format!("{n:.*}", (5 - exp) as usize);
                if fixed.contains('.') {
                    fixed.trim_end_matches('0').trim_end_matches('.').into()
                } else {
                    fixed
                }
            }
        }
        _ => return Err(INVALID),
    })
}

fn number(v: Value<'_>) -> Result<Number> {
    Ok(match v {
        Value::Int32(n) => Value::Int32(n),
        Value::Int64(n) => Value::Int64(n),
        Value::DateTime(n) => Value::DateTime(n),
        Value::Double(n) => Value::Double(n),
        Value::Decimal128(n) => Value::Decimal128(n),
        _ => return Err("unsupported range value type"),
    })
}

fn field<'a>(doc: &'a RawDocument, name: &str) -> Result<Value<'a>> {
    doc.get(name).map_err(|_| INVALID)?.ok_or(INVALID)
}
fn opt_int(doc: &RawDocument, name: &str) -> Result<Option<i32>> {
    doc.get(name)
        .map_err(|_| INVALID)?
        .map(|v| v.as_i32().filter(|n| *n >= 0).ok_or(INVALID))
        .transpose()
}

#[derive(Clone, Copy)]
pub struct Params {
    min: Option<Number>,
    max: Option<Number>,
    sparsity: i64,
    precision: Option<i32>,
    trim: Option<i32>,
}

impl Params {
    pub fn explicit(bytes: &[u8]) -> Result<Self> {
        let doc = keys::document(bytes)?;
        for item in doc.iter() {
            if !matches!(
                item.map_err(|_| INVALID)?.0.as_str(),
                "min" | "max" | "sparsity" | "trimFactor" | "precision"
            ) {
                return Err(INVALID);
            }
        }
        let sparsity = doc
            .get("sparsity")
            .map_err(|_| INVALID)?
            .map(|v| v.as_i64().ok_or(INVALID))
            .transpose()?
            .unwrap_or(2);
        let options = Self::parse(doc, sparsity, false)?;
        let float = matches!(options.min, Some(Value::Double(_) | Value::Decimal128(_)));
        if float != options.precision.is_some() {
            return Err("floating point range bounds require precision");
        }
        Ok(options)
    }

    pub fn parse(doc: &RawDocument, sparsity: i64, find: bool) -> Result<Self> {
        let (lo, hi) = if find {
            ("indexMin", "indexMax")
        } else {
            ("min", "max")
        };
        let min = doc.get(lo).map_err(|_| INVALID)?.map(number).transpose()?;
        let max = doc.get(hi).map_err(|_| INVALID)?.map(number).transpose()?;
        if min.map(|v| v.element_type()) != max.map(|v| v.element_type()) || sparsity <= 0 {
            return Err(INVALID);
        }
        let precision = opt_int(doc, "precision")?;
        let trim = opt_int(doc, "trimFactor")?;
        Ok(Self {
            min,
            max,
            sparsity,
            precision,
            trim,
        })
    }

    fn domain(self, sample: Number) -> Result<Domain> {
        let (min, max) = match (self.min, self.max, sample) {
            (Some(lo), Some(hi), _) => (lo, hi),
            (None, None, Value::Double(_)) => (Value::Double(-f64::MAX), Value::Double(f64::MAX)),
            (None, None, Value::Decimal128(_)) => (
                Value::Decimal128(range_decimal::extreme(true)),
                Value::Decimal128(range_decimal::extreme(false)),
            ),
            _ => return Err("range min and max required for this type"),
        };
        Ok(Domain {
            options: self,
            min,
            max,
        })
    }

    pub fn append_edges(
        self,
        doc: &mut RawDocumentBuf,
        plain: &[u8],
        index: &Key,
        k: u64,
        backend: &Backend,
    ) -> PayloadResult<()> {
        let input = RawDocument::from_bytes(plain).map_err(|_| INVALID)?;
        let v = number(field(input, "v")?)?;
        let domain = self.domain(v)?;
        let (value, max) = domain.encode(v)?;
        let edges = range_prefix::edges(value, max, self.sparsity as u64, self.trim)?;
        let bits = max.ilog2() as usize + 1;
        let mut g = RawArrayBuf::new();
        for edge in edges {
            let tokens = Tokens::derive(index, edge.as_bytes(), Some(k), backend)?;
            let is_leaf = edge != "root" && edge.len() == bits;
            let p = encrypted_tokens(&tokens, Some(is_leaf), backend)?;
            g.push(rawdoc! {"d":binary(tokens.d),"s":binary(tokens.s),"l":binary(tokens.l),"p":p});
        }
        doc.append(cstr!("g"), g);
        Ok(domain.append(doc, max)?)
    }
}

#[derive(Clone, Copy)]
struct Domain {
    options: Params,
    min: Number,
    max: Number,
}
impl Domain {
    fn encode(self, v: Number) -> PayloadResult<(u128, u128)> {
        if v.element_type() != self.min.element_type() {
            return Err("range bounds must match the index type".into());
        }
        let encoded = match (v, self.min, self.max) {
            (Value::Decimal128(v), Value::Decimal128(lo), Value::Decimal128(hi)) => {
                range_decimal::encode(v, lo, hi, self.options.precision)
            }
            _ => range_encoding::encode(v, self.min, self.max, self.options.precision),
        };
        match encoded {
            Err(msg @ (range_encoding::INVALID_BOUNDS | range_encoding::OUT_OF_RANGE)) => {
                let mut detail = format!(
                    "{msg}, got min: {}, max: {}",
                    diagnostic(self.min)?,
                    diagnostic(self.max)?
                );
                if msg == range_encoding::OUT_OF_RANGE {
                    detail.push_str(&format!(", value: {}", diagnostic(v)?));
                }
                Err(detail)
            }
            other => Ok(other?),
        }
    }

    fn append(self, doc: &mut RawDocumentBuf, max: u128) -> Result<()> {
        doc.append(cstr!("sp"), self.options.sparsity);
        if let Some(p) = self.options.precision {
            doc.append(cstr!("pn"), p);
        }
        doc.append(
            cstr!("tf"),
            range_prefix::trim_factor(max, self.options.trim)?,
        );
        doc.append(cstr!("mn"), self.min);
        doc.append(cstr!("mx"), self.max);
        Ok(())
    }
}

/// Order two range values of the same BSON type. Decimal128 is compared via
/// its total order (`mc_getTypeInfoDecimal128` normalizes through the same
/// ordering in the reference implementation).
fn cmp_values(a: &Number, b: &Number) -> Result<std::cmp::Ordering> {
    Ok(match (a, b) {
        (Value::Int32(x), Value::Int32(y)) => x.cmp(y),
        (Value::Int64(x), Value::Int64(y)) => x.cmp(y),
        (Value::DateTime(x), Value::DateTime(y)) => x.cmp(y),
        (Value::Double(x), Value::Double(y)) => x
            .partial_cmp(y)
            .ok_or("NaN is not supported in range bounds")?,
        (Value::Decimal128(x), Value::Decimal128(y)) => {
            range_decimal::ordered(*x)?.cmp(&range_decimal::ordered(*y)?)
        }
        _ => return Err("range bounds must match the index type"),
    })
}

#[derive(Clone, Copy)]
struct Interval {
    domain: Domain,
    lower: Option<(Number, bool)>,
    upper: Option<(Number, bool)>,
}
impl Interval {
    /// `CHECK_BOUNDS` from `mc-range-mincover.c`: the query interval must lie
    /// within the indexed domain `[min, max]`, with strict inequalities for
    /// excluded endpoints. Diagnostics match the C library so drivers surface
    /// identical error text.
    fn check_bounds(
        &self,
        lower: Number,
        include_lower: bool,
        upper: Number,
        include_upper: bool,
    ) -> PayloadResult<()> {
        let (min, max) = (self.domain.min, self.domain.max);
        use std::cmp::Ordering::{Equal, Less};
        match cmp_values(&upper, &min)? {
            Less => {
                return Err(format!(
                    "Upper bound ({}) must be greater than or equal to the range minimum ({})",
                    diagnostic(upper)?,
                    diagnostic(min)?
                ));
            }
            Equal if !include_upper => {
                return Err(format!(
                    "Upper bound ({}) must be greater than the range minimum ({}) if upper bound is excluded from range",
                    diagnostic(upper)?,
                    diagnostic(min)?
                ));
            }
            _ => (),
        }
        match cmp_values(&max, &lower)? {
            Less => {
                return Err(format!(
                    "Lower bound ({}) must be less than or equal to the range maximum ({})",
                    diagnostic(lower)?,
                    diagnostic(max)?
                ));
            }
            Equal if !include_lower => {
                return Err(format!(
                    "Lower bound ({}) must be less than the range maximum ({}) if lower bound is excluded from range",
                    diagnostic(lower)?,
                    diagnostic(max)?
                ));
            }
            _ => (),
        }
        Ok(())
    }

    fn cover(self) -> PayloadResult<(Vec<String>, u128)> {
        let (lower, include_lower) = self.lower.unwrap_or((self.domain.min, true));
        let (upper, include_upper) = self.upper.unwrap_or((self.domain.max, true));
        self.check_bounds(lower, include_lower, upper, include_upper)?;
        let (lo, max) = self.domain.encode(lower)?;
        let (hi, other) = self.domain.encode(upper)?;
        if max != other {
            return Err(INVALID.into());
        }
        let lo = lo.checked_add(u128::from(!include_lower)).ok_or(EXPR)?;
        let hi = hi.checked_sub(u128::from(!include_upper)).ok_or(EXPR)?;
        let opts = self.domain.options;
        Ok((
            range_prefix::mincover(lo, hi, max, opts.sparsity as u64, opts.trim)?,
            max,
        ))
    }
}

pub struct Find {
    id: i32,
    first: i32,
    second: Option<i32>,
    interval: Option<Interval>,
}
impl Find {
    pub fn parse(doc: &RawDocument, sparsity: i64) -> Result<Self> {
        let id = doc.get_i32("payloadId").map_err(|_| EXPR)?;
        let first = doc.get_i32("firstOperator").map_err(|_| EXPR)?;
        let second = opt_int(doc, "secondOperator")?;
        if !(1..=4).contains(&first) || second.is_some_and(|v| !(1..=4).contains(&v)) {
            return Err(EXPR);
        }
        let interval = if let Some(info) = doc.get("edgesInfo").map_err(|_| EXPR)? {
            let info = info.as_document().ok_or(EXPR)?;
            let opts = Params::parse(info, sparsity, true)?;
            let domain = opts.domain(opts.min.ok_or(EXPR)?)?;
            let endpoint = |key: &str, included: &str| -> Result<Option<(Number, bool)>> {
                let value = number(field(info, key)?)?;
                let inc = info.get_bool(included).map_err(|_| EXPR)?;
                Ok(if matches!(value,Value::Double(x) if x.is_infinite()) {
                    None
                } else {
                    Some((value, inc))
                })
            };
            Some(Interval {
                domain,
                lower: endpoint("lowerBound", "lbIncluded")?,
                upper: endpoint("upperBound", "ubIncluded")?,
            })
        } else {
            None
        };
        Ok(Self {
            id,
            first,
            second,
            interval,
        })
    }

    pub fn payload(&self, index: &Key, cm: i64, backend: &Backend) -> PayloadResult<Binary> {
        let mut doc = RawDocumentBuf::new();
        let mut parameters = None;
        if let Some(interval) = self.interval {
            let (cover, max) = interval.cover()?;
            let mut g = RawArrayBuf::new();
            for edge in cover {
                let tokens = Tokens::derive(index, edge.as_bytes(), None, backend)?;
                g.push(rawdoc! {"d":binary(tokens.d),"s":binary(tokens.s),"l":binary(tokens.l)});
            }
            doc.append(cstr!("payload"), rawdoc! {"g":g,"cm":cm});
            parameters = Some((interval.domain, max));
        }
        doc.append(cstr!("payloadId"), self.id);
        doc.append(cstr!("firstOperator"), self.first);
        if let Some(second) = self.second {
            doc.append(cstr!("secondOperator"), second);
        }
        if let Some((domain, max)) = parameters {
            domain.append(&mut doc, max)?;
        }
        let mut bytes = vec![13];
        bytes.extend_from_slice(doc.as_bytes());
        Ok(Binary {
            subtype: BinarySubtype::Encrypted,
            bytes,
        })
    }
}

fn one(doc: &RawDocument) -> Result<(&str, Value<'_>)> {
    let mut items = doc.iter();
    let (name, value) = items.next().ok_or(EXPR)?.map_err(|_| EXPR)?;
    if items.next().is_some() {
        return Err(EXPR);
    }
    Ok((name.as_str(), value))
}

const OPS: [&str; 4] = ["$gt", "$gte", "$lt", "$lte"];

// An expression contains one or two clauses. Only the first carries the
// mincover; a matching payloadId links the second (stub) to the first.
pub fn expression(
    bytes: &[u8],
    opts: Params,
    index: &Key,
    cm: i64,
    backend: &Backend,
) -> PayloadResult<Bytes> {
    let (name, and) = one(RawDocument::from_bytes(bytes).map_err(|_| EXPR)?)?;
    if name != "$and" {
        return Err(EXPR.into());
    }
    let mut target = None;
    let mut operators = Vec::new();
    let (mut lower, mut upper) = (None, None);
    for clause in and.as_array().ok_or(EXPR)? {
        let (name, val) = one(clause.map_err(|_| EXPR)?.as_document().ok_or(EXPR)?)?;
        let (path, op, x, agg) = if OPS.contains(&name) {
            let args = val.as_array().ok_or(EXPR)?;
            if args.get(2).map_err(|_| EXPR)?.is_some() {
                return Err(EXPR.into());
            }
            (
                args.get_str(0).map_err(|_| EXPR)?,
                name,
                args.get(1).map_err(|_| EXPR)?.ok_or(EXPR)?,
                true,
            )
        } else {
            let (op, x) = one(val.as_document().ok_or(EXPR)?)?;
            (name, op, x, false)
        };
        if target
            .replace((path, agg))
            .is_some_and(|old| old != (path, agg))
        {
            return Err(EXPR.into());
        }
        let code = OPS.iter().position(|&s| s == op).ok_or(EXPR)? as i32 + 1;
        let side = if code <= 2 { &mut lower } else { &mut upper };
        if side.replace((number(x)?, code % 2 == 0)).is_some() {
            return Err(EXPR.into());
        }
        operators.push(code);
    }
    let (path, agg) = target.ok_or(EXPR)?;
    let sample = lower.or(upper).ok_or(EXPR)?.0;
    let interval = Interval {
        domain: opts.domain(sample)?,
        lower,
        upper,
    };
    let id = PAYLOAD_ID.update(Ordering::Relaxed, Ordering::Relaxed, |i| {
        i.checked_add(1).unwrap_or(0)
    });
    let mut find = Find {
        id,
        first: operators[0],
        second: operators.get(1).copied(),
        interval: Some(interval),
    };
    let mut clauses = RawArrayBuf::new();
    for code in operators {
        let op = CString::try_from(OPS[code as usize - 1]).map_err(|_| EXPR)?;
        let value = find.payload(index, cm, backend)?;
        let mut item = RawDocumentBuf::new();
        if agg {
            let mut args = RawArrayBuf::new();
            args.push(path);
            args.push(value);
            item.append(op, args);
        } else {
            let mut inner = RawDocumentBuf::new();
            inner.append(op, value);
            item.append(CString::try_from(path).map_err(|_| EXPR)?, inner);
        }
        clauses.push(item);
        find.interval = None;
    }
    Ok(Bytes::new(rawdoc! {"v":{"$and":clauses}}.into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(min: Number, max: Number) -> Domain {
        Domain {
            options: Params {
                min: Some(min),
                max: Some(max),
                sparsity: 2,
                precision: None,
                trim: None,
            },
            min,
            max,
        }
    }

    fn cover(
        domain: Domain,
        lower: Option<(Number, bool)>,
        upper: Option<(Number, bool)>,
    ) -> PayloadResult<(Vec<String>, u128)> {
        Interval {
            domain,
            lower,
            upper,
        }
        .cover()
    }

    fn d(s: &str) -> bson::Decimal128 {
        s.parse().unwrap()
    }

    // Diagnostic parity with `CHECK_BOUNDS` in mc-range-mincover.c: a query
    // endpoint outside the indexed domain must fail with the same error text
    // as the C library. These correspond to the unified test scenarios
    // fle2v2-Rangev2-*-Correctness "Find/Aggregate with $gt above max" and
    // "$lt below min".
    #[test]
    fn test_cover_bounds_diagnostics() {
        let dom = domain(Value::Int32(0), Value::Int32(200));

        // $gt exactly at max (excluded lower bound).
        let err = cover(dom, Some((Value::Int32(200), false)), None).unwrap_err();
        assert!(err.contains("must be less than the range maximum"), "{err}");
        assert!(err.contains("excluded from range"), "{err}");

        // $gt strictly above max.
        let err = cover(dom, Some((Value::Int32(300), false)), None).unwrap_err();
        assert!(
            err.contains("must be less than or equal to the range maximum"),
            "{err}"
        );

        // $lt exactly at min (excluded upper bound).
        let err = cover(dom, None, Some((Value::Int32(0), false))).unwrap_err();
        assert!(
            err.contains("must be greater than the range minimum"),
            "{err}"
        );
        assert!(err.contains("excluded from range"), "{err}");

        // $lt strictly below min.
        let err = cover(dom, None, Some((Value::Int32(-1), false))).unwrap_err();
        assert!(
            err.contains("must be greater than or equal to the range minimum"),
            "{err}"
        );

        // Inclusive endpoints at the domain bounds are valid ($gte/$lte).
        assert!(cover(dom, Some((Value::Int32(0), true)), None).is_ok());
        assert!(cover(dom, None, Some((Value::Int32(200), true))).is_ok());
        // A fully interior range still produces a mincover.
        let (edges, _) = cover(
            dom,
            Some((Value::Int32(1), true)),
            Some((Value::Int32(9), true)),
        )
        .unwrap();
        assert!(!edges.is_empty());
    }

    #[test]
    fn test_cover_bounds_diagnostics_datetime() {
        let dom = domain(
            Value::DateTime(bson::DateTime::from_millis(0)),
            Value::DateTime(bson::DateTime::from_millis(200)),
        );
        let err = cover(
            dom,
            Some((Value::DateTime(bson::DateTime::from_millis(200)), false)),
            None,
        )
        .unwrap_err();
        assert!(err.contains("must be less than the range maximum"), "{err}");
    }

    #[test]
    fn test_cover_bounds_diagnostics_double() {
        let dom = domain(Value::Double(0.0), Value::Double(200.0));
        let err = cover(dom, Some((Value::Double(200.0), false)), None).unwrap_err();
        assert!(err.contains("must be less than the range maximum"), "{err}");
        let err = cover(dom, None, Some((Value::Double(0.0), false))).unwrap_err();
        assert!(
            err.contains("must be greater than the range minimum"),
            "{err}"
        );
        // NaN bounds are rejected rather than silently ordered.
        let err = cover(dom, Some((Value::Double(f64::NAN), true)), None).unwrap_err();
        assert!(err.contains("NaN"), "{err}");
    }

    #[test]
    fn test_cover_bounds_diagnostics_decimal() {
        let dom = domain(Value::Decimal128(d("0")), Value::Decimal128(d("200")));
        let err = cover(dom, Some((Value::Decimal128(d("200")), false)), None).unwrap_err();
        assert!(err.contains("must be less than the range maximum"), "{err}");
        let err = cover(dom, None, Some((Value::Decimal128(d("-1")), false))).unwrap_err();
        assert!(
            err.contains("must be greater than or equal to the range minimum"),
            "{err}"
        );
    }

    #[test]
    fn test_cmp_values() {
        use std::cmp::Ordering;
        assert_eq!(
            cmp_values(&Value::Int32(1), &Value::Int32(2)),
            Ok(Ordering::Less)
        );
        assert_eq!(
            cmp_values(&Value::Int64(5), &Value::Int64(5)),
            Ok(Ordering::Equal)
        );
        // Decimal128 uses the Decimal128 total order, not raw bit comparison.
        assert_eq!(
            cmp_values(&Value::Decimal128(d("-1")), &Value::Decimal128(d("2"))),
            Ok(Ordering::Less)
        );
        assert_eq!(
            cmp_values(&Value::Decimal128(d("12")), &Value::Decimal128(d("12.000"))),
            Ok(Ordering::Equal)
        );
        // Mismatched types are rejected.
        assert!(cmp_values(&Value::Int32(1), &Value::Int64(1)).is_err());
    }
}
