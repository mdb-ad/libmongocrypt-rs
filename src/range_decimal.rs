//! Ordered Decimal128 domain for QE. Read the BSON little-endian BID directly:
//! no conversion through floating point, including when precision is supplied.
use crate::Result;
use bson::Decimal128;

const MAX_COEFF: u128 = 10u128.pow(34) - 1;
const MID: u128 = 1 << 127;
const INVALID: &str = "invalid Decimal128 range or precision";

pub fn extreme(negative: bool) -> Decimal128 {
    let bits = ((negative as u128) << 127) | (12287u128 << 113) | MAX_COEFF;
    Decimal128::from_bytes(bits.to_le_bytes())
}

/// Total order key for a Decimal128 value (mirrors `mlib_int128` comparison
/// of the ordered representation used by the reference mincover code).
pub fn ordered(value: Decimal128) -> Result<u128> {
    Ok(Decimal::parse(value)?.ordered())
}

// Intel DFP diagnostics retain the sign and the original exponent, including
// trailing zeros in the coefficient. BSON's Display uses a different format.
pub fn diagnostic(value: Decimal128) -> Result<String> {
    let d = Decimal::parse(value)?;
    let sign = if d.negative { '-' } else { '+' };
    Ok(format!("{sign}{}E{:+}", d.coeff, d.biased as i32 - 6176))
}

struct Decimal {
    negative: bool,
    coeff: u128,
    biased: u32,
}

impl Decimal {
    fn parse(value: Decimal128) -> Result<Self> {
        let bits = u128::from_le_bytes(value.bytes());
        let biased = ((bits >> 113) & 0x3fff) as u32;
        let coeff = bits & ((1 << 113) - 1);
        if biased > 12287 || coeff > MAX_COEFF {
            return Err(INVALID);
        }
        Ok(Self {
            negative: bits & MID != 0,
            coeff,
            biased,
        })
    }

    fn ordered(&self) -> u128 {
        if self.coeff == 0 {
            return MID;
        }
        let mut exponent = self.biased;
        let mut coeff = self.coeff;
        while exponent > 0 && coeff < MAX_COEFF / 10 {
            exponent -= 1;
            coeff *= 10;
        }
        let magnitude = coeff + MAX_COEFF * u128::from(exponent);
        if self.negative {
            MID - magnitude
        } else {
            MID + magnitude
        }
    }

    // The bounds must be exact at the requested precision. Values are
    // truncated towards zero before subtracting the scaled minimum.
    fn scaled(&self, precision: u32, exact: bool) -> Result<i128> {
        if self.coeff == 0 {
            return Ok(0);
        }
        let exp = (self.biased + precision) as i32 - 6176;
        let magnitude = if exp >= 0 {
            let factor = 10u128.checked_pow(exp as u32).ok_or(INVALID)?;
            self.coeff.checked_mul(factor).ok_or(INVALID)?
        } else if let Some(divisor) = 10u128.checked_pow(exp.unsigned_abs()) {
            if exact && !self.coeff.is_multiple_of(divisor) {
                return Err(INVALID);
            }
            self.coeff / divisor
        } else if exact {
            return Err(INVALID);
        } else {
            0
        };
        let signed = i128::try_from(magnitude).map_err(|_| INVALID)?;
        Ok(if self.negative { -signed } else { signed })
    }
}

pub fn encode(
    value: Decimal128,
    min: Decimal128,
    max: Decimal128,
    precision: Option<i32>,
) -> Result<(u128, u128)> {
    let value = Decimal::parse(value)?;
    let Some(p) = precision else {
        return Ok((value.ordered(), u128::MAX));
    };
    if !(0..=37).contains(&p) {
        return Err(INVALID);
    }
    let p = p as u32;
    let min = Decimal::parse(min)?;
    let max = Decimal::parse(max)?;
    if min.ordered() >= max.ordered() {
        return Err(super::range_encoding::INVALID_BOUNDS);
    }
    if !(min.ordered()..=max.ordered()).contains(&value.ordered()) {
        return Err(super::range_encoding::OUT_OF_RANGE);
    }
    let lo = min.scaled(p, true)?;
    let hi = max.scaled(p, true)?;
    if lo >= hi {
        return Err(super::range_encoding::INVALID_BOUNDS);
    }
    let width = hi.abs_diff(lo);
    let scale = 10u128.pow(p);
    if u128::MAX - width < scale * 10 {
        return Err(INVALID);
    }
    let domain = (width + scale).checked_next_power_of_two().ok_or(INVALID)? - 1;
    let offset = value.scaled(p, false)?.abs_diff(lo);
    Ok((offset, domain))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn d(s: &str) -> Decimal128 {
        s.parse().unwrap()
    }
    #[test]
    fn decimal_order_and_precision() {
        let full = |s: &str| encode(d(s), extreme(true), extreme(false), None).unwrap().0;
        assert_eq!(full("-0.00"), MID);
        assert_eq!(full("12"), full("12.000"));
        assert!(full("-1E-6176") < MID && full("1E-6176") > MID);
        assert_eq!(encode(d("-0.019"), d("-1"), d("2"), Some(2)), Ok((99, 511)));
        assert!(encode(d("0"), d("-1.001"), d("2"), Some(2)).is_err());
    }

    /// Diagnostic parity with `mc_getTypeInfoDecimal128Precision`
    /// (mc-range-encoding.c): out-of-domain insert values must report the
    /// same text as the C library, not the generic parse error.
    #[test]
    fn decimal_out_of_range_diagnostics() {
        let err = encode(d("-1"), d("0"), d("200"), Some(2)).unwrap_err();
        assert!(
            err.contains("greater than or equal to the minimum value"),
            "{err}"
        );
        assert!(
            err.contains("less than or equal to the maximum value"),
            "{err}"
        );
        let err = encode(d("201"), d("0"), d("200"), Some(2)).unwrap_err();
        assert!(
            err.contains("less than or equal to the maximum value"),
            "{err}"
        );
        // Values inside the domain still encode.
        assert!(encode(d("0"), d("0"), d("200"), Some(2)).is_ok());
    }
}
