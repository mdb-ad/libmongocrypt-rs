//! Range v2 numeric encoding for Queryable Encryption.
//!
//! This is a translation of `libmongocrypt/src/mc-range-encoding.c`
//! (`mc_getTypeInfo32`, `mc_getTypeInfo64`, `mc_getTypeInfoDouble` and
//! `mc_canUsePrecisionModeDouble`) as used by range v2. It encodes a BSON
//! numeric value (int32, int64, datetime, or double) into a normalized
//! unsigned value plus the maximum of the (possibly trimmed) domain.
//!
//! Decimal128 is intentionally not handled here (tracked separately).

pub const INVALID_BOUNDS: &str = "The minimum value must be less than the maximum value";
pub const OUT_OF_RANGE: &str = "Value must be greater than or equal to the minimum value and less than or equal to the maximum value";

/// Encode `value` into the range v2 OST representation, returning
/// `(normalized value, max)` as `u128`.
///
/// `min` and `max` are the range bounds. Callers that have no explicit bounds
/// pass fallback min/max so that bounds validation always runs. `precision`
/// is only meaningful for doubles.
pub(crate) fn encode(
    value: bson::RawBsonRef<'_>,
    min: bson::RawBsonRef<'_>,
    max: bson::RawBsonRef<'_>,
    precision: Option<i32>,
) -> crate::Result<(u128, u128)> {
    match value {
        bson::RawBsonRef::Int32(v) => {
            if precision.is_some() {
                return Err("Precision is not supported for int32 range values.");
            }
            let vi = get_min_i32(&min)?;
            let va = get_max_i32(&max)?;
            let out = get_type_info_i32(v, vi, va)?;
            Ok((out.0 as u128, out.1 as u128))
        }
        bson::RawBsonRef::Int64(v) => {
            if precision.is_some() {
                return Err("Precision is not supported for int64/datetime range values.");
            }
            let vi = get_min_i64(&min)?;
            let va = get_max_i64(&max)?;
            let out = get_type_info_i64(v, vi, va)?;
            Ok((out.0 as u128, out.1 as u128))
        }
        bson::RawBsonRef::DateTime(dt) => {
            if precision.is_some() {
                return Err("Precision is not supported for int64/datetime range values.");
            }
            // Datetimes are encoded as milliseconds since epoch through the
            // int64 path (see mc_getNumberOfBits in mc-rangeopts.c).
            let vi = get_min_i64(&min)?;
            let va = get_max_i64(&max)?;
            let out = get_type_info_i64(dt.timestamp_millis(), vi, va)?;
            Ok((out.0 as u128, out.1 as u128))
        }
        bson::RawBsonRef::Double(v) => {
            let vi = get_min_f64(&min)?;
            let va = get_max_f64(&max)?;
            let out = get_type_info_double(v, vi, va, precision)?;
            Ok((out.0 as u128, out.1 as u128))
        }
        other => match other {
            bson::RawBsonRef::Decimal128(_) => {
                Err("Decimal128 range values are not supported by this encoder.")
            }
            _ => Err("unsupported BSON type for range"),
        },
    }
}

fn get_min_i32(min: &bson::RawBsonRef<'_>) -> crate::Result<i32> {
    match min {
        bson::RawBsonRef::Int32(v) => Ok(*v),
        _ => Err("Expected 'min' to have type int"),
    }
}

fn get_max_i32(max: &bson::RawBsonRef<'_>) -> crate::Result<i32> {
    match max {
        bson::RawBsonRef::Int32(v) => Ok(*v),
        _ => Err("Expected 'max' to have type int"),
    }
}

fn get_min_i64(min: &bson::RawBsonRef<'_>) -> crate::Result<i64> {
    match min {
        // Datetimes are stored as int64 milliseconds since epoch and share the
        // int64 encoding path (see mc_getNumberOfBits in mc-rangeopts.c).
        bson::RawBsonRef::Int64(v) => Ok(*v),
        bson::RawBsonRef::DateTime(dt) => Ok(dt.timestamp_millis()),
        _ => Err("Expected 'min' to have type long or date"),
    }
}

fn get_max_i64(max: &bson::RawBsonRef<'_>) -> crate::Result<i64> {
    match max {
        bson::RawBsonRef::Int64(v) => Ok(*v),
        bson::RawBsonRef::DateTime(dt) => Ok(dt.timestamp_millis()),
        _ => Err("Expected 'max' to have type long or date"),
    }
}

fn get_min_f64(min: &bson::RawBsonRef<'_>) -> crate::Result<f64> {
    match min {
        bson::RawBsonRef::Double(v) => Ok(*v),
        _ => Err("Expected 'min' to have type double"),
    }
}

fn get_max_f64(max: &bson::RawBsonRef<'_>) -> crate::Result<f64> {
    match max {
        bson::RawBsonRef::Double(v) => Ok(*v),
        _ => Err("Expected 'max' to have type double"),
    }
}

/// Encode a signed 32-bit integer as an unsigned 32-bit integer by adding
/// 2^31 ("unbiased" encoding).
fn encode_int32(v: i32) -> u32 {
    // Shift the int32 range [-2^31, 2^31 - 1] to the uint32 range [0, 2^32].
    (v as i64 + (1i64 << 31)) as u32
}

/// Encode a signed 64-bit integer as an unsigned 64-bit integer by adding
/// 2^63 ("unbiased" encoding).
fn encode_int64(v: i64) -> u64 {
    // Shift the int64 range [-2^63, 2^63 - 1] to the uint64 range [0, 2^64].
    (v as i128 + (1i128 << 63)) as u64
}

/// Translation of `mc_getTypeInfo32`. Returns `(value, max)`.
fn get_type_info_i32(value: i32, min: i32, max: i32) -> crate::Result<(u32, u32)> {
    if min >= max {
        return Err(INVALID_BOUNDS);
    }

    if value > max || value < min {
        return Err(OUT_OF_RANGE);
    }

    // Convert to unbiased uint32. Then subtract the min value.
    let v_u32 = encode_int32(value);
    let min_u32 = encode_int32(min);
    let max_u32 = encode_int32(max);

    Ok((v_u32.wrapping_sub(min_u32), max_u32.wrapping_sub(min_u32)))
}

/// Translation of `mc_getTypeInfo64`. Returns `(value, max)`.
/// Also used for BSON datetimes (encoded as milliseconds since epoch).
fn get_type_info_i64(value: i64, min: i64, max: i64) -> crate::Result<(u64, u64)> {
    if min >= max {
        return Err(INVALID_BOUNDS);
    }

    if value > max || value < min {
        return Err(OUT_OF_RANGE);
    }

    // Convert to unbiased uint64. Then subtract the min value.
    let v_u64 = encode_int64(value);
    let min_u64 = encode_int64(min);
    let max_u64 = encode_int64(max);

    Ok((v_u64.wrapping_sub(min_u64), max_u64.wrapping_sub(min_u64)))
}

const SCALED_DOUBLE_BOUNDS: f64 = 9007199254740992.0; // 2^53

fn exp10_double(x: i32) -> f64 {
    10f64.powi(x)
}

fn ceil_log2_double(i: u64) -> crate::Result<u32> {
    if i == 0 {
        return Err("Invalid input to ceil_log2_double function. Input cannot be 0.");
    }

    let clz = i.leading_zeros();
    let bits = if (i & (i - 1)) == 0 {
        64 - clz - 1
    } else {
        64 - clz
    };
    Ok(bits)
}

/// Translation of `mc_canUsePrecisionModeDouble`. Returns the number of bits
/// required to represent the precision-truncated domain, or an error.
fn can_use_precision_mode_double(min: f64, max: f64, precision: i32) -> crate::Result<u32> {
    debug_assert!(precision >= 0);

    if min >= max {
        return Err("Invalid bounds for double range precision, min must be less than max.");
    }

    let scaled_prc = exp10_double(precision);

    let scaled_max = max * scaled_prc;
    let scaled_min = min * scaled_prc;

    if scaled_max != scaled_max.trunc() {
        return Err(
            "Invalid upper bound for double precision. Fractional digits must be less than the specified precision value.",
        );
    }

    if scaled_min != scaled_min.trunc() {
        return Err(
            "Invalid lower bound for double precision. Fractional digits must be less than the specified precision value.",
        );
    }

    if scaled_max.abs() >= SCALED_DOUBLE_BOUNDS {
        return Err(
            "Invalid upper bound for double precision. Absolute scaled value of max must be less than 2^53.",
        );
    }

    if scaled_min.abs() >= SCALED_DOUBLE_BOUNDS {
        return Err(
            "Invalid lower bound for double precision. Absolute scaled value of min must be less than 2^53.",
        );
    }

    let t_1 = scaled_max - scaled_min;
    let t_4 = u64::MAX as f64 - t_1;
    let t_5 = t_4.log10().floor() - 1.0;

    if precision as f64 > t_5 {
        return Err("Invalid value for precision.");
    }

    let i_1 = scaled_max as i64;
    let i_2 = scaled_min as i64;

    // Same-sign subtraction is simple; opposite signs are handled correctly by
    // two's-complement wrapping arithmetic (see subtract_int64_t in C).
    let range = (i_1 as u64).wrapping_sub(i_2 as u64);

    if (scaled_prc as u64) > u64::MAX - range {
        return Err(
            "Invalid value for min, max, and precision. The calculated domain size is too large.",
        );
    }

    let i_3 = range + (scaled_prc as u64);

    let bits = ceil_log2_double(i_3)?;

    // Integers between -2^53 and 2^53 can be exactly represented. Outside this
    // range, doubles lose precision by a multiple of 2^(n-52) where n = #bits.
    // We disallow precision mode when the bounds exceed 2^53.
    if bits >= 53 {
        return Err(
            "The domain of double values specified by the min, max, and precision cannot be represented in fewer than 53 bits.",
        );
    }

    Ok(bits)
}

/// Translation of `mc_getTypeInfoDouble`. Returns `(value, max)`.
fn get_type_info_double(
    value: f64,
    min: f64,
    max: f64,
    precision: Option<i32>,
) -> crate::Result<(u64, u64)> {
    if value.is_infinite() || value.is_nan() {
        return Err("Infinity and NaN double values are not supported.");
    }

    if min >= max {
        return Err(INVALID_BOUNDS);
    }

    if value > max || value < min {
        return Err(OUT_OF_RANGE);
    }

    if let Some(precision) = precision {
        if precision < 0 {
            return Err("Precision must be non-negative");
        }

        let scaled = exp10_double(precision);
        if !scaled.is_finite() {
            return Err(
                "Precision is too large and cannot be used to calculate the scaled range bounds",
            );
        }
    }

    let is_neg = value < 0.0;

    // Map negative 0 to zero so sign bit is 0.
    let value = if value == 0.0 { 0.0 } else { value };

    // Determine if the precision-truncated domain can be represented in
    // fewer than 53 bits.
    if let Some(precision) = precision {
        let bits_range = can_use_precision_mode_double(min, max, precision)?;
        // Take a number of xxxx.ppppp and truncate it to xxxx.ppp if
        // precision = 3. We do not change the digits before the decimal place.
        let scaled = exp10_double(precision);
        let v_prime = (value * scaled).trunc() as i64;
        let scaled_min = (min * scaled) as i64;
        let v_prime2 = v_prime.wrapping_sub(scaled_min);

        let ret = v_prime2 as u64;

        // Adjust maximum value to be the max bit range. This will be used by
        // getEdges/minCover to trim bits.
        let max_value = (1u64 << bits_range) - 1;

        return Ok((ret, max_value));
    }

    // Translate double to uint64 by modifying the bit representation. The sign
    // bit means negative numbers map into the higher 63 bits of a 64-bit
    // integer; we want them in the lower 64 bits, so we negate the value and
    // (for originally negative values) map down by 2^63.
    let uv = (-value).to_bits();

    let uv = if is_neg {
        let new_zero = 1u64 << 63;
        new_zero.wrapping_sub(uv)
    } else {
        uv
    };

    Ok((uv, u64::MAX))
}

#[cfg(test)]
#[allow(clippy::approx_constant)] // Exact truncated decimal inputs from C fixtures.
mod tests {
    use super::encode;
    use bson::RawBsonRef;

    fn i32b(v: i32) -> RawBsonRef<'static> {
        RawBsonRef::Int32(v)
    }
    fn i64b(v: i64) -> RawBsonRef<'static> {
        RawBsonRef::Int64(v)
    }
    fn dateb(v: i64) -> RawBsonRef<'static> {
        RawBsonRef::DateTime(bson::DateTime::from_millis(v))
    }
    fn dbl(v: f64) -> RawBsonRef<'static> {
        RawBsonRef::Double(v)
    }

    fn enc32(value: i32, min: i32, max: i32) -> crate::Result<(u128, u128)> {
        encode(i32b(value), i32b(min), i32b(max), None)
    }

    fn enc64(value: i64, min: i64, max: i64) -> crate::Result<(u128, u128)> {
        encode(i64b(value), i64b(min), i64b(max), None)
    }

    fn enc_dbl(
        value: f64,
        min: f64,
        max: f64,
        precision: Option<i32>,
    ) -> crate::Result<(u128, u128)> {
        encode(dbl(value), dbl(min), dbl(max), precision)
    }

    // ---- Int32 ----
    // Vectors from libmongocrypt test/test-mc-range-encoding.c
    // (_test_RangeTest_Encode_Int32), originally from the server
    // Int32_NoBounds / Int32_Bounds tests. No-bounds cases use the full
    // domain fallback bounds (INT32_MIN, INT32_MAX).
    #[test]
    fn test_int32_no_bounds() {
        let lo = i32::MIN;
        let hi = i32::MAX;
        // Full-domain fallback: value is encoded unbiased, max is the unbiased
        // hi bound.
        for (value, expect) in [
            (2147483647i32, 4294967295u128),
            (1, 2147483649),
            (0, 2147483648),
            (-1, 2147483647),
            (-2, 2147483646),
            (-2147483647, 1),
            (i32::MIN, 0),
        ] {
            let (v, m) = enc32(value, lo, hi).unwrap();
            assert_eq!(v, expect, "value={value}");
            assert_eq!(m, 4294967295u128);
        }
    }

    #[test]
    fn test_int32_bounds() {
        for (value, min, max, expect_v, expect_m) in [
            (1i32, 1, 3, 0u128, 2u128),
            (0, 0, 1, 0, 1),
            (-1, -1, 0, 0, 1),
            (-2, -2, 0, 0, 2),
            (-2147483647, i32::MIN, 1, 1, 2147483649),
            (i32::MIN, i32::MIN, 0, 0, 2147483648),
            (0, i32::MIN, 1, 2147483648, 2147483649),
            (1, i32::MIN, 2, 2147483649, 2147483650),
            (2147483647, -2147483647, 2147483647, 4294967294, 4294967294),
            (2147483647, i32::MIN, 2147483647, 4294967295, 4294967295),
            (15, 10, 26, 5, 16),
            (15, -10, 55, 25, 65),
        ] {
            let (v, m) = enc32(value, min, max).unwrap();
            assert_eq!(v, expect_v, "value={value} min={min} max={max}");
            assert_eq!(m, expect_m, "value={value} min={min} max={max}");
        }
    }

    #[test]
    fn test_int32_errors() {
        // min >= max
        assert!(
            enc32(1, 2, 1)
                .unwrap_err()
                .contains("minimum value must be less than the maximum value")
        );
        // min == max
        assert!(
            enc32(4, i32::MIN, i32::MIN)
                .unwrap_err()
                .contains("minimum value must be less than the maximum value")
        );
        // value out of range (below min)
        assert!(
            enc32(1, 2, 3)
                .unwrap_err()
                .contains("greater than or equal to the minimum value")
        );
        // value out of range (above max)
        assert!(
            enc32(4, 2, 3)
                .unwrap_err()
                .contains("less than or equal to the maximum value")
        );
        // precision not supported for int32
        assert!(
            encode(i32b(1), i32b(0), i32b(2), Some(0))
                .unwrap_err()
                .contains("Precision is not supported")
        );
        // min/max type mismatch
        assert!(
            encode(i32b(1), dbl(0.0), i32b(2), None)
                .unwrap_err()
                .contains("Expected 'min' to have type int")
        );
    }

    // ---- Int64 ----
    // Vectors from _test_RangeTest_Encode_Int64 (server Int64_NoBounds /
    // Int64_Bounds tests). No-bounds cases use the full domain fallback.
    #[test]
    fn test_int64_no_bounds() {
        let lo = i64::MIN;
        let hi = i64::MAX;
        for (value, expect) in [
            (9223372036854775807i64, 18446744073709551615u128),
            (1, 9223372036854775809),
            (0, 9223372036854775808),
            (-1, 9223372036854775807),
            (-2, 9223372036854775806),
            (-9223372036854775807, 1),
            (i64::MIN, 0),
        ] {
            let (v, m) = enc64(value, lo, hi).unwrap();
            assert_eq!(v, expect, "value={value}");
            assert_eq!(m, 18446744073709551615u128);
        }
    }

    #[test]
    fn test_int64_bounds() {
        for (value, min, max, expect_v, expect_m) in [
            (1i64, 1, 2, 0u128, 1u128),
            (0, 0, 1, 0, 1),
            (-1, -1, 0, 0, 1),
            (-2, -2, 0, 0, 2),
            (-9223372036854775807, i64::MIN, 1, 1, 9223372036854775809),
            (i64::MIN, i64::MIN, 0, 0, 9223372036854775808),
            (0, i64::MIN, 37, 9223372036854775808, 9223372036854775845),
            (1, i64::MIN, 42, 9223372036854775809, 9223372036854775850),
            (
                9223372036854775807,
                -9223372036854775807,
                9223372036854775807,
                18446744073709551614,
                18446744073709551614,
            ),
            (
                9223372036854775807,
                i64::MIN,
                9223372036854775807,
                18446744073709551615,
                18446744073709551615,
            ),
            (15, 10, 26, 5, 16),
            (15, -10, 55, 25, 65),
        ] {
            let (v, m) = enc64(value, min, max).unwrap();
            assert_eq!(v, expect_v, "value={value} min={min} max={max}");
            assert_eq!(m, expect_m, "value={value} min={min} max={max}");
        }
    }

    #[test]
    fn test_int64_errors() {
        assert!(
            enc64(1, 2, 1)
                .unwrap_err()
                .contains("minimum value must be less than the maximum value")
        );
        assert!(
            enc64(4, i64::MIN, i64::MIN)
                .unwrap_err()
                .contains("minimum value must be less than the maximum value")
        );
        assert!(
            enc64(1, 2, 3)
                .unwrap_err()
                .contains("greater than or equal to the minimum value")
        );
        assert!(
            enc64(4, 2, 3)
                .unwrap_err()
                .contains("less than or equal to the maximum value")
        );
        // precision not supported for int64
        assert!(
            encode(i64b(1), i64b(0), i64b(2), Some(0))
                .unwrap_err()
                .contains("Precision is not supported")
        );
    }

    // ---- DateTime ----
    // Datetimes are encoded as milliseconds-since-epoch through the int64
    // path (see mc_getNumberOfBits in mc-rangeopts.c).
    #[test]
    fn test_datetime() {
        // 2022-01-01T00:00:00Z == 1640995200000 ms
        let (v, m) = encode(
            dateb(1640995200000),
            dateb(1640995200000),
            dateb(1640995200001),
            None,
        )
        .unwrap();
        assert_eq!(v, 0);
        assert_eq!(m, 1);

        let (v, m) = encode(
            dateb(1640995200001),
            dateb(1640995200000),
            dateb(1640995200002),
            None,
        )
        .unwrap();
        assert_eq!(v, 1);
        assert_eq!(m, 2);

        // Full domain with fallback bounds.
        let (v, m) = encode(dateb(0), dateb(i64::MIN), dateb(i64::MAX), None).unwrap();
        assert_eq!(v, 9223372036854775808);
        assert_eq!(m, 18446744073709551615);

        // Type mismatch: int64 min for a datetime value is accepted via the
        // shared int64 path in the C code (bson_iter_date_time), but a double
        // is not.
        assert!(
            encode(dateb(0), dbl(0.0), dateb(1), None)
                .unwrap_err()
                .contains("Expected 'min'")
        );
    }

    // ---- Double, no precision (full domain) ----
    // Vectors from _test_RangeTest_Encode_Double (server Double_Bounds test).
    // No-bounds cases use the fallback bounds (min = -f64::MAX,
    // max = f64::MAX) set by the caller.
    #[test]
    fn test_double_full_domain() {
        let lo = -f64::MAX;
        let hi = f64::MAX;
        for (value, expect) in [
            (-1111.0, 4570770991734587392u128),
            (-111.0, 4585860689314185216),
            (-11.0, 4600989969312382976),
            (-10.0, 4601552919265804288),
            (-3.0, 4609434218613702656),
            (-2.0, 4611686018427387904),
            (-1.0, 4616189618054758400),
            (1.0, 13830554455654793216),
            (22.0, 13850257704024539136),
            (333.0, 13867937850999177216),
            (33E56, 14690973652625833878),
            (22E57, 14703137697061005818),
            (11E58, 14713688953586463292),
            (1E-6, 13740701229962882445),
            (1E-7, 13725520251343122248),
            (1E-8, 13710498295186492474),
            (1E-56, 12992711961033031890),
            (1E-57, 12977434315086142017),
            (1E-58, 12962510038552207822),
            (-1E-06, 4706042843746669171),
            (-1E-07, 4721223822366429368),
            (-1E-08, 4736245778523059142),
            (-1E-56, 5454032112676519726),
            (-1E-57, 5469309758623409599),
            (-1E-58, 5484234035157343794),
            (-33E+56, 3755770421083717738),
            (-22E+57, 3743606376648545798),
            (-11E+58, 3733055120123088324),
            (0.0, 9223372036854775808),
            (-0.0, 9223372036854775808),
        ] {
            let (v, m) = enc_dbl(value, lo, hi, None).unwrap();
            assert_eq!(v, expect, "value={value}");
            assert_eq!(m, 18446744073709551615u128);
        }
    }

    #[test]
    fn test_double_full_domain_errors() {
        let lo = -f64::MAX;
        let hi = f64::MAX;
        assert!(
            enc_dbl(f64::INFINITY, lo, hi, None)
                .unwrap_err()
                .contains("Infinity and NaN double values are not supported.")
        );
        assert!(
            enc_dbl(f64::NAN, lo, hi, None)
                .unwrap_err()
                .contains("Infinity and NaN double values are not supported.")
        );
        assert!(
            enc_dbl(200.0, 0.0, 100.0, None)
                .unwrap_err()
                .contains("less than or equal to the maximum value")
        );
        assert!(
            enc_dbl(-1.0, 0.0, 100.0, None)
                .unwrap_err()
                .contains("greater than or equal to the minimum value")
        );
        assert!(
            enc_dbl(1.0, 100.0, 0.0, None)
                .unwrap_err()
                .contains("minimum value must be less than the maximum value")
        );
    }

    // ---- Double with precision ----
    // Vectors from _test_RangeTest_Encode_Double (server
    // Double_Bounds_Precision test).
    #[test]
    fn test_double_precision() {
        for (value, min, max, precision, expect_v, expect_m) in [
            (
                3.141592653589,
                -100000.0,
                100000.0,
                1,
                1000031u128,
                2097151u128,
            ),
            (3.141592653589, -100000.0, 100000.0, 2, 10000314, 33554431),
            (3.141592653589, -100000.0, 100000.0, 3, 100003141, 268435455),
            (
                3.141592653589,
                -100000.0,
                100000.0,
                4,
                1000031415,
                2147483647,
            ),
            (
                3.141592653589,
                -100000.0,
                100000.0,
                5,
                10000314159,
                34359738367,
            ),
            (
                3.141592653589,
                -100000.0,
                100000.0,
                6,
                100003141592,
                274877906943,
            ),
            (
                3.141592653589,
                -100000.0,
                100000.0,
                7,
                1000031415926,
                2199023255551,
            ),
            (0.0, -1.0, 1.0, 3, 1000, 4095),
            (0.0, -1E5, 1.0, 3, 100000000, 134217727),
            (-1E-33, -1E5, 1.0, 3, 100000000, 134217727),
            (3.141592653589, 0.0, 5.0, 0, 3, 7),
            (3.141592653589, 0.0, 5.0, 1, 31, 63),
            (3.141592653589, 0.0, 5.0, 2, 314, 1023),
            (3.141592653589, 0.0, 5.0, 3, 3141, 8191),
            (-5.0, -10.0, -1.0, 3, 5000, 16383),
            (1E9, 0.0, 1E10, 3, 1000000000000, 17592186044415),
            (1E9, 0.0, 1E10, 0, 1000000000, 17179869183),
            (-5.0, -10.0, 10.0, 0, 5, 31),
            (-5.0, -10.0, 10.0, 2, 500, 4095),
            // Smallest and largest integer that fits in a double before
            // precision is lost.
            (
                900719925474099.6,
                900719925474099.0,
                900719925474100.0,
                0,
                0,
                1,
            ),
        ] {
            let (v, m) = enc_dbl(value, min, max, Some(precision)).unwrap();
            assert_eq!(
                v, expect_v,
                "value={value} min={min} max={max} precision={precision}"
            );
            assert_eq!(
                m, expect_m,
                "value={value} min={min} max={max} precision={precision}"
            );
        }
    }

    #[test]
    fn test_double_precision_errors() {
        // Domain needing >= 53 bits: invalid bounds.
        assert!(
            enc_dbl(0.0, -f64::MAX, f64::MAX, Some(3))
                .unwrap_err()
                .contains("Invalid upper bound for double precision")
        );
        // Smallest and largest integer that fits in a double before
        // precision is lost: -2^53 / 2^53.
        const MIN_SAFE: f64 = -9007199254740992.0;
        const MAX_SAFE: f64 = 9007199254740992.0;
        // 2^53 bound.
        assert!(
            enc_dbl(MIN_SAFE, MIN_SAFE, MAX_SAFE, Some(0))
                .unwrap_err()
                .contains("Invalid upper bound for double precision. Absolute")
        );
        // Scaled bounds lose precision.
        assert!(
            enc_dbl(
                900719925474099.6,
                900719925474099.0,
                900719925474100.0,
                Some(1)
            )
            .unwrap_err()
            .contains("Invalid upper bound for double precision. Absolute")
        );
        assert!(
            enc_dbl(
                -900719925474099.6,
                -900719925474100.0,
                -900719925474099.0,
                Some(1)
            )
            .unwrap_err()
            .contains("Invalid lower bound for double precision. Absolute")
        );
        // Fractional digits exceed precision.
        assert!(
            enc_dbl(3.141592653589, 0.0, 5.0, Some(16))
                .unwrap_err()
                .contains("Invalid upper bound for double precision")
        );
        // Value outside bounds.
        assert!(
            enc_dbl(-1.0, 0.0, 200.0, Some(1))
                .unwrap_err()
                .contains("greater than or equal to the minimum value")
        );
        assert!(
            enc_dbl(-1.0, 0.0, 201.0, Some(1))
                .unwrap_err()
                .contains("less than or equal to the maximum value")
        );
        // Negative precision.
        assert!(
            enc_dbl(1.0, 1.0, 2.0, Some(-1))
                .unwrap_err()
                .contains("Precision must be non-negative")
        );
        // Precision exceeding max finite double when scaled.
        assert!(
            enc_dbl(1.0, 0.0, 1.0, Some(309))
                .unwrap_err()
                .contains("Precision is too large")
        );
        // Domain needing >= 53 bits (small magnitude, huge precision).
        assert!(
            enc_dbl(1E-30, 1E-30, 10E-30, Some(35))
                .unwrap_err()
                .contains("Invalid upper bound for double precision")
        );
    }

    // ---- Unsupported types ----
    #[test]
    fn test_unsupported_types() {
        let s = "x";
        assert!(
            encode(
                RawBsonRef::String(s),
                RawBsonRef::String(s),
                RawBsonRef::String(s),
                None
            )
            .unwrap_err()
            .contains("unsupported BSON type")
        );
    }
}
