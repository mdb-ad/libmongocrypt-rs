//! Pure Rust port of the exact integer QE range algorithms in libmongocrypt:
//! edge generation (`mc-range-edge-generation.c`) and minimum cover
//! generation (`mc-range-mincover-generator.template.h`).
//!
//! The domain is the integers from zero to `max` (top-level domain), matching
//! the reference expectation that `min == 0`. Edge strings are bit prefixes of
//! the `maxlen`-bit big-endian representation of a value, where
//! `maxlen = bits(max)`; the string `"root"` represents the whole domain.
//!
//! `sparsity` and `trimFactor` follow the reference: a stored level is a level
//! `level` (distance from the root) with `level >= trimFactor` and
//! `level % sparsity == 0`; the full-depth leaf is always stored.

/// Default trim factor from `mc-range-encoding.c`
/// (`mc_FLERangeTrimFactorDefault`).
const TRIM_FACTOR_DEFAULT: i32 = 6;

/// Upper bound on the number of mincover edges to guard
/// against excessive allocations. The reference C implementation has no cap,
/// but a legitimate mincover of a 128-bit domain with high trim factors can
/// otherwise request unbounded memory.
const MAX_MINCOVER_EDGES: usize = 1 << 17;

/// Number of bits used to represent `max`, i.e. `maxlen` in the reference.
/// `max` must be non-zero.
fn maxlen(max: u128) -> crate::Result<u32> {
    if max == 0 {
        return Err("max must be greater than zero");
    }
    Ok(128 - max.leading_zeros())
}

/// Resolves and validates the trim factor, mirroring `trimFactorDefault`
/// (`mc-range-encoding.c`) plus the validation performed by
/// `mc_edges_new` / `MinCoverGenerator_new`.
///
/// An explicit `trim` must be non-negative and strictly less than the number
/// of bits used to represent an element of the domain. When `trim` is `None`,
/// the default (6, clamped to `maxlen - 1`) is used.
pub(crate) fn trim_factor(max: u128, trim: Option<i32>) -> crate::Result<i32> {
    let maxlen = maxlen(max)?;
    let maxlen_i = maxlen as i32;
    let tf = trim.unwrap_or(TRIM_FACTOR_DEFAULT.min(maxlen_i - 1));
    if tf != 0 && tf >= maxlen_i {
        return Err(
            "trimFactor must be less than the number of bits used to represent an element of the domain",
        );
    }
    if tf < 0 {
        return Err("trimFactor must be >= 0");
    }
    Ok(tf)
}

/// Implements the edge generation algorithm of `mc_getEdgesInt` /
/// `mc_edges_new`. Returns the edge list in reference order: `"root"` (only
/// when the resolved trim factor is zero), the full leaf string, then the
/// stored-level prefixes of the leaf from shortest to longest.
pub(crate) fn edges(
    value: u128,
    max: u128,
    sparsity: u64,
    trim: Option<i32>,
) -> crate::Result<Vec<String>> {
    if sparsity < 1 {
        return Err("sparsity must be 1 or larger");
    }
    if value > max {
        return Err("value must be less than or equal to the max value");
    }
    let maxlen = maxlen(max)?;
    let trim_factor = trim_factor(max, trim)?;
    let leaf = format!("{value:0width$b}", width = maxlen as usize);
    let leaf_len = maxlen as usize;
    let trim_usize = usize::try_from(trim_factor).expect("validated non-negative");

    let mut out = Vec::new();
    if trim_factor == 0 {
        out.push("root".to_string());
    }
    out.push(leaf.clone());

    // Start loop at max(trimFactor, 1). The full leaf is unconditionally
    // appended above, mirroring the reference loop bounds.
    let start_level = if trim_factor > 0 { trim_usize } else { 1 };
    for i in start_level..leaf_len {
        if (i as u64).is_multiple_of(sparsity) {
            out.push(leaf[..i].to_string());
        }
    }
    Ok(out)
}

/// `MinCoverGenerator_toString`: `"root"` for the whole domain, otherwise the
/// zero-padded binary prefix of `block_start` of width
/// `maxlen - masked_bits`.
fn edge_to_string(block_start: u128, masked_bits: u32, maxlen: u32) -> String {
    if masked_bits == maxlen {
        return "root".to_string();
    }
    let width = maxlen - masked_bits;
    format!(
        "{:0width$b}",
        block_start >> masked_bits,
        width = width as usize
    )
}

/// Implements the minimum cover algorithm of
/// `mc-range-mincover-generator.template.h` for the inclusive range
/// `[lo, hi]` over the domain `[0, max]`.
pub(crate) fn mincover(
    lo: u128,
    hi: u128,
    max: u128,
    sparsity: u64,
    trim: Option<i32>,
) -> crate::Result<Vec<String>> {
    if lo > hi {
        return Err("Range min must be less than or equal to range max for range search");
    }
    if hi > max {
        return Err("Range max must be less than or equal to max for range search");
    }
    if sparsity == 0 {
        return Err("Sparsity must be > 0");
    }
    let maxlen = maxlen(max)?;
    let trim_factor = trim_factor(max, trim)?;

    let mut out = Vec::new();
    use crate::range_tree::{Step, step};
    // Visit left first to preserve the server's token order. At most one
    // unvisited sibling per level is kept on the stack.
    let mut pending = vec![(0, maxlen)];
    while let Some((start, bits)) = pending.pop() {
        let depth = maxlen - bits;
        let stored = depth >= trim_factor as u32 && u64::from(depth).is_multiple_of(sparsity);
        match step(start, bits, lo, hi, stored) {
            Step::Skip => (),
            Step::Emit => {
                if out.len() >= MAX_MINCOVER_EDGES {
                    return Err("mincover too large");
                }
                out.push(edge_to_string(start, bits, maxlen));
            }
            Step::Split(right) => {
                pending.push((right, bits - 1));
                pending.push((start, bits - 1));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{edges, mincover, trim_factor};

    /// Interpretation of an edge string as a range of domain values: a prefix
    /// edge of length `len` matches every value whose top `len` bits equal the
    /// edge; `"root"` matches the entire domain. Used only by tests.
    fn edge_range(edge: &str, max: u128) -> (u128, u128) {
        let maxlen = 128 - max.leading_zeros();
        if edge == "root" {
            return (0, max);
        }
        let len = edge.len() as u32;
        let base = u128::from_str_radix(edge, 2).expect("binary edge");
        let block = 1u128 << (maxlen - len);
        let start = base * block;
        // Blocks are aligned and within the padded domain; the stored domain
        // ends at `max`.
        (start, (start | (block - 1)).min(max))
    }

    fn covers(edge_list: &[String], value: u128, max: u128) -> bool {
        edge_list.iter().any(|e| {
            let (lo, hi) = edge_range(e, max);
            lo <= value && value <= hi
        })
    }

    #[test]
    fn test_trim_factor() {
        assert_eq!(trim_factor(1, None).unwrap(), 0);
        assert_eq!(trim_factor(7, None).unwrap(), 2); // maxlen 3, clamped
        assert_eq!(trim_factor(255, None).unwrap(), 6); // default
        assert_eq!(trim_factor(255, Some(0)).unwrap(), 0);
        assert_eq!(trim_factor(255, Some(5)).unwrap(), 5);
        assert!(trim_factor(255, Some(8)).is_err()); // >= maxlen
        assert!(trim_factor(255, Some(-1)).is_err());
        assert!(trim_factor(0, None).is_err());
        assert!(trim_factor(1, Some(1)).is_err());
    }

    /// Vectors from `test/test-mc-range-edge-generation.c`. Note the C test
    /// harness passes `trimFactor = Some(0)` for cases without an explicit
    /// trim factor (the struct field defaults to zero), which produces a
    /// "root" edge; `None` instead selects the default trim factor.
    #[test]
    fn test_edges_reference_vectors() {
        assert_eq!(
            edges(2, 7, 1, Some(0)).unwrap(),
            vec!["root", "010", "0", "01"]
        );
        assert_eq!(edges(2, 7, 2, Some(0)).unwrap(), vec!["root", "010", "01"]);
        assert_eq!(edges(2, 7, 3, Some(0)).unwrap(), vec!["root", "010"]);
        assert_eq!(edges(2, 7, 1, Some(1)).unwrap(), vec!["010", "0", "01"]);
        assert_eq!(edges(2, 7, 1, Some(2)).unwrap(), vec!["010", "01"]);
        assert!(edges(2, 7, 0, Some(0)).is_err());
        assert!(edges(2, 7, 1, Some(3)).is_err());
        assert!(edges(2, 7, 1, Some(-1)).is_err());
        assert!(edges(8, 7, 1, None).is_err());
        assert!(edges(2, 0, 1, None).is_err());
    }

    #[test]
    fn test_edges_default_trim() {
        // max=255 (maxlen 8): default trim factor is 6, so stored levels are
        // 6, 7 and the leaf at level 8; no "root" edge.
        let got = edges(200, 255, 1, None).unwrap();
        assert_eq!(got, vec!["11001000", "110010", "1100100"]);
    }

    /// Inclusive-range vectors derived from `test/test-mc-range-mincover.c`
    /// (bounds there are exclusive/inclusive; converted to inclusive here,
    /// with the harness default `trimFactor = Some(0)`).
    #[test]
    fn test_mincover_reference_vectors() {
        assert_eq!(mincover(2, 3, 7, 1, Some(0)).unwrap(), vec!["01"]);
        assert_eq!(mincover(1, 2, 7, 1, Some(0)).unwrap(), vec!["001", "010"]);
        assert_eq!(mincover(1, 3, 7, 1, Some(0)).unwrap(), vec!["001", "01"]);
        assert_eq!(mincover(3, 3, 7, 1, Some(0)).unwrap(), vec!["011"]);
        assert_eq!(mincover(0, 7, 7, 1, Some(0)).unwrap(), vec!["root"]);
        assert_eq!(mincover(0, 7, 7, 1, Some(1)).unwrap(), vec!["0", "1"]);
        assert_eq!(
            mincover(0, 7, 7, 1, Some(2)).unwrap(),
            vec!["00", "01", "10", "11"]
        );
        assert!(mincover(4, 2, 7, 1, Some(0)).is_err());
        assert!(mincover(0, 8, 7, 1, Some(0)).is_err());
        assert!(mincover(0, 7, 7, 0, Some(0)).is_err());
        assert!(mincover(0, 0, 0, 1, None).is_err());
    }

    #[test]
    fn test_mincover_u128_boundaries() {
        let m = u128::MAX;
        // Default trim factor (6) on the 128-bit domain: 64 level-6 blocks.
        let got = mincover(0, m, m, 1, None).unwrap();
        assert_eq!(got.len(), 64);
        assert_eq!(got[0], "000000");
        assert_eq!(got[63], "111111");
        // A single value with a high trim factor: only the leaf is stored.
        assert_eq!(
            mincover(m, m, m, 1, Some(127)).unwrap(),
            vec![format!("{m:0128b}")]
        );
        // Two values at the top of the domain fit in one level-127 block.
        assert_eq!(
            mincover(m - 1, m, m, 1, Some(127)).unwrap(),
            vec![format!("{:0127b}", m >> 1)]
        );
        // A range spanning two level-127 blocks needs two edges.
        let got = mincover(m - 3, m, m, 1, Some(127)).unwrap();
        assert_eq!(got.len(), 2);
    }

    /// Exhaustive small-domain property test: for every max in 1..=7, a range
    /// of sparsity/trim settings, and every inclusive [lo, hi], the mincover
    /// must match membership in [lo, hi] exactly, consist of pairwise disjoint
    /// stored edges, and agree with per-value edge sets.
    #[test]
    fn test_small_domain_property() {
        let sparsities = [1u64, 2, 3, 4];
        let trims: [Option<i32>; 5] = [None, Some(0), Some(1), Some(2), Some(3)];
        for max in 1u128..=7u128 {
            for &sparsity in &sparsities {
                for &trim in &trims {
                    // Skip invalid trim factors for this domain.
                    let tf = match trim_factor(max, trim) {
                        Ok(tf) => tf,
                        Err(_) => continue,
                    };
                    // Property 1: edges(value) is exactly the stored-level
                    // prefixes of value (plus "root" when trim factor is 0).
                    for value in 0..=max {
                        let got = edges(value, max, sparsity, trim).unwrap();
                        let leaf = format!(
                            "{value:0width$b}",
                            width = (128 - max.leading_zeros()) as usize
                        );
                        let mut expect: Vec<String> = Vec::new();
                        if tf == 0 {
                            expect.push("root".to_string());
                        }
                        expect.push(leaf.clone());
                        let maxlen = 128 - max.leading_zeros();
                        for level in
                            usize::try_from(if tf > 0 { tf } else { 1 }).unwrap()..maxlen as usize
                        {
                            if (level as u64).is_multiple_of(sparsity) {
                                expect.push(leaf[..level].to_string());
                            }
                        }
                        assert_eq!(got, expect, "edges({value}, {max}, {sparsity}, {trim:?})");
                        for e in &got {
                            assert!(e == "root" || leaf.starts_with(e.as_str()));
                        }
                    }
                    // Property 2: mincover membership.
                    for lo in 0..=max {
                        for hi in lo..=max {
                            let mc = mincover(lo, hi, max, sparsity, trim).unwrap();
                            for value in 0..=max {
                                let want = value >= lo && value <= hi;
                                let inserted = edges(value, max, sparsity, trim).unwrap();
                                assert_eq!(
                                    mc.iter().filter(|edge| inserted.contains(edge)).count(),
                                    usize::from(want)
                                );
                                assert_eq!(
                                    covers(&mc, value, max),
                                    want,
                                    "mincover([{lo},{hi}], max={max}, sparsity={sparsity}, trim={trim:?}) value={value}: {mc:?}"
                                );
                            }
                            // Edges are disjoint stored blocks.
                            for (i, a) in mc.iter().enumerate() {
                                for b in &mc[i + 1..] {
                                    let (alo, ahi) = edge_range(a, max);
                                    let (blo, bhi) = edge_range(b, max);
                                    assert!(
                                        ahi < blo || bhi < alo,
                                        "overlapping edges {a} and {b} in {mc:?}"
                                    );
                                }
                            }
                            // Every edge is a valid edge of some in-range value.
                            for e in &mc {
                                assert!(
                                    e == "root" || e.len() <= (128 - max.leading_zeros()) as usize
                                );
                                assert!(
                                    (0..=max).any(|v| edges(v, max, sparsity, trim)
                                        .unwrap()
                                        .contains(e)),
                                    "edge {e} not an edge of any value"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// Whole-domain mincover must be `["root"]` whenever trim factor is 0 and
    /// the full domain is queried, for a range of domain sizes.
    #[test]
    fn test_full_domain_root() {
        for bits in [1u32, 2, 4, 8, 32, 64, 128] {
            if bits == 128 {
                continue; // u128::MAX covered above
            }
            let max = (1u128 << bits) - 1;
            assert_eq!(mincover(0, max, max, 2, Some(0)).unwrap(), vec!["root"]);
            assert_eq!(edges(0, max, 2, Some(0)).unwrap()[0], "root");
        }
    }
}
