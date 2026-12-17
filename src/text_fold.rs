// Unicode case folding and diacritic removal for Queryable Encryption
// text indexes, ported from libmongocrypt's C implementation:
//
//   libmongocrypt/src/unicode/fold.c               (unicode_fold)
//   libmongocrypt/src/unicode/case-fold-map.c      (unicode_codepoint_to_lower)
//   libmongocrypt/src/unicode/diacritic-fold-map.c (unicode_codepoint_remove_diacritics)
//
// The fold tables in `text_fold_data.rs` (included below) are machine
// extracted from those upstream C files by `tools/gen_text_fold.py`;
// regenerate that file rather than editing it when the upstream maps
// change. No C code is compiled or linked at runtime.
//
// Provenance & license: the upstream files and the tables derived from them
// are Copyright 2019-present MongoDB, Inc., licensed under the Apache
// License, Version 2.0:
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// The Rust port in this file follows the same license.
//
// Semantics of the C reference (which this module reproduces exactly):
//   * Processing is per scalar value. Input is `&str`, so it is always
//     valid UTF-8; malformed input handling in the C code is not applicable.
//   * ASCII fast path: if case folding, 'A'..'Z' map via `| 0x20`.
//     Otherwise, if diacritic folding, '^' (0x5e) and '`' (0x60) are dropped
//     (they are the only ASCII pure diacritics).
//   * Non-ASCII: apply the case fold map (if enabled), then the diacritic
//     fold map (if enabled) to the *result* of case folding. A diacritic
//     fold result of 0 means the character is dropped entirely.
//   * Each surviving character is re-encoded as minimal UTF-8. Fold
//     mappings are single-codepoint to single-codepoint (the C fold() loop
//     appends exactly one codepoint per surviving input character).

// `text_fold_data.rs` is `include!`-d (not `mod`-ed) so that only
// `text_fold` needs a module declaration in lib.rs.
include!("text_fold_data.rs");

/// Look up `cp` in a sorted `(from, to)` table. Returns `cp` if absent.
fn map_codepoint(table: &[(u32, u32)], cp: u32) -> u32 {
    table
        .binary_search_by_key(&cp, |&(k, _)| k)
        .map(|idx| table[idx].1)
        .unwrap_or(cp)
}

/// Fold a single codepoint exactly as `unicode_fold`'s per-character logic.
/// Returns `None` when the character is dropped (pure diacritic).
pub(crate) fn fold_char(cp: u32, case_fold: bool, diacritic_fold: bool) -> Option<u32> {
    if cp <= 0x7f {
        if case_fold && (0x41..=0x5A).contains(&cp) {
            return Some(cp | 0x20);
        }
        if diacritic_fold && (cp == b'^' as u32 || cp == b'`' as u32) {
            return None;
        }
        return Some(cp);
    }
    let mut out = cp;
    if case_fold {
        out = map_codepoint(CASE_FOLD_MAP, out);
    }
    if diacritic_fold {
        out = map_codepoint(DIACRITIC_FOLD_MAP, out);
        if out == 0 {
            return None;
        }
    }
    Some(out)
}

/// The reference skips `unicode_fold` for fully sensitive indexes.
pub(crate) fn fold(input: &str, case_fold: bool, diacritic_fold: bool) -> String {
    if !case_fold && !diacritic_fold {
        return input.to_owned();
    }
    input
        .chars()
        .filter_map(|c| fold_char(c as u32, case_fold, diacritic_fold).and_then(char::from_u32))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_case_fold() {
        assert_eq!(fold("AbC", true, false), "abc");
        assert_eq!(fold("AbC", false, true), "AbC");
        assert_eq!(fold("AbC", true, true), "abc");
    }

    #[test]
    fn ascii_pure_diacritics_dropped() {
        assert_eq!(fold("a^b`c", false, true), "abc");
        assert_eq!(fold("a^b`c", true, true), "abc");
        // Not dropped when diacritic folding is off.
        assert_eq!(fold("a^b`c", true, false), "a^b`c");
    }

    #[test]
    fn case_then_diacritic_order() {
        // 'À' (U+00C0): case fold -> 'à' (U+00E0), then diacritic fold -> 'a'.
        assert_eq!(fold("\u{00C0}", true, true), "a");
        // Diacritic folding alone maps U+00C0 directly to 'A'.
        assert_eq!(fold("\u{00C0}", false, true), "A");
        // Case folding alone maps U+00C0 to U+00E0.
        assert_eq!(fold("\u{00C0}", true, false), "\u{00E0}");
    }

    #[test]
    fn pure_diacritic_dropped() {
        // U+00A8 (DIAERESIS) and U+00B4 (ACUTE ACCENT) map to nothing.
        assert_eq!(fold("\u{00A8}\u{00B4}", true, true), "");
        assert_eq!(fold("\u{00A8}", false, true), "");
        assert_eq!(fold("\u{00A8}", true, false), "\u{00A8}");
    }

    #[test]
    fn unmapped_codepoints_pass_through() {
        // Emoji, CJK, and unassigned planes are untouched by both maps.
        for s in ["hello", "\u{1F600}", "\u{4E2D}\u{6587}", "\u{10FFFF}", "\0"] {
            assert_eq!(fold(s, true, true), *s, "input {s:?}");
        }
    }

    #[test]
    fn grows_longer_utf8() {
        assert_eq!(fold("\u{00DF}", true, false), "\u{00DF}"); // not in map
        // U+023A (2 bytes) case folds to U+2C65 (3 bytes).
        assert_eq!(fold("\u{023A}", true, false), "\u{2C65}");
        assert_eq!(fold("\u{0130}", true, false), "\u{0130}"); // not in map
    }

    #[test]
    fn empty_and_unchanged() {
        assert_eq!(fold("", true, true), "");
        assert_eq!(fold("already folded", true, true), "already folded");
    }

    #[test]
    fn both_disabled_preserves_input() {
        assert_eq!(fold("É^x", false, false), "É^x");
    }

    /// Exhaustive comparison against the C reference implementation.
    ///
    /// `tools/local_text.py` generates the C reference and runs this test.
    #[test]
    #[ignore]
    fn exhaustive_against_c_reference() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/build/text_fold_c_reference.txt"
        );
        let data = std::fs::read_to_string(path).expect(
            "build/text_fold_c_reference.txt not found; \
             run tools/local_text.py first",
        );
        let mut checked = 0u64;
        for line in data.lines() {
            let mut parts = line.split('\t');
            let input = decode_hex(parts.next().unwrap());
            let case = decode_hex(parts.next().unwrap());
            let diac = decode_hex(parts.next().unwrap());
            let both = decode_hex(parts.next().unwrap());
            let input = std::str::from_utf8(&input).expect("invalid UTF-8 in reference input");
            let to_string = |b: &[u8]| {
                String::from_utf8(b.to_vec()).expect("invalid UTF-8 in reference output")
            };
            assert_eq!(
                fold(input, true, false),
                to_string(&case),
                "case fold {input:?}"
            );
            assert_eq!(
                fold(input, false, true),
                to_string(&diac),
                "diacritic fold {input:?}"
            );
            assert_eq!(fold(input, true, true), to_string(&both), "both {input:?}");
            checked += 1;
        }
        // 0x110000 scalars minus 2048 surrogates, plus 4 multi-char strings.
        assert_eq!(
            checked,
            0x110000 - 0x800 + 4,
            "expected a full codepoint sweep"
        );
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }
}
