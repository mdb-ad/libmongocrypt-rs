//! StrEncode v1. Query lengths count folded code points, but padding depends
//! on the encrypted length of the *original* UTF-8 BSON string.
use crate::{
    Result, bounds,
    text::{Kind, Limits},
};
use std::collections::HashSet;

#[derive(Default)]
pub struct Set<'a> {
    pub values: Vec<&'a [u8]>,
    pub padding: usize,
}

impl Set<'_> {
    pub fn len(&self) -> usize {
        self.values.len() + self.padding
    }
}

// Every token document includes three 32-byte values and one 51-byte value,
// in addition to the BSON keys, lengths, types and array index.
const MAX_TOKENS: usize = (16 * 1024 * 1024) / 180;

fn bucket(value: &[u8]) -> u32 {
    // The reference traverses a 4096-bucket FNV-1a set, preserving insertion
    // order within each bucket. A stable sort reproduces its wire order.
    value.iter().fold(2166136261u32, |hash, &b| {
        (hash ^ u32::from(b)).wrapping_mul(16777619)
    }) % 4096
}

pub fn generate<'a>(
    original: &str,
    folded: &'a str,
    kind: Kind,
    limits: Option<Limits>,
) -> Result<Set<'a>> {
    let Some(Limits { min, max, mlen }) = limits else {
        return Ok(Set::default());
    };
    let mut padded = bounds::padded(original.len() + 5).ok_or("text too long")? - 5;
    if let Some(limit) = mlen {
        if original.chars().count() > limit {
            return Err(
                "StrEncode: String passed in was longer than the maximum length for substring indexing",
            );
        }
        padded = padded.min(limit);
    }
    if padded < min {
        return Ok(Set::default());
    }
    let high = max.min(padded);
    let expected = if kind == Kind::Substring {
        // Sum of padded - length + 1 over all permitted lengths.
        ((padded - min + 1) + (padded - high + 1)) * (high - min + 1) / 2
    } else {
        high - min + 1
    };
    if expected > MAX_TOKENS {
        return Err("text token set exceeds BSON size limit");
    }

    let mut values = Vec::new();
    let bytes = folded.as_bytes();
    match kind {
        Kind::Prefix => {
            for (n, end) in folded
                .char_indices()
                .map(|(i, c)| i + c.len_utf8())
                .enumerate()
                .take(max)
            {
                if n + 1 >= min {
                    values.push(&bytes[..end]);
                }
            }
        }
        Kind::Suffix => {
            for (n, (start, _)) in folded.char_indices().rev().enumerate().take(max) {
                if n + 1 >= min {
                    values.push(&bytes[start..]);
                }
            }
        }
        Kind::Substring => {
            let mut seen = HashSet::new();
            let offsets: Vec<_> = folded
                .char_indices()
                .map(|(i, _)| i)
                .chain([bytes.len()])
                .collect();
            let count = offsets.len() - 1;
            for start in 0..count.saturating_sub(min - 1) {
                for end in start + min..=count.min(start + max) {
                    let value = &bytes[offsets[start]..offsets[end]];
                    if seen.insert(value) {
                        values.push(value);
                    }
                }
            }
            values.sort_by_cached_key(|v| bucket(v));
        }
        Kind::Exact => return Err("exact text token has no query bounds"),
    }
    let padding = expected
        .checked_sub(values.len())
        .ok_or("invalid text padding")?;
    Ok(Set { values, padding })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membership_and_padding() {
        for input in ["", "a", "aaaa", "ababa", "学ab学", "é😀é😀", "0123456789a"] {
            let chars: Vec<_> = input.chars().collect();
            for kind in [Kind::Prefix, Kind::Suffix, Kind::Substring] {
                for min in 1..=3 {
                    let limits = Limits {
                        min,
                        max: 4,
                        mlen: (kind == Kind::Substring).then_some(16),
                    };
                    let set = generate(input, input, kind, Some(limits)).unwrap();
                    let mut expected = HashSet::new();
                    for length in min..=4 {
                        for (i, part) in chars.windows(length).enumerate() {
                            if kind == Kind::Substring
                                || (kind == Kind::Prefix && i == 0)
                                || (kind == Kind::Suffix && i + length == chars.len())
                            {
                                expected.insert(part.iter().collect::<String>().into_bytes());
                            }
                        }
                    }
                    assert_eq!(set.values.len(), expected.len());
                    for s in &set.values {
                        assert!(expected.remove(*s));
                    }
                    let padded = if input.len() < 11 { 11 } else { 16 };
                    let target = if kind == Kind::Substring {
                        (min..=4).map(|n| padded - n + 1).sum()
                    } else {
                        5 - min
                    };
                    assert_eq!(set.len(), target);
                }
            }
        }
    }
}
