//! One step of minimum-cover traversal. `bits` counts the low bits not fixed
//! by the prefix. An aligned block with 128 free bits is the whole domain.
pub enum Step {
    Skip,
    Emit,
    Split(u128),
}

pub fn step(start: u128, bits: u32, lo: u128, hi: u128, stored: bool) -> Step {
    let end = if bits == 0 {
        start
    } else {
        start | (u128::MAX >> (128 - bits))
    };
    if end < lo || start > hi {
        Step::Skip
    } else if bits == 0 || (stored && start >= lo && end <= hi) {
        Step::Emit
    } else {
        Step::Split(start | (1u128 << (bits - 1)))
    }
}

#[cfg(kani)]
#[kani::proof]
fn correct_partition() {
    let (lo, hi, x, start): (u128, u128, u128, u128) = kani::any();
    let bits: u32 = kani::any();
    let stored: bool = kani::any();
    kani::assume(bits <= 128 && lo <= hi);
    // Use arithmetic rather than the implementation's bit masks to describe
    // the reference interval. Alignment is preserved by both child starts.
    let width = 1u128.checked_shl(bits).unwrap_or(0);
    let mask = width.wrapping_sub(1);
    kani::assume(start & mask == 0);
    let end = start + mask;
    let inside = start <= x && x <= end;
    let hit = lo <= x && x <= hi;
    match step(start, bits, lo, hi, stored) {
        Step::Skip => {
            assert!(!(inside && hit));
            kani::cover!(inside);
        }
        Step::Emit => {
            assert!(stored || bits == 0);
            assert!(!inside || hit);
            kani::cover!(bits == 128);
        }
        Step::Split(mid) => {
            assert!(bits > 0);
            let child_mask = mask >> 1;
            assert!(mid & child_mask == 0 && start & child_mask == 0);
            assert!(start + child_mask + 1 == mid && mid + child_mask == end);
            let left = start <= x && x <= start + child_mask;
            let right = mid <= x && x <= mid + child_mask;
            assert!(inside == (left || right) && !(left && right));
            kani::cover!(bits == 128 && hit && right);
        }
    }
}
