//! How many bits an operand has, and which.

/// The bits of an operand of so many bytes.
pub(crate) const fn bits(width: usize) -> u32 {
    (width as u32).strict_mul(8)
}
/// The lowest `n` bits. All of them, if there are no more than that.
pub(crate) const fn low_bits(n: u32) -> u64 {
    match u64::MAX.checked_shl(n) {
        Some(others) => !others,
        None => u64::MAX,
    }
}
/// What an operand of so many bytes can hold.
pub(crate) const fn mask(width: usize) -> u64 {
    low_bits(bits(width))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mask_has_as_many_bits_as_its_operand() {
        assert_eq!(
            [1, 2, 4, 8].map(mask),
            [0xff, 0xffff, 0xffff_ffff, u64::MAX]
        );
        assert_eq!(
            [0, 1, 52, 63, 64, 200].map(|n| low_bits(n).count_ones()),
            [0, 1, 52, 63, 64, 64]
        );
    }
}
