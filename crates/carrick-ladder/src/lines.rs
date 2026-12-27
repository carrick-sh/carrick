//! What the demonstration of slice 4 sorts: `docs/design/SLICE4.md`, 4.16. Four million lines in no order, 98 MB, and the same ones
//! every time. They are in no repository: whoever packs an image with them makes them.

use carrick_wire::wrong;
use std::sync::LazyLock;

/// Where they are in an image, without the slash before it.
pub const PATH: &str = "lines";
/// As `sha256sum` says it of all of them, once they are in order. `linux_puts_the_lines_in_this_order` in `tests/native.rs` asks real Linux.
pub const IN_ORDER: &str = "f0e3a009b7ac8b7a2c22bba1702437f12f4e615de86c1a298e210fc22baa2160";

const COUNT: u32 = 4_000_000;
/// Any number but 0 will do.
const SEED: u64 = 5146;
/// One for each value of five bits.
const LETTERS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// A line has as many letters as this, and up to 15 more.
const SHORTEST: u64 = 16;

/// All of them. They are made once for a process.
pub fn in_no_order() -> &'static [u8] {
    static ALL: LazyLock<Vec<u8>> = LazyLock::new(make);
    &ALL
}
fn make() -> Vec<u8> {
    let count = if wrong!(ALineIsForgotten) {
        COUNT - 1
    } else {
        COUNT
    };
    let mut state = SEED;
    let mut all = Vec::with_capacity(100_000_000);
    for _ in 0..count {
        let length = SHORTEST + next(&mut state) % 16;
        let mut left = 0;
        let mut bits = 0;
        for _ in 0..length {
            if left == 0 {
                // Twelve letters come from one number.
                (bits, left) = (next(&mut state), 12);
            }
            let letter = LETTERS.iter().nth((bits % 32) as usize);
            all.push(*letter.expect("one of 32"));
            (bits, left) = (bits / 32, left - 1)
        }
        all.push(b'\n')
    }
    all
}
/// Marsaglia's generator with three shifts, for 64 bits.
fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}
/// What `sha256sum` writes of its input, if that was all lines in order.
pub fn said_in_order() -> String {
    format!("{IN_ORDER}  -\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::sha256_hex;

    /// Our own sort says what the right order is, so no mistake of carrick's can be in the digest.
    #[test]
    fn they_are_always_the_same() {
        let all = in_no_order();
        let mut lines: Vec<&[u8]> = all.split_inclusive(|&byte| byte == b'\n').collect();
        assert_eq!(lines.len(), 4_000_000, "how many lines there are");
        assert!(!lines.is_sorted(), "somebody has sorted them");
        lines.sort_unstable();
        assert_eq!(sha256_hex(&lines.concat()), IN_ORDER);
    }
}
