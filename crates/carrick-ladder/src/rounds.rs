//! What one round of some work costs, if every round costs the same.
use carrick_wire::wrong;

/// Whether so many rounds have done something exactly `want` times each. If not, this is how often one did it.
///
/// Bare: all three are counts, and `did` may be less than nothing if it is the difference between two runs.
pub fn each_did(rounds: i64, did: i64, want: i64) -> Result<(), f64> {
    let is_right = if wrong!(ACountIsRounded) {
        did / rounds == want
    } else {
        Some(did) == want.checked_mul(rounds)
    };
    if is_right {
        return Ok(());
    }
    Err(did as f64 / rounds as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A single one in all rounds is one that nobody has explained.
    #[test]
    fn one_more_in_a_hundred_rounds_shows() {
        assert_eq!(each_did(100, 400, 4), Ok(()));
        assert_eq!(each_did(100, 0, 0), Ok(()));
        for (did, want, each) in [(401, 4, 4.01), (399, 4, 3.99), (1, 0, 0.01), (-1, 0, -0.01)] {
            assert_eq!(
                each_did(100, did, want),
                Err(each),
                "{did} is as good as {want} each"
            );
        }
    }
}
