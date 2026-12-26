//! Numbers that go up.
use alloc::vec::Vec;

/// How often something has happened. **Nobody decides anything by it,** so at its end it stays there. A number that must be
/// right says `strict_add`, which stops in an embedder's build too.
pub trait Tally {
    fn up(&mut self, by: Self);
}
macro_rules! tally {
    ($($number:ty)+) => {$(
        impl Tally for $number {
            fn up(&mut self, by: $number) {
                *self = self.saturating_add(by);
            }
        }
    )+};
}
tally!(u64 usize);

/// A clock has no numbers left. Its old ones get new ones, from 1 on and in the same order. Gives back the one after them.
pub(crate) fn renumber<'a>(old: impl Iterator<Item = &'a mut u64>) -> u64 {
    let mut old: Vec<&mut u64> = old.collect();
    old.sort_unstable();
    (1..).zip(old).fold(1, |_, (new, old)| {
        *old = new;
        new.strict_add(1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tally_stays_at_its_end() {
        let mut often = u64::MAX - 1;
        often.up(1);
        often.up(1);
        assert_eq!(often, u64::MAX);
    }
    #[test]
    fn new_numbers_keep_the_order() {
        let mut old = [u64::MAX, 7, u64::MAX - 1];
        assert_eq!(renumber(old.iter_mut()), 4);
        assert_eq!(old, [3, 1, 2]);
        assert_eq!(renumber([].iter_mut()), 1);
    }
}
