//! Those who sleep at a number in a program's memory, and how somebody wakes them. Nothing here knows where that number is.
//!
//! **No wake is lost.** Whoever wakes has stored the new number before that. A sleeper looks at the number in the same hold of the gate's
//! lock that puts it into the queue. So if it still finds the old one, the wake comes after this hold, and finds the sleeper.
//!
//! The model in `carrick-kernel` compiles this file, and tries it in every order: `futexes.rs`.
use super::wrong;
use carrick_arch::Refused;
use carrick_linux_abi::{FutexBits, FutexNumber};
use carrick_sync::{
    At, Current, Ended, Gate, Level, MayWaitForever, ObjectL, Platform, State, Until,
};
use core::fmt::Debug;

/// What a sleeper waits for: a wake for its number, with one of its bits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sleeps<K> {
    pub(crate) key: K,
    pub(crate) bits: FutexBits,
}
/// What one gate holds. Between two holds of its lock there is never a wake: it's a moment, and whoever comes later sleeps.
pub(crate) struct Bucket<K>(Option<Wake<K>>);
struct Wake<K> {
    whom: Sleeps<K>,
    /// Bare: a count of sleepers.
    left: u32,
    /// Bare: a count of sleepers.
    woken: u32,
}
impl<K> Bucket<K> {
    pub(crate) const NOTHING: Bucket<K> = Bucket(None);
    /// Bare: `most` is a count of sleepers.
    fn begins(&mut self, whom: Sleeps<K>, most: u32) {
        let left = if wrong!(WakesOneTooMany) {
            most.saturating_add(1)
        } else {
            most
        };
        let woken = 0;
        self.0 = Some(Wake { whom, left, woken })
    }
    /// Bare: a count of sleepers.
    fn ends(&mut self) -> u32 {
        let woken = self.0.as_ref().map_or(0, |wake| wake.woken);
        if !wrong!(AWakeLeavesItsMark) {
            self.0 = None
        }
        woken
    }
}
impl<K: Copy + PartialEq + Debug + Send + 'static> State for Bucket<K> {
    type Want = Sleeps<K>;
    type Got = ();
    const NAME: &'static str = "a futex";
    fn ready(&self, it: &Sleeps<K>) -> bool {
        self.0.as_ref().is_some_and(|wake| {
            wake.left > 0 && wake.whom.key == it.key && wake.whom.bits.meet(it.bits)
        })
    }
    fn take(&mut self, _: &Sleeps<K>) {
        if let Some(wake) = &mut self.0 {
            wake.left = wake.left.saturating_sub(1);
            wake.woken = wake.woken.saturating_add(1)
        }
    }
    fn is_over(&self) -> bool {
        self.0.as_ref().is_none_or(|wake| wake.left == 0)
    }
}
/// A gate for all numbers that come to it.
pub(crate) type Futex<K, P> = Gate<Bucket<K>, ObjectL, P>;

/// Why nobody slept.
#[derive(Debug)]
pub(crate) enum Awake {
    /// Another number is there, not the one that was expected.
    AnotherNumber,
    /// The CPU has refused it. Whether anything is wrong, only the space can say, and not under this lock.
    Refused,
}
impl From<Refused> for Awake {
    fn from(_: Refused) -> Awake {
        Awake::Refused
    }
}
/// Sleeps until somebody wakes it, unless `look` finds another number than `expected`.
pub(crate) fn sleep<
    K: Copy + PartialEq + Debug + Send + 'static,
    P: Platform,
    H: MayWaitForever,
>(
    futex: &Futex<K, P>,
    at: &mut At<'_, H>,
    me: &Current<'_, P>,
    whom: Sleeps<K>,
    until: Until,
    expected: FutexNumber,
    look: impl FnOnce() -> Result<FutexNumber, Refused>,
) -> Result<Result<(), Ended>, Awake> {
    let looks = || match look()? {
        now if now == expected => Ok(()),
        _ => Err(Awake::AnotherNumber),
    };
    if wrong!(LooksBeforeTheLock) {
        looks()?;
        return futex.wait_unless(at, me, whom, until, |_, _| Ok(()));
    }
    futex.wait_unless(at, me, whom, until, |_, _| looks())
}
/// Wakes at most so many of those who sleep like this, and says how many.
///
/// Bare: counts of sleepers.
pub(crate) fn wake<K: Copy + PartialEq + Debug + Send + 'static, P: Platform, H: Level>(
    futex: &Futex<K, P>,
    at: &mut At<'_, H>,
    whom: Sleeps<K>,
    most: u32,
) -> u32 {
    futex.pulse(at, |bucket| bucket.begins(whom, most), Bucket::ends)
}
/// What a move does.
pub(crate) struct Moves<K> {
    pub(crate) from: K,
    pub(crate) to: K,
    /// So many are woken first.
    ///
    /// Bare: a count of sleepers.
    pub(crate) wakes: u32,
    /// And then so many go.
    ///
    /// Bare: a count of sleepers.
    pub(crate) moves: u32,
}
/// Wakes some, and moves others to another number without waking them. All of it is one step, and `look` is a part of that. Whoever has
/// moved keeps its bits and its time, and nobody looks at the new number for it.
///
/// Bare: how many it was, all together.
pub(crate) fn requeue<K: Copy + PartialEq + Debug + Send + 'static, P: Platform, H: Level>(
    from: &'static Futex<K, P>,
    to: &'static Futex<K, P>,
    at: &mut At<'_, H>,
    how: &Moves<K>,
    look: impl FnOnce() -> Result<(), Awake>,
) -> Result<u32, Awake> {
    let whom = Sleeps {
        key: how.from,
        bits: FutexBits::ANY,
    };
    let early = wrong!(ComparesOutsideTheLock);
    let mut look = Some(look);
    if early && let Some(look) = look.take() {
        look()?
    }
    let begins = |bucket: &mut Bucket<K>| {
        if let Some(look) = look {
            look()?
        }
        bucket.begins(whom, how.wakes);
        Ok::<_, Awake>(())
    };
    let goes = |it: &Sleeps<K>| {
        let bits = if wrong!(AMovedOneLosesItsBits) {
            FutexBits::ANY
        } else {
            it.bits
        };
        (it.key == how.from).then_some(Sleeps { key: how.to, bits })
    };
    let (woken, moved) = from.pulse_and_requeue(to, at, how.moves, begins, goes, Bucket::ends)?;
    Ok(woken.saturating_add(moved))
}
