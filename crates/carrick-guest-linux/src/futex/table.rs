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
use carrick_wire::must;
use core::{
    array,
    fmt::Debug,
    hash::{Hash, Hasher},
};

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
/// How many gates there are. Two numbers rarely come to the same one, and it does no harm but for a longer look.
const GATES: usize = 64;
/// So many are made at once. All of them wouldn't fit on a kernel stack.
const IN_A_RACK: usize = 4;
pub(crate) type Rack<K, P> = [Futex<K, P>; IN_A_RACK];
pub(crate) fn empty_rack<K: Copy + PartialEq + Debug + Send + 'static, P: Platform>() -> Rack<K, P>
{
    array::from_fn(|_| Futex::new(Bucket::NOTHING))
}
/// All who sleep at a number, in every container of the machine.
pub(crate) struct Table<K: Copy + PartialEq + Debug + Send + 'static, P: Platform> {
    racks: [&'static Rack<K, P>; GATES / IN_A_RACK],
    /// So nobody can choose a number that comes to another program's gate, and hold that one up with a thousand sleepers.
    ///
    /// Bare: random bits.
    secret: [u64; 2],
}
impl<K: Copy + PartialEq + Hash + Debug + Send + 'static, P: Platform> Table<K, P> {
    /// Bare: `secret` is random bits.
    pub(crate) fn new<E>(
        secret: [u64; 2],
        mut rack: impl FnMut() -> Result<&'static Rack<K, P>, E>,
    ) -> Result<Self, E> {
        let first = rack()?;
        let mut all = Table {
            racks: [first; GATES / IN_A_RACK],
            secret,
        };
        for next in &mut all.racks[1..] {
            *next = rack()?
        }
        Ok(all)
    }
    /// Bare: `secret` is random bits.
    pub(crate) fn with_secret(mut self, secret: [u64; 2]) -> Self {
        self.secret = secret;
        self
    }
    fn of(&self, key: &K) -> &'static Futex<K, P> {
        #[expect(
            deprecated,
            reason = "`std` has another name for it, and `core` has none"
        )]
        let mut hash = {
            let [one, other] = self.secret;
            core::hash::SipHasher::new_with_keys(one, other)
        };
        key.hash(&mut hash);
        let nr = hash.finish().checked_rem(GATES as u64);
        let nr = nr.and_then(|nr| usize::try_from(nr).ok());
        let gate = nr.and_then(|nr| self.racks.get(nr / IN_A_RACK)?.get(nr % IN_A_RACK));
        must(gate, "less than there are gates")
    }
    /// Sleeps until somebody wakes it, unless `look` finds another number than `expected`.
    pub(crate) fn sleep<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        whom: Sleeps<K>,
        until: Until,
        expected: FutexNumber,
        look: impl FnOnce() -> Result<FutexNumber, Refused>,
    ) -> Result<Result<(), Ended>, Awake> {
        let futex = self.of(&whom.key);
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
    pub(crate) fn wake<H: Level>(&self, at: &mut At<'_, H>, whom: Sleeps<K>, most: u32) -> u32 {
        let futex = self.of(&whom.key);
        if wrong!(AWakeGoesOneByOne) {
            let mut total = 0u32;
            for _ in 0..most {
                let one = futex.pulse(at, |bucket| bucket.begins(whom, 1), Bucket::ends);
                if one == 0 {
                    break;
                }
                total = total.saturating_add(one);
            }
            return total;
        }
        futex.pulse(at, |bucket| bucket.begins(whom, most), Bucket::ends)
    }
    /// Wakes some, and moves others to another number without waking them. All of it is one step, and `look` is a part of that. Whoever has
    /// moved keeps its bits and its time, and nobody looks at the new number for it.
    ///
    /// Bare: how many it was, all together.
    pub(crate) fn requeue<H: Level>(
        &self,
        at: &mut At<'_, H>,
        how: &Moves<K>,
        look: impl FnOnce() -> Result<(), Awake>,
    ) -> Result<u32, Awake> {
        let [from, to] = [self.of(&how.from), self.of(&how.to)];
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
        let (woken, moved) =
            from.pulse_and_requeue(to, at, how.moves, begins, goes, Bucket::ends)?;
        Ok(woken.saturating_add(moved))
    }
}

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
