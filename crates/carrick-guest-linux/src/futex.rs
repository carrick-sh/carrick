//! futex(2): whoever finds the wrong number somewhere sleeps until somebody has changed it and says so. All that has to wait in a C library
//! is made of this, such as a lock, a condition, or the end of a thread.
//!
//! Who sleeps is in `table.rs`. This file finds the number, and the [`Key`] by which its sleepers are known. With `FUTEX_PRIVATE_FLAG`
//! that's the space and the address, so nobody looks at any memory. Without, it's the place in shared memory, wherever each has mapped it.
//! The two never meet, not even for the same number (asked: `futex threads` in the ladder).
//!
//! **Nobody has written the operations for a lock that knows its owner** (`FUTEX_LOCK_PI` and its family). They answer ENOSYS, and are counted.
//! The C library then says that there is no such lock.
use crate::{
    Arg, arguments,
    linux::{Early, LinuxThread},
    signal::{self, Cut, NotYet, waits},
};
use carrick_arch::{Access, Arch, Refused, Rights, UserOp, UserVa};
use carrick_kernel::{Cx, Kinds, Moment};
use carrick_linux_abi::{
    Errno, FutexAmong, FutexBits, FutexChange, FutexCommand, FutexCount, FutexFound, FutexNumber,
    FutexOperation, TimeSpec,
};
use carrick_mem::{AccessError, NoMemory, ObjectPlace, Space, SpaceNr, Sys, TouchError, Whose};
use carrick_sync::{At, Current, Ended, Level, MaySleep, Top, Until};
use carrick_wire::{Ticks, must, wrong};
use core::{
    array,
    hash::{Hash, Hasher},
};
use table::{Awake, Bucket, Futex, Moves, Sleeps};

mod table;
#[cfg(test)]
mod tests;

/// Two who sleep with the same one sleep at the same number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Key {
    /// `FUTEX_PRIVATE_FLAG`: threads of this process, wherever the number is.
    Private {
        space: SpaceNr,
        at: UserVa,
    },
    /// Without the flag, but nobody else has that memory.
    Own {
        space: SpaceNr,
        at: UserVa,
    },
    Shared(ObjectPlace),
}
impl Key {
    /// `None` is EFAULT: nobody can have a number there. Linux looks for the memory to find out who else has it.
    pub(crate) fn new<S: Sys, H: MaySleep>(
        space: &Space<S>,
        cpu: &mut At<'_, H>,
        me: &Current<'_, S>,
        at: UserVa,
        among: FutexAmong,
    ) -> Option<Key> {
        let nr = space.number();
        if among == FutexAmong::OneProcess {
            return Some(Key::Private { space: nr, at });
        }
        let own = Key::Own { space: nr, at };
        let Some((whose, rights)) = space.whose(cpu, me, at) else {
            return wrong!(NobodyLooksForTheNumber).then_some(own);
        };
        Key::from_whose(nr, at, whose, rights)
    }
    /// Without `FUTEX_PRIVATE_FLAG`, for whoever already asked [`Space::whose`].
    pub(crate) fn from_whose(
        space: SpaceNr,
        at: UserVa,
        whose: Whose,
        rights: Rights,
    ) -> Option<Key> {
        let own = Key::Own { space, at };
        Some(match whose {
            Whose::Shared(_) if wrong!(SharedMemoryIsOnesOwn) => own,
            Whose::Shared(place) => Key::Shared(place),
            Whose::Own | Whose::CopyOf(_) if rights.write => own,
            // Until somebody may write there, it's the file's own page.
            Whose::CopyOf(place) => Key::Shared(place),
            Whose::Own if wrong!(WhoCantWriteCanSleep) => own,
            Whose::Own => return None,
        })
    }
}

/// How many gates there are. Two numbers rarely come to the same one, and it does no harm but for a longer look.
const GATES: usize = 64;
/// So many are made at once. All of them wouldn't fit on a kernel stack.
const IN_A_RACK: usize = 4;
type Rack<S> = [Futex<Key, S>; IN_A_RACK];
/// On a stack frame of its own, which is gone again before the next one.
#[inline(never)]
fn rack<S: Sys>(at: &mut At<'_, Top>) -> Result<&'static Rack<S>, NoMemory> {
    let gates = array::from_fn(|_| Futex::new(Bucket::NOTHING));
    S::memory().keep(at, gates)
}
/// All who sleep at a number, in every container of the machine.
pub(crate) struct Futexes<S: Sys> {
    racks: [&'static Rack<S>; GATES / IN_A_RACK],
    /// So nobody can choose a number that comes to another program's gate, and hold that one up with a thousand sleepers.
    ///
    /// Bare: random bits.
    secret: [u64; 2],
}
impl<S: Sys> Futexes<S> {
    pub(crate) fn new(kinds: &Kinds<S>, at: &mut At<'_, Top>) -> Result<Self, NoMemory> {
        let first = rack(at)?;
        let mut all = Futexes {
            racks: [first; GATES / IN_A_RACK],
            secret: [0; 2],
        };
        for next in &mut all.racks[1..] {
            *next = rack(at)?
        }
        all.secret = kinds.random(at);
        Ok(all)
    }
    fn of(&self, key: &Key) -> &'static Futex<Key, S> {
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
    /// Wakes at most so many of those who sleep there and have one of these bits. Good under any lock above a gate's, and for a thread that
    /// ends.
    ///
    /// Bare: a count of sleepers.
    pub(crate) fn wake<H: Level>(
        &self,
        at: &mut At<'_, H>,
        key: Key,
        bits: FutexBits,
        most: u32,
    ) -> FutexFound {
        FutexFound(table::wake(self.of(&key), at, Sleeps { key, bits }, most))
    }
}

arguments! {
    pub(crate) struct FutexArgs {
        number: Arg,
        operation: FutexOperation,
        /// The number that a sleeper expects, or how many are woken.
        value: Arg,
        /// A time, or for some operations a second count.
        time_or_count: Arg,
        /// A second number.
        second: Arg,
        /// Bits, a number, or a change.
        last: Arg,
    }
}
/// What they say. What most of them mean depends on the operation.
struct Asked {
    operation: FutexOperation,
    number: Arg,
    value: Arg,
    time_or_count: Arg,
    second: Arg,
    last: Arg,
}
/// Mistakes come in this order (asked: `futex` and `futex_wake` in the ladder). A bad time (EFAULT, EINVAL). An operation that Linux doesn't
/// have (ENOSYS). Bad counts and bits (EINVAL). Then for each number that it isn't at a multiple of 4 (EINVAL) or can't be there (EFAULT).
pub(crate) fn futex<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FutexArgs,
) -> Result<FutexFound, Early> {
    let args = Asked {
        operation: args.operation.read(),
        number: args.number.read(),
        value: args.value.read(),
        time_or_count: args.time_or_count.read(),
        second: args.second.read(),
        last: args.last.read(),
    };
    let operation = args.operation;
    match operation.what {
        FutexCommand::Wait | FutexCommand::WaitBits => sleeps(cx, me, args),
        FutexCommand::OfAnOwner => Err(Early::Unwritten),
        _ if !operation.is_there() => Err(Errno::ENOSYS.into()),
        FutexCommand::Nothing => Err(Errno::ENOSYS.into()),
        FutexCommand::Wake | FutexCommand::WakeBits => {
            let bits = bits(operation, args.last)?;
            let (_, key) = find(cx, args.number, operation.among)?;
            let most = args.value.any::<FutexCount>().at_least_one();
            Ok(me.futexes().wake(&mut cx.at, key, bits, most))
        }
        FutexCommand::Requeue | FutexCommand::CompareRequeue => moves(cx, me, args),
        FutexCommand::WakeOp => wakes_at_two(cx, me, args),
    }
}
fn sleeps<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Asked,
) -> Result<FutexFound, Early> {
    let operation = args.operation;
    let deadline = deadline(cx, operation, args.time_or_count)?;
    if !operation.is_there() {
        return Err(Errno::ENOSYS.into());
    }
    let bits = bits(operation, args.last)?;
    let whom = (args.number.futex_number()?, operation.among, bits);
    wait(cx, me, whom, deadline, args.value.any())?;
    Ok(FutexFound(0))
}
/// `FUTEX_REQUEUE` and `FUTEX_CMP_REQUEUE`: some wake, and some sleep on at another number.
fn moves<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Asked,
) -> Result<FutexFound, Early> {
    let count = |arg: Arg| arg.any::<FutexCount>().exactly();
    let wakes = count(args.value).ok_or(Errno::EINVAL)?;
    let moves = count(args.time_or_count).ok_or(Errno::EINVAL)?;
    let (at, from) = find(cx, args.number, args.operation.among)?;
    let (_, to) = find(cx, args.second, args.operation.among)?;
    let how = Moves {
        from,
        to,
        wakes,
        moves,
    };
    let compares = args.operation.what == FutexCommand::CompareRequeue;
    requeue(cx, me, &how, compares.then(|| (at, args.last.any())))
}
/// `FUTEX_WAKE_OP`: changes the second number, wakes at the first, and at the second too if its old value was right.
fn wakes_at_two<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Asked,
) -> Result<FutexFound, Early> {
    let count = |arg: Arg| arg.any::<FutexCount>().at_least_one();
    let (_, one) = find(cx, args.number, args.operation.among)?;
    let (at, other) = find(cx, args.second, args.operation.among)?;
    let change: FutexChange = args.last.read(Errno::ENOSYS)?;
    let old = changes(cx, at, change)?;
    let wakes_too = change.wakes_too(old).ok_or(Errno::ENOSYS)?;
    let mut wake = |key, most| {
        let FutexFound(woken) = me.futexes().wake(&mut cx.at, key, FutexBits::ANY, most);
        woken
    };
    let woken = wake(one, count(args.value));
    let more = if wakes_too {
        wake(other, count(args.time_or_count))
    } else {
        0
    };
    Ok(FutexFound(woken.saturating_add(more)))
}
/// `None` if it may take for ever.
fn deadline<S: Sys>(
    cx: &mut Cx<'_, S>,
    operation: FutexOperation,
    at: Arg,
) -> Result<Option<Ticks>, Early> {
    let Some(at) = at.place_or_null::<TimeSpec>() else {
        return Ok(None);
    };
    let time = at.get(cx)?.duration().ok_or(Errno::EINVAL)?;
    let is_a_moment = operation.what == FutexCommand::WaitBits;
    let when = match (is_a_moment, operation.by_the_wall) {
        (true, true) => Moment::OnTheWall(time),
        (true, false) => Moment::SinceZero(time),
        (false, _) => Moment::FromNow(time),
    };
    Ok(Some(cx.kernel().tick_at(when)))
}
fn bits(operation: FutexOperation, last: Arg) -> Result<FutexBits, Errno> {
    let names_some = [FutexCommand::WaitBits, FutexCommand::WakeBits].contains(&operation.what);
    if names_some {
        return last.read(Errno::EINVAL);
    }
    Ok(FutexBits::ANY)
}
fn find<S: Sys>(
    cx: &mut Cx<'_, S>,
    number: Arg,
    among: FutexAmong,
) -> Result<(UserVa, Key), Early> {
    let at = number.futex_number()?;
    let key = Key::new(&cx.space, &mut cx.at, &cx.me, at, among);
    Ok((at, key.ok_or(Errno::EFAULT)?))
}
/// Sleeps until somebody wakes it (0), another number is there (EAGAIN), the time is over (ETIMEDOUT), or a handler has run (EINTR).
///
/// With `SA_RESTART` it sleeps on behind the handler, but only if it has no time: signal(7).
fn wait<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (at, among, bits): (UserVa, FutexAmong, FutexBits),
    deadline: Option<Ticks>,
    expected: FutexNumber,
) -> Result<(), Early> {
    let cut = if deadline.is_some() && !wrong!(ATimeBeginsAnew) {
        Cut::Interrupted
    } else {
        Cut::Restarts
    };
    let until = Until {
        deadline,
        ..signal::until_a_signal()
    };
    let mut was_woken = false;
    waits(cx, me, cut, |cx| {
        let is_again = core::mem::take(&mut was_woken) && !wrong!(ASignalReadsTheNumberAgain);
        loop {
            let key = Key::new(&cx.space, &mut cx.at, &cx.me, at, among);
            let key = key.ok_or(Errno::EFAULT)?;
            let futex = me.futexes().of(&key);
            let look = || {
                if is_again {
                    Ok(expected)
                } else {
                    S::A::user_u32(at, UserOp::Load).map(FutexNumber)
                }
            };
            let whom = Sleeps { key, bits };
            match table::sleep(futex, &mut cx.at, &cx.me, whom, until, expected, look) {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(Ended::TimedOut)) => return Err(Errno::ETIMEDOUT.into()),
                Ok(Err(why)) => {
                    was_woken = !is_again && matches!(why, Ended::Attention(_));
                    return Err(NotYet::Ended(why));
                }
                Err(Awake::AnotherNumber) => return Err(Errno::EAGAIN.into()),
                Err(Awake::Refused) => repair(cx, at, Access::Read)?,
            }
        }
    })
}
/// `expected`: where a number has to be, and which one.
fn requeue<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    how: &Moves<Key>,
    expected: Option<(UserVa, FutexNumber)>,
) -> Result<FutexFound, Early> {
    let [from, to] = [how.from, how.to].map(|key| me.futexes().of(&key));
    loop {
        let look = || match expected {
            None => Ok(()),
            Some((at, expected)) => match S::A::user_u32(at, UserOp::Load)? {
                now if FutexNumber(now) == expected => Ok(()),
                _ => Err(Awake::AnotherNumber),
            },
        };
        match table::requeue(from, to, &mut cx.at, how, look) {
            Ok(found) => return Ok(FutexFound(found)),
            Err(Awake::AnotherNumber) => return Err(Errno::EAGAIN.into()),
            Err(Awake::Refused) => {
                let (at, _) = must(expected, "only whoever looks is refused");
                repair(cx, at, Access::Read)?
            }
        }
    }
}
/// Changes a number in one step, and says what it was. No other change can come in between, whichever CPU makes it.
fn changes<S: Sys>(
    cx: &mut Cx<'_, S>,
    at: UserVa,
    change: FutexChange,
) -> Result<FutexNumber, Early> {
    loop {
        match in_one_step(change, |op| S::A::user_u32(at, op)) {
            Ok(Some(old)) => return Ok(old),
            // Somebody else has changed it just now.
            Ok(None) => cx.me.word().alive()?,
            Err(_) => repair(cx, at, Access::Write)?,
        }
    }
}
/// `None` if somebody else has changed the number between the look and the change. Then it's as if this had never been tried.
///
/// Bare: what `cpu` answers is what the CPU read there.
fn in_one_step(
    change: FutexChange,
    mut cpu: impl FnMut(UserOp) -> Result<u32, Refused>,
) -> Result<Option<FutexNumber>, Refused> {
    let old = cpu(UserOp::Load)?;
    let FutexNumber(new) = change.of(FutexNumber(old));
    let there = cpu(UserOp::CompareAndSwap { old, new })?;
    Ok((there == old || wrong!(ALostChangeCounts)).then_some(FutexNumber(old)))
}
/// The CPU has refused the number. This makes it possible, or says why it can't be. Then somebody has to look once more, because another
/// thread may take the page away again.
fn repair<S: Sys>(cx: &mut Cx<'_, S>, at: UserVa, access: Access) -> Result<(), Early> {
    if wrong!(ARefusedLookIsAFault) {
        return Err(Errno::EFAULT.into());
    }
    let done = cx.space.resolve(&mut cx.at, &cx.me, at, access);
    done.map_err(|why| {
        let why = match why {
            TouchError::Killed(why) => AccessError::Killed(why),
            TouchError::NoMemory => AccessError::NoMemory,
            TouchError::Fault | TouchError::PastTheEnd => AccessError::Fault { done: 0 },
        };
        crate::args::not_copied(cx, why)
    })?;
    // Nobody else takes it away for ever, but a kill has to end it.
    Ok(cx.me.word().alive()?)
}
