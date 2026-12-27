//! futex(2): sleep until somebody says that a number in the program's memory has changed, and say so.
//!
//! The number is the program's own. The kernel looks at it once, as somebody is about to sleep, and otherwise only knows who sleeps where.
//!
//! **No wake is lost.** Whoever wakes has changed the number first, and then takes the lock that the sleepers are under. A sleeper looks at
//! the number under that lock, in the hold in which it begins to sleep. If it still saw the old number, whoever wakes finds it there. The CPU
//! may know an old page for the number, because a fork has copied that. But a page is replaced only once every CPU has forgotten the old
//! one, and this one answers for that also under the lock. So a look at the old page came before the change too.
//!
//! Not written yet, and answered as an unknown call: a time, sets of bits, moving sleepers, and mutexes with priorities.
use crate::{
    Arg,
    args::{FutexPlace, not_copied},
    arguments,
    linux::{Early, LinuxThread},
    signal::{self, Cut, NotYet},
};
use carrick_arch::{Access, Arch, UserOp, UserVa};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Errno, FutexBits, FutexCount, FutexNumber, FutexOf, FutexOperation, Woken, Word,
};
use carrick_mem::{AccessError, ObjectPlace, SpaceNr, Sys, TouchError, Whose};
use carrick_sync::{At, Ended, Gate, Level, ObjectL, State};
use carrick_wire::wrong;
use core::mem;

/// Which number it is. Two sleepers with the same key sleep at the same number.
///
/// Whoever has a space's number here keeps that space: it sleeps in it. A shared place needs nobody to keep it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Key {
    /// With `FUTEX_PRIVATE_FLAG`. Nobody looks what is mapped there.
    Private(SpaceNr, UserVa),
    /// Without it, though nobody else has that memory.
    Own(SpaceNr, UserVa),
    Shared(ObjectPlace),
}
impl Key {
    /// Without `FUTEX_PRIVATE_FLAG`, for whoever knows whose that place is.
    pub(crate) fn of_all(space: SpaceNr, at: UserVa, whose: Whose) -> Key {
        match whose {
            Whose::Own | Whose::CopyOf(_) => Key::Own(space, at),
            Whose::Shared(place) => Key::Shared(place),
        }
    }
}
/// Nobody finds a wake here later: it's there only as long as somebody wakes, in one hold.
struct Sleepers(Option<Wake>);
struct Wake {
    key: Key,
    /// So many more may go.
    ///
    /// Bare: a count of threads.
    left: u32,
    /// So many have been woken.
    woken: Woken,
}
impl State for Sleepers {
    type Shared = ();
    type Want = Key;
    type Got = ();
    const NAME: &'static str = "a number in a program's memory";
    fn ready(&self, _: &(), want: &Key) -> bool {
        let Some(wake) = &self.0 else { return false };
        let is_there = wake.key == *want || wrong!(AWakeFindsAnybody);
        is_there && (wake.left > 0 || wrong!(WakesOneTooMany) && wake.woken.0 < 2)
    }
    fn take(&mut self, _: &(), _: &Key) {
        if let Some(wake) = &mut self.0 {
            wake.left = wake.left.saturating_sub(1);
            wake.woken = Woken(wake.woken.0.saturating_add(1))
        }
    }
}
/// All who sleep at a number, in every container.
///
/// So far that is one gate for the machine, and whoever wakes looks at everybody who sleeps there. That is right, and slow with many.
pub(crate) struct Futexes<S: Sys> {
    all: Gate<Sleepers, ObjectL, S>,
}
impl<S: Sys> Futexes<S> {
    pub(crate) fn new() -> Self {
        let all = Gate::new(Sleepers(None));
        Futexes { all }
    }
    /// Wakes those who sleep there, the first ones first. It can be called under the family's lock, and by a thread on its way out.
    pub(crate) fn wake<H: Level>(&self, at: &mut At<'_, H>, key: Key, most: FutexCount) -> Woken {
        let wake = Wake {
            key,
            left: most.get(),
            woken: Woken(0),
        };
        self.all.pulse(
            at,
            |now| now.0 = Some(wake),
            |now| now.0.take().map_or(Woken(0), |wake| wake.woken),
        )
    }
}

arguments! {
    pub(crate) struct FutexArgs {
        number: Arg,
        operation: FutexOperation,
        /// What the number is, or how many to wake.
        value: Arg,
        /// How long to sleep. Whoever wakes passes anything.
        time: Word,
        /// A second number for operations that move sleepers. Unused here.
        _second: Word,
        /// Which bits a wake has to match (`FUTEX_WAIT_BITSET`).
        bits: FutexBits,
    }
}
/// Mistakes in this order: an operation that nobody has written (ENOSYS), a number that isn't at a multiple of 4 (EINVAL), and one that
/// isn't in the user half (EFAULT).
pub(crate) fn futex<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FutexArgs,
) -> Result<Woken, Early> {
    match args.operation.read() {
        FutexOperation::Wait(of) => {
            if args.time.read() != Word::ZERO {
                return Err(Early::Unwritten);
            }
            let number = args.number.read().futex_number()?;
            sleep(cx, me, number, of, args.value.read().any())
        }
        FutexOperation::WaitBitset(of) => {
            if args.time.read() != Word::ZERO
                || args.bits.read() != FutexBits::ALL
                || wrong!(WaitBitsetIsUnwritten)
            {
                return Err(Early::Unwritten);
            }
            let number = args.number.read().futex_number()?;
            sleep(cx, me, number, of, args.value.read().any())
        }
        FutexOperation::Wake(of) => {
            let number = args.number.read().futex_number()?;
            wake(cx, me, number, of, args.value.read().any())
        }
        FutexOperation::Another => Err(Early::Unwritten),
    }
}
/// If others may have the number too, it has to be there, or it's EFAULT. Linux looks for it to find out who they are. Of one that only this
/// process means, the address says enough, so nobody looks.
fn wake<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    number: FutexPlace,
    of: FutexOf,
    most: FutexCount,
) -> Result<Woken, Early> {
    if matches!(of, FutexOf::ThisProcess) && wrong!(ItsOwnNumberIsRead) {
        let FutexNumber(_) = number.place().get(cx)?;
    }
    let key = key(cx, number, of)?;
    Ok(me.process.linux.futexes.wake(&mut cx.at, key, most))
}
fn key<S: Sys>(cx: &mut Cx<'_, S>, number: FutexPlace, of: FutexOf) -> Result<Key, Errno> {
    let (space, at) = (cx.space.number(), number.address());
    match of {
        FutexOf::ThisProcess if !wrong!(PrivateFindsAll) => Ok(Key::Private(space, at)),
        FutexOf::All if wrong!(NobodyLooksForTheNumber) => Ok(Key::Private(space, at)),
        FutexOf::ThisProcess | FutexOf::All => {
            let (whose, _) = cx
                .space
                .whose(&mut cx.at, &cx.me, at)
                .ok_or(Errno::EFAULT)?;
            Ok(Key::of_all(space, at, whose))
        }
    }
}
/// Why nobody falls asleep.
enum Awake {
    /// The number is another one: EAGAIN.
    IsAnother,
    /// This CPU can't read it, and nobody has looked why.
    NotReadable,
}
/// Sleeps until somebody wakes it, if the number is still `expected`. The answer is 0 then, also if the number hasn't changed: whoever sleeps
/// looks again.
///
/// A call that a signal has woken [looks once more](signal::waits). This one only looks whether somebody has woken it, and not at the number.
/// Linux doesn't look at that a second time either, unless the call is made again.
fn sleep<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    number: FutexPlace,
    of: FutexOf,
    expected: FutexNumber,
) -> Result<Woken, Early> {
    let key = key(cx, number, of)?;
    let mut was_woken = false;
    signal::waits(cx, me, Cut::Restarts, |cx| {
        let is_again = mem::take(&mut was_woken) && !wrong!(ASignalReadsTheNumberAgain);
        let expected = (!is_again).then_some(expected);
        loop {
            // Each round but the first comes after a repair that has worked. Only another thread can undo that.
            match falls_asleep(cx, me, number, key, expected) {
                Ok(Ok(())) => return Ok(Woken(0)),
                Ok(Err(why)) => {
                    was_woken = !is_again && matches!(why, Ended::Attention(_));
                    return Err(why.into());
                }
                Err(Awake::IsAnother) if wrong!(AnotherNumberIsAWake) => return Ok(Woken(0)),
                Err(Awake::IsAnother) => return Err(NotYet::Early(Errno::EAGAIN.into())),
                Err(Awake::NotReadable) if wrong!(AnUnreadNumberIsNowhere) => {
                    return Err(NotYet::Early(Errno::EFAULT.into()));
                }
                Err(Awake::NotReadable) => {
                    let (space, at) = (&cx.space, &mut cx.at);
                    let there = space.resolve(at, &cx.me, number.address(), Access::Read);
                    there.map_err(|why| not_there(cx, why))?
                }
            }
        }
    })
}
/// `None` if it doesn't matter what the number is. Then a signal has come, and with one nobody sleeps.
fn falls_asleep<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    number: FutexPlace,
    key: Key,
    expected: Option<FutexNumber>,
) -> Result<Result<(), Ended>, Awake> {
    let looks = || {
        let Some(expected) = expected else {
            return Ok(());
        };
        match S::A::user_u32(number.address(), UserOp::Load) {
            Ok(now) if FutexNumber(now) == expected => Ok(()),
            Ok(_) => Err(Awake::IsAnother),
            Err(_) => Err(Awake::NotReadable),
        }
    };
    let until = signal::until_a_signal();
    let all = &me.process.linux.futexes.all;
    if wrong!(LooksBeforeTheLock) {
        looks()?;
        // Just then others come, if there is only one CPU.
        cx.give_way();
        return Ok(all.wait(&mut cx.at, &cx.me, key, until));
    }
    all.wait_unless(&mut cx.at, &cx.me, key, until, |_, _| looks())
}
fn not_there<S: Sys>(cx: &mut Cx<'_, S>, why: TouchError) -> NotYet {
    let why = match why {
        TouchError::Killed(why) => AccessError::Killed(why),
        TouchError::NoMemory => AccessError::NoMemory,
        TouchError::Fault | TouchError::PastTheEnd => AccessError::Fault { done: 0 },
    };
    NotYet::Early(not_copied(cx, why).into())
}
