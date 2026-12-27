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
use carrick_kernel::{ContainerNr, Cx, Kinds, Moment, WALL_CLOCK_ALERT};
use carrick_linux_abi::{
    Errno, FutexAmong, FutexBits, FutexChange, FutexCommand, FutexCount, FutexFound, FutexNumber,
    FutexOperation, Pid, TimeSpec,
};
use carrick_mem::{AccessError, NoMemory, ObjectPlace, Space, SpaceNr, Sys, TouchError, Whose};
use carrick_sync::{Alerts, At, Current, Ended, Level, MaySleep, Top, Until};
use carrick_wire::{Ticks, WallDeadline, WallTime, must, wrong};
use table::{Awake, Moves, Rack, RetryLook, Table, WaitEnd, WakeTwo, Want};

mod table;
#[cfg(test)]
mod tests;

/// In the model (`carrick-kernel/src/model/futexes.rs`) this becomes 1 so every multi-sleeper wake or move runs in portions.
macro_rules! fewer_in_the_model {
    ($n:expr) => {
        $n
    };
}
use fewer_in_the_model;

/// Two who sleep with the same one sleep at the same number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Key {
    /// `FUTEX_PRIVATE_FLAG`: threads in this memory, wherever the number is. futex(2) says "of this process", and two processes in one memory
    /// find each other too *(record: `lent-wakes`)*.
    Private {
        space: SpaceNr,
        at: UserVa,
    },
    /// Without the flag, but nobody else has that memory.
    Own {
        space: SpaceNr,
        at: UserVa,
    },
    /// A key of a file's page or the kernel's page also has its container.
    InContainer {
        container: ContainerNr,
        place: ObjectPlace,
    },
    Shared(ObjectPlace),
}
impl Key {
    /// `None` is EFAULT: nobody can have a number there. Linux looks for the memory to find out who else has it.
    pub(crate) fn new<S: Sys, H: MaySleep>(
        container: ContainerNr,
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
        Key::from_whose(container, nr, at, whose, rights)
    }
    /// Without `FUTEX_PRIVATE_FLAG`, for whoever already asked [`Space::whose`].
    pub(crate) fn from_whose(
        container: ContainerNr,
        space: SpaceNr,
        at: UserVa,
        whose: Whose,
        rights: Rights,
    ) -> Option<Key> {
        let own = Key::Own { space, at };
        let shared = |place: ObjectPlace| {
            if !place.is_shared_memory() && !wrong!(AFileKeyHasNoContainer) {
                Key::InContainer { container, place }
            } else {
                Key::Shared(place)
            }
        };
        Some(match whose {
            Whose::Shared(_) if wrong!(SharedMemoryIsOnesOwn) => own,
            Whose::Shared(place) => shared(place),
            Whose::Own | Whose::CopyOf(_) if rights.write => own,
            // Until somebody may write there, it's the file's own page.
            Whose::CopyOf(place) => shared(place),
            Whose::Own if wrong!(WhoCantWriteCanSleep) => own,
            Whose::Own => return None,
        })
    }
}

/// On a stack frame of its own, which is gone again before the next one.
#[inline(never)]
fn rack<S: Sys>(at: &mut At<'_, Top>) -> Result<&'static Rack<Key, S>, NoMemory> {
    S::memory().keep(at, table::empty_rack())
}
/// All who sleep at a number, in every container of the machine.
pub(crate) struct Futexes<S: Sys>(Table<Key, S>);
impl<S: Sys> Futexes<S> {
    pub(crate) fn new(kinds: &Kinds<S>, at: &mut At<'_, Top>) -> Result<Self, NoMemory> {
        let table = Table::new([0; 2], || rack(at))?;
        Ok(Futexes(table.with_secret(kinds.random(at))))
    }
    /// Wakes at most one sleeper (good under any lock above a gate's, and for a thread that ends).
    pub(crate) fn wake<H: Level>(
        &self,
        at: &mut At<'_, H>,
        key: Key,
        bits: FutexBits,
    ) -> FutexFound {
        FutexFound(self.0.wake_one(at, Want { key, bits }))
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
            let (_, key) = find(cx, me, args.number, operation.among)?;
            let most = args.value.any::<FutexCount>().at_least_one();
            #[cfg(carrick_planted)]
            if wrong!(AWakeTakesTwoMore) {
                cx.turns_for_nothing(2)
            }
            let woken = me
                .futexes()
                .0
                .wake(&mut cx.at, &cx.me, Want { key, bits }, most);
            Ok(FutexFound(woken))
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
    let time = deadline(cx, operation, args.time_or_count)?;
    if !operation.is_there() {
        return Err(Errno::ENOSYS.into());
    }
    let bits = bits(operation, args.last)?;
    let whom = (args.number.futex_number()?, operation.among, bits);
    wait(cx, me, whom, time, args.value.any())?;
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
    let (at, from) = find(cx, me, args.number, args.operation.among)?;
    let (_, to) = find(cx, me, args.second, args.operation.among)?;
    let how = Moves {
        from,
        to,
        wakes,
        moves,
    };
    let compares = args.operation.what == FutexCommand::CompareRequeue;
    requeue(cx, me, &how, compares.then(|| (at, args.last.any())))
}
/// Why `FUTEX_WAKE_OP` stopped before waking anybody.
enum WakeOpStop {
    /// Another CPU changed the number between the load and the compare-and-swap.
    Changed,
    /// The CPU refused the load or compare-and-swap; repair the page outside the gate locks and try again.
    Refused,
    /// The comparison part of the operation is unknown (ENOSYS), after the number was changed.
    UnknownCompare,
}
/// `FUTEX_WAKE_OP`: changes the second number, wakes at the first, and at the second too if its old value was right, all in one hold of both
/// gates.
fn wakes_at_two<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Asked,
) -> Result<FutexFound, Early> {
    let count = |arg: Arg| arg.any::<FutexCount>().at_least_one();
    let (_, first) = find(cx, me, args.number, args.operation.among)?;
    let (at, second) = find(cx, me, args.second, args.operation.among)?;
    let change: FutexChange = args.last.read(Errno::ENOSYS)?;
    let how = WakeTwo {
        first,
        second,
        wakes_first: count(args.value),
        wakes_second: count(args.time_or_count),
    };
    loop {
        let step = || {
            let old = in_one_step(change, |op| S::A::user_u32(at, op))
                .map_err(|_| WakeOpStop::Refused)?
                .ok_or(WakeOpStop::Changed)?;
            change.wakes_too(old).ok_or(WakeOpStop::UnknownCompare)
        };
        match me.futexes().0.wake_op(&mut cx.at, &cx.me, &how, step) {
            Ok(woken) => return Ok(FutexFound(woken)),
            Err(WakeOpStop::Changed) => cx.me.word().alive()?,
            Err(WakeOpStop::Refused) => repair(cx, at, Access::Write)?,
            Err(WakeOpStop::UnknownCompare) => return Err(Errno::ENOSYS.into()),
        }
    }
}
/// When a futex wait ends by the clock.
#[derive(Clone, Copy)]
enum FutexTime {
    /// No timeout.
    None,
    /// Monotonic tick deadline (or `None` if the counter never reaches it).
    Moment(Option<Ticks>),
    /// Absolute `CLOCK_REALTIME` target; re-evaluated on wall-clock advances and on timeout.
    Wall(WallTime),
}
/// `FutexTime::None` if it may take for ever.
fn deadline<S: Sys>(
    cx: &mut Cx<'_, S>,
    operation: FutexOperation,
    at: Arg,
) -> Result<FutexTime, Early> {
    let Some(at) = at.place_or_null::<TimeSpec>() else {
        return Ok(FutexTime::None);
    };
    let time = at.get(cx)?.duration().ok_or(Errno::EINVAL)?;
    let is_a_moment = operation.what == FutexCommand::WaitBits;
    match (is_a_moment, operation.by_the_wall) {
        (true, true) => Ok(FutexTime::Wall(WallTime(0).saturating_add(time))),
        (true, false) => Ok(FutexTime::Moment(
            cx.kernel().deadline(Moment::since_zero(time)),
        )),
        (false, _) => Ok(FutexTime::Moment(
            cx.kernel().deadline(cx.kernel().moment_after(time)),
        )),
    }
}
fn bits(operation: FutexOperation, last: Arg) -> Result<FutexBits, Errno> {
    let names_some = [FutexCommand::WaitBits, FutexCommand::WakeBits].contains(&operation.what);
    if names_some {
        return last.read(Errno::EINVAL);
    }
    Ok(FutexBits::ANY)
}
/// Where the threads that sleep at this number are. `None` is EFAULT.
fn key_of<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    at: UserVa,
    among: FutexAmong,
) -> Option<Key> {
    if wrong!(EachProcessHasItsOwnNumbers) && me.process.family.member.pid() != Pid::FIRST {
        // Nobody else has either of these for the same number.
        let space = cx.space.number();
        return Some(match among {
            FutexAmong::OneProcess => Key::Own { space, at },
            FutexAmong::Everybody => Key::Private { space, at },
        });
    }
    let container = cx.process().container().number();
    Key::new(container, &cx.space, &mut cx.at, &cx.me, at, among)
}
fn find<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    number: Arg,
    among: FutexAmong,
) -> Result<(UserVa, Key), Early> {
    let at = number.futex_number()?;
    let key = key_of(cx, me, at, among);
    Ok((at, key.ok_or(Errno::EFAULT)?))
}
/// Computes the wall-clock deadline and enrols `thread` in `wall_waiters` with the matching
/// version. If the host advanced the wall clock between reading the setting and acquiring the
/// gate lock, `enrol_wall_wait` returns `false` and this loops to re-read the setting instead
/// of inserting an old version into the sorted queue.
fn arm_wall_wait<S: Sys, H: carrick_sync::Level>(
    kernel: &carrick_kernel::Kernel<S>,
    at: &mut carrick_sync::At<'_, H>,
    thread: &carrick_mem::Ref<carrick_kernel::Thread<S>>,
    wall: WallTime,
) -> WallDeadline {
    loop {
        let (deadline, version) = kernel.wall_deadline(wall);
        if matches!(deadline, WallDeadline::Reached) || kernel.enrol_wall_wait(at, thread, version)
        {
            return deadline;
        }
    }
}
/// Sleeps until somebody wakes it (0), another number is there (EAGAIN), the time is over (ETIMEDOUT), or a handler has run (EINTR).
///
/// With `SA_RESTART` it sleeps on behind the handler, but only if it has no time: signal(7).
fn wait<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (at, among, bits): (UserVa, FutexAmong, FutexBits),
    time: FutexTime,
    expected: FutexNumber,
) -> Result<(), Early> {
    let cut = if !matches!(time, FutexTime::None) && !wrong!(ATimeBeginsAnew) {
        Cut::Interrupted
    } else {
        Cut::Restarts
    };
    let mut retry = RetryLook::Read;
    waits(cx, me, cut, |cx| {
        let prev_look = core::mem::replace(&mut retry, RetryLook::Read);
        let is_again = prev_look == RetryLook::Skip && !wrong!(ASignalReadsTheNumberAgain);
        loop {
            let key = key_of(cx, me, at, among);
            let key = key.ok_or(Errno::EFAULT)?;
            let look = || {
                if is_again {
                    Ok(expected)
                } else {
                    S::A::user_u32(at, UserOp::Load).map(FutexNumber)
                }
            };
            let whom = Want { key, bits };
            let result = match time {
                FutexTime::None => me
                    .futexes()
                    .0
                    .sleep(
                        &mut cx.at,
                        &cx.me,
                        whom,
                        Until {
                            deadline: None,
                            ..signal::until_a_signal()
                        },
                        expected,
                        look,
                    )
                    .map(|r| table::finish_plain(r, prev_look)),
                FutexTime::Moment(deadline) => me
                    .futexes()
                    .0
                    .sleep(
                        &mut cx.at,
                        &cx.me,
                        whom,
                        Until {
                            deadline,
                            ..signal::until_a_signal()
                        },
                        expected,
                        look,
                    )
                    .map(|r| table::finish_plain(r, prev_look)),
                FutexTime::Wall(wall) => {
                    let kernel = cx.kernel();
                    let thread = cx.thread();
                    let _guard = kernel.enter_wall_wait();
                    let wall_deadline = arm_wall_wait(kernel, &mut cx.at, thread, wall);
                    // Preserve EAGAIN-before-ETIMEDOUT: if already reached, still check `look()`
                    // under the bucket lock with an immediate deadline (Ticks(0)).
                    let deadline = match wall_deadline {
                        WallDeadline::Reached => Some(Ticks(0)),
                        WallDeadline::At(tick) => Some(tick),
                        WallDeadline::Never => None,
                    };
                    let until = Until {
                        deadline,
                        accept: signal::until_a_signal().accept.with(WALL_CLOCK_ALERT),
                    };
                    let word = cx.me.word();
                    let result = me.futexes().0.sleep_rearm(
                        &mut cx.at,
                        &cx.me,
                        whom,
                        until,
                        expected,
                        prev_look,
                        look,
                        |at, ended| {
                            use core::ops::ControlFlow::{Break, Continue};
                            let should_recheck = match &ended {
                                Ended::TimedOut => !wrong!(AWallSleepNeverLooksAgain),
                                Ended::Attention(attention) => {
                                    let bits = attention.alerts();
                                    bits.has(WALL_CLOCK_ALERT)
                                        && bits.without(WALL_CLOCK_ALERT) == Alerts::NONE
                                }
                                Ended::Killed(_) => false,
                            };
                            if !should_recheck {
                                return Break(ended);
                            }
                            let _ = word.take_alert(WALL_CLOCK_ALERT);
                            kernel.withdraw_wall_wait(at, thread);
                            match arm_wall_wait(kernel, at, thread, wall) {
                                WallDeadline::Reached => Break(Ended::TimedOut),
                                WallDeadline::At(tick) => Continue(Some(tick)),
                                WallDeadline::Never => Continue(None),
                            }
                        },
                    );
                    kernel.withdraw_wall_wait(&mut cx.at, thread);
                    result
                }
            };
            match result {
                Ok(WaitEnd::Woken) => return Ok(()),
                Ok(WaitEnd::TimedOut) => {
                    return Err(Errno::ETIMEDOUT.into());
                }
                Ok(WaitEnd::Ended { why, retry: next }) => {
                    retry = next;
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
    loop {
        let look = || match expected {
            None => Ok(()),
            Some((at, expected)) => match S::A::user_u32(at, UserOp::Load)? {
                now if FutexNumber(now) == expected => Ok(()),
                _ => Err(Awake::AnotherNumber),
            },
        };
        match me.futexes().0.requeue(&mut cx.at, &cx.me, how, look) {
            Ok(found) => return Ok(FutexFound(found)),
            Err(Awake::AnotherNumber) => return Err(Errno::EAGAIN.into()),
            Err(Awake::Refused) => {
                let (at, _) = must(expected, "only whoever looks is refused");
                repair(cx, at, Access::Read)?
            }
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
