//! Waiting for many descriptors: poll(2) and `ppoll`, select(2) and `pselect6`.
//!
//! **There is one way to wait, whatever form the question has.** A round looks at every number. If something is ready, or there is no time to
//! wait, that is the answer. Otherwise the thread holds the files and sleeps at the gate of each, and then the next round looks again by number.
//! So a wake says only "look again". Somebody else may have read the byte by then, or the number may mean another file or none.
//!
//! **Nobody here knows more about a file than its own gate does.** What a pipe or an input shows is what its readers and writers go by.
use crate::{
    LengthOf, PlaceOrNull, PollList,
    args::{NotYet, tell_what_poll_found},
    arguments,
    descriptors::{Files, OpenFile, What},
    eventfd,
    linux::{Early, LinuxThread},
    long_list::{LongList, held_for},
    signal::{self, BehindAStop, Cut, OrStood},
};
use carrick_kernel::{Cx, Moment};
use carrick_linux_abi::{
    Answer, Errno, Fd, Patience, PollEvent, PollEvents, PollFd, ReadyCount, SignalSet, TimeSpec,
};
use carrick_mem::{Pinned, Ref, Sys};
use carrick_sync::{At, Current, Either, Ended, Top, Until, WatchSet, Watched, wait_any_of};
use carrick_wire::wrong;
use core::{pin::Pin, time::Duration};

arguments! {
    pub(crate) struct PollArgs {
        list(at, count): PollList,
        time: Patience,
    }
}
/// poll(2). `Arg::polled` is where the list is. It goes by the process's `RLIMIT_NOFILE`, and too many (EINVAL) come before
/// a bad address (EFAULT).
pub(crate) fn poll<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: PollArgs,
) -> Result<ReadyCount, Early> {
    let mut how_long = Waits::from_now(cx, args.time.read(), InAStop::GoesOn);
    polls(cx, me, args.list.read(), &mut how_long, None)
}
arguments! {
    pub(crate) struct PpollArgs {
        list(at, count): PollList,
        time: PlaceOrNull<TimeSpec>,
        mask: PlaceOrNull<SignalSet>,
        mask_len: LengthOf<SignalSet>,
    }
}
/// ppoll(2), like `poll`. Its fifth argument is one that only the kernel knows: poll(2), "C library/kernel differences".
///
/// Linux's order: the time (EFAULT, then EINVAL), how long the mask is (EINVAL), the mask (EFAULT), and then the list as in
/// `poll`. Without a mask nobody looks at its length.
///
/// If the time wasn't zero, Linux writes the rest back once it has looked at the list — even if that failed with EINVAL or
/// EFAULT, and ignoring EFAULT on the write-back itself. A time of zero is never written back.
///
/// If its process has to stand, the call is made again once that goes on, also without a time. In between the thread holds back what it did before the
/// call, as for [`rt_sigsuspend`](signal::rt_sigsuspend). The time stands still too: the call writes down what is left, and is made again with that. If it
/// can't write that, it answers EINTR then *(record: `stop_short-ppoll`)*.
pub(crate) fn ppoll<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: PpollArgs,
) -> Result<ReadyCount, Early> {
    let mut how_long = Waits::from_now(cx, Patience::Forever, InAStop::StandsStill);
    let mut rest = None;
    if let Some(time) = args.time.read() {
        let (time, back) = time.get_to_change(cx)?;
        let whole = time.duration().ok_or(Errno::EINVAL)?;
        how_long = Waits::from_now(cx, whole.into(), InAStop::StandsStill);
        if how_long.how_long != HowLong::NotAtAll || wrong!(ALookWritesItsTime) {
            rest = Some((whole, back))
        }
    }
    let mut meanwhile = None;
    if let Some(mask) = args.mask.read() {
        args.mask_len.read()?;
        meanwhile = Some(mask.get(cx)?)
    }
    let found = polls(cx, me, args.list.read(), &mut how_long, meanwhile);
    let is_made_again = matches!(found, Err(Early::Again)) && how_long.was_left.is_some();
    let writes = match &found {
        Ok(_) => true,
        Err(Early::Refused(_) | Early::NoMemory(_)) => !wrong!(AnErrorKeepsTheTime),
        Err(Early::Again) => is_made_again,
        Err(Early::Dying | Early::Unwritten | Early::Moved) => false,
    };
    if writes && let Some((whole, back)) = rest {
        let is_left = if wrong!(APollSaysItsWholeTime) {
            whole
        } else {
            how_long.is_left(cx)
        };
        match back.put(cx, is_left.into()) {
            Err(crate::args::NotCopied::Fault)
                if is_made_again && !wrong!(ACallBegunAgainHasItsWholeTime) =>
            {
                return Err(Errno::EINTR.into());
            }
            Ok(()) | Err(crate::args::NotCopied::Fault) => {}
            Err(why) => return Err(why.into()),
        }
    }
    found
}
/// What poll(2) says, once there is an answer. The list has it too.
fn polls<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    asked: PollList,
    how_long: &mut Waits,
    meanwhile: Option<SignalSet>,
) -> Result<ReadyCount, Early> {
    let range = asked.within(me.about().open_files(&mut cx.at))?;
    let mut all = LongList::<PollFd, S>::copy(cx, range)?;
    let ready = answers(cx, me, &mut all, how_long, meanwhile);
    match ready {
        // A handler has ended the sleep. The list says all the same that nothing was found.
        Ok(_) | Err(Early::Refused(Errno::EINTR)) => {}
        Err(_) => return ready,
    }
    if ready.is_err() && wrong!(ACutPollTellsNothing) {
        return ready;
    }
    all.each_page(cx, |cx, page, part| tell_what_poll_found(cx, part, page))?;
    ready
}

/// How long a call may wait. It says so once, and no round begins anew.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HowLong {
    NotAtAll,
    Until(Moment),
    Forever,
}
/// How a call waits.
struct Waits {
    how_long: HowLong,
    in_a_stop: InAStop,
    /// A signal has cut the sleep, and so much was left then. If the process stood after that, it doesn't count.
    was_left: Option<Duration>,
}
/// What becomes of a call whose process stands, with a time or without one. Each call says which it is: real Linux has both *(record:
/// `stopmatrix-clocks`)*.
#[derive(Clone, Copy, PartialEq, Eq)]
enum InAStop {
    /// The call waits on. If its time is over by then, it ends as soon as the process goes on.
    GoesOn,
    /// The call is made again, with what was left as its process began to stand. In between the thread holds back what it did before the call.
    StandsStill,
}
impl Waits {
    fn from_now<S: Sys>(cx: &Cx<'_, S>, patience: Patience, in_a_stop: InAStop) -> Waits {
        let how_long = match patience {
            Patience::None => HowLong::NotAtAll,
            Patience::For(time) => HowLong::Until(cx.moment_after(time)),
            Patience::Forever => HowLong::Forever,
        };
        Waits {
            how_long,
            in_a_stop,
            was_left: None,
        }
    }
    /// What is left of its time: as a signal cut it, or now.
    fn is_left<S: Sys>(&self, cx: &Cx<'_, S>) -> Duration {
        if let Some(left) = self.was_left {
            return left;
        }
        match self.how_long {
            HowLong::Until(then) => cx.left_until(then).unwrap_or_default(),
            HowLong::NotAtAll | HowLong::Forever => Duration::ZERO,
        }
    }
}

/// What a call asks about, in its own form.
trait Asks<S: Sys> {
    /// Goes through all of it, and keeps what `each` finds about a descriptor and what counts for that. Says for how many something is there.
    fn each(&mut self, cx: &mut Cx<'_, S>, each: &mut Each<'_, S>) -> Result<ReadyCount, Early>;
}
type Each<'a, S> = dyn FnMut(&mut Cx<'_, S>, Fd, PollEvents) -> Result<PollEvents, Early> + 'a;
impl<S: Sys> Asks<S> for LongList<PollFd, S> {
    fn each(&mut self, cx: &mut Cx<'_, S>, each: &mut Each<'_, S>) -> Result<ReadyCount, Early> {
        let mut ready = 0u32;
        self.each_page(cx, |cx, page, _| {
            for one in page.iter_mut() {
                one.revents = PollEvents::NONE;
                // A program leaves one out with a negative number.
                let Some(fd) = one.fd.fd() else { continue };
                let mut counts = one.events;
                if !wrong!(HupHasToBeAsked) {
                    // These come whether or not anybody has asked.
                    counts = counts.with(PollEvent::ERR).with(PollEvent::HUP);
                }
                one.revents = each(cx, fd, counts.with(PollEvent::NVAL))?;
                if one.revents != PollEvents::NONE {
                    ready = ready.saturating_add(1)
                }
            }
            Ok(())
        })?;
        Ok(ReadyCount(ready))
    }
}

/// Whether something is there now, and otherwise sleeps until something comes, for as long as the caller may wait.
///
/// `meanwhile` is what the thread holds back for as long as it sleeps, if there is such a set. So a shell that holds back every signal hears
/// them here, and nowhere else. A handler ends the sleep with EINTR, whatever its flags say.
fn answers<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    asked: &mut impl Asks<S>,
    how_long: &mut Waits,
    meanwhile: Option<SignalSet>,
) -> Result<ReadyCount, Early> {
    let (ready, lines) = look(cx, me, asked)?;
    // A signal that only the set lets through ends the call, also if it has no time to wait.
    let has_a_set = meanwhile.is_some() && !wrong!(ALookForgetsItsSet);
    let looks_only = how_long.how_long == HowLong::NotAtAll && !has_a_set;
    if ready != ReadyCount(0) || looks_only || wrong!(PollNeverWaits) {
        return Ok(ready);
    }
    let ends = match how_long.how_long {
        HowLong::NotAtAll => Some(cx.moment_after(Duration::ZERO)),
        HowLong::Until(then) => Some(then),
        HowLong::Forever => None,
    };
    let until = Until {
        deadline: ends
            .filter(|_| !wrong!(ATimeLimitIsForEver))
            .and_then(|then| cx.kernel().deadline(then)),
        ..signal::until_a_signal()
    };
    let mut meanwhile = meanwhile.filter(|_| !wrong!(APollForgetsItsMask));
    let has_a_set = meanwhile.is_some();
    let end = loop {
        let slept = match how_long.how_long {
            HowLong::NotAtAll if !wrong!(AMereLookSleeps) => {
                rests(cx, me, &NoGate, (until, how_long), &mut meanwhile)
            }
            HowLong::NotAtAll | HowLong::Until(_) | HowLong::Forever => {
                sleeps(cx, me, asked, lines, (until, how_long), &mut meanwhile)
            }
        };
        let slept = match slept {
            Ok(slept) => slept,
            Err(why) => break Err(why),
        };
        if slept == Slept::UntilTheTimeWasOver && wrong!(WhoeverIsLateFindsNothing) {
            break Ok(ReadyCount(0));
        }
        match look(cx, me, asked) {
            Ok((ReadyCount(0), _))
                if slept == Slept::UntilSomethingCame && !wrong!(AWakeIsAnAnswer) => {}
            Ok((ready, _)) => break Ok(ready),
            Err(why) => break Err(why),
        }
    };
    // It's gone once the thread holds it back.
    let stays = match end {
        Ok(_) => wrong!(ATimeOutKeepsTheSet),
        Err(Early::Refused(Errno::ENOMEM)) => wrong!(NoMemoryKeepsTheSet),
        Err(_) => false,
    };
    if has_a_set && meanwhile.is_none() && !stays {
        let thread = cx.thread();
        me.signals().wakes(&mut cx.at, thread)
    }
    end
}
/// For how many something is there now, and how many descriptors the call names.
///
/// Bare: a count of lines.
fn look<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    asked: &mut impl Asks<S>,
) -> Result<(ReadyCount, usize), Early> {
    let mut lines = 0usize;
    let ready = asked.each(cx, &mut |cx, fd, counts| {
        lines = lines.saturating_add(1);
        Ok(match me.process.files.open.get(&mut cx.at, fd) {
            Ok(file) => file.found(&mut cx.at).only(counts),
            Err(_) => PollEvent::NVAL.into(),
        })
    })?;
    Ok((ready, lines))
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slept {
    /// Or a number that somebody has closed. The next look says what it is.
    UntilSomethingCame,
    UntilTheTimeWasOver,
}
/// Sleeps at the gate of each file until one has something of what counts for it. The files stay open meanwhile, whoever closes their
/// descriptors.
///
/// As for [`rests`], `meanwhile` is empty after that.
///
/// Bare: `lines` is how many descriptors there are at most.
fn sleeps<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    asked: &mut impl Asks<S>,
    lines: usize,
    until: (Until, &mut Waits),
    meanwhile: &mut Option<SignalSet>,
) -> Result<Slept, Early> {
    // All that has a gate for this.
    let mut files = Kepts::<S>::with_room_for(lines, held_for(cx));
    let mut has_changed = false;
    let all = asked.each(cx, &mut |cx, fd, counts| {
        let open = &me.process.files.open;
        match keeps(&mut cx.at, &cx.me, open, &mut files, (fd, counts))? {
            Kept::Open => {}
            Kept::HasGone => has_changed = true,
        }
        Ok(PollEvents::NONE)
    });
    let slept = match all {
        Err(why) => Err(why),
        Ok(_) if has_changed => Ok(Slept::UntilSomethingCame),
        Ok(_) => sleeps_at(cx, me, &files, until, meanwhile),
    };
    files.goes(&mut cx.at);
    slept
}
enum Kept {
    Open,
    /// Somebody has closed it since the look. Nobody would hear of it in a sleep.
    HasGone,
}
type Kepts<S> = Pinned<(Ref<OpenFile<S>>, PollEvents), S>;
/// Keeps the file of one line for the sleep, if anything of it can come.
fn keeps<S: Sys>(
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    open: &Files<S>,
    files: &mut Kepts<S>,
    (fd, counts): (Fd, PollEvents),
) -> Result<Kept, Early> {
    let Ok(file) = open.get(at, fd) else {
        return Ok(if wrong!(WhatIsClosedIsForgotten) {
            Kept::Open
        } else {
            Kept::HasGone
        });
    };
    if watch(&file, me, counts)?.is_some() {
        files.push(at, (file, counts))?
    }
    Ok(Kept::Open)
}
/// The same with the files in its hand.
fn sleeps_at<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    files: &Kepts<S>,
    until: (Until, &mut Waits),
    meanwhile: &mut Option<SignalSet>,
) -> Result<Slept, Early> {
    if wrong!(APollMindsItsFlag)
        && let Some(one) = files.get(0)
        && one.0.waits(&mut cx.at).is_none()
    {
        return Ok(Slept::UntilTheTimeWasOver);
    }
    let mut watches = Pinned::with_room_for(files.len(), held_for(cx));
    let mut nth = 0usize;
    let all = loop {
        let Some(one) = files.get(nth) else {
            break Ok(());
        };
        let (file, counts) = one.get_ref();
        let added = match watch(file, &cx.me, *counts) {
            Ok(Some(watch)) => watches.push(&mut cx.at, watch).map_err(Early::from),
            Ok(None) => Ok(()),
            Err(why) => Err(why),
        };
        nth = nth.saturating_add(1);
        let goes_on = match added {
            Ok(()) if nth.is_multiple_of(A_FEW) => cx.breathe().map_err(Early::from),
            Ok(()) | Err(_) => added,
        };
        if goes_on.is_err() {
            break goes_on;
        }
    };
    let slept = all.and_then(|()| rests(cx, me, &watches, until, meanwhile));
    watches.goes(&mut cx.at);
    slept
}
/// Nothing that could come. Whoever only looks may hear a signal, and that's all.
struct NoGate;
impl<S: Sys> WatchSet<S> for NoGate {
    fn nth(&self, _: usize) -> Option<Pin<&dyn Watched<S>>> {
        None
    }
}
/// Sleeps until one of these comes. It takes `meanwhile` out once the thread holds that back.
///
/// If the process stands meanwhile, a call that [stands still](InAStop::StandsStill) has to be made again, also if it has no time. Once a signal has cut such a call,
/// `how_long` has what was left of it before that.
fn rests<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    watches: &dyn WatchSet<S>,
    (until, how_long): (Until, &mut Waits),
    meanwhile: &mut Option<SignalSet>,
) -> Result<Slept, Early> {
    if let Some(these) = meanwhile.take() {
        let thread = cx.thread();
        me.signals().suspends(&mut cx.at, these, thread)
    }
    let cut = if wrong!(APollIsMadeAgain) {
        Cut::Restarts
    } else {
        Cut::Interrupted
    };
    #[cfg(carrick_planted)]
    let began = cx.kernel().deadline(cx.moment_after(Duration::ZERO));
    let (behind, stands_still) = match (how_long.in_a_stop, how_long.how_long) {
        (InAStop::StandsStill, HowLong::Until(then)) if !wrong!(ATimeGoesOnInAStop) => {
            (BehindAStop::IsMadeAgain, Some(then))
        }
        (InAStop::StandsStill, HowLong::NotAtAll | HowLong::Forever)
            if !wrong!(OnlyATimeStandsStill) =>
        {
            (BehindAStop::IsMadeAgain, None)
        }
        (InAStop::StandsStill | InAStop::GoesOn, _) => (BehindAStop::GoesOn, None),
    };
    // The thread stands only after this.
    let mut left = None;
    let slept = signal::waits_unless_it_stands(cx, me, (cut, behind), |cx| {
        #[cfg(carrick_planted)]
        let until = match (cx.kernel().deadline(cx.moment_after(Duration::ZERO)), began) {
            (Some(now), Some(began)) if wrong!(AStopGivesAPollItsTimeAgain) => {
                let again = |then: carrick_wire::Ticks| {
                    carrick_wire::Ticks(then.0.saturating_add(now.0.saturating_sub(began.0)))
                };
                let deadline = until.deadline.map(again);
                Until { deadline, ..until }
            }
            _ => until,
        };
        match wait_any_of(&mut cx.at, &cx.me, watches, until) {
            Ok(_) => Ok(Slept::UntilSomethingCame),
            Err(Ended::TimedOut) => Ok(Slept::UntilTheTimeWasOver),
            Err(why) => {
                left = stands_still.map(|then| cx.left_until(then).unwrap_or_default());
                Err(why.into())
            }
        }
    });
    let why = match slept {
        Ok(slept) => return Ok(slept),
        Err(OrStood::Early(why)) => why,
        Err(OrStood::Stood) => Early::Again,
    };
    how_long.was_left =
        left.filter(|_| matches!(why, Early::Again) || !wrong!(AHandlersStopCounts));
    Err(why)
}
/// So many files, and then others may have the CPU.
const A_FEW: usize = 64;
/// The gate at which a thread hears that something of what counts for a file has come. `None` if nothing of it ever comes: a file of an image
/// has all that it will ever have.
///
/// Whatever wakes the thread there is something that a look finds, or it would never sleep.
fn watch<'a, S: Sys>(
    file: &'a OpenFile<S>,
    me: &Current<'a, S>,
    counts: PollEvents,
) -> Result<Option<impl Watched<S> + 'a>, Early> {
    let bytes = PollEvent::IN.with(PollEvent::RDNORM);
    Ok(match file.what() {
        What::Reading(end) => end.watch(me, counts).map(Either::This),
        What::Writing(end) => end.watch(me, counts).map(Either::This),
        What::Counter(counter) => (eventfd::to_see(counts))
            .map(|sees| Either::That(Either::That(counter.watch(me, sees)))),
        What::Input(from)
            if bytes.only(counts) != PollEvents::NONE || wrong!(AnyPollOfAnInputWaits) =>
        {
            Some(Either::That(Either::This(from.watch_for_bytes(me))))
        }
        // Nobody hears of an input's end before its bytes are read, so whoever asks for nothing else could sleep for ever. And nobody has
        // written yet how to wait for an output.
        What::Input(_) | What::Output(_) => return Err(Early::Unwritten),
        What::Null(_) | What::File(..) | What::Folder(..) | What::Place(_) => None,
    })
}

/// select(2). SLICE5.md, 5.6, writes it.
pub(crate) fn select<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// pselect6(2). SLICE5.md, 5.6, writes it.
pub(crate) fn pselect6<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
/// `ppoll`'s own declaration has room for what it does with the time. This only has to build. Its name begins with `_`
/// because then the compiler still counts the arguments as unread, which they are.
#[cfg(test)]
mod the_time_goes_back {
    use super::{Cx, Early, PpollArgs, Sys};

    fn _ppoll<S: Sys>(cx: &mut Cx<'_, S>, args: PpollArgs) -> Result<(), Early> {
        if let Some(time) = args.time.read() {
            let (left, back) = time.get_to_change(cx)?;
            let _ = back.put(cx, left);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::{Files, Kept, Kepts, keeps};
    use crate::{
        descriptors::{Numbers, OpenFile, What},
        pipe::Pipes,
    };
    use carrick_ladder::{
        alone::alone,
        fake_cpu::{Fake, Setup},
        one_each::own_errands,
    };
    use carrick_linux_abi::{Access, CloseOnExec, Fd, Limit, PollEvent};
    use carrick_mem::{Held, Pool, Ref, Tally};

    /// Somebody closes a descriptor after a `poll` has looked at it, and before it sleeps. In between a `poll` with a long list gives way.
    /// Without that line it would sleep on, maybe for ever. So it hears of it, and looks again.
    #[test]
    fn a_descriptor_goes_before_the_sleep() {
        let setup = Setup {
            cpus: 1,
            ram: 8 << 20,
            drain: own_errands,
        };
        alone("polls::tests::a_descriptor_goes_before_the_sleep", || {
            _ = Fake::run(setup, |_, at, me| {
                let (pipes, pool) = (Pipes::<Fake>::default(), Pool::new::<Fake>());
                let (pipes, pool) = (
                    std::boxed::Box::leak(std::boxed::Box::new(pipes)),
                    std::boxed::Box::leak(std::boxed::Box::new(pool)),
                );
                let tally = Tally::new(at).expect("there is memory");
                let (reading, writing) = pipes.open(at, &tally).expect("there is memory");
                let open = Files::new();
                let numbers = Numbers {
                    from: Fd::STDIN,
                    below: Limit(16),
                };
                let file = OpenFile::new(What::Reading(reading), Access::Read);
                let file = Ref::new(at, pool, file).expect("there is memory");
                let fd = open.open(at, file, numbers, CloseOnExec(false));
                let fd = fd.expect("there is room");
                let held = Held::nothing(tally.clone());
                let mut files = Kepts::<Fake>::with_room_for(2, held);
                // These two come unasked.
                let counts = PollEvent::IN.with(PollEvent::ERR).with(PollEvent::HUP);
                let line = (fd, counts);
                let mut keeps = |at: &mut _| {
                    let kept = keeps(at, me, &open, &mut files, line);
                    matches!(kept, Ok(Kept::HasGone))
                };
                assert!(!keeps(at), "it's open");
                open.close(at, fd).expect("it's open");
                assert!(keeps(at), "nobody hears that it has gone");
                files.goes(at);
                writing.close(&mut at.lend());
                drop((writing, open, tally));
                own_errands(&mut at.lend())
            })
        })
    }
}
