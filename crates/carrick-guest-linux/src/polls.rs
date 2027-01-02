//! Waiting for many descriptors: poll(2) and `ppoll`, select(2) and `pselect6`.
//!
//! **There is one way to wait, whatever form the question has.** A round looks at every number. If something is ready, or there is no time to
//! wait, that is the answer. Otherwise the thread holds the files and sleeps at the gate of each, and then the next round looks again by number.
//! So a wake says only "look again". Somebody else may have read the byte by then, or the number may mean another file or none.
//!
//! **Nobody here knows more about a file than its own gate does.** What a pipe or an input shows is what its readers and writers go by.
use crate::{
    LengthOf, NotCopied, Place, PlaceOrNull, PollList,
    args::{PlaceToPut, held_back_by, tell_all, tell_what_poll_found},
    arguments,
    descriptors::{Files, OpenFile, What},
    eventfd,
    linux::{Early, LinuxThread},
    long_list::{LongList, held_for},
    news::{Heard, News},
    signal::{self, BehindAStop, Cut, OrStood},
    signalfd,
};
use carrick_kernel::{Cx, Moment};
use carrick_linux_abi::{
    Errno, Fd, FdBits, Gives, Patience, PollEvent, PollEvents, PollFd, ReadyCount, SelectBelow,
    SetForPselect, SignalSet, TimeSpec, TimeVal,
};
use carrick_mem::{Pinned, Ref, Sys};
use carrick_sync::{At, Current, Either, Ended, Top, Until, WatchSet, Watched, wait_any_of};
use carrick_wire::{index, must, wrong};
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
    let (mut how_long, rest) = time_of(cx, args.time.read(), TimeSpec::duration)?;
    let mut meanwhile = None;
    if let Some(mask) = args.mask.read() {
        args.mask_len.read()?;
        meanwhile = Some(mask.get(cx)?)
    }
    let found = polls(cx, me, args.list.read(), &mut how_long, meanwhile);
    tells_the_rest(cx, &how_long, rest, found)
}
/// What is left of a time goes back to its place, once the call is over. `None` if nobody writes it.
type Rest<T> = Option<(Duration, PlaceToPut<T>)>;
/// How long `ppoll` or `select` may wait. EFAULT, and then EINVAL for a time that there isn't. All that ask here stand still in a stop *(record:
/// `stopmatrix-clocks`)*.
fn time_of<S: Sys, T: Gives>(
    cx: &mut Cx<'_, S>,
    time: Option<Place<T>>,
    to_wait: impl FnOnce(T) -> Option<Duration>,
) -> Result<(Waits, Rest<T>), Early> {
    let waits = |cx: &Cx<'_, S>, patience| Waits::from_now(cx, patience, InAStop::StandsStill);
    let Some(time) = time else {
        return Ok((waits(cx, Patience::Forever), None));
    };
    let (time, back) = time.get_to_change(cx)?;
    let whole = to_wait(time).ok_or(Errno::EINVAL)?;
    let how_long = waits(cx, whole.into());
    let writes = how_long.how_long != HowLong::NotAtAll || wrong!(ALookWritesItsTime);
    Ok((how_long, writes.then_some((whole, back))))
}
/// Says how much time is left, if the call has an answer or an error. Nobody hears of a place that can't be written. A call that is made again behind a
/// stop goes by what stands there, so without that it answers EINTR *(record: `stop_short-ppoll`)*.
fn tells_the_rest<S: Sys, T: Gives + From<Duration>>(
    cx: &mut Cx<'_, S>,
    how_long: &Waits,
    rest: Rest<T>,
    found: Result<ReadyCount, Early>,
) -> Result<ReadyCount, Early> {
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
            Err(NotCopied::Fault) if is_made_again && !wrong!(ACallBegunAgainHasItsWholeTime) => {
                return Err(Errno::EINTR.into());
            }
            Ok(()) | Err(NotCopied::Fault) => {}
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
pub(crate) enum HowLong {
    NotAtAll,
    Until(Moment),
    Forever,
}
/// How a call waits.
pub(crate) struct Waits {
    pub(crate) how_long: HowLong,
    in_a_stop: InAStop,
    /// A signal has cut the sleep, and so much was left then. If the process stood after that, it doesn't count.
    was_left: Option<Duration>,
}
/// What becomes of a call whose process stands, with a time or without one. Each call says which it is: real Linux has both *(record:
/// `stopmatrix-clocks`)*.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InAStop {
    /// The call waits on. If its time is over by then, it ends as soon as the process goes on.
    GoesOn,
    /// The call is made again, with what was left as its process began to stand. In between the thread holds back what it did before the call.
    StandsStill,
    /// The call is over, and answers EINTR once the process goes on, whatever has come by then *(record: `epollstopcont`)*.
    Ends,
}
impl Waits {
    pub(crate) fn from_now<S: Sys>(
        cx: &Cx<'_, S>,
        patience: Patience,
        in_a_stop: InAStop,
    ) -> Waits {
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
type Each<'a, S> = dyn FnMut(&mut Cx<'_, S>, Fd, PollEvents) -> Result<Finds, Early> + 'a;
/// What there is about one descriptor.
enum Finds {
    /// It's closed. Each call has its own word for that.
    Closed,
    These(PollEvents),
}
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
                one.revents = match each(cx, fd, counts.with(PollEvent::NVAL))? {
                    Finds::Closed => PollEvent::NVAL.into(),
                    Finds::These(found) => found,
                };
                if one.revents != PollEvents::NONE {
                    ready = ready.saturating_add(1)
                }
            }
            Ok(())
        })?;
        Ok(ReadyCount(ready))
    }
}

/// What a call looks for, again and again until something is there.
pub(crate) trait Rounds<S: Sys> {
    type Found;
    /// `None` if there is nothing now.
    fn looks(
        &mut self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
    ) -> Result<Option<Self::Found>, Early>;
    /// Sleeps until a look may find something. As for [`rests`], `meanwhile` is empty after that.
    fn sleeps(
        &mut self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        until: (Until, &mut Waits),
        meanwhile: &mut Option<SignalSet>,
    ) -> Result<Slept, Early>;
}
/// The descriptors of a list.
struct OfAList<'a, A> {
    asked: &'a mut A,
    /// How many there are at most.
    ///
    /// Bare: a count of lines.
    lines: usize,
}
impl<S: Sys, A: Asks<S>> Rounds<S> for OfAList<'_, A> {
    type Found = ReadyCount;
    fn looks(
        &mut self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
    ) -> Result<Option<ReadyCount>, Early> {
        let (ready, lines) = look(cx, me, self.asked)?;
        self.lines = lines;
        Ok((ready != ReadyCount(0)).then_some(ready))
    }
    fn sleeps(
        &mut self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        until: (Until, &mut Waits),
        meanwhile: &mut Option<SignalSet>,
    ) -> Result<Slept, Early> {
        sleeps(cx, me, self.asked, self.lines, until, meanwhile)
    }
}
fn answers<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    asked: &mut impl Asks<S>,
    how_long: &mut Waits,
    meanwhile: Option<SignalSet>,
) -> Result<ReadyCount, Early> {
    let found = in_rounds(
        cx,
        me,
        &mut OfAList { asked, lines: 0 },
        how_long,
        meanwhile,
    )?;
    Ok(found.unwrap_or(ReadyCount(0)))
}
/// Whether something is there now, and otherwise sleeps until something comes, for as long as the caller may wait. `None` if nothing has come by then.
///
/// `meanwhile` is what the thread holds back for as long as it sleeps, if there is such a set. So a shell that holds back every signal hears
/// them here, and nowhere else. A handler ends the sleep with EINTR, whatever its flags say.
pub(crate) fn in_rounds<S: Sys, R: Rounds<S>>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    asked: &mut R,
    how_long: &mut Waits,
    meanwhile: Option<SignalSet>,
) -> Result<Option<R::Found>, Early> {
    let ready = asked.looks(cx, me)?;
    // A signal that only the set lets through ends the call, also if it has no time to wait.
    let has_a_set = meanwhile.is_some() && !wrong!(ALookForgetsItsSet);
    let looks_only = how_long.how_long == HowLong::NotAtAll && !has_a_set;
    if ready.is_some() || looks_only || wrong!(PollNeverWaits) {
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
                asked.sleeps(cx, me, (until, how_long), &mut meanwhile)
            }
        };
        let slept = match slept {
            Ok(slept) => slept,
            Err(why) => break Err(why),
        };
        if slept == Slept::UntilTheTimeWasOver && wrong!(WhoeverIsLateFindsNothing) {
            break Ok(None);
        }
        match asked.looks(cx, me) {
            Ok(None) if slept == Slept::UntilSomethingCame && !wrong!(AWakeIsAnAnswer) => {}
            Ok(ready) => break Ok(ready),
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
        Ok(match me.files.table(&mut cx.at).open.get(&mut cx.at, fd) {
            Ok(file) => {
                let found = if let What::Signals(watches) = file.what() {
                    signalfd::found(&mut cx.at, me, watches)
                } else if let What::Timer(bell) = file.what() {
                    let kernel = cx.kernel();
                    match bell.has_come(&mut cx.at, kernel) {
                        true => PollEvent::IN.into(),
                        false => PollEvents::NONE,
                    }
                } else {
                    file.found(&mut cx.at)
                };
                Finds::These(found.only(counts))
            }
            Err(_) => Finds::Closed,
        })
    })?;
    Ok((ready, lines))
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slept {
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
    let mut files = Kepts::<S>::with_room_for(lines.saturating_mul(2), held_for(cx));
    let mut has_changed = false;
    let mut signals = None;
    let all = asked.each(cx, &mut |cx, fd, counts| {
        let table = me.files.table(&mut cx.at);
        let open = &table.open;
        let kept = keeps(&mut cx.at, &cx.me, open, &mut files, (fd, counts))?;
        // Whatever comes behind this count wakes it, and what came before is seen here. The file may be another than at the last look.
        if let Kept::Signals(file) = &kept
            && let What::Signals(watches) = file.what()
        {
            let news = signalfd::news(cx, me)?;
            let (found, before) = news.looks(&mut cx.at, |at| {
                signalfd::found(at, me, watches).only(counts)
            });
            has_changed |= found != PollEvents::NONE;
            // The first count is the lowest one, so it's right for all of them.
            signals.get_or_insert((news, before));
        }
        match kept {
            Kept::Signals(_) => {}
            Kept::Open => {}
            Kept::HasGone => has_changed = true,
        }
        Ok(Finds::These(PollEvents::NONE))
    });
    let slept = match all {
        Err(why) => Err(why),
        Ok(_) if has_changed => Ok(Slept::UntilSomethingCame),
        Ok(_) => sleeps_at(cx, me, (&files, signals.as_ref()), until, meanwhile),
    };
    files.goes(&mut cx.at);
    slept
}
/// Where the signals of all signalfds are counted, and how many had come before the first of these was looked at.
type BeforeTheLook<S> = (Ref<News<S>>, Heard);
enum Kept<S: Sys> {
    Open,
    /// It's a signalfd, and one of its signals may come. There is one gate for all of them.
    Signals(Ref<OpenFile<S>>),
    /// Somebody has closed it since the look. Nobody would hear of it in a sleep.
    HasGone,
}
type Kepts<S> = Pinned<(Ref<OpenFile<S>>, PollEvents, Gate), S>;
/// Most files have one gate for all that can come. An open file with both ends of a pipe has one at each.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gate {
    Only,
    OfTheOtherEnd,
}
/// Keeps the file of one line for the sleep, if anything of it can come.
fn keeps<S: Sys>(
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    open: &Files<S>,
    files: &mut Kepts<S>,
    (fd, counts): (Fd, PollEvents),
) -> Result<Kept<S>, Early> {
    let Ok(file) = open.get(at, fd) else {
        return Ok(if wrong!(WhatIsClosedIsForgotten) {
            Kept::Open
        } else {
            Kept::HasGone
        });
    };
    if let What::Signals(_) = file.what() {
        return Ok(if counts.has(PollEvent::IN) {
            Kept::Signals(file)
        } else {
            Kept::Open
        });
    }
    for gate in [Gate::Only, Gate::OfTheOtherEnd] {
        if gate == Gate::OfTheOtherEnd && wrong!(APollWaitsAtOneEnd) {
            continue;
        }
        if watch(at, &file, me, (counts, gate))?.is_some() {
            files.push(at, (file.clone(), counts, gate))?
        }
    }
    Ok(Kept::Open)
}
/// The same with the files in its hand.
fn sleeps_at<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (files, signals): (&Kepts<S>, Option<&BeforeTheLook<S>>),
    until: (Until, &mut Waits),
    meanwhile: &mut Option<SignalSet>,
) -> Result<Slept, Early> {
    if wrong!(APollMindsItsFlag)
        && let Some(one) = files.get(0)
        && one.0.waits(&mut cx.at).is_none()
    {
        return Ok(Slept::UntilTheTimeWasOver);
    }
    let many = files.len().saturating_add(signals.iter().len());
    let mut watches = Pinned::with_room_for(many, held_for(cx));
    let mut nth = 0usize;
    let all = loop {
        let Some(one) = files.get(nth) else {
            break Ok(());
        };
        let (file, counts, gate) = one.get_ref();
        let added = match watch(&mut cx.at, file, &cx.me, (*counts, *gate)) {
            Ok(Some(watch)) => (watches.push(&mut cx.at, Either::This(watch))).map_err(Early::from),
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
    let all = all.and_then(|()| {
        let Some((news, before)) = signals else {
            return Ok(());
        };
        let watch = Either::That(news.watch(&cx.me, *before));
        watches.push(&mut cx.at, watch).map_err(Early::from)
    });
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
/// The only thing that could come.
pub(crate) struct One<'a, S: Sys>(pub(crate) Pin<&'a dyn Watched<S>>);
impl<S: Sys> WatchSet<S> for One<'_, S> {
    fn nth(&self, n: usize) -> Option<Pin<&dyn Watched<S>>> {
        (n == 0).then_some(self.0)
    }
}
/// Sleeps until one of these comes. It takes `meanwhile` out once the thread holds that back.
///
/// If the process stands meanwhile, a call that [stands still](InAStop::StandsStill) has to be made again, also if it has no time. Once a signal has cut such a call,
/// `how_long` has what was left of it before that.
pub(crate) fn rests<S: Sys>(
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
        (InAStop::Ends, _) if !wrong!(AStopEndsNoWaitForASet) => (BehindAStop::IsMadeAgain, None),
        (InAStop::StandsStill | InAStop::GoesOn | InAStop::Ends, _) => (BehindAStop::GoesOn, None),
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
        Err(OrStood::Stood) if how_long.in_a_stop == InAStop::Ends => Errno::EINTR.into(),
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
    at: &mut At<'_, Top>,
    file: &'a OpenFile<S>,
    me: &Current<'a, S>,
    (counts, gate): (PollEvents, Gate),
) -> Result<Option<impl Watched<S> + use<'a, S>>, Early> {
    let bytes = PollEvent::IN.with(PollEvent::RDNORM);
    let room = PollEvent::OUT.with(PollEvent::WRNORM);
    if gate == Gate::OfTheOtherEnd {
        let What::Named(named) = file.what() else {
            return Ok(None);
        };
        let both = named.takes().and(named.puts());
        return Ok(both.and_then(|end| end.watch(me, counts)).map(Either::This));
    }
    Ok(match file.what() {
        What::Reading(end) => end.takes().watch(me, counts).map(Either::This),
        What::Writing(end) => end.puts().watch(me, counts).map(Either::This),
        What::Named(named) => match named.takes() {
            Some(end) => end.watch(me, counts),
            None => named.puts().and_then(|end| end.watch(me, counts)),
        }
        .map(Either::This),
        What::Counter(counter) => (eventfd::to_see(counts))
            .map(|of| Either::That(Either::That(Either::This(counter.watch(at, me, of))))),
        What::Timer(bell) => counts
            .has(PollEvent::IN)
            .then(|| Either::That(Either::That(Either::That(Either::This(bell.watch(me)))))),
        What::Somebody(one) => one
            .watch(me, counts)
            .map(|its| Either::That(Either::That(Either::That(Either::That(Either::This(its)))))),
        What::Socket(one) => Some(Either::That(Either::That(Either::That(Either::That(
            Either::That(one.watch(me, counts)),
        ))))),
        What::Input(from)
            if bytes.only(counts) != PollEvents::NONE || wrong!(AnyPollOfAnInputWaits) =>
        {
            Some(Either::That(Either::This(from.watch_for_bytes(me))))
        }
        // `select` may ask for nothing that ever comes there: whether an input has room, or whether something is special about it.
        What::Input(_) if !counts.has(PollEvent::HUP) && !wrong!(WhatNeverComesIsUnwritten) => None,
        What::Output(_)
            if room.with(PollEvent::ERR).only(counts) == PollEvents::NONE
                && !wrong!(WhatNeverComesIsUnwritten) =>
        {
            None
        }
        // Nobody hears of an input's end before its bytes are read, so whoever asks for nothing else could sleep for ever. And nobody has
        // written yet how to wait for an output.
        What::Input(_) | What::Output(_) | What::Set(_) => return Err(Early::Unwritten),
        // Its signals have one gate for the whole call: `Kept::Signals`.
        What::Signals(_) => None,
        What::Device(..) | What::File(..) | What::Folder(..) | What::Place(_) => None,
    })
}

arguments! {
    pub(crate) struct SelectArgs {
        below: SelectBelow | EINVAL,
        read: PlaceOrNull<FdBits>,
        write: PlaceOrNull<FdBits>,
        special: PlaceOrNull<FdBits>,
        time: PlaceOrNull<TimeVal>,
    }
    pub(crate) struct Pselect6Args {
        below: SelectBelow | EINVAL,
        read: PlaceOrNull<FdBits>,
        write: PlaceOrNull<FdBits>,
        special: PlaceOrNull<FdBits>,
        time: PlaceOrNull<TimeSpec>,
        mask: PlaceOrNull<SetForPselect>,
    }
}
/// select(2). The time comes first, as in [`pselect6`].
pub(crate) fn select<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SelectArgs,
) -> Result<ReadyCount, Early> {
    let (mut how_long, rest) = time_of(cx, args.time.read(), TimeVal::to_wait)?;
    if wrong!(ASelectsTimeGoesOnInAStop) {
        how_long.in_a_stop = InAStop::GoesOn
    }
    let sets = [args.read.read(), args.write.read(), args.special.read()];
    let found = selects(cx, me, (args.below.read(), sets), &mut how_long, None);
    tells_the_rest(cx, &how_long, rest, found)
}
/// pselect6(2).
///
/// Linux's order: where the signals are (EFAULT), the time (EFAULT, then EINVAL), their length (EINVAL), the signals (EFAULT), a negative
/// count (EINVAL), the three sets one after the other (EFAULT), and a descriptor that is closed (EBADF).
pub(crate) fn pselect6<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Pselect6Args,
) -> Result<ReadyCount, Early> {
    // Where the set is and how long comes before the time, and the set itself after it, as on Linux *(record: `select-signals`)*.
    let (mut place, mut mask) = (args.mask.read(), None);
    if !wrong!(TheTimeIsReadFirst)
        && let Some(place) = place.take()
    {
        mask = Some(place.get(cx)?)
    }
    let (mut how_long, rest) = time_of(cx, args.time.read(), TimeSpec::duration)?;
    #[cfg(carrick_planted)]
    if let Some(place) = place {
        mask = Some(place.get(cx)?)
    }
    let meanwhile = match mask {
        Some(mask) => held_back_by(cx, mask)?,
        None => None,
    };
    let sets = [args.read.read(), args.write.read(), args.special.read()];
    let found = selects(cx, me, (args.below.read(), sets), &mut how_long, meanwhile);
    tells_the_rest(cx, &how_long, rest, found)
}
/// What select(2) says, once there is an answer. An error leaves the sets as they were.
fn selects<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (below, sets): (Result<SelectBelow, Errno>, [Option<Place<FdBits>>; 3]),
    how_long: &mut Waits,
    meanwhile: Option<SignalSet>,
) -> Result<ReadyCount, Early> {
    let highest = me.files.table(&mut cx.at).open.highest(&mut cx.at);
    let words = highest.map_or(0, |fd| fd.get() / FdBits::DESCRIPTORS);
    let words = if wrong!(ASelectLooksPastTheLast) {
        words.saturating_add(16)
    } else {
        words
    };
    let there_are = words.saturating_add(1).saturating_mul(FdBits::DESCRIPTORS);
    let mut all = Sets::of_nobody(below?.at_most(there_are));
    all.copy(cx, sets)?;
    let ready = answers(cx, me, &mut all, how_long, meanwhile);
    if ready.is_ok() || wrong!(ACutSelectEmptiesItsSets) {
        all.tell(cx)?
    }
    ready
}
/// What a call of select(2) asks for.
struct Sets<S: Sys> {
    /// The descriptors below this one.
    ///
    /// Bare: a count of descriptors.
    below: u32,
    to_read: Option<OneSet<S>>,
    to_write: Option<OneSet<S>>,
    special: Option<OneSet<S>>,
    a_closed_one: AClosedOne,
}
struct OneSet<S: Sys> {
    asked: LongList<FdBits, S>,
    found: LongList<FdBits, S>,
}
/// What a closed descriptor is to `select`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AClosedOne {
    /// EBADF, if it's closed when the call begins.
    IsNone,
    /// Somebody has closed it meanwhile. Then it's in every set that asks for it, and the read or write behind that says EBADF.
    IsInAllSets,
}
/// What puts a descriptor into each of the three: select(2), "Correspondence between select() and poll() notifications". One that nobody can
/// read or write, with `O_PATH`, is in all of them.
fn what_counts() -> [PollEvents; 3] {
    let to_read = (PollEvent::IN.with(PollEvent::RDNORM))
        .with(PollEvent::RDBAND)
        .with(PollEvent::HUP);
    let to_write = (PollEvent::OUT.with(PollEvent::WRNORM)).with(PollEvent::WRBAND);
    let special = PollEvents::NONE.with(PollEvent::PRI);
    let broken = PollEvents::NONE.with(PollEvent::ERR);
    let to_read = if wrong!(WhoeverReadsHearsNoError) {
        to_read
    } else {
        to_read.or(broken)
    };
    [to_read, to_write.or(broken), special].map(|set| set.with(PollEvent::NVAL))
}
impl<S: Sys> OneSet<S> {
    /// Bare: a count of words.
    fn copy(
        cx: &mut Cx<'_, S>,
        words: usize,
        at: Option<Place<FdBits>>,
    ) -> Result<Option<Self>, Early> {
        // Without a word of it, nobody looks where it is.
        let Some(at) = at.filter(|_| words > 0) else {
            return Ok(None);
        };
        let asked = LongList::copy(cx, at.so_many(words)?)?;
        let found = asked.as_long(cx, FdBits::NONE)?;
        Ok(Some(OneSet { asked, found }))
    }
    fn tell(&mut self, cx: &mut Cx<'_, S>) -> Result<(), Early> {
        self.found
            .each_page(cx, |cx, page, part| tell_all(cx, part, page))
    }
}
impl<S: Sys> Sets<S> {
    /// None of them yet.
    ///
    /// Bare: `below` is a count of descriptors.
    fn of_nobody(below: u32) -> Self {
        Sets {
            below,
            to_read: None,
            to_write: None,
            special: None,
            a_closed_one: AClosedOne::IsNone,
        }
    }
    /// Takes the program's sets, one after the other. They stay where they are from the start, because all of this is large for a stack.
    fn copy(
        &mut self,
        cx: &mut Cx<'_, S>,
        [to_read, to_write, special]: [Option<Place<FdBits>>; 3],
    ) -> Result<(), Early> {
        let words = index(self.below.div_ceil(FdBits::DESCRIPTORS).into());
        self.to_read = OneSet::copy(cx, words, to_read)?;
        self.to_write = OneSet::copy(cx, words, to_write)?;
        self.special = OneSet::copy(cx, words, special)?;
        Ok(())
    }
    fn all(&mut self) -> [&mut Option<OneSet<S>>; 3] {
        [&mut self.to_read, &mut self.to_write, &mut self.special]
    }
    /// Whole words, also with descriptors that the call doesn't mean. Those are in no set afterwards.
    fn tell(&mut self, cx: &mut Cx<'_, S>) -> Result<(), Early> {
        for set in self.all().into_iter().flatten() {
            set.tell(cx)?
        }
        Ok(())
    }
    /// One word of each set. Says which of its descriptors are now in which set.
    ///
    /// Bare: a count, of the descriptors before this word.
    fn word(
        &self,
        cx: &mut Cx<'_, S>,
        (first, asked): (u32, [FdBits; 3]),
        each: &mut Each<'_, S>,
    ) -> Result<[FdBits; 3], Early> {
        let mut found = [FdBits::NONE; 3];
        let any = asked.into_iter().fold(FdBits::NONE, FdBits::or);
        for nth in any.each() {
            let fd = Fd::new(u64::from(first.saturating_add(nth)));
            let fd = must(fd, "there is an open one behind it, or in its word");
            let wanted = || asked.into_iter().zip(what_counts());
            let counts = (wanted().filter(|(set, _)| set.has(nth)))
                .fold(PollEvents::NONE, |all, (_, counts)| all.or(counts));
            let shows = match each(cx, fd, counts)? {
                Finds::These(shows) => shows,
                Finds::Closed => match self.a_closed_one {
                    AClosedOne::IsNone => return Err(Errno::EBADF.into()),
                    AClosedOne::IsInAllSets => PollEvent::NVAL.into(),
                },
            };
            for ((asked, counts), found) in wanted().zip(&mut found) {
                if asked.has(nth) && shows.only(counts) != PollEvents::NONE {
                    *found = found.with(nth)
                }
            }
        }
        Ok(found)
    }
}
impl<S: Sys> Asks<S> for Sets<S> {
    fn each(&mut self, cx: &mut Cx<'_, S>, each: &mut Each<'_, S>) -> Result<ReadyCount, Early> {
        /// So many descriptors and words, and then others may have the CPU.
        const AT_ONCE: usize = 512;
        const SHORT: &str = "each set has all of its words";
        let (mut ready, mut done) = (0usize, 0usize);
        let firsts = (0..self.below).step_by(index(FdBits::DESCRIPTORS.into()));
        for (nth, first) in firsts.enumerate() {
            let meant = self.below.saturating_sub(first);
            let asked = self.all().map(|set| {
                set.as_ref().map_or(FdBits::NONE, |set| {
                    let bits = *must(set.asked.get(nth), SHORT);
                    if wrong!(SelectReadsWholeWords) {
                        bits
                    } else {
                        bits.first(meant)
                    }
                })
            });
            let found = self.word(cx, (first, asked), each)?;
            for (set, found) in self.all().into_iter().zip(found) {
                if let Some(set) = set {
                    *must(set.found.get_mut(nth), SHORT) = found
                }
                ready = ready.saturating_add(found.each().count())
            }
            let some = asked.into_iter().fold(FdBits::NONE, FdBits::or);
            done = done.saturating_add(some.each().count()).saturating_add(1);
            if done >= AT_ONCE && !wrong!(ALongSelectNeverBreathes) {
                cx.breathe()?;
                done = 0
            }
        }
        if !wrong!(ALaterCloseIsAnError) {
            self.a_closed_one = AClosedOne::IsInAllSets
        }
        let ready = u32::try_from(ready).ok();
        Ok(ReadyCount(must(ready, "three bits for each descriptor")))
    }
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
        fifo::{Fifo, Fifos, OpensTo},
        paths::tests::{Is, Tree, in_the_kernel, root_of},
        pipe::{Named, Pipes},
    };
    use carrick_ladder::{
        alone::alone,
        fake_cpu::{Fake, Setup},
        one_each::own_errands,
    };
    use carrick_linux_abi::{Access, CloseOnExec, Fd, Limit, PollEvent};
    use carrick_mem::{Held, Pool, Ref, Tally};
    use std::{string::String, sync::LazyLock};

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

    /// One open file has both ends of a pipe. A `poll` for it sleeps at both, whatever it asks for: each end says something else.
    #[test]
    fn a_poll_waits_at_each_end() {
        static FIFOS: LazyLock<Fifos<Fake>> = LazyLock::new(Fifos::default);
        static PIPES: LazyLock<Pipes<Fake>> = LazyLock::new(Pipes::default);
        static FILES: Pool<OpenFile<Fake>> = Pool::new::<Fake>();
        let tree = Tree::from([(String::new(), Is::Folder)]);
        in_the_kernel("polls::tests::a_poll_waits_at_each_end", |by| {
            let place = root_of(&tree, |_| 0o700).root();
            let tally = Tally::new(by.at).expect("there is memory");
            let fifo = Fifo::new(by.at, &FIFOS).expect("there is memory");
            let new = PIPES.with_a_name(&tally);
            let ends = Fifo::opens(&fifo, by.at, by.me, OpensTo::ReadAndWrite, &new, None);
            let named = Named::new(place.clone(), ends.expect("it never waits"), place.node());
            let file = OpenFile::new(What::Named(named), Access::Both);
            let file = Ref::new(by.at, &FILES, file).expect("there is memory");
            let open = Files::new();
            let numbers = Numbers {
                from: Fd::STDIN,
                below: Limit(16),
            };
            let fd = open.open(by.at, file, numbers, CloseOnExec(false));
            let fd = fd.expect("there is room");
            let (bytes, room) = (PollEvent::IN, PollEvent::OUT);
            for counts in [bytes, room] {
                // These two come unasked, and each end says one of them.
                let counts = counts.with(PollEvent::ERR).with(PollEvent::HUP);
                let mut files = Kepts::<Fake>::with_room_for(2, Held::nothing(tally.clone()));
                let kept = keeps(by.at, by.me, &open, &mut files, (fd, counts));
                assert!(matches!(kept, Ok(Kept::Open)), "it's open");
                assert_eq!(files.len(), 2, "how many ends it waits at");
                files.goes(by.at)
            }
            open.close(by.at, fd).expect("it's open")
        })
    }
}
