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
    descriptors::{OpenFile, What},
    linux::{Early, LinuxThread},
    long_list::LongList,
    signal::{self, Cut},
};
use carrick_arch::Pages;
use carrick_kernel::{Cx, Moment};
use carrick_linux_abi::{
    Answer, Errno, Fd, Patience, PollEvent, PollEvents, PollFd, ReadyCount, SignalSet, TimeSpec,
};
use carrick_mem::{Held, Pinned, Ref, Sys};
use carrick_sync::{Current, Either, Ended, Until, Watched, wait_any_of};
use carrick_wire::wrong;
use core::time::Duration;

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
    let how_long = HowLong::from_now(cx, args.time.read());
    polls(cx, me, args.list.read(), how_long, None)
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
pub(crate) fn ppoll<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: PpollArgs,
) -> Result<ReadyCount, Early> {
    let (mut how_long, mut rest) = (HowLong::Forever, None);
    if let Some(time) = args.time.read() {
        let (time, back) = time.get_to_change(cx)?;
        let whole = time.duration().ok_or(Errno::EINVAL)?;
        how_long = HowLong::from_now(cx, whole.into());
        if how_long != HowLong::NotAtAll || wrong!(ALookWritesItsTime) {
            rest = Some((whole, back))
        }
    }
    let mut meanwhile = None;
    if let Some(mask) = args.mask.read() {
        args.mask_len.read()?;
        meanwhile = Some(mask.get(cx)?)
    }
    let found = polls(cx, me, args.list.read(), how_long, meanwhile);
    let writes = match &found {
        Ok(_) => true,
        Err(Early::Refused(_) | Early::NoMemory(_)) => !wrong!(AnErrorKeepsTheTime),
        Err(Early::Dying | Early::Unwritten | Early::Again | Early::Moved) => false,
    };
    if writes && let Some((whole, back)) = rest {
        let is_left = if wrong!(APollSaysItsWholeTime) {
            whole
        } else {
            how_long.is_left(cx)
        };
        match back.put(cx, is_left.into()) {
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
    how_long: HowLong,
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
impl HowLong {
    fn from_now<S: Sys>(cx: &Cx<'_, S>, patience: Patience) -> HowLong {
        match patience {
            Patience::None => HowLong::NotAtAll,
            Patience::For(time) => HowLong::Until(cx.kernel().moment_after(time)),
            Patience::Forever => HowLong::Forever,
        }
    }
    /// What is left of it now.
    fn is_left<S: Sys>(self, cx: &Cx<'_, S>) -> Duration {
        match self {
            HowLong::Until(then) => cx.kernel().left_until(then).unwrap_or_default(),
            HowLong::NotAtAll | HowLong::Forever => Duration::ZERO,
        }
    }
}

/// What a call asks about, in its own form.
trait Asks<S: Sys> {
    /// Goes through all of it, and keeps what `each` finds about a descriptor and what counts for that. Says for how many something is there.
    fn each(&mut self, cx: &mut Cx<'_, S>, each: &mut Each<'_, S>) -> Result<ReadyCount, Early>;
    /// So many frames the kernel has for it.
    fn pages(&self) -> Pages;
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
    fn pages(&self) -> Pages {
        LongList::pages(self)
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
    how_long: HowLong,
    meanwhile: Option<SignalSet>,
) -> Result<ReadyCount, Early> {
    let (ready, lines) = look(cx, me, asked)?;
    // A signal that only the set lets through ends the call, also if it has no time to wait.
    let has_a_set = meanwhile.is_some() && !wrong!(ALookForgetsItsSet);
    let looks_only = how_long == HowLong::NotAtAll && !has_a_set;
    if ready != ReadyCount(0) || looks_only || wrong!(PollNeverWaits) {
        return Ok(ready);
    }
    let ends = match how_long {
        HowLong::NotAtAll => Some(cx.kernel().moment_after(Duration::ZERO)),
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
        let slept = match sleeps(cx, me, asked, lines, until, &mut meanwhile) {
            Ok(slept) => slept,
            Err(why) => break Err(why),
        };
        match look(cx, me, asked) {
            Ok((ReadyCount(0), _))
                if slept == Slept::UntilSomethingCame && !wrong!(AWakeIsAnAnswer) => {}
            Ok((ready, _)) => break Ok(ready),
            Err(why) => break Err(why),
        }
    };
    // It's gone once the thread holds it back.
    if has_a_set && meanwhile.is_none() {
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
/// It takes `meanwhile` out once the thread holds that back.
///
/// Bare: `lines` is how many descriptors there are at most.
fn sleeps<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    asked: &mut impl Asks<S>,
    lines: usize,
    until: Until,
    meanwhile: &mut Option<SignalSet>,
) -> Result<Slept, Early> {
    // All that has a gate for this.
    let mut files = Pinned::<(Ref<OpenFile<S>>, PollEvents), S>::with_room_for(lines);
    let mut has_changed = false;
    asked.each(cx, &mut |cx, fd, counts| {
        let Ok(file) = me.process.files.open.get(&mut cx.at, fd) else {
            has_changed = true;
            return Ok(PollEvents::NONE);
        };
        if watch(&file, &cx.me, counts)?.is_some() {
            let added = files.push(&mut cx.at, (file, counts));
            added.or(Err(Errno::ENOMEM))?
        }
        Ok(PollEvents::NONE)
    })?;
    if has_changed {
        return Ok(Slept::UntilSomethingCame);
    }
    let mut watches = Pinned::with_room_for(files.len());
    let mut nth = 0usize;
    while let Some(one) = files.get(nth) {
        let (file, counts) = one.get_ref();
        if wrong!(APollMindsItsFlag) && file.waits(&mut cx.at).is_none() {
            return Ok(Slept::UntilTheTimeWasOver);
        }
        if let Some(watch) = watch(file, &cx.me, *counts)? {
            let added = watches.push(&mut cx.at, watch);
            added.or(Err(Errno::ENOMEM))?
        }
        nth = nth.saturating_add(1);
        if nth.is_multiple_of(A_FEW) {
            cx.breathe()?
        }
    }
    // How long the list is, is up to the program. So it pays for it.
    let mut held = Held::nothing(cx.process().container().tally().clone());
    if !wrong!(ALongWaitIsFree) {
        held.more(asked.pages());
        held.more(files.pages());
        held.more(watches.pages());
    }
    if let Some(these) = meanwhile.take() {
        let thread = cx.thread();
        me.signals().suspends(&mut cx.at, these, thread)?
    }
    let cut = if wrong!(APollIsMadeAgain) {
        Cut::Restarts
    } else {
        Cut::Interrupted
    };
    signal::waits(cx, me, cut, |cx| {
        match wait_any_of(&mut cx.at, &cx.me, &watches, until) {
            Ok(_) => Ok(Slept::UntilSomethingCame),
            Err(Ended::TimedOut) => Ok(Slept::UntilTheTimeWasOver),
            Err(why) => Err(why.into()),
        }
    })
}
/// So many files, and then others may have the CPU.
///
/// Bare: a count.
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
        What::Input(from)
            if bytes.only(counts) != PollEvents::NONE || wrong!(AnyPollOfAnInputWaits) =>
        {
            Some(Either::That(from.watch_for_bytes(me)))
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
