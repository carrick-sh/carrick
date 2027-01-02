//! signalfd(2): signals that a descriptor stands for. It has only a set, [`Watches`], and whoever reads or polls there gets its own signals. What wakes
//! a thread that sleeps there is in [`news`](crate::news).
//!
//! `signalfd4` and `signalfd_wakes` in `programs` have asked real Linux.
use crate::{
    LengthOf, Place,
    args::not_copied,
    arguments,
    descriptors::{FileFlags, OpenFile, What},
    files,
    linux::{Early, LinuxThread},
    news::{News, Watches},
    signal::{Cut, waits},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Access, ByteCount, Errno, Fd, PollEvent, PollEvents, SignalFdFlags, SignalFdInfo, SignalFdOf,
    SignalSet,
};
use carrick_mem::{Ref, Sys, TakeError, Transfer, UserRange};
use carrick_sync::{At, Top};
use carrick_wire::{sent, wrong};

arguments! {
    pub(crate) struct SignalfdArgs {
        of: SignalFdOf | EBADF,
        set: Place<SignalSet>,
        set_len: LengthOf<SignalSet>,
    }
}
/// signalfd(2) without flags. Only x86-64 has it.
pub(crate) fn signalfd<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SignalfdArgs,
) -> Result<Fd, Early> {
    args.set_len.read()?;
    let set = args.set.read().get(cx)?;
    watches(cx, me, args.of.read()?, set, SignalFdFlags::NONE)
}
arguments! {
    pub(crate) struct Signalfd4Args {
        of: SignalFdOf | EBADF,
        set: Place<SignalSet>,
        set_len: LengthOf<SignalSet>,
        flags: SignalFdFlags | EINVAL,
    }
}
/// signalfd4(2). Linux's order *(record: `signalfd4`)*: how long the set is (EINVAL), the set (EFAULT), the flags (EINVAL), and then the descriptor
/// (EBADF, also for one that was opened with `O_PATH`, and EINVAL if it's something else).
pub(crate) fn signalfd4<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Signalfd4Args,
) -> Result<Fd, Early> {
    args.set_len.read()?;
    let set = args.set.read().get(cx)?;
    let flags = args.flags.read()?;
    watches(cx, me, args.of.read()?, set, flags)
}
fn watches<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    of: SignalFdOf,
    set: SignalSet,
    flags: SignalFdFlags,
) -> Result<Fd, Early> {
    match of {
        SignalFdOf::New => new(cx, me, set, flags),
        SignalFdOf::Open(fd) => {
            let file = me.files.table(&mut cx.at).open.get(&mut cx.at, fd)?;
            let watches = match file.what() {
                What::Signals(watches) => watches,
                // Whoever has only the place of a file can do nothing else with it: open(2), `O_PATH` *(record: `signalfd_of`)*.
                What::Place(_) if !wrong!(APlaceIsNoSignalfd) => return Err(Errno::EBADF.into()),
                What::Device(..)
                | What::Input(_)
                | What::Output(_)
                | What::Reading(_)
                | What::Writing(_)
                | What::Named(_)
                | What::Counter(_)
                | What::Timer(_)
                | What::Set(_)
                | What::File(..)
                | What::Folder(..)
                | What::Somebody(_)
                | What::Socket(_)
                | What::Place(_) => return Err(Errno::EINVAL.into()),
            };
            // The flags say nothing here, as on Linux.
            watches.change(&mut cx.at, set);
            if !wrong!(ANewSetTellsNobody) {
                me.signals().counts_a_new_set(&mut cx.at)
            }
            Ok(fd)
        }
    }
}
fn new<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    set: SignalSet,
    flags: SignalFdFlags,
) -> Result<Fd, Early> {
    let linux = me.process.linux;
    let file = OpenFile::new(What::Signals(Watches::new(set)), Access::Both);
    let file = Ref::new(&mut cx.at, &linux.files, file)?;
    file.change_flags(&mut cx.at, |now| {
        *now = FileFlags {
            nonblocking: flags.never_waits(),
            ..FileFlags::default()
        }
    });
    let numbers = files::from(cx, me, Fd::STDIN);
    let table = me.files.table(&mut cx.at);
    let open = &table.open;
    Ok(open.open(&mut cx.at, file, numbers, flags.closes())?)
}
/// Where this process's threads sleep that watch for a signal. The first one makes it.
pub(crate) fn news<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
) -> Result<Ref<News<S>>, TakeError> {
    if let Some(news) = me.signals().news(&mut cx.at) {
        return Ok(news);
    }
    let new = Ref::new(&mut cx.at, &me.process.linux.news, News::new())?;
    Ok(me.signals().has_news(&mut cx.at, new))
}
/// What poll(2) finds now at a signalfd: signals for this thread, or for its process.
pub(crate) fn found<S: Sys>(
    at: &mut At<'_, Top>,
    me: &LinuxThread<S>,
    watches: &Watches<S>,
) -> PollEvents {
    if me.signals().has_one_of(at, watches) {
        PollEvent::IN.into()
    } else {
        PollEvents::NONE
    }
}

const ONE: usize = size_of::<SignalFdInfo>();
/// So many signals, and then others may have the CPU.
const A_FEW: usize = 64;
/// read(2) and readv(2) of one. It sleeps until a signal of its set has come, and takes as many as there is room for. A buffer without room for one is
/// EINVAL.
///
/// **What is in its set is read, also if it has a handler:** whoever wakes takes first, and looks for a handler after that *(record:
/// `signalfd_wakes`)*. A signal is gone once it's taken, also if there is no memory where it should go: EFAULT.
///
/// Bare: `len` is a count of bytes.
pub(crate) fn read<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (file, watches): (&OpenFile<S>, &Watches<S>),
    len: usize,
    buffers: impl Iterator<Item = UserRange>,
) -> Result<ByteCount, Early> {
    let room = len.checked_div(ONE).unwrap_or(0);
    if room == 0 {
        return Err(Errno::EINVAL.into());
    }
    let news = news(cx, me)?;
    let kernel = cx.kernel();
    let mut next = Some(waits(cx, me, Cut::Restarts, |cx| {
        loop {
            let (got, before) = news.looks(&mut cx.at, |at| {
                me.signals().takes_one_of(at, watches, kernel)
            });
            if let Some(got) = got {
                return Ok(got);
            }
            let Some(until) = file.waits(&mut cx.at) else {
                return Err(Errno::EAGAIN.into());
            };
            news.sleeps(&mut cx.at, &cx.me, before, until)?
        }
    })?);
    let mut to = Transfer::of_pieces(&cx.space, buffers, room.saturating_mul(ONE));
    let mut done = 0usize;
    while let Some((signal, info)) = next {
        let info = SignalFdInfo::of(&info.to_siginfo(signal));
        match sent(info, |from| to.put(&mut cx.at, &cx.me, from)) {
            Ok(()) => done = done.saturating_add(1),
            // Those before it are there.
            Err(_) if done > 0 => break,
            Err(why) => return Err(not_copied(cx, why).into()),
        }
        if done >= room || wrong!(AReadGetsOneSignal) {
            break;
        }
        if done.is_multiple_of(A_FEW) {
            // As `Cx::breathe`, which would need the space too.
            S::pauses(&mut cx.at.lend());
            if cx.me.word().alive().is_err() {
                break;
            }
        }
        next = me.signals().takes_one_of(&mut cx.at, watches, kernel)
    }
    Ok(ByteCount::capped(done.saturating_mul(ONE)))
}
