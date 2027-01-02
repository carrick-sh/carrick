//! A descriptor that stands for a process or for one of its threads: pidfd_open(2). The family knows whom, and how far its end is
//! ([`Opened`]).
//!
//! Here is what a program sees of it. The programs `pidfd_open`, `pidfd_wakes` and `pidfd_execs` have asked real Linux.
use crate::{
    Place, PlaceOrNull,
    about::Stage,
    arguments,
    descriptors::{Descriptor, FileFlags, OpenFile, What},
    family::{IsOf, NotOpened, OfWhom, Opened},
    files,
    linux::{Early, LinuxThread},
    signal::{self, Brings, Sender, To},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Access, CloseOnExec, Cpu, Errno, Fd, FdWord, OpenFlag, PidfdFlags, PidfdSignalFlags, PollEvent,
    PollEvents, SigInfo, Signal, Tid,
};
use carrick_mem::{Ref, Sys, TakeError};
use carrick_sync::{At, Current, Level, Watched};
use carrick_wire::wrong;

/// Whom an open file stands for.
pub(crate) struct Somebody<S: Sys> {
    its: Opened<S>,
}
impl<S: Sys> Somebody<S> {
    /// Its end is for reading, and that nobody can wait for it any more is a hang-up. Nobody has said so in poll(2) or pidfd_open(2) for a process
    /// *(record: `pidfd_wakes`)*.
    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        let Stage {
            has_ended,
            has_gone,
        } = self.its.stage(at);
        let mut found = PollEvents::NONE;
        if has_ended {
            found = PollEvent::IN.with(PollEvent::RDNORM)
        }
        if has_gone && !wrong!(NobodyHearsAHangUp) {
            found = found.with(PollEvent::HUP)
        }
        found
    }
    /// What has to come for whoever counts these. `None` if nothing of it ever does.
    pub(crate) fn watch<'a>(
        &'a self,
        me: &Current<'a, S>,
        counts: PollEvents,
    ) -> Option<impl Watched<S> + use<'a, S>> {
        let counts = Stage {
            has_ended: counts.has(PollEvent::IN)
                || (counts.has(PollEvent::RDNORM) && !wrong!(ARarerWordForAnEndIsForgotten)),
            has_gone: counts.has(PollEvent::HUP) && !wrong!(OnlyAnEndEndsAPoll),
        };
        #[cfg(carrick_planted)]
        let counts = Stage {
            has_gone: counts.has_gone && !wrong!(NobodyHearsAHangUp),
            ..counts
        };
        (counts != Stage::LIVES).then(|| self.its.watch(me, counts))
    }
    /// For `F_GETFL`: `PIDFD_THREAD` is the same bit as `O_EXCL`.
    pub(crate) fn flag<C: Cpu>(&self) -> Option<OpenFlag<C>> {
        (self.its.is == IsOf::Thread).then_some(OpenFlag::EXCL)
    }
    /// For waitid(2). A thread that isn't its process's first is nobody's child, and then that is ECHILD.
    pub(crate) fn as_a_child(&self) -> OfWhom {
        OfWhom::ThisOne(self.its.number, self.its.birth)
    }
}
impl From<NotOpened> for Early {
    /// A thread that isn't its process's first is ENOENT on Linux 7.0, and EINVAL on 6.12 *(record: `pidfd_wakes`)*.
    fn from(why: NotOpened) -> Early {
        match why {
            NotOpened::Nobody => Errno::ESRCH.into(),
            NotOpened::IsAThread => Errno::ENOENT.into(),
            NotOpened::NotNow(why) => why.into(),
        }
    }
}
/// A new open file. It's closed at an `execve`, whatever anybody asks.
fn file_of<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    its: Opened<S>,
    flags: FileFlags,
) -> Result<Descriptor<S>, TakeError> {
    let what = What::Somebody(Somebody { its });
    let file = OpenFile::new(what, Access::Both);
    let file = Ref::new(&mut cx.at, &me.process.linux.files, file)?;
    file.change_flags(&mut cx.at, |now| *now = flags);
    let closes = CloseOnExec(!wrong!(APidfdStaysAtAnExec));
    Ok(Descriptor { file, closes })
}
arguments! {
    pub(crate) struct PidfdOpenArgs {
        who: Tid | EINVAL,
        flags: PidfdFlags | EINVAL,
    }
}
/// pidfd_open(2). Linux's order: the flags and the number (EINVAL), whether anybody is there (ESRCH), and then whether a descriptor is free
/// (EMFILE).
pub(crate) fn pidfd_open<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: PidfdOpenArgs,
) -> Result<Fd, Early> {
    let flags = args.flags.read()?;
    let who = args.who.read()?;
    let is = if flags.is_of_a_thread() {
        IsOf::Thread
    } else {
        IsOf::Process
    };
    let its = me.process.family.member.opens(&mut cx.at, who, is)?;
    let flags = FileFlags {
        nonblocking: flags.never_waits() && !wrong!(APidfdForgetsItsFlag),
        ..FileFlags::default()
    };
    let Descriptor { file, closes } = file_of(cx, me, its, flags)?;
    let numbers = files::from(cx, me, Fd::STDIN);
    let table = me.files.table(&mut cx.at);
    let open = &table.open;
    Ok(open.open(&mut cx.at, file, numbers, closes)?)
}
/// For `CLONE_PIDFD`, before anybody can find the new one. Its descriptor's number is taken, and stands in memory once this is over.
pub(crate) fn of_a_new_one<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    its: Opened<S>,
    (place, fd): (Place<FdWord>, Fd),
) -> Result<Descriptor<S>, Early> {
    let descriptor = file_of(cx, me, its, FileFlags::default())?;
    let put = place.put(cx, fd.into());
    if !wrong!(ABadPlaceForAPidfdWillDo) {
        put?
    }
    Ok(descriptor)
}
arguments! {
    pub(crate) struct PidfdSendSignalArgs {
        fd: Fd | EBADF,
        signal: Option<Signal> | EINVAL,
        told: PlaceOrNull<SigInfo>,
        flags: PidfdSignalFlags | EINVAL,
    }
}
/// pidfd_send_signal(2).
///
/// Linux's order *(record: `pidfd_open-signals`)*: the flags (EINVAL), the descriptor (EBADF), what is told (EFAULT, E2BIG), another signal in it
/// (EINVAL), whether it may say so (EPERM), whether anybody is there (ESRCH), and only then the signal (EINVAL).
pub(crate) fn pidfd_send_signal<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: PidfdSendSignalArgs,
) -> Result<(), Early> {
    if args.flags.read()?.names_somebody() {
        return Err(Early::Unwritten);
    }
    let file = me
        .files
        .table(&mut cx.at)
        .open
        .get(&mut cx.at, args.fd.read()?)?;
    let What::Somebody(Somebody { its }) = file.what() else {
        return Err(Errno::EBADF.into());
    };
    let (signal, number) = (args.signal.read(), Tid::first_of(its.number));
    let member = &me.process.family.member;
    let from = match args.told.read() {
        Some(told) => {
            let told = signal::queue::said_by_a_pidfd(cx, told, signal)?;
            signal::queue::may_say(me, number, told)?;
            Brings::Said(told)
        }
        None if its.is == IsOf::Thread => Sender::ToOneThread(member.pid()).into(),
        None => Sender::Process(member.pid()).into(),
    };
    let to_send = signal.ok().flatten();
    let is_there = match its.is {
        IsOf::Process => {
            let whom = OfWhom::ThisOne(its.number, its.birth);
            member.sends_as(&mut cx.at, whom, to_send, To::Process, from)?
        }
        IsOf::Thread => member.sends_to_this_one(&mut cx.at, (number, its.birth), to_send, from)?,
    };
    if !is_there {
        return Err(Errno::ESRCH.into());
    }
    signal?;
    Ok(())
}
