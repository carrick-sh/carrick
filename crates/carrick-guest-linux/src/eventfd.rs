//! eventfd(2): a number that a descriptor stands for. [`Counter`] has it, and here is what a program sees of it.
//!
//! `eventfd2` in `programs` has asked real Linux.
use crate::{
    args::not_copied,
    arguments,
    counter::{Counter, Gives, ToSee},
    descriptors::{FileFlags, OpenFile, What},
    files,
    linux::{Early, LinuxThread},
    signal::{Cut, waits},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Access, ByteCount, Errno, EventCount, EventFdFlags, Fd, FirstCount, PollEvent, PollEvents,
};
use carrick_mem::{Ref, Sys, Transfer, UserRange};
use carrick_wire::{received, sent, wrong};

arguments! {
    pub(crate) struct EventfdArgs {
        first: FirstCount,
    }
}
/// eventfd(2). Only x86-64 has it, and it takes no flags: whatever is there isn't looked at.
pub(crate) fn eventfd<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: EventfdArgs,
) -> Result<Fd, Early> {
    new(cx, me, args.first.read(), EventFdFlags::NONE)
}
arguments! {
    pub(crate) struct Eventfd2Args {
        first: FirstCount,
        flags: EventFdFlags | EINVAL,
    }
}
/// eventfd2(2). Linux's order: the flags (EINVAL), and then whether a descriptor is free (EMFILE).
pub(crate) fn eventfd2<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Eventfd2Args,
) -> Result<Fd, Early> {
    let flags = args.flags.read()?;
    new(cx, me, args.first.read(), flags)
}
fn new<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    first: FirstCount,
    flags: EventFdFlags,
) -> Result<Fd, Early> {
    let gives = if flags.gives_one_by_one() {
        Gives::One
    } else {
        Gives::All
    };
    let linux = me.process.linux;
    let counter = Counter::new(&mut cx.at, &linux.counters, first.into(), gives)?;
    let counter = What::Counter(counter);
    let file = Ref::new(
        &mut cx.at,
        &linux.files,
        OpenFile::new(counter, Access::Both),
    )?;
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

/// What a read gets, and what a write brings.
const ALL: ByteCount = ByteCount::capped(size_of::<EventCount>());
/// read(2) and readv(2) of one. A buffer with less room is EINVAL. The rest of a longer one stays as it is. The number goes into one piece behind the
/// other, and it's gone once somebody has taken it, also if its place then has a hole: EFAULT.
///
/// Bare: `len` is a count of bytes.
pub(crate) fn read<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (file, counter): (&OpenFile<S>, &Counter<S>),
    len: usize,
    buffers: impl Iterator<Item = UserRange>,
) -> Result<ByteCount, Early> {
    if len < ALL.get() {
        return Err(Errno::EINVAL.into());
    }
    let got = waits(cx, me, Cut::Restarts, |cx| {
        let until = file.waits(&mut cx.at);
        let got = counter.take(&mut cx.at, &cx.me, until)?;
        got.ok_or(Errno::EAGAIN.into())
    })?;
    let mut to = Transfer::of_pieces(&cx.space, buffers, ALL.get());
    let done = sent(got, |from| to.put(&mut cx.at, &cx.me, from));
    done.map_err(|why| not_copied(cx, why))?;
    Ok(ALL)
}
/// write(2) to one. It brings exactly one number, so any other length is EINVAL, also a longer one: eventfd(2) doesn't say that. The largest number of
/// 64 bits is none, and EINVAL too.
pub(crate) fn write<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (file, counter): (&OpenFile<S>, &Counter<S>),
    all: UserRange,
) -> Result<ByteCount, Early> {
    let is_one = all.len() == ALL.get() || all.len() > ALL.get() && wrong!(ALongerWriteIsTaken);
    if !is_one {
        return Err(Errno::EINVAL.into());
    }
    let mut from = Transfer::new(&cx.space, all);
    let more: EventCount =
        received(|to| from.get(&mut cx.at, &cx.me, to)).map_err(|why| not_copied(cx, why))?;
    if !more.is_one() {
        return Err(Errno::EINVAL.into());
    }
    waits(cx, me, Cut::Restarts, |cx| {
        let until = file.waits(&mut cx.at);
        let done = counter.add(&mut cx.at, &cx.me, more, until)?;
        done.ok_or(Errno::EAGAIN.into())
    })?;
    Ok(ALL)
}
/// writev(2) to one. Each piece is a write of its own, so a number in two pieces is EINVAL, and two pieces with a number each are both added. What
/// went in before something goes wrong is the answer.
pub(crate) fn writev<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: (&OpenFile<S>, &Counter<S>),
    pieces: impl Iterator<Item = UserRange> + Clone,
) -> Result<ByteCount, Early> {
    let mut done = ByteCount::capped(0);
    if pieces.clone().all(UserRange::is_empty) {
        return Ok(done);
    }
    for piece in pieces {
        match write(cx, me, to, piece) {
            Ok(more) => done = ByteCount::capped(done.get().saturating_add(more.get())),
            // Made again, it would add the first ones twice.
            Err(Early::Refused(_) | Early::NoMemory(_) | Early::Again)
                if done.get() > 0 && !wrong!(WhatWasAddedIsForgotten) =>
            {
                break;
            }
            Err(why) => return Err(why),
        }
    }
    Ok(done)
}

/// How poll(2) calls it if this can be seen.
pub(crate) fn sign(of: ToSee) -> PollEvent {
    match of {
        ToSee::Something => PollEvent::IN,
        ToSee::Room => PollEvent::OUT,
    }
}
/// What has to come for whoever counts these. `None` if nothing of it ever does.
pub(crate) fn to_see(counts: PollEvents) -> Option<ToSee> {
    match (counts.has(PollEvent::IN), counts.has(PollEvent::OUT)) {
        // Whoever asks for both never gets here: one of them is always there.
        (true, _) => Some(ToSee::Something),
        (false, true) if wrong!(NobodyHearsOfRoom) => None,
        (false, true) => Some(ToSee::Room),
        (false, false) => None,
    }
}
