//! eventfd(2): a number that a descriptor stands for. [`Counter`] has it, and here is what a program sees of it.
//!
//! `eventfd2` in `programs` has asked real Linux.
use crate::{
    args::{give_in_range, not_copied},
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
use carrick_wire::{received, wrong};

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
    let counter = What::Counter(Counter::new(first.into(), gives));
    let linux = me.process.linux;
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
    let open = &me.process.files.open;
    Ok(open.open(&mut cx.at, file, numbers, flags.closes())?)
}

/// So long is what a read gets and a write brings, and a shorter buffer is EINVAL. The rest of a longer one stays as it is. It has to be in one
/// piece: nobody has asked real Linux yet how `readv` and `writev` share it out.
///
/// Bare: `len` is a count of bytes.
fn number_in(len: usize, mut buffers: impl Iterator<Item = UserRange>) -> Result<UserRange, Early> {
    if len < size_of::<EventCount>() {
        return Err(Errno::EINVAL.into());
    }
    let whole = buffers.next().filter(|first| first.len() == len);
    let whole = whole.ok_or(Early::Unwritten)?;
    let (first, _) = whole
        .split_at(size_of::<EventCount>())
        .ok_or(Errno::EINVAL)?;
    Ok(first)
}
const ALL: ByteCount = ByteCount::capped(size_of::<EventCount>());
/// read(2) of one. The number is gone once somebody has taken it, also if its place then has a hole: EFAULT.
///
/// Bare: `len` is a count of bytes.
pub(crate) fn read<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (file, counter): (&OpenFile<S>, &Counter<S>),
    len: usize,
    buffers: impl Iterator<Item = UserRange>,
) -> Result<ByteCount, Early> {
    let to = number_in(len, buffers)?;
    let got = waits(cx, me, Cut::Restarts, |cx| {
        let until = file.waits(&mut cx.at);
        let got = counter.take(&mut cx.at, &cx.me, until)?;
        got.ok_or(Errno::EAGAIN.into())
    })?;
    give_in_range(cx, to, got)?;
    Ok(ALL)
}
/// write(2) to one. The largest number of 64 bits is none: EINVAL.
///
/// Bare: `len` is a count of bytes.
pub(crate) fn write<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (file, counter): (&OpenFile<S>, &Counter<S>),
    len: usize,
    buffers: impl Iterator<Item = UserRange>,
) -> Result<ByteCount, Early> {
    let mut from = Transfer::new(&cx.space, number_in(len, buffers)?);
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
