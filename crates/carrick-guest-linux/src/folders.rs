//! The names in a folder: getdents64(2).
//!
//! `carrick-files` gives the names in an order of its own, and [`Entries`] puts Linux's `.` and `..` in front of them. An open
//! folder remembers where the next list goes on, as an open file does, and `lseek` can move it.
use crate::{
    RoomForNames,
    args::not_copied,
    arguments,
    attributes::kind_of,
    descriptors::{List, What},
    linux::{Early, LinuxThread},
    node::{NodeEnd, Place},
    signal::{self, AtWait, NotYet},
};
use carrick_files::{FileEnd, Listed, ListedEnd, Mark};
use carrick_kernel::{Cx, Process, Thread};
use carrick_linux_abi::{ByteCount, EntryHead, Errno, Fd, FileKind, Inode, Position};
use carrick_mem::{AccessError, Space, Sys, Transfer};
use carrick_sync::{At, Current, MayWaitForever, Mutex, PositionL, Until};
use carrick_wire::{must, sent, wrong};
use core::ops::ControlFlow::{self, Break, Continue};

/// So many names go to the program before others get a turn, and a kill or another signal that ends the process is heard.
const IN_ONE_STRETCH: usize = 256;

arguments! {
    pub(crate) struct Getdents64Args { fd: Fd | EBADF, to(at, len): RoomForNames }
}
/// getdents64(2). Linux's order: the descriptor (EBADF), whether it's a folder (ENOTDIR), whether the next name fits (EINVAL), and
/// only then whether there is a place for it (EFAULT). At the end of a folder nobody looks at either, and that is 0.
///
/// If something goes wrong behind the first name, the answer is how much is there, and the next list begins with the name that
/// it happened to.
pub(crate) fn getdents64<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Getdents64Args,
) -> Result<ByteCount, Early> {
    let file = me.process.files.open.get(&mut cx.at, args.fd.read()?)?;
    let (folder, list) = match file.what() {
        What::Folder(folder, list) => (folder, list),
        What::Place(_) => return Err(Errno::EBADF.into()),
        What::Device(..)
        | What::File(..)
        | What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Named(_)
        | What::Counter(_)
        | What::Timer(_)
        | What::Set(_)
        | What::Somebody(_)
        | What::Socket(_)
        | What::Signals(_) => {
            return Err(Errno::ENOTDIR.into());
        }
    };
    let (to, mut done, mut last) = (args.to.read(), 0, None);
    loop {
        let behind = if wrong!(EachStretchIsWrittenOverTheLast) {
            0
        } else {
            done
        };
        let stretch = stretch(cx, me, folder, list, &to, behind, last)?;
        let Stretch { bytes, end, behind } = stretch;
        last = Some(behind);
        done = if wrong!(OnlyTheLastStretchCounts) {
            bytes
        } else {
            done.saturating_add(bytes)
        };
        let why = match end {
            End::GoesOn if wrong!(AListNeverBreathes) => continue,
            End::GoesOn => {
                if wrong!(ALongListIsDeafToSignals) {
                    cx.breathe()?
                } else {
                    signal::breathe(cx, me)?
                }
                if wrong!(ASeekInThePauseIsMissed) {
                    last = Some(in_turn(cx, me, list, |list, _| list.next.at())?)
                }
                continue;
            }
            End::NoMore => return Ok(ByteCount::capped(done)),
            End::NoRoom => Errno::EINVAL.into(),
            End::NoPlace(why) => not_copied(cx, why).into(),
            End::File(NodeEnd::File(FileEnd::Gone)) => Errno::ENOENT.into(),
            End::File(why) => why.into_early(Errno::ENOTDIR),
        };
        return match why {
            Early::Refused(_) if done > 0 => Ok(ByteCount::capped(done)),
            Early::Refused(_)
            | Early::NoMemory(_)
            | Early::Unwritten
            | Early::Dying
            | Early::Again
            | Early::Moved => Err(why),
        };
    }
}

/// Some names that have been copied, and that nobody else gets.
struct Stretch {
    /// Bare: a count of bytes.
    bytes: usize,
    end: End,
    /// Where the call's next one begins.
    behind: Position,
}
/// Why it has no more names.
enum End {
    /// There may be more of them, and more room.
    GoesOn,
    NoMore,
    NoRoom,
    NoPlace(AccessError),
    File(NodeEnd),
}
/// Has the folder's place to itself meanwhile. Others wait, and hear a signal that ends their process.
///
/// Whoever is in there copies at most [`IN_ONE_STRETCH`] names and waits for nobody else, so a wait is over soon. First come, first
/// served. So somebody who seeks all the time keeps nobody from a list.
pub(crate) fn in_turn<S: Sys, T: carrick_sync::Law, R>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    next: &Mutex<T, PositionL, S>,
    does: impl FnOnce(&mut T, Turn<'_, '_, S>) -> R,
) -> Result<R, Early> {
    if wrong!(AFolderIsWaitedForDeafly) {
        let (process, thread) = (cx.process(), cx.thread());
        let done = next.with(&mut cx.at, &cx.me, Until::default(), |next, at| {
            let (current, space) = (&cx.me, &*cx.space);
            does(
                next,
                Turn {
                    at,
                    me: current,
                    space,
                    process,
                    thread,
                },
            )
        });
        return done.map_err(|why| NotYet::from(why).without_a_signal());
    }
    let mut does = Some(does);
    signal::wait_until_fatal(cx, me, |cx, fatal| {
        let (process, thread) = (cx.process(), cx.thread());
        next.with(&mut cx.at, &cx.me, fatal.until(), |next, at| {
            let (current, space) = (&cx.me, &*cx.space);
            let run = must(does.take(), "turn closure runs once");
            run(
                next,
                Turn {
                    at,
                    me: current,
                    space,
                    process,
                    thread,
                },
            )
        })
    })
}
/// What somebody has in his turn.
pub(crate) struct Turn<'a, 'c, S: Sys> {
    at: &'a mut At<'c, PositionL>,
    me: &'a Current<'a, S>,
    space: &'a Space<S>,
    process: &'a Process<S>,
    thread: &'a Thread<S>,
}
impl<'a, S: Sys> Turn<'a, '_, S> {
    /// The memory of the program whose turn it is.
    pub(crate) fn space(&self) -> &'a Space<S> {
        self.space
    }
    /// Copies `bytes` into `buffers` in the caller's address space, returning `(copied, result)`.
    ///
    /// Bare: raw bytes to copy to user memory, and count of bytes copied before any fault.
    pub(crate) fn put_pieces(
        &mut self,
        buffers: impl Iterator<Item = carrick_mem::UserRange>,
        bytes: &[u8],
    ) -> (usize, Result<(), AccessError>) {
        if bytes.is_empty() {
            return (0, Ok(()));
        }
        let mut transfer = Transfer::of_pieces(self.space, buffers, bytes.len());
        let end = transfer.put_bytes(self.at, self.me, bytes);
        let copied = bytes.len().saturating_sub(transfer.left());
        (copied, end)
    }
}
impl<S: Sys> AtWait<S> for Turn<'_, '_, S> {
    type Level = PositionL;
    fn with_wait<R>(
        &mut self,
        f: impl FnOnce(&mut At<'_, PositionL>, &Current<'_, S>, &Process<S>, &Thread<S>) -> R,
    ) -> R {
        f(self.at, self.me, self.process, self.thread)
    }
}
/// The next names, behind the first `done` bytes of `to`.
///
/// Only a copy tells how many of them the program has room for. So whoever lists has the folder's place from the look at it until it's
/// behind the last name that was copied. Then two processes that share a descriptor get each name once, and nobody seeks in the
/// middle of a copy.
///
/// `last` is where the stretch before this one ended, if the call has had one. If the folder is somewhere else by now, the list ends
/// there: whatever comes next, one answer of Linux has no name twice, and leaves none out.
///
/// Each read that begins before `..` asks for the folder's last name: the first one, one from the beginning again, and one that goes on behind `.` alone. The list
/// shows no name that came later *(records: `list_places`, `list_dots`)*.
///
/// Bare: a count of bytes.
fn stretch<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    folder: &Place<S>,
    list: &Mutex<List, PositionL, S>,
    to: &RoomForNames,
    done: usize,
    last: Option<Position>,
) -> Result<Stretch, Early> {
    if wrong!(TwoGetTheSameNames) {
        let from = in_turn(cx, me, list, |list, _| list.next.at())?;
        let (process, thread) = (cx.process(), cx.thread());
        let space = &*cx.space;
        let mut at = (&mut cx.at, &cx.me, &**process, &**thread);
        let some = copied(
            &mut at,
            me,
            space,
            folder,
            (from, behind(Mark::LAST)),
            to,
            done,
        );
        in_turn(cx, me, list, |list, _| list.next.set(some.behind))?;
        return Ok(some);
    }
    in_turn(cx, me, list, |list, mut turn| {
        let from = list.next.at();
        if last.is_some_and(|last| last != from) && !wrong!(AListGoesOnElsewhere) {
            let (bytes, end, behind) = (0, End::NoMore, from);
            return Stretch { bytes, end, behind };
        }
        let begins_anew = from.get() < OWN && !wrong!(ANewBeginningKeepsTheEnd);
        let end = match list.end {
            Some(end) if !begins_anew => end,
            _ => match folder.last_mark(&mut turn, me) {
                Ok(last) => *list.end.insert(behind(last)),
                Err(why) => {
                    let (bytes, end, behind) = (0, End::File(why), from);
                    return Stretch { bytes, end, behind };
                }
            },
        };
        let space = turn.space;
        let some = copied(&mut turn, me, space, folder, (from, end), to, done);
        if !wrong!(AListForgetsWhereItWas) {
            list.next.set(some.behind);
        }
        some
    })
}
/// The names from there on, up to the place `until`, and where the next ones begin.
///
/// Bare: a count of bytes.
fn copied<S: Sys, W: AtWait<S>>(
    at: &mut W,
    me: &LinuxThread<S>,
    space: &Space<S>,
    folder: &Place<S>,
    (from, until): (Position, Position),
    to: &RoomForNames,
    done: usize,
) -> Stretch {
    let mut copy = Copy {
        space,
        to,
        done,
        names: 0,
        behind: from,
    };
    let end = entries(at, me, folder, (from, until), |tok, current, one| {
        copy.one(tok, current, one)
    });
    let end = match end {
        Ok(ListedEnd::Done) => End::NoMore,
        Ok(ListedEnd::More(next)) => {
            copy.behind = behind(next);
            End::GoesOn
        }
        Ok(ListedEnd::Break(end)) => end,
        Err(why) => End::File(why),
    };
    Stretch {
        bytes: copy.done.saturating_sub(done),
        end,
        behind: copy.behind,
    }
}
/// A copy of names to a program.
struct Copy<'a, S: Sys> {
    space: &'a Space<S>,
    to: &'a RoomForNames,
    /// Bare: a count of bytes.
    done: usize,
    /// Bare: a count of names.
    names: usize,
    /// The place behind the last name that is whole.
    behind: Position,
}
impl<S: Sys> Copy<'_, S> {
    /// All of an entry, or nothing that counts.
    fn one<H: MayWaitForever>(
        &mut self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        Entry { head, name, behind }: Entry<'_>,
    ) -> ControlFlow<End> {
        let len = EntryHead::whole(name.len());
        let room = self.to.len().saturating_sub(self.done);
        if len > room {
            if wrong!(WhatHasNoRoomIsLost) {
                self.behind = behind
            }
            return Break(End::NoRoom);
        }
        let Ok(place) = self.to.part(self.done, len) else {
            return Break(End::NoPlace(AccessError::Fault { done: 0 }));
        };
        let mut to = Transfer::new(self.space, place);
        let copied = sent(head, |head| to.put(at, me, head))
            .and_then(|()| to.put_bytes(at, me, name))
            .and_then(|()| to.put_bytes(at, me, b"\0"));
        if let Err(why) = copied {
            return Break(End::NoPlace(why));
        }
        self.done = self.done.saturating_add(len);
        self.behind = behind;
        self.names = self.names.saturating_add(1);
        if self.names == IN_ONE_STRETCH {
            return Break(End::GoesOn);
        }
        Continue(())
    }
}

/// One name of a folder, as Linux has it.
struct Entry<'a> {
    head: EntryHead,
    /// Bare: a name, or `.` or `..`, which are none for `carrick-files`.
    name: &'a [u8],
    /// Where a list goes on behind it.
    behind: Position,
}
impl<'a> Entry<'a> {
    /// `None` if it's too long, or too far behind. Nothing that a folder has is.
    ///
    /// Bare: a file's number, and a name.
    fn new(nr: u64, kind: FileKind, name: &'a [u8], behind: Option<Position>) -> Option<Entry<'a>> {
        let head = EntryHead::new(Inode(nr), behind?, name.len(), kind)?;
        let behind = behind?;
        Some(Entry { head, name, behind })
    }
}
/// A folder's own two, `.` and `..`, come before a tree's.
const OWN: u64 = 2;
/// The place behind the name that has this mark.
fn behind(mark: Mark) -> Position {
    let place = Position::new(OWN).and_then(|own| own.behind(mark.get()));
    must(place, "a mark is below 2^62")
}
/// The names from there on, up to the place `until`, as long as `each` goes on.
///
/// Place 0 is in front of `.`, 1 is in front of `..`, and from 2 on it's a [`Mark`] of `carrick-files` and 2 more.
fn entries<S: Sys, W: AtWait<S>>(
    at: &mut W,
    me: &LinuxThread<S>,
    folder: &Place<S>,
    (from, until): (Position, Position),
    mut each: impl FnMut(&mut At<'_, PositionL>, &Current<'_, S>, Entry<'_>) -> ControlFlow<End>,
) -> Result<ListedEnd<End>, NodeEnd> {
    if from.get() < OWN {
        // Real Linux 7.0 `getdents64` (record: `proc_walk`, #5444) keeps `..` inside the mount's
        // own tree (returning the mount root's own inode at the top of a mount) rather than
        // crossing the mount border. Check liveness before emitting `.` and `..` so a gone
        // made-up folder returns ENOENT with 0 bytes.
        folder.alive(at, me, carrick_files::Asks::Used)?;
        let above = folder.parent_in_tree(at, me)?;
        if from == Position::START {
            let own = Entry::new(folder.id().nr, FileKind::Folder, b".", Position::new(1));
            let own = own.ok_or(NodeEnd::File(FileEnd::Damaged))?;
            if let Break(end) =
                at.with_wait(|tok, current, _, _| each(&mut tok.lend(), current, own))
            {
                return Ok(ListedEnd::Break(end));
            }
        }
        let above = Entry::new(above.id().nr, FileKind::Folder, b"..", Position::new(OWN));
        let above = above.ok_or(NodeEnd::File(FileEnd::Damaged))?;
        if let Break(end) = at.with_wait(|tok, current, _, _| each(&mut tok.lend(), current, above))
        {
            return Ok(ListedEnd::Break(end));
        }
    }
    let after = Mark::new(from.get().saturating_sub(OWN)).unwrap_or(Mark::LAST);
    #[cfg(carrick_planted)]
    if wrong!(AWaitUnderThePosition) {
        at.with_wait(|tok, current, _, _| {
            carrick_files::later::wait_ignoring_kill(tok, current, carrick_files::later::Op::List)
        });
    }
    let end = folder.list(at, me, after, |tok, current, one| {
        let Listed {
            name,
            nr,
            kind,
            owner,
            mark,
        } = one;
        let behind = behind(mark);
        if behind > until && !wrong!(AListShowsWhatIsNew) {
            return Break(End::NoMore);
        }
        let entry =
            kind_of(kind, &owner).and_then(|kind| Entry::new(nr, kind, name.bytes(), Some(behind)));
        match entry {
            Some(entry) => each(tok, current, entry),
            None => Break(End::File(NodeEnd::File(FileEnd::Damaged))),
        }
    })?;
    Ok(end)
}

#[cfg(test)]
mod tests;
