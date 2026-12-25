//! The names in a folder: getdents64(2).
//!
//! `carrick-files` gives the names in an order of its own, and [`Entries`] puts Linux's `.` and `..` in front of them. An open
//! folder remembers where the next list goes on, as an open file does, and `lseek` can move it.
use crate::{
    RoomForNames,
    args::not_copied,
    arguments,
    attributes::kind_of,
    descriptors::{Next, What},
    linux::{Early, LinuxThread},
    paths::early,
    signal,
};
use carrick_files::{FileEnd, Listed, Mark, Node};
use carrick_kernel::Cx;
use carrick_linux_abi::{ByteCount, EntryHead, Errno, Fd, FileKind, Inode, Position};
use carrick_mem::{AccessError, Space, Sys, Transfer};
use carrick_sync::{At, Current, Locked, ObjectL, Top, Until};
use carrick_wire::{sent, wrong};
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
    let (folder, next) = match file.what() {
        What::Folder(folder, next) => (folder, next),
        What::Place(_) => return Err(Errno::EBADF.into()),
        What::Null(_) | What::File(..) | What::Stream(_) | What::Reading(_) | What::Writing(_) => {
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
        let stretch = stretch(cx, folder, next, &to, behind, last)?;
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
                    last = Some(next.with(&mut cx.at, |next, _| next.0))
                }
                continue;
            }
            End::NoMore => return Ok(ByteCount::capped(done)),
            End::NoRoom => Errno::EINVAL.into(),
            End::NoPlace(why) => not_copied(cx, why).into(),
            End::File(why) => early(cx, me, why, Errno::ENOTDIR),
        };
        return match why {
            Early::Refused(_) if done > 0 => Ok(ByteCount::capped(done)),
            Early::Refused(_) | Early::Unwritten | Early::Dying => Err(why),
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
    File(FileEnd),
}
/// The next names, behind the first `done` bytes of `to`.
///
/// They are copied before anybody knows whether they are ours, because only a copy tells how many of them the program has room
/// for. Then, in one hold: if the folder's place is still where these names begin, it moves behind the last one. Otherwise somebody
/// else has listed them meanwhile, or has gone elsewhere, and what is there now is written over them. So two processes that share
/// a descriptor get each name once, and nobody holds anything while he copies.
///
/// `last` is where the stretch before this one ended, if the call has had one. If the folder is somewhere else by now, the list ends
/// there: whatever comes next, one answer of Linux has no name twice, and leaves none out.
///
/// Bare: a count of bytes.
fn stretch<S: Sys>(
    cx: &mut Cx<'_, S>,
    folder: &Node<S>,
    next: &Locked<Next, ObjectL, S>,
    to: &RoomForNames,
    done: usize,
    last: Option<Position>,
) -> Result<Stretch, Early> {
    loop {
        let from = next.with(&mut cx.at, |next, _| next.0);
        if last.is_some_and(|last| last != from) && !wrong!(AListGoesOnElsewhere) {
            let (bytes, end) = (0, End::NoMore);
            return Ok(Stretch {
                bytes,
                end,
                behind: from,
            });
        }
        let mut copy = Copy {
            space: &cx.space,
            to,
            done,
            names: 0,
            behind: from,
        };
        let end = entries(&mut cx.at, &cx.me, folder, from, |at, me, one| {
            copy.one(at, me, one)
        });
        let end = match end {
            Ok(Continue(())) => End::NoMore,
            Ok(Break(end)) => end,
            Err(why) => End::File(why),
        };
        let (behind, bytes) = (copy.behind, copy.done.saturating_sub(done));
        let ours = next.with(&mut cx.at, |next, _| {
            let still_there = next.0 == from || wrong!(TwoGetTheSameNames);
            if still_there && !wrong!(AListForgetsWhereItWas) {
                next.0 = behind
            }
            still_there
        });
        if ours {
            return Ok(Stretch { bytes, end, behind });
        }
        if cx.breathe().is_err() {
            return Err(Early::Dying);
        }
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
    fn one(
        &mut self,
        at: &mut At<'_, Top>,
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
/// The names from there on, until `each` breaks off.
///
/// Place 0 is in front of `.`, 1 is in front of `..`, and from 2 on it's a [`Mark`] of `carrick-files` and 2 more.
fn entries<S: Sys>(
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    folder: &Node<S>,
    from: Position,
    mut each: impl FnMut(&mut At<'_, Top>, &Current<'_, S>, Entry<'_>) -> ControlFlow<End>,
) -> Result<ControlFlow<End>, FileEnd> {
    const OWN: u64 = 2;
    if from == Position::START {
        let own = Entry::new(folder.id().nr, FileKind::Folder, b".", Position::new(1));
        if let Break(end) = each(at, me, own.ok_or(FileEnd::Damaged)?) {
            return Ok(Break(end));
        }
    }
    if from.get() < OWN {
        let above = folder.parent(at, me, Until::default())?;
        let above = Entry::new(above.id().nr, FileKind::Folder, b"..", Position::new(OWN));
        if let Break(end) = each(at, me, above.ok_or(FileEnd::Damaged)?) {
            return Ok(Break(end));
        }
    }
    let after = Mark(from.get().saturating_sub(OWN));
    let end = folder.list(at, me, after, Until::default(), |at, one| {
        let Listed {
            name,
            nr,
            kind,
            owner,
            mark: Mark(mark),
        } = one;
        let behind = Position::new(OWN).and_then(|own| own.behind(mark));
        let entry =
            kind_of(kind, &owner).and_then(|kind| Entry::new(nr, kind, name.bytes(), behind));
        match entry {
            Some(entry) => each(at, me, entry),
            None => Break(End::File(FileEnd::Damaged)),
        }
    })?;
    Ok(end)
}

#[cfg(test)]
mod tests;
