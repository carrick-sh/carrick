//! What Linux keeps at a file, beside its record: one note, which every part of this crate has together.
//!
//! **A program that runs can't be written,** and what is open to write doesn't run: ETXTBSY in open(2) and execve(2). So the note has a number. It
//! says how many have the file open to write, or how many memories run it, and it's never both.
//!
//! | Who counts | From | Until |
//! |---|---|---|
//! | an open file that may write | its `open` | its last user has gone |
//! | `O_TRUNC` of a file that is then only read, and `truncate` by a path | before the first byte goes | the file is as short as it should be |
//! | a memory and all its copies, for the program that they run | the `execve`, before that reads the first byte | the last of them has ended, or has come to its next `execve` |
//! | an interpreter, such as `ld.so` | the same | its program has started |
//!
//! **Each is counted in a [look](carrick_files::Look),** in the hold in which the tree shows the file. So nobody comes between what was seen and what was
//! counted. A fork asks nobody: its child holds on to what its parent has.
//!
//! **Giving one back takes no lock.** It can only allow more, and nobody waits for it.
//!
//! **The note is made before the hold,** because that takes memory, and the look only puts it in. Then it stays for as long as the file's record. An
//! image alone has no place for one, and nobody writes there.
//!
//! **Nothing in the note may keep its file.** The record would never go.
//!
//! **A file that is a pipe with a name keeps that here too:** [`fifo`](super::fifo). It comes with the first `open`, behind the look.
//! Its [locks](super::file_locks) come in the same way, with the first flock(2).
//!
//! A loom model compiles this file too, by its path (`tests/model/at_files.rs`).
use super::{
    fifo::{Fifo, Fifos},
    file_locks::{AllLocks, Locks},
    tests_beside, wrong,
};
use carrick_files::{Node, Note, SeenNode, Whose};
use carrick_linux_abi::Errno;
use carrick_mem::{Pool, Pooled, Ref, Sys, TakeError, as_dyn};
use carrick_sync::{At, AtomU64, Drain, Law, Level, Locked, MayAllocate, ObjectL, Platform};
use carrick_wire::{check, must, stop};
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

/// What Linux keeps at a file.
pub(crate) struct AtAFile<S: Sys> {
    used: Used<S>,
    parts: Locked<Parts<S>, ObjectL, S>,
}
/// Each comes with the first who needs it, and then stays as long as the note.
struct Parts<S: Sys> {
    /// If the file is a pipe with a name.
    pipe: Option<Ref<Fifo<S>>>,
    /// Who has locked it with flock(2).
    locks: Option<Ref<Locks<S>>>,
}
/// They have nothing to do with each other.
impl<S: Sys> Law for Parts<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Note for AtAFile<S> {}
impl<S: Sys> Pooled for AtAFile<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        check(
            self.used.now() == By::Nobody,
            "NOTE: a file goes, and somebody still uses it",
        )
    }
}
impl<S: Sys> AtAFile<S> {
    pub(crate) fn new() -> Self {
        AtAFile {
            used: Used(<S as Platform>::U64::new(0)),
            parts: Locked::new(Parts {
                pipe: None,
                locks: None,
            }),
        }
    }
    /// Where the file keeps its pipe. It's made before the hold, because that takes memory. If somebody else was faster, theirs counts.
    pub(crate) fn pipe<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        from: &'static Fifos<S>,
    ) -> Result<Ref<Fifo<S>>, TakeError> {
        if let Some(there) = self.parts.with(at, |parts, _| parts.pipe.clone()) {
            return Ok(there);
        }
        let own = Fifo::new(at, from)?;
        Ok(self.parts.with(at, |parts, _| {
            if wrong!(ASecondPipeTakesThePlace) {
                parts.pipe = None
            }
            parts.pipe.get_or_insert_with(|| own.clone()).clone()
        }))
    }
    /// Where the file keeps its locks. They come like [its pipe](Self::pipe).
    pub(crate) fn locks<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        from: &'static AllLocks<S>,
    ) -> Result<Ref<Locks<S>>, TakeError> {
        if let Some(there) = self.parts.with(at, |parts, _| parts.locks.clone()) {
            return Ok(there);
        }
        let own = Locks::new(at, from)?;
        Ok(self.parts.with(at, |parts, _| {
            if wrong!(SecondLocksTakeThePlace) {
                parts.locks = None
            }
            parts.locks.get_or_insert_with(|| own.clone()).clone()
        }))
    }
    /// One more has the file open to write. ETXTBSY if somebody runs it.
    pub(crate) fn is_written(this: &Ref<Self>) -> Result<Writes<S>, Errno> {
        this.used.one_more(Kind::Writes)?;
        Ok(Writes(this.clone()))
    }
    /// One more memory runs it. ETXTBSY if somebody has it open to write.
    pub(crate) fn is_run(this: &Ref<Self>) -> Result<Runs<S>, Errno> {
        this.used.one_more(Kind::Runs)?;
        Ok(Runs(this.clone()))
    }
}
/// The note of what this look sees. If there is none, `new` goes there. `None` if this tree has no place for one.
///
/// **Nobody else looks at a file's [`Notes`](carrick_files::Notes).**
pub(crate) fn at_a_file<S: Sys>(
    node: &mut SeenNode<'_>,
    new: &Ref<AtAFile<S>>,
) -> Option<Ref<AtAFile<S>>> {
    let place = node.notes.as_mut()?.of(Whose::First);
    if let Some(there) = place
        && !wrong!(ASecondNoteTakesThePlace)
    {
        let ours = Ref::back(there);
        return Some(must(ours, "Linux's place has only Linux's notes"));
    }
    *place = Some(as_dyn!(new.clone(), dyn Note));
    Some(new.clone())
}

/// So many use it: above 0 they have it open to write, and below 0 they run it. 0 is nobody.
struct Used<S: Sys>(<S as Platform>::U64);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum By {
    Nobody,
    Writers,
    Programs,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Writes,
    Runs,
}
impl By {
    /// Bare: the number, as it stands there.
    fn of(now: u64) -> By {
        match now.cast_signed() {
            0 => By::Nobody,
            1.. => By::Writers,
            _ => By::Programs,
        }
    }
}
impl<S: Sys> Used<S> {
    fn now(&self) -> By {
        By::of(self.0.load(Relaxed))
    }
    /// One step, which looks at the number that it changes. Somebody may give one back just now, and that mustn't get lost.
    ///
    /// Whoever runs the file now sees all that the last one who wrote has done before it went. Giving one back has the other half of that.
    ///
    /// Nobody else goes up in the same hold, so this goes round again only if others give one back.
    fn one_more(&self, kind: Kind) -> Result<(), Errno> {
        let mut now = self.0.load(Relaxed);
        loop {
            let new = match (kind, By::of(now)) {
                (Kind::Writes, By::Nobody | By::Writers) => now.wrapping_add(1),
                (Kind::Runs, By::Nobody | By::Programs) => now.wrapping_sub(1),
                (Kind::Writes, By::Programs) | (Kind::Runs, By::Writers) => {
                    return Err(Errno::ETXTBSY);
                }
            };
            if wrong!(ALookStoresWhatItHasRead) {
                self.0.store(new, Relaxed);
                return Ok(());
            }
            match self.0.cas(now, new, Acquire, Relaxed) {
                Ok(_) => return Ok(()),
                Err(other) => now = other,
            }
        }
    }
    fn one_less(&self, kind: Kind) {
        let (before, is) = match kind {
            Kind::Writes => (self.0.sub(1, Release), By::Writers),
            Kind::Runs => (self.0.add(1, Release), By::Programs),
        };
        if By::of(before) != is {
            stop("NOTE: one goes who was never counted")
        }
    }
}
/// One who has the file open to write. It gives that back at its end.
pub(crate) struct Writes<S: Sys>(Ref<AtAFile<S>>);
impl<S: Sys> Drop for Writes<S> {
    fn drop(&mut self) {
        if !wrong!(AWriterCountsForEver) {
            self.0.used.one_less(Kind::Writes)
        }
    }
}
/// One memory that runs the file, or an `execve` that wants to. It gives that back at its end.
pub(crate) struct Runs<S: Sys>(Ref<AtAFile<S>>);
impl<S: Sys> Drop for Runs<S> {
    fn drop(&mut self) {
        if !wrong!(AProgramRunsForEver) {
            self.0.used.one_less(Kind::Runs)
        }
    }
}
/// A program's file, for as long as something runs it. All memories that run it since one `execve` have this one together: a fork's child holds on to it
/// too. A program may unmap all of its own code, and it still counts *(record: `busy_parts`)*. So this keeps the file, and not only its mapping.
///
/// Its parts go in this order: first its one in the number, and then the file.
pub(crate) struct Running<S: Sys> {
    _runs: Runs<S>,
    _file: Node<S>,
}
impl<S: Sys> Running<S> {
    pub(crate) fn new(runs: Runs<S>, file: Node<S>) -> Self {
        Running {
            _runs: runs,
            _file: file,
        }
    }
}
impl<S: Sys> Pooled for Running<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// Where all of these are.
pub(crate) struct AtFiles<S: Sys> {
    pub(crate) notes: Pool<AtAFile<S>>,
    pub(crate) running: Pool<Running<S>>,
}
impl<S: Sys> AtFiles<S> {
    pub(crate) const fn new() -> Self {
        AtFiles {
            notes: Pool::new::<S>(),
            running: Pool::new::<S>(),
        }
    }
}

tests_beside!();
