//! Who uses a table of descriptors, and who closes what is open in it: clone(2), execve(2) (#5819).
//!
//! **A user is a thread, and a count that a call gives back.** A [`Ref`] only keeps the memory, for whoever looks. So nobody who only looks is ever the
//! last user, and the last user closes the files.
//!
//! ```text
//! thread ──► Uses ──► Table ──► its files
//!                       └─────► so many use it
//! process ─► LastTable         the table of its last thread, with that one's count
//! ```
//!
//! **A thread that goes while others of its process stay gives its own count back.** The last one leaves its count to the process's end, which closes at its own
//! time: nobody can ask about the process any more, and its parent hasn't heard yet. Who is the last is said once, in the hold in which a thread hands its
//! children over (`Member::thread_goes_with`). The table goes to its place in that same hold.
//!
//! **Two processes may have the same table** (`CLONE_FILES`). A new program never shares one: after its `execve` a thread goes over to a copy, unless it was the
//! only user. `close_range` with `CLOSE_RANGE_UNSHARE` does the same for one thread, and the others of its process keep the old table. Nobody can become a user in
//! between, because only who uses a table lets somebody else use it.
//!
//! A loom model compiles this file too, by its path (`tests/model/table_ends.rs`).
use super::{
    descriptors::{Closing, Files},
    wrong,
};
use carrick_mem::{Pooled, Ref, Sys};
use carrick_sync::{At, Drain, Law, Level, Locked, ObjectL, Spin, Top};
use carrick_wire::{check, must};
use core::mem;

pub(crate) struct Table<S: Sys> {
    pub(crate) open: Files<S>,
    users: Locked<Users, ObjectL, S>,
}
/// Bare: a count of threads.
struct Users(usize);
impl Law for Users {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Pooled for Table<S> {
    /// The last user has closed all that was open. If it never had one, as a copy for a child that is refused, its files go with it.
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Table<S> {
    /// For one thread. It may still have to begin, and nobody else can come to this table before that.
    pub(crate) fn of_one(open: Files<S>) -> Self {
        let users = Locked::new(Users(1));
        Table { open, users }
    }
    /// The caller uses this table, and so will a new one. `commit` says whether that one is there, and nothing comes between it and the count. If it's
    /// refused, the count goes back here, and not only with the new one's objects: they go at some later drain, and until then the last thread of a process
    /// would think that somebody still uses the table.
    pub(crate) fn has_one_more<T, E>(
        &self,
        at: &mut At<'_, Top>,
        commit: impl FnOnce(&mut At<'_, Top>) -> Result<T, E>,
    ) -> Result<T, E> {
        if wrong!(ANewOneIsCountedLate) {
            let done = commit(at)?;
            self.counts_one_more(at);
            return Ok(done);
        }
        self.counts_one_more(at);
        let done = commit(at);
        if done.is_err() && !wrong!(ARefusedOneStaysCounted) {
            let closing = self.one_less(at);
            check(
                closing.is_none(),
                "a table's maker has gone before its new thread",
            )
        }
        done
    }
    fn counts_one_more(&self, at: &mut At<'_, Top>) {
        self.users.with(at, |users, _| {
            users.0 = must(users.0.checked_add(1), "so many threads use one table")
        })
    }
    /// Nobody uses it but the calling thread. That stays so until the caller lets somebody else use it.
    pub(crate) fn is_only_mine(&self, at: &mut At<'_, Top>) -> bool {
        if wrong!(AnExecveCopiesForNobody) {
            return false;
        }
        self.users.with(at, |users, _| users.0 == 1) || wrong!(AnExecveKeepsTheCommonTable)
    }
    /// This thread uses it no more. The last one has to close what is open.
    #[must_use = "the last user closes what is open"]
    pub(crate) fn one_less<H: Level>(&self, at: &mut At<'_, H>) -> Option<Closing<S>> {
        let is_last = if wrong!(ATableIsCountedInTwoHolds) {
            let left = self.users.with(at, |users, _| users.0.saturating_sub(1));
            self.users.with(at, |users, _| users.0 = left);
            left == 0
        } else {
            self.users.with(at, |users, _| users.one_less())
        };
        if is_last && wrong!(TheObjectClosesTheFiles) {
            return None;
        }
        (is_last || wrong!(TheFirstUserClosesTheFiles)).then(|| self.open.close_all(at))
    }
}
impl Users {
    fn one_less(&mut self) -> bool {
        self.0 = must(
            self.0.checked_sub(1),
            "a thread gives back a table that it doesn't use",
        );
        self.0 == 0
    }
}

/// The table that a thread uses. Only the thread itself ever changes that, and meanwhile others may look.
///
/// Its lock can't be held together with one of the table's: both are at the end of the order of locks. So whoever looks has the table first, and lets go of this
/// one.
pub(crate) struct Uses<S: Sys>(Locked<Its<S>, ObjectL, S>);
struct Its<S: Sys>(Ref<Table<S>>);
impl<S: Sys> Law for Its<S> {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Uses<S> {
    pub(crate) fn new(table: Ref<Table<S>>) -> Self {
        Uses(Locked::new(Its(table)))
    }
    pub(crate) fn now<H: Level>(&self, at: &mut At<'_, H>) -> Ref<Table<S>> {
        self.0.with(at, |its, _| its.0.clone())
    }
    /// From here on the thread uses `own`, which nobody else does, and its count on the old one goes back. Others may have gone since the caller asked. Then it's
    /// the last user after all, and has to close what comes back.
    #[must_use = "the last user closes what is open"]
    pub(crate) fn goes_over_to(
        &self,
        at: &mut At<'_, Top>,
        own: Ref<Table<S>>,
    ) -> Option<Closing<S>> {
        let old = self.0.with(at, |its, _| mem::replace(&mut its.0, own));
        if wrong!(AnExecveStaysCounted) {
            return None;
        }
        old.one_less(at)
    }
}

/// Where the last thread of a process puts its table, with its count. The process's end takes it from here.
pub(crate) struct LastTable<S: Sys>(Locked<Left<S>, ObjectL, S>);
struct Left<S: Sys>(Option<Ref<Table<S>>>);
impl<S: Sys> Law for Left<S> {
    /// Nobody waits for it: the process's end comes after all of its threads.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> LastTable<S> {
    pub(crate) fn new() -> Self {
        LastTable(Locked::new(Left(None)))
    }
    /// For the process's end. The table is still used once more, and that goes back with [`one_less`](Table::one_less).
    pub(crate) fn take<H: Level>(&self, at: &mut At<'_, H>) -> Ref<Table<S>> {
        let left = self.0.with(at, |left, _| {
            if wrong!(AnEndKeepsItsTable) {
                left.0.clone()
            } else {
                left.0.take()
            }
        });
        must(left, "a process ends, and nobody has left its table")
    }
}

/// A thread on its way out, and the table that it uses.
#[must_use = "its count goes back with `closes`"]
pub(crate) struct Going<'a, S: Sys> {
    table: &'a Ref<Table<S>>,
    place: &'a LastTable<S>,
    has_left_it: bool,
}
impl<'a, S: Sys> Going<'a, S> {
    pub(crate) fn new(table: &'a Ref<Table<S>>, place: &'a LastTable<S>) -> Self {
        Going {
            table,
            place,
            has_left_it: false,
        }
    }
    /// It's the last of its process. In the very hold that says so.
    pub(crate) fn is_the_last<H: Spin>(&mut self, at: &mut At<'_, H>) {
        let before = (self.place.0).with(at, |left, _| left.0.replace(self.table.clone()));
        check(before.is_none(), "two threads were the last of one process");
        self.has_left_it = true
    }
    /// After that hold, and before the thread retires. Somebody closes what comes back, in parts.
    pub(crate) fn closes<H: Level>(self, at: &mut At<'_, H>) -> Option<Closing<S>> {
        if self.has_left_it && !wrong!(ALastThreadClosesItself) {
            return None;
        }
        let closing = self.table.one_less(at);
        if wrong!(OnlyAProcessCloses) {
            return None;
        }
        closing
    }
}
