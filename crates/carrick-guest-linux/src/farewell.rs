//! What a thread leaves behind when it exits or runs another program: its robust futex list
//! (set_robust_list(2)) and, if another process still shares this memory, its
//! `CLONE_CHILD_CLEARTID` / `set_tid_address(2)` word.
use crate::{futex::Key, linux::LinuxThread};
use carrick_arch::{Rights, UserOp, UserVa};
use carrick_kernel::{ContainerNr, Cx, Exiting, Kill, Sole};
use carrick_linux_abi::{RobustEntry, RobustList, RobustOffset, Word};
use carrick_mem::{AccessError, SpaceNr, Sys, UserRange, Whose};
use carrick_sync::{At, Current, Drain, Top};
use carrick_wire::{Racy, Record, received, wrong};

/// How many robust list entries are walked before pausing to drain and check the clock.
const PAUSE_EVERY: usize = 64;

/// How a thread is leaving its current address space.
pub(crate) enum Leaves<'a, 'b, S: Sys> {
    /// The thread is exiting for good (`ThreadRole::ending`).
    ForGood(&'a mut Exiting<'b, S>),
    /// The sole remaining thread is replacing its memory with a new program (`execve`).
    ForAnotherProgram(&'a mut Cx<'b, S>, &'a Sole),
}
impl<'b, S: Sys> Leaves<'_, 'b, S> {
    fn at(&mut self) -> At<'_, Drain> {
        match self {
            Leaves::ForGood(exiting) => exiting.at(),
            Leaves::ForAnotherProgram(cx, _) => cx.at.lend(),
        }
    }
    /// It has no lock, so it may wait for whoever comes to an end by itself.
    fn may_sleep(&mut self) -> (&mut At<'b, Top>, &Current<'b, S>) {
        match self {
            Leaves::ForGood(exiting) => exiting.may_sleep(),
            Leaves::ForAnotherProgram(cx, _) => (&mut cx.at, &cx.me),
        }
    }
    fn others_have_this_memory(&mut self) -> bool {
        match self {
            Leaves::ForGood(exiting) => exiting.others_have_this_memory(),
            Leaves::ForAnotherProgram(cx, _) => cx.space.others_have_it(&mut cx.at),
        }
    }
    fn container(&self) -> ContainerNr {
        match self {
            Leaves::ForGood(exiting) => exiting.container(),
            Leaves::ForAnotherProgram(cx, _) => cx.process().container().number(),
        }
    }
    fn space(&self) -> SpaceNr {
        match self {
            Leaves::ForGood(exiting) => exiting.space(),
            Leaves::ForAnotherProgram(cx, _) => cx.space.number(),
        }
    }
    fn whose(&mut self, at: UserVa) -> Option<(Whose, Rights)> {
        match self {
            Leaves::ForGood(exiting) => exiting.whose(at),
            Leaves::ForAnotherProgram(cx, _) => cx.space.whose(&mut cx.at, &cx.me, at),
        }
    }
    fn read_user(&mut self, range: UserRange, to: &Racy<'_>) -> Result<(), AccessError> {
        match self {
            Leaves::ForGood(exiting) => exiting.read_user(range, to),
            Leaves::ForAnotherProgram(cx, sole) => {
                if wrong!(ExecveWalkEndsOnKill) {
                    carrick_mem::Transfer::new(&cx.space, range).get(&mut cx.at, &cx.me, to)
                } else {
                    cx.read_user_sole(sole, range, to)
                }
            }
        }
    }
    /// Bare: a word of the program's, that means something only to its personality.
    fn user_u32(&mut self, at: UserVa, op: UserOp) -> Result<u32, AccessError> {
        match self {
            Leaves::ForGood(exiting) => exiting.user_u32(at, op),
            Leaves::ForAnotherProgram(cx, sole) => cx.user_u32_sole(sole, at, op),
        }
    }
    fn has_no_memory(&mut self) {
        match self {
            Leaves::ForGood(exiting) => exiting.has_no_memory(),
            Leaves::ForAnotherProgram(cx, _) => cx.process().end(&mut cx.at, Kill::OutOfMemory),
        }
    }
    fn pauses(&mut self) {
        match self {
            Leaves::ForGood(exiting) => exiting.pauses(),
            Leaves::ForAnotherProgram(cx, _) => S::pauses(&mut cx.at.lend()),
        }
    }
}

/// Walks the thread's robust list and then (if anybody else shares this memory) clears
/// `CLONE_CHILD_CLEARTID` / `set_tid_address` and wakes one non-private sleeper.
///
/// The robust list always runs before the clear-tid word is zeroed, so a thread joining via
/// `pthread_join` never observes the thread as exited while its robust locks are still unmarked.
pub(crate) fn says_farewell<S: Sys>(me: &LinuxThread<S>, how: &mut Leaves<'_, '_, S>) {
    if wrong!(TheWordFirst) {
        clear_tid(me, how);
    }
    walk_robust_list(me, how);
    if !wrong!(TheWordFirst) {
        clear_tid(me, how);
    }
}

/// Walks this thread's robust futex list (up to [`RobustList::LIMIT`] entries plus `pending`).
///
/// Each record (`RobustList` head and each entry's `next` pointer) is copied from user memory
/// once. For each entry, `next` is read before marking the entry's lock word (and its `Result` is
/// kept): waking the lock's next owner may cause that owner to relink the entry into its own list
/// and overwrite `next`. Real Linux (`robust_next`) still marks the entry's word when `next` is
/// `PROT_NONE`, unmapped, or straddles into an unmapped page, and then stops the walk without
/// handling `pending`; reading `next` first and keeping the error preserves both properties. Any
/// fault on the head or a lock word also ends the walk immediately (matching Linux
/// `robust_ends-lists`). On [`AccessError::NoMemory`] at an entry or lock word, the process is
/// marked out-of-memory and the walk continues (to the next entry or to `pending`) so
/// shared-memory waiters on already-mapped pages are still woken. The same goes for
/// [`AccessError::Killed`]: here it means that the thread's memory ends as a whole, and only a page
/// that isn't there can't be had any more.
fn walk_robust_list<S: Sys>(me: &LinuxThread<S>, how: &mut Leaves<'_, '_, S>) {
    let keep = match how {
        Leaves::ForAnotherProgram(_, _) => wrong!(ARobustListStays),
        Leaves::ForGood(_) => wrong!(TheDeadKeepTheirList),
    };
    let after = if keep {
        crate::family::ClearHead::Keep
    } else {
        crate::family::ClearHead::Clear
    };
    let head =
        me.process
            .family
            .member
            .take_robust_list(&mut how.at(), me.family.called.tid(), after);
    if head == Word::ZERO {
        return;
    }
    let Some(head_va) = head.user_va() else {
        return;
    };
    let list: RobustList = match read_record(how, head_va) {
        Ok(list) => list,
        Err(AccessError::NoMemory) => {
            how.has_no_memory();
            return;
        }
        // Its memory ends, and that page can't be had any more.
        Err(AccessError::Fault { .. } | AccessError::Killed(_)) => return,
    };
    let offset = list.offset();
    let pending = list.pending();
    let pending_va = pending.and_then(RobustEntry::address);
    let mut entry = list.first();
    let limit = if wrong!(ALoopForEver) {
        RobustList::LIMIT + 1
    } else {
        RobustList::LIMIT
    };
    for walked in 0..limit {
        let Some(entry_va) = entry.address() else {
            return;
        };
        if entry_va == head_va {
            break;
        }
        if walked > 0 && walked.is_multiple_of(PAUSE_EVERY) {
            how.pauses();
        }
        let marks_first = wrong!(MarksEntryBeforeReadingNext);
        if marks_first && Some(entry_va) != pending_va && !handle_listed(me, how, entry, offset) {
            return;
        }
        // Whoever is woken for this lock puts it into its own list, so where the walk goes on is read before.
        let next: Result<RobustEntry, AccessError> = read_record(how, entry_va);
        let skips = next.is_err() && wrong!(UnreadableNextSkipsEntry);
        if !marks_first
            && !skips
            && Some(entry_va) != pending_va
            && !handle_listed(me, how, entry, offset)
        {
            return;
        }
        let next = match next {
            Ok(next) => next,
            Err(AccessError::NoMemory) => {
                how.has_no_memory();
                break;
            }
            Err(AccessError::Killed(_)) if !wrong!(NoMemoryEndsTheWalk) => break,
            Err(AccessError::Fault { .. } | AccessError::Killed(_)) => {
                if wrong!(UnreadableNextStillMarksPending) {
                    break;
                }
                return;
            }
        };
        entry = next;
    }
    if let Some(pending) = pending
        && !wrong!(PendingIsForgotten)
        && let Err(AccessError::NoMemory) =
            handle_futex_death(me, how, pending, offset, EntryKind::Pending)
    {
        how.has_no_memory();
    }
}

/// Handles one listed robust entry, returning `false` if the walk must stop immediately.
fn handle_listed<S: Sys>(
    me: &LinuxThread<S>,
    how: &mut Leaves<'_, '_, S>,
    entry: RobustEntry,
    offset: RobustOffset,
) -> bool {
    match handle_futex_death(me, how, entry, offset, EntryKind::Listed) {
        Ok(()) => true,
        Err(AccessError::NoMemory) => {
            how.has_no_memory();
            !wrong!(NoMemoryEndsTheWalk)
        }
        Err(AccessError::Killed(_)) => !wrong!(NoMemoryEndsTheWalk),
        Err(AccessError::Fault { .. }) => false,
    }
}

/// Whether a robust entry came from the linked list or from `list_op_pending`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    Listed,
    Pending,
}

/// Marks one robust futex word as `FUTEX_OWNER_DIED` (preserving `FUTEX_WAITERS`) if owned by
/// this thread, and wakes one non-private sleeper when waiters are present (or for a `pending`
/// lock that was already unlocked without setting `FUTEX_WAITERS`).
fn handle_futex_death<S: Sys>(
    me: &LinuxThread<S>,
    how: &mut Leaves<'_, '_, S>,
    entry: RobustEntry,
    offset: RobustOffset,
    kind: EntryKind,
) -> Result<(), AccessError> {
    let at = entry
        .futex_at(offset)
        .ok_or(AccessError::Fault { done: 0 })?;
    let pi = entry.is_pi();
    let tid = me.family.called.tid().get();
    let mut uval = how.user_u32(at, UserOp::Load)?;
    loop {
        if (uval & RobustList::FUTEX_TID_MASK) == tid || wrong!(AStrangersMutexDies) {
            let waiters = if wrong!(WaitersAreForgotten) {
                0
            } else {
                uval & RobustList::FUTEX_WAITERS
            };
            let nval = waiters | RobustList::FUTEX_OWNER_DIED;
            let mark_after = wrong!(MarkAfterWake);
            if mark_after && !pi && waiters != 0 {
                wake_one(me, how, at);
            }
            let was = how.user_u32(
                at,
                UserOp::CompareAndSwap {
                    old: uval,
                    new: nval,
                },
            )?;
            if was != uval {
                uval = was;
                continue;
            }
            if !mark_after && !pi && waiters != 0 {
                wake_one(me, how, at);
            }
            return Ok(());
        }
        // The thread unlocked this pending lock and died before waking a sleeper.
        if kind == EntryKind::Pending && !pi && (uval & RobustList::FUTEX_WAITERS) == 0 {
            wake_one(me, how, at);
        }
        return Ok(());
    }
}

/// Copies one ABI record (`RobustList` or `RobustEntry`) from user memory in a single transfer.
fn read_record<S: Sys, T: Record>(
    how: &mut Leaves<'_, '_, S>,
    at: UserVa,
) -> Result<T, AccessError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "robust list pointers are followed from user memory, not passed as syscall arguments"
    )]
    let range = UserRange::new(at.get(), size_of::<T>()).ok_or(AccessError::Fault { done: 0 })?;
    received(|to| how.read_user(range, to))
}

/// Wakes one sleeper at `at` without `FUTEX_PRIVATE_FLAG`.
fn wake_one<S: Sys>(me: &LinuxThread<S>, how: &mut Leaves<'_, '_, S>, at: UserVa) {
    let key = if wrong!(AFarewellWakePrivate) {
        Key::Private {
            space: how.space(),
            at,
        }
    } else if let Some((whose, rights)) = how.whose(at)
        && let Some(key) = Key::from_whose(how.container(), how.space(), at, whose, rights)
    {
        key
    } else {
        return;
    };
    let (at, thread) = how.may_sleep();
    me.futexes().wakes_one(at, thread, key)
}

/// A 0 goes where the thread's number was, and one of those who sleep there is woken. That is how `pthread_join` hears of it.
///
/// Only if somebody else has this memory. It's no error if the place is bad: nobody is there who could hear of that. If
/// there is no memory for the page, the process ends, as it would if a program wrote there. Then nobody sleeps for ever.
///
/// The number stays where nobody may write. Whoever sleeps there is woken all the same, if one can find it: in shared memory that one may read
/// *(record: `set_tid_address-unwritable`)*.
///
/// Whoever sleeps there is found as without `FUTEX_PRIVATE_FLAG`, and no other sleeper is.
fn clear_tid<S: Sys>(me: &LinuxThread<S>, leaves: &mut Leaves<'_, '_, S>) {
    let Some(place) = me.family.clears_at_its_end(&mut leaves.at()) else {
        return;
    };
    if !leaves.others_have_this_memory() && !wrong!(TheLastOneClearsItsNumber) {
        return;
    }
    if wrong!(NobodyHearsOfAThreadsEnd) {
        return;
    }
    if let Err(why) = clears(leaves, place) {
        let has_no_memory = matches!(why, AccessError::NoMemory) || wrong!(ABadPlaceEndsTheProcess);
        if has_no_memory && !wrong!(AFarewellMayGoMissing) {
            leaves.has_no_memory()
        }
        if wrong!(WhereNobodyWritesNobodyWakes) {
            return;
        }
    }
    // Not at a multiple of 4, no program can sleep there.
    if !place.get().is_multiple_of(4) {
        return;
    }
    wake_one(me, leaves, place);
    S::after_clear_tid();
    #[cfg(carrick_planted)]
    if wrong!(AThreadTouchesItsStackAfterClearing) {
        let _ignored = clears(leaves, place).is_ok();
    }
}

/// The 4 bytes from there on become 0, in one step if they are one number. Whoever joins a thread may give its memory back as soon as it
/// finds the 0, so nobody writes a second time.
///
/// They may lie across two numbers. Linux writes them all the same *(record: `set_tid_address`)*.
fn clears<S: Sys>(leaves: &mut Leaves<'_, '_, S>, place: UserVa) -> Result<(), AccessError> {
    const LEN: u64 = 4;
    let into = place.get() % LEN;
    let bits = u32::try_from(into.saturating_mul(8)).unwrap_or(0);
    // What stays of the first number: its bytes before the place. And of the second: those behind.
    let before = 1u32.unbounded_shl(bits).wrapping_sub(1);
    let first = place.get().saturating_sub(into);
    let both = [(first, before), (first.saturating_add(LEN), !before)];
    let how_many = if into == 0 { 1 } else { 2 };
    for (at, stays) in both.into_iter().take(how_many) {
        let at = UserVa::new(at).ok_or(AccessError::Fault { done: 0 })?;
        let mut old = leaves.user_u32(at, UserOp::Load)?;
        loop {
            let new = old & stays;
            let was = leaves.user_u32(at, UserOp::CompareAndSwap { old, new })?;
            if was == old {
                break;
            }
            old = was
        }
    }
    Ok(())
}
