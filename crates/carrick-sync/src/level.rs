//! Lock order, checked by the compiler (RANK).
//!
//! A wrong order fails in `cargo build`, not in `cargo check`.
use crate::check;
use core::marker::PhantomData;

mod sealed {
    pub trait Sealed {}
}

/// A place in the one order in which locks are taken.
pub trait Level: sealed::Sealed + 'static {
    const RANK: u8;
}
/// No spinlock is held, so a thread may sleep for what comes promptly.
#[diagnostic::on_unimplemented(
    message = "nothing may sleep or allocate here: a spinlock is held, or this is a drain point"
)]
pub trait MaySleep: Level {}
/// No space's list is held either, so a thread may ask for memory. If there is none, somebody has to look for pages that nobody has
/// used, and that goes through the lists of all spaces. So whoever had one couldn't look, and would be refused although there is memory.
#[diagnostic::on_unimplemented(
    message = "nobody may ask for memory here: a space's list is held, or a spinlock, or this is a drain point"
)]
pub trait MayAllocate: MaySleep {}
/// Nothing is held that others need promptly, so a thread may sleep for ever.
#[diagnostic::on_unimplemented(message = "nothing may wait here for a program or the host")]
pub trait MayWaitForever: MayAllocate {}

/// A spinlock's level: it comes after [`Drain`]. A lock at any other level would let its holder
/// sleep.
#[diagnostic::on_unimplemented(message = "`{Self}` isn't the level of a spinlock")]
pub trait Spin: Level {
    /// What a kernel keeps in each lock of this level: a lock of its own if it [is apart](is_apart), and otherwise nothing.
    type Keeps<T>: Keeps<T>;
}
/// Something, or nothing: see [`Spin::Keeps`].
pub trait Keeps<T> {
    fn new(own: impl FnOnce() -> T) -> Self;
    fn own(&self) -> Option<&T>;
}
/// For a level whose locks are locks of their own.
pub struct ItsOwn<T>(T);
impl<T> Keeps<T> for ItsOwn<T> {
    fn new(own: impl FnOnce() -> T) -> Self {
        ItsOwn(own())
    }
    #[inline]
    fn own(&self) -> Option<&T> {
        Some(&self.0)
    }
}
/// For a level whose locks are the kernel's one lock.
pub struct TheKernels;
impl<T> Keeps<T> for TheKernels {
    fn new(_: impl FnOnce() -> T) -> Self {
        TheKernels
    }
    #[inline]
    fn own(&self) -> Option<&T> {
        None
    }
}

/// The level with rank `N`. Use the names below: no other can be a lock's.
pub struct Rank<const N: u8>;
impl<const N: u8> sealed::Sealed for Rank<N> {}
impl<const N: u8> Level for Rank<N> {
    const RANK: u8 = N;
}

/// Nothing is held.
pub type Top = Rank<0>;
/// A file's position.
pub type PositionL = Rank<8>;
/// One name in one directory.
pub type NameL = Rank<10>;
/// A file's size.
pub type SizeL = Rank<12>;
/// The turn of a pipe, or of one direction of a connection. It comes after [`SizeL`]: whoever empties a pipe into a file has both, and nobody reads a
/// file with this one.
pub type StreamL = Rank<13>;
/// Who may change what is mapped in a space. That may be a lot.
pub type ChangeL = Rank<15>;
/// A space's mappings, its pages and its page tables. Its holder is prompt.
pub type LayoutL = Rank<20>;
/// No lock: what runs at a drain point may take any spinlock, but can't sleep, wait or allocate.
pub type Drain = Rank<25>;
// Spinlocks from here on.
/// A personality's families of processes.
pub type FamilyL = Rank<30>;
/// What a personality has to tell a process, and what it says of one to others.
pub type SignalsL = Rank<40>;
/// Who is in a container. It comes before `MembersL`, because ending a container ends every process in it.
pub type ContainerL = Rank<45>;
/// Who is in a process.
pub type MembersL = Rank<50>;
/// All names of a tree of files. It's [apart](is_apart), so behind it comes only `ObjectL`: whoever changes a name lets a personality look, and that may
/// take short locks of its own there.
pub type TreeL = Rank<53>;
/// Who watches something, and what a timer is set to: the list of a set that is waited for, and the watchers of an open file. It comes
/// before `ObjectL`, because whoever has such a list looks at what is watched.
pub type WatchL = Rank<55>;
/// Pipes, streams, futex buckets, child lists, and the words of sleeping locks.
pub type ObjectL = Rank<60>;
/// A memory object's pages.
pub type PagesL = Rank<75>;
/// The clock.
pub type TimerL = Rank<85>;
/// A CPU's run queue.
pub type CpuL = Rank<90>;
/// The frame allocator.
pub type HeapL = Rank<95>;
/// A waiting object's own result. The last of all: whoever holds it calls nothing, and takes nothing
/// else.
pub(crate) type NodeL = Rank<100>;

impl MaySleep for Top {}
impl MaySleep for PositionL {}
impl MaySleep for NameL {}
impl MaySleep for SizeL {}
impl MaySleep for StreamL {}
impl MaySleep for ChangeL {}
impl MaySleep for LayoutL {}
impl MayAllocate for Top {}
impl MayAllocate for PositionL {}
impl MayAllocate for NameL {}
impl MayAllocate for SizeL {}
impl MayAllocate for StreamL {}
impl MayAllocate for ChangeL {}
impl MayWaitForever for Top {}
impl MayWaitForever for PositionL {}
impl MayWaitForever for NameL {}
impl MayWaitForever for SizeL {}
impl MayWaitForever for StreamL {}

macro_rules! spin {
    ($keeps:ty, $is_apart:literal: $($level:ty)*) => {$(
        impl Spin for $level {
            type Keeps<T> = $keeps;
        }
        const _: () = check(
            is_apart::<$level>() == $is_apart,
            "a level keeps a lock of its own if it is apart, and only then",
        );
        const _: () = check(
            <$level>::RANK > Drain::RANK,
            "the drain list comes before every spinlock",
        );
    )*};
}
spin!(TheKernels, false: FamilyL SignalsL ContainerL MembersL WatchL PagesL TimerL CpuL HeapL);
spin!(ItsOwn<T>, true: TreeL ObjectL NodeL);

/// "The latest lock I hold is `L`." It stays on its thread, and whoever borrows it to take a lock
/// can't use it again until that lock opens.
pub struct At<'c, L: Level>(PhantomData<(&'c mut (), *mut L)>);

impl At<'static, Top> {
    /// Every other token comes from this one.
    ///
    /// # Safety
    /// This thread holds no lock and has no other token: at kernel entry, or on a new stack.
    pub unsafe fn enter() -> Self {
        At(PhantomData)
    }
}

impl<L: Level> At<'_, L> {
    /// Pretends to be later in the order, for code that asks for less. Never earlier, and never
    /// from "no spinlock" to a spinlock's level: under one kernel lock, that level says it's held.
    /// And never from an [object's](is_apart) level to one of the kernel's lock, for the same reason.
    pub fn lend<To: Level>(&mut self) -> At<'_, To> {
        const {
            check(L::RANK <= To::RANK, "a token lent as an earlier level");
            check(!spins::<To>() || spins::<L>(), "no spinlock is held here");
            check(
                !is_apart::<L>() || is_apart::<To>(),
                "an object's lock doesn't say that the kernel's is held",
            );
        }
        At(PhantomData)
    }

    /// Only for mistakes in the models: any token at all. The rules of [`lend`](At::lend) and [`take`](At::take) refuse those that the mistakes need,
    /// so without this no model could show what the rules are for.
    #[cfg(test)]
    pub(crate) fn claims<To: Level>(&mut self) -> At<'_, To> {
        At(PhantomData)
    }

    /// What each method that takes a lock at `To` calls first.
    pub(crate) fn take<To: Level>(&mut self) -> At<'_, To> {
        const {
            check(L::RANK < To::RANK, "lock taken out of order");
            check(
                !is_apart::<L>() || is_apart::<To>(),
                "the kernel's lock comes before an object's",
            );
        };
        At(PhantomData)
    }

    /// A token for what has to wait until no spinlock is held. `None` while one is.
    pub(crate) fn unlocked(&mut self) -> Option<At<'_, Drain>> {
        (!spins::<L>()).then_some(At(PhantomData))
    }
}

/// Does `At<L>` say that a spinlock is held?
pub(crate) const fn spins<L: Level>() -> bool {
    L::RANK > Drain::RANK
}
/// Each tree of files has a lock of its own, and so has each object and each node. All other spinlocks are the kernel's one lock (`SLICE4.md`,
/// 4.14). So the kernel's comes first, then a tree's, then an object's, then a node's, and whoever has a later one never waits for an earlier.
///
/// The kernel's order asks this, and so do its locks, and the mode of the models that ships. So they can't differ.
pub const fn is_apart<L: Level>() -> bool {
    has_locks_apart(L::RANK)
}
/// [`is_apart`], for whoever has only a [`Level::RANK`], such as a tool that finds it in a kernel's names.
///
/// Bare: a rank, as in [`Rank`].
pub const fn has_locks_apart(rank: u8) -> bool {
    rank == TreeL::RANK || rank == ObjectL::RANK || rank == NodeL::RANK
}
