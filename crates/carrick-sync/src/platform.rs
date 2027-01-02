//! What the wait code needs from the machine under it.
use crate::{At, ChangeL, Drain, DrainList, MaySleep, Spin, Timers};
use carrick_wire::Stumble;
use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicPtr, AtomicU64, Ordering, fence},
};

/// The atomics, the lock, and how a thread leaves its CPU. Only `carrick-sync` and whoever implements
/// it may call what is `unsafe` here: anything else could wake a thread, or sleep, behind its back.
///
/// # Safety
/// Everything here trusts it: `Lock` keeps others out, a parked thread's `queue` runs it once,
/// `drain_list` lends a list that no other CPU touches, and a clock is never freed.
///
/// A thread or an object may be gone while we still have a reference to its `U64`, its `Cell` or its `Lock`.
/// So these three hold nothing but atomics and cells: no plain field, and no padding.
pub unsafe trait Platform: Sized + 'static {
    type U64: AtomU64;
    type Ptr<T>: AtomPtr<T>;
    type Cell<T>: Slot<T>;
    /// The lock of a [`Locked`](crate::Locked) at this level.
    type Lock<L: Spin>: RawLock;
    /// What a CPU needs to run a thread again: its saved stack, and its place in a run queue. And whatever
    /// `nudge` needs, which is atomic.
    type Seat: Send + Sync;

    /// Leaves the thread's stack, and only then calls `park`. If that says yes, the thread sleeps
    /// until `queue`. If it says no, the wait is already over. A drain point.
    ///
    /// Whoever calls `park` is no longer on this stack. After a yes the thread may be gone, and `seat`
    /// and all that was on its stack with it, even before `park` has returned. So move `park` off that
    /// stack first, and hand nothing on as a reference.
    ///
    /// # Safety
    /// `seat` is the running thread's. If `park` says yes, somebody will call `queue`.
    unsafe fn switch_away<H: MaySleep>(
        seat: &Self::Seat,
        at: &mut At<'_, H>,
        park: impl FnOnce() -> bool,
    );
    /// Puts a parked thread on a run queue, or a new one. Once another CPU can run the thread it may end, and take
    /// `seat` with it, even before this returns. That's why `seat` isn't a reference. Don't make one that
    /// lives longer than that, and don't give one to a function that lets the thread run.
    ///
    /// Whatever the caller did before is visible to the thread when its `switch_away` returns.
    ///
    /// # Safety
    /// Called exactly once for each `park` that said yes, and once for [`Word::begin`](crate::Word::begin). `seat` is valid until the thread runs, and nobody
    /// else uses it meanwhile but a late `nudge`.
    unsafe fn queue(seat: *const Self::Seat, at: &mut At<'_, Drain>);
    /// The thread was told something, and may be in user mode. Interrupts its CPU.
    ///
    /// Whatever the caller did before is visible to that CPU once the interrupt has come, also if it
    /// had one waiting already. If the thread has just come to another CPU, it sees there what it was
    /// told before it goes back to its program.
    ///
    /// It may come late, when the thread already sleeps, is being queued or runs elsewhere. So what this
    /// reads in `seat` is atomic.
    fn nudge(seat: &Self::Seat);
    /// Lends this CPU's own list.
    ///
    /// # Safety
    /// `f` doesn't sleep, or the thread could go on with another CPU's list.
    unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R;
    /// So many that are due go in one [tick](Timers::tick) at most. Each is a look, which counts as 6 steps, so this is a quarter of what a hold
    /// may take. A model has 1, so that something can come between any two.
    ///
    /// Measured with 10,000 timers of a program that are due at once, on KVM inside a virtual machine, with two CPUs and a program on each. Behind it is
    /// the pause between two portions, for which the time that a portion takes counts too:
    ///
    /// | | the last one comes after | longest time without the CPU | the program has of the time until then |
    /// |---|---|---|---|
    /// | 64, 50 us | 16.4 ms | 106 us | 19% |
    /// | 256, 50 us | 5.8 ms | 145 us | 15% |
    /// | 256, 100 us | 8.5 ms | 121 us | 56% |
    ///
    /// In the last row the pause comes on top of the time that the portion took, and in the others it's the longer one of both. A portion costs about
    /// 60 us there however small it is, because its alarm leaves the guest twice, and each timer costs well under 1 us. What would change these
    /// numbers: a cheaper alarm makes smaller portions as good, and a dearer look, or more steps in what is granted, needs them.
    ///
    /// Bare: a count.
    const TIMES_IN_ONE_HOLD: usize = 256;
    /// This CPU's clock. A thread that moves to another CPU while it waits leaves the one it joined.
    /// An object's timer must remember which CPU's clock it joined, because `withdraw` or `check`
    /// on another CPU's clock names the wrong gate and stops the kernel.
    fn clock() -> &'static Timers<Self>;
    /// Somebody waits for a time on this clock now, and that's what it means for the alarm of its CPU.
    ///
    /// The clock is locked. It should be the caller's own, because no CPU can set another's alarm.
    fn time_was_set(clock: &Timers<Self>, alarm: AlarmIs);
    /// A sleeping lock is taken, and nobody is queued for it. Pauses for a moment, then says whether
    /// to look again: not if it has gone on for long enough, or this CPU has anything else to do.
    fn try_again(tries: u32) -> bool;
    /// A thread goes through a long list of what it waits for, or [finishes](crate::finishes) what it has let go. It may be told meanwhile
    /// that its wait is over. Others may have the CPU for once. It may have the change of a space, as whoever waits for memory has.
    /// **Nobody has to go on meanwhile:** another CPU may stand still in the middle of its work for as many pauses as there are. A model tries that too.
    ///
    /// Nothing in here waits for anything: a thread has one word, and that one says already what this thread waits for. `Word::arm` checks it.
    fn pauses_in_a_wait(at: &mut At<'_, ChangeL>);
    /// Does this happen here, because a test wants it? Every call is one of the places that the test tries. Only a machine
    /// with planted mistakes ever says yes.
    fn stumbles(_: Stumble) -> bool {
        false
    }
    /// Everybody who is ready runs before the caller goes on, whatever the caller is. For [`Stumble::WaitOnce`].
    #[cfg(carrick_planted)]
    fn others_run<H: MaySleep>(_: &mut At<'_, H>) {}
    /// The running thread has stumbled, and a test may want it to stay here until somebody has killed it. Then it does so, and
    /// this says that it did. It's in no queue meanwhile.
    #[cfg(carrick_planted)]
    fn stays_until_killed<H: MaySleep>(_: &mut At<'_, H>) -> bool {
        false
    }
    /// Somebody who holds a gate's lock looks at one more place in its queue. A test may count them.
    #[inline]
    fn looks_at_one() {}
    /// Called in debug builds on lock-free fast paths (such as uncontended `RwMutex` holds)
    /// so the kernel's idle checker notices a CPU that went on without taking the kernel's lock.
    #[inline]
    fn fast_path_check() {}
    /// Memory fence; overridden by the loom platform so the model checks fence synchronization.
    #[inline]
    fn fence(o: Ordering) {
        core::sync::atomic::fence(o)
    }
}

/// After somebody has begun to wait for a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlarmIs {
    /// It's set for a later time, or for none. So the CPU has to call [`tick`](Timers::tick) again before it
    /// goes to sleep, or back to a program.
    TooLate,
    /// An earlier time is there already, or this one has passed.
    Right,
}

pub trait AtomU64: Send + Sync {
    fn new(v: u64) -> Self;
    fn load(&self, o: Ordering) -> u64;
    fn store(&self, v: u64, o: Ordering);
    fn cas(&self, old: u64, new: u64, ok: Ordering, err: Ordering) -> Result<u64, u64>;
    fn set_bits(&self, bits: u64, o: Ordering);
    fn clear_bits(&self, bits: u64, o: Ordering);
    fn add(&self, v: u64, o: Ordering) -> u64;
    fn sub(&self, v: u64, o: Ordering) -> u64;
    /// Between what this CPU does with these before and after it.
    fn fence(o: Ordering);
}
pub trait AtomPtr<T>: Send + Sync {
    fn new(v: *mut T) -> Self;
    fn load(&self, o: Ordering) -> *mut T;
    fn store(&self, v: *mut T, o: Ordering);
}
pub trait Slot<T> {
    fn new(v: T) -> Self;
    /// The caller must have the value to itself while it uses the pointer.
    fn with<R>(&self, f: impl FnOnce(*mut T) -> R) -> R;
    /// Others may read it at the same time, and nobody may change it.
    fn read<R>(&self, f: impl FnOnce(*const T) -> R) -> R;
}
pub trait RawLock {
    /// This isn't a lock of its own: all that say so are one lock. So whoever holds one of them holds them all.
    ///
    /// Which levels may have a lock of their own beside it, [`is_apart`](crate::is_apart) says. No other may, or two CPUs could take
    /// the two in different orders.
    const ONE: bool;
    fn new() -> Self;
    /// Keeps everybody else out while `f` runs. Whatever the last one did inside is visible to `f`.
    ///
    /// # Safety
    /// It has no token to check the order with. So the caller has one that allows this lock, and
    /// `f` neither sleeps nor takes an earlier lock.
    unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R;
    /// Another CPU stands in line here. For whoever holds it: once that one lets go, the other goes first.
    fn has_a_line(&self) -> bool;
}

// `inline`, or each of them would be a call from the kernel, which is another crate. The kernel's lock takes three
// of them each time.
impl AtomU64 for AtomicU64 {
    #[inline]
    fn new(v: u64) -> Self {
        AtomicU64::new(v)
    }
    #[inline]
    fn load(&self, o: Ordering) -> u64 {
        self.load(o)
    }
    #[inline]
    fn store(&self, v: u64, o: Ordering) {
        self.store(v, o)
    }
    #[inline]
    fn set_bits(&self, bits: u64, o: Ordering) {
        self.fetch_or(bits, o);
    }
    #[inline]
    fn clear_bits(&self, bits: u64, o: Ordering) {
        self.fetch_and(!bits, o);
    }
    #[inline]
    fn add(&self, v: u64, o: Ordering) -> u64 {
        self.fetch_add(v, o)
    }
    #[inline]
    fn sub(&self, v: u64, o: Ordering) -> u64 {
        self.fetch_sub(v, o)
    }
    #[inline]
    fn cas(&self, old: u64, new: u64, ok: Ordering, err: Ordering) -> Result<u64, u64> {
        self.compare_exchange(old, new, ok, err)
    }
    #[inline]
    fn fence(o: Ordering) {
        fence(o)
    }
}
impl<T> AtomPtr<T> for AtomicPtr<T> {
    fn new(v: *mut T) -> Self {
        AtomicPtr::new(v)
    }
    fn load(&self, o: Ordering) -> *mut T {
        self.load(o)
    }
    fn store(&self, v: *mut T, o: Ordering) {
        self.store(v, o)
    }
}
impl<T> Slot<T> for UnsafeCell<T> {
    fn new(v: T) -> Self {
        UnsafeCell::new(v)
    }
    fn with<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
        f(self.get())
    }
    fn read<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
        f(self.get())
    }
}
