//! What neutral code may ask of a guest CPU. It names no instruction set.
//!
//! Interrupts stay on in the kernel. A handler only sets a bit in [`CpuHead::pending`], so nothing
//! here lets neutral code turn them off. A CPU that has something to do before it goes on sets one too.
#![no_std]

use core::{
    ptr::{NonNull, null_mut},
    sync::atomic::{AtomicPtr, AtomicU32, Ordering::Relaxed},
};

pub use carrick_wire::{CpuId, Gpa, HaltCode, Ticks};
use carrick_wire::{EndOfSleep, image::Soon, index};

pub const PAGE: usize = 4096;
const _: () = carrick_wire::builds_if(
    PAGE as u64 == carrick_wire::image::PAGE,
    "a file in an image begins at a page",
);

/// A number of pages. A number of bytes is a plain integer, and every other size has a type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pages(pub usize);
impl Pages {
    /// The most that there can be, if they are too many for a number.
    pub const fn bytes(self) -> u64 {
        self.0.saturating_mul(PAGE) as u64
    }
}

/// How many owners a frame has, or may have.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OwnerCount(pub u32);

/// One kind of CPU. A leaf crate implements it for real hardware, `carrick-ladder` for tests.
///
/// # Safety
/// The kernel's memory depends on the answers. Above all, `cpu` is this CPU's own head, `window` is
/// where the frame really is, and once `Flush::wait` returns, no CPU can reach an old page.
pub unsafe trait Arch: Sized + 'static {
    /// What user code can see, saved at every entry. It can't describe kernel mode.
    type Regs: UserRegs;
    /// Vector state and thread pointers, saved only when the thread changes.
    type Extra: Default + Send + Sync;
    type Pte: PteFormat;
    /// A space's root table, and whatever tag the leaf wants.
    type Root: Send + Sync;
    type Flush: Flush;

    /// Runs the program until it needs the kernel. An ordinary call that returns.
    fn enter_user(regs: &mut Self::Regs) -> Left;
    fn save_extra(out: &mut Self::Extra);
    fn load_extra(from: &Self::Extra);

    /// Leaves this stack for `to`, and returns when somebody switches back. `from` is written once
    /// this stack is no longer in use.
    ///
    /// # Safety
    /// `to` was saved, no CPU is on it, and its stack is alive. `from` is valid until then, and
    /// nobody reads it before the next thing to run here says so.
    unsafe fn switch(from: *mut SavedSp, to: SavedSp);
    fn prepare_stack(s: &mut KernelStack, entry: extern "C" fn(usize) -> !, arg: usize) -> SavedSp;
    /// How many kernel stacks there is room to map.
    const STACKS: usize;
    /// Maps a kernel stack, with nothing below it, so that running over its end faults. `table` is
    /// for one more page table, and comes back if none was needed. Otherwise it stays for as long as the
    /// machine runs.
    ///
    /// # Safety
    /// `place` is below `STACKS` and has no stack. If it had one, every CPU has flushed since. `table` is zeroed.
    /// Nobody else uses these frames, `pages` until they are [unmapped](Arch::unmap_stack) and flushed, and `table`
    /// ever again.
    unsafe fn map_stack(
        place: usize,
        pages: [Frame; KernelStack::PAGES],
        table: Frame,
    ) -> (KernelStack, Option<Frame>);
    /// Takes the stack at `place` out of the kernel's page table. A CPU may still reach its pages, until a flush that
    /// began afterwards is over.
    ///
    /// # Safety
    /// There is one, and nobody uses it any more.
    unsafe fn unmap_stack(place: usize) -> [Frame; KernelStack::PAGES];
    /// Starts to drop every CPU's cached translations of the stacks that were in these places. A CPU that is idle, or
    /// has no program, is on a stack of the kernel's too. So this one leaves nobody out.
    fn flush_stacks(places: &[usize]) -> Self::Flush;

    /// The lowest byte of the stack that `map_stack` mapped at `place`. Only a sum, so it may be
    /// asked for a stack that another thread is using.
    fn stack_at(place: usize) -> NonNull<u8>;
    /// How much `cpu` has ever used of the stacks that are its own and no thread's: the one that it starts on,
    /// and the one for traps. Of the two, the fuller one. Any CPU may ask, once that one is in the kernel.
    fn own_stack_use(cpu: CpuId) -> StackUse;

    /// Turns a frame into the root of a new space, with the kernel's own part filled in.
    ///
    /// # Safety
    /// `table` is zeroed, and nobody else uses it. It lives as long as the root. Every table that it comes to name lives until
    /// its name is gone and every CPU has flushed.
    unsafe fn new_root(table: Frame) -> Self::Root;
    /// Only `carrick-mem` calls it, and notes in [`CpuHead::space`] what is active.
    ///
    /// # Safety
    /// `root` lives until this CPU activates something else, and so does every table that it names by then.
    unsafe fn activate(root: &Self::Root);
    /// No user mappings at all, so no program's flush needs to interrupt this CPU. One of
    /// [stacks](Arch::flush_stacks) does. Only `carrick-mem` calls it, as above.
    fn activate_kernel();
    /// After writing entries that were absent. Every CPU's next look at a page table finds what this
    /// CPU wrote there before. A flush does this too.
    fn publish_entries();
    /// Starts to drop every CPU's cached translations of `range`, and what it remembers of the tables on the way there.
    /// **Change the entries first:** a CPU may look at them again at once, and then keep what it finds, whatever is written
    /// there afterwards.
    fn flush(root: &Self::Root, range: VaRange) -> Self::Flush;
    /// A program may write to this page now, and before it could only read there. **It's the same page, nothing else about it has
    /// changed, and the new entry is written already.** Another CPU may still have the old entry. Reading through that is right.
    /// If it refuses a write, that CPU looks at the tables again at the next one.
    ///
    /// Where a refusal alone doesn't make a CPU forget its entry, this tells all of them, and waits until they have.
    fn may_write_now(root: &Self::Root, page: UserVa) -> Told;
    /// Call it before a frame is first mapped executable.
    fn publish_code(frame: Frame);
    /// Stores a number of 64 bits into two neighbouring halves, the low one first in memory, with one instruction.
    ///
    /// If the first one lies at a multiple of 8, every CPU sees both change in one step. If it doesn't, that is a promise only of some: Intel's
    /// inside a line of the cache, and arm64's with LSE2 inside 16 bytes. AMD promises it nowhere but inside 8 bytes that begin at a multiple
    /// of 8. Whoever reads such a place has to be ready for one new half beside an old one.
    ///
    /// Bare: a value in the layout of whoever has the place.
    fn store_halves(to: &[AtomicU32; 2], value: u64);
    /// Where the kernel sees this frame. The address never changes, and neighbouring frames are
    /// neighbours there too.
    fn window(frame: Frame) -> NonNull<u8>;
    /// Makes zeros of so many neighbouring frames, from this one on. A CPU that has something better for whole frames than
    /// for any other bytes uses it here.
    ///
    /// # Safety
    /// They are RAM, and nobody else reads or writes there meanwhile.
    unsafe fn clear(first: Frame, Pages(pages): Pages) {
        // SAFETY: the caller's.
        unsafe { Self::window(first).write_bytes(0, pages * PAGE) }
    }

    /// Copies from the program whose space is active, up to the first byte that the CPU refuses. Returns
    /// how many were *not* copied. It never sleeps and never repairs a page.
    ///
    /// # Safety
    /// All `len` bytes from `from` on are in the user half. `to` is kernel memory of that length, as
    /// [`Racy::new`](carrick_wire::Racy::new) wants it.
    unsafe fn read_user(to: *mut u8, from: UserVa, len: usize) -> usize;
    /// The same, to the program.
    ///
    /// # Safety
    /// The same, with the two sides the other way round.
    unsafe fn write_user(to: UserVa, from: *const u8, len: usize) -> usize;
    /// The same, from bytes that nobody changes meanwhile, and that maybe nobody may write to.
    ///
    /// # Safety
    /// As many bytes from `to` on are in the user half.
    unsafe fn write_user_bytes(to: UserVa, from: &[u8]) -> usize;
    /// Returns what was there.
    fn user_u32(at: UserVa, op: UserOp) -> Result<u32, Refused>;

    /// Some pages of this stretch of an image will be wanted soon. A machine that takes long for each page that it brings, and less
    /// for many at once, may bring them now. It needn't: whoever uses a page gets it in any case.
    ///
    /// The host does that on this CPU, so nobody calls it who has a lock. Only `carrick-mem` calls it, at most once for each
    /// stretch.
    fn wanted_soon(_: Soon) -> Hears {
        Hears::Nothing
    }

    fn cpu() -> &'static CpuHead;
    fn now() -> Ticks;
    /// Sets this CPU's only alarm, or none. If the last one has just rung, this one may be lost with it: set it
    /// again once [`CpuHead::ALARM`] was in `pending`.
    fn alarm(at: Option<Ticks>);
    /// Returns once `pending` is non-zero.
    fn idle();
    /// Sets [`CpuHead::WAKE`], and interrupts that CPU if it might not look. Whatever the caller
    /// wrote before is visible to the CPU that takes the interrupt.
    fn wake(cpu: CpuId);
    fn doorbell();
    fn halt(code: HaltCode) -> !;
    /// Called between chunks of a space copy while `layout.is_forking` is true.
    /// Real CPUs do nothing; `FakeCpu` stops if `Host::IN_FORK` is held.
    fn in_fork() {}
    /// Called right after a space copy completes and before `duplicate_with`'s closure runs.
    /// Real CPUs do nothing; `FakeCpu` stops if `Host::AFTER_COPY` is held.
    fn after_copy() {}
    /// Called when a new anonymous shared memory object is allocated, with its pool address.
    /// Real CPUs do nothing; `FakeCpu` records it so tests can assert slot reuse.
    fn zero_object_at(_addr: usize) {}
    /// Called inside `clear_tid` right after waking a joiner, before the leaving thread exits.
    /// Real CPUs do nothing; `FakeCpu` stops if `Host::AFTER_CLEAR_TID` is held.
    fn after_clear_tid() {}
    /// Called once the last thread of a process has said what that has used, before it leaves its family.
    /// Real CPUs do nothing; `FakeCpu` stops if `Host::AFTER_THE_LAST_COUNT` is held.
    fn after_the_last_count() {}
    /// Called by whoever is about to change a limit of a process, before it has looked at the one that holds now. It has no lock.
    /// Real CPUs do nothing; `FakeCpu` stops if the test holds that CPU there.
    fn before_a_limit_changes() {}
    /// Called by `Members::tells_more` with the number of threads told in one hold of `MembersL`.
    /// Real CPUs do nothing; `FakeCpu` records it so tests can check portion sizes.
    fn told_in_one_hold(_count: usize) {}
    /// How many owners one frame may have, if that is fewer than its count can say. Real CPUs say `None`; `FakeCpu` says what a test wants.
    fn fewer_owners() -> Option<OwnerCount> {
        None
    }
    /// Whoever has just taken a gate's lock on this CPU looks at one more place in its queue. Only a checked build calls it.
    /// Real CPUs do nothing; `FakeCpu` counts for `Host::take_most_looks`.
    fn looks_at_one() {}
    /// This CPU has taken this spinlock. Only a checked build calls it.
    /// Real CPUs do nothing; `FakeCpu` counts for `Host::locks` and `Host::kernels_locks`.
    fn has_the_lock(_of: LockOf) {}
    /// Whether this machine's CPUs may keep free memory for themselves. Whoever wants it wakes them, and each real CPU answers.
    /// `FakeCpu` says no if a test keeps a CPU at a place in its program, where it hears nothing: `boot_without_pockets`.
    fn may_have_pockets() -> bool {
        true
    }
}
/// Whose a spinlock is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockOf {
    /// The one that every CPU wants.
    TheKernel,
    /// Only whoever wants the same object waits for it.
    AnObject,
}

/// Who has heard of a new right: [`Arch::may_write_now`].
#[must_use = "whoever counts flushes counts this one"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Told {
    /// Each CPU finds out by itself, by a fault at most.
    Nobody,
    /// Every CPU has flushed.
    Everybody,
}

/// Whether there is any use in [`Arch::wanted_soon`].
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hears {
    /// The host has heard it. What it did, it doesn't say.
    ThisOne,
    /// This machine brings each page by itself, always. So nobody needs to ask again.
    Nothing,
}

/// How a program has left user mode.
#[derive(Clone, Copy, Debug)]
pub struct Left {
    pub trap: Trap,
    /// [`Cause::NONE`] if it's no fault.
    pub cause: Cause,
}
impl Left {
    /// A call, or something that isn't about the program at all.
    pub const fn without_a_fault(trap: Trap) -> Left {
        Left {
            trap,
            cause: Cause::NONE,
        }
    }
}
/// What the CPU itself says about a fault. The core only hands it on, to a personality that shows it to its programs.
///
/// Bare: x86-64 has the exception's number in the upper half and its error code in the lower one. arm64 has the syndrome, `ESR_EL1`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cause(pub u64);
impl Cause {
    pub const NONE: Cause = Cause(0);
}
/// Why user mode stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trap {
    /// `imm` is the number inside the instruction, where the CPU has one.
    Syscall {
        imm: u16,
    },
    PageFault {
        va: UserVa,
        access: Access,
    },
    Fault(UserFault),
    /// Look at the pending word.
    Pending,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Execute,
}
/// A fault that no page could fix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserFault {
    Undefined,
    Breakpoint,
    Step,
    Divide,
    Float,
    /// The CPU refused, and doesn't say which address. Only x86-64 has it.
    GeneralProtection,
    /// The same, for an address that it took from the stack pointer.
    Stack,
    /// `None` if the CPU doesn't say where. x86-64 never does.
    ///
    /// Bare: an address that no [`UserVa`] may hold, as in `OutOfReach`.
    Unaligned {
        va: Option<u64>,
    },
    /// An address outside the user half, which a [`UserVa`] can't hold.
    OutOfReach {
        va: u64,
        access: Access,
    },
    /// It asks the CPU what that is or can do, in a way that only the kernel may. So a personality can answer instead. Only
    /// arm64 has it: on x86-64 a program asks with `CPUID`, and hears what the host has chosen.
    ReadsId(ReadsId),
}
/// The CPU has done nothing yet, and the program still is at this instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadsId {
    pub from: IdRegister,
    /// Which general register gets the answer. arm64's number 31 is none, and then nobody does.
    pub into: u8,
}
/// A register in which a CPU says what it is or can do. The CPU's own layer says how it is numbered: `carrick_wire::arm64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdRegister(pub u32);

pub trait UserRegs: Clone + Send + Sync + 'static {
    /// A new program's registers. Everything else is zero.
    fn start(pc: UserVa, sp: UserVa) -> Self;
    /// Wherever the program jumped, so it may be no user address at all.
    fn pc(&self) -> u64;
    /// The program's stack pointer register (may be any 64-bit value).
    ///
    /// Bare: raw register word.
    fn sp(&self) -> u64;
    /// The call number and up to six argument registers in this CPU's calling convention.
    ///
    /// Bare: raw register words.
    fn call_words(&self) -> (u64, [u64; 6]);
    /// A mark of all of them. If two marks differ, the program has done something in between.
    fn mark(&self) -> Mark;
}
/// What [`UserRegs::mark`] makes of a program's registers. Two that are equal say only that it was probably the same: a program that turns in a
/// circle comes back to where it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mark(pub u64);
impl Mark {
    /// Of these words, each of which counts with its place.
    ///
    /// Bare: raw register words.
    pub fn of(words: &[u64]) -> Mark {
        const ODD: u64 = 0x9e37_79b9_7f4a_7c15;
        let all = words.iter();
        Mark(all.fold(0, |mark, word| {
            (mark ^ word).wrapping_mul(ODD).rotate_left(23)
        }))
    }
}

/// How this CPU writes one page-table entry. Both CPUs have four levels of 512.
pub trait PteFormat: 'static {
    fn encode(entry: Entry) -> u64;
    fn decode(raw: u64) -> Entry;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    Absent,
    Table(Frame),
    Page(Frame, Rights),
}
/// A mapped user page can always be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights {
    pub write: bool,
    pub execute: bool,
}

/// A flush that has started. The frames it frees can't be reused before `wait` returns.
#[must_use = "a frame may not be reused until every CPU has flushed"]
pub trait Flush {
    fn wait(self);
}

/// The part of each CPU's own data that neutral code may see. The leaf never looks at the last two.
#[repr(C)]
pub struct CpuHead {
    pub id: CpuId,
    /// Only this CPU clears it, with one swap.
    pub pending: AtomicU32,
    kernel: AtomicPtr<()>,
    space: AtomicPtr<()>,
}
impl CpuHead {
    pub const fn new(id: CpuId) -> CpuHead {
        CpuHead {
            id,
            pending: AtomicU32::new(0),
            kernel: AtomicPtr::new(null_mut()),
            space: AtomicPtr::new(null_mut()),
        }
    }
    /// The kernel's own record of this CPU. Null until it is set.
    // The kernel asks at every lock, and a call from another crate took longer than the load.
    #[inline]
    pub fn kernel(&self) -> *mut () {
        self.kernel.load(Relaxed)
    }
    /// # Safety
    /// This is the CPU that runs. `to` is its record, of the type that `carrick-kernel` expects. It
    /// never moves, and is never freed.
    pub unsafe fn set_kernel(&self, to: *mut ()) {
        self.kernel.store(to, Relaxed)
    }
    /// The address space whose user mappings are active here, to be compared and never followed.
    /// Null if there is none.
    pub fn space(&self) -> *const () {
        self.space.load(Relaxed)
    }
    /// # Safety
    /// This is the CPU that runs, and `to` is what it has just activated.
    pub unsafe fn set_space(&self, to: *const ()) {
        self.space.store(to.cast_mut(), Relaxed)
    }
    pub const ALARM: u32 = EndOfSleep::ALARM.0;
    /// Another CPU has something for us.
    pub const WAKE: u32 = EndOfSleep::WAKE.0;
    /// The host has answered something.
    pub const HOST: u32 = EndOfSleep::HOST.0;
    /// This CPU's own kernel: the alarm is set too late.
    pub const EARLIER: u32 = EndOfSleep::EARLIER.0;
}

/// A 4 KiB frame of guest memory, by number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Frame(pub u64);
impl Frame {
    pub const fn start(self) -> Gpa {
        Gpa(self.0 * PAGE as u64)
    }
}

/// An address in the user half. It says nothing about whether anything is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UserVa(u64);
impl UserVa {
    /// The user half is the same size on both CPUs: 47 bits, less one guard page at the top so
    /// code never runs beside the canonical boundary (AMD pub 55449, erratum 1058) and multi-byte
    /// user accesses cannot step straight into the non-canonical hole.
    pub const END: u64 = (1 << 47) - PAGE as u64;
    /// The kernel never picks an address below it, and no Linux program may have a part there, so that a null
    /// pointer finds nothing.
    /// On Linux this is a setting, `/proc/sys/vm/mmap_min_addr` in mmap(2), and Debian's is the same.
    pub const LOWEST: UserVa = UserVa(1 << 16);
    pub const fn new(at: u64) -> Option<UserVa> {
        if at < Self::END {
            Some(UserVa(at))
        } else {
            None
        }
    }
    pub const fn get(self) -> u64 {
        self.0
    }
}
/// Whole pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaRange {
    pub start: UserVa,
    pub pages: Pages,
}
impl VaRange {
    /// Every whole page from `start` up to this address. None if that is below.
    pub fn up_to(start: UserVa, end: u64) -> VaRange {
        let len = end.saturating_sub(start.get());
        let pages = Pages(index(len / PAGE as u64));
        VaRange { start, pages }
    }
    /// The first address behind it.
    pub fn end(self) -> u64 {
        self.start.get().saturating_add(self.pages.bytes())
    }
    /// Whether there is a page that both have.
    pub fn meets(self, other: VaRange) -> bool {
        self.start.max(other.start).get() < self.end().min(other.end())
    }
}

#[derive(Clone, Copy, Debug)]
pub enum UserOp {
    Load,
    CompareAndSwap { old: u32, new: u32 },
}
/// The CPU refused the address. Whether anything is wrong is for the space to say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

/// A thread's stack pointer while it isn't running.
#[repr(transparent)]
#[derive(Clone, Copy, Debug)]
pub struct SavedSp(pub usize);

/// Memory for one thread's kernel stack. Whoever has it decides which thread runs on it.
#[derive(Debug)]
pub struct KernelStack {
    lowest: NonNull<u8>,
}
impl KernelStack {
    pub const PAGES: usize = 4;
    pub const LEN: usize = Self::PAGES * PAGE;
    /// What a stack is filled with before its first use. The deepest use wipes it.
    pub const UNUSED: u64 = 0xc5c5_c5c5_c5c5_c5c5;
    /// # Safety
    /// The `LEN` bytes from `lowest` are mapped, writable and aligned to a page, and nobody else
    /// ever uses them.
    pub const unsafe fn new(lowest: NonNull<u8>) -> KernelStack {
        KernelStack { lowest }
    }
    pub const fn lowest(&self) -> NonNull<u8> {
        self.lowest
    }
}
/// How much of a stack was ever used, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackUse {
    pub deepest: usize,
    pub len: usize,
}
impl StackUse {
    /// Fills a stack that nobody is on yet, so that [`of`](StackUse::of) can see how deep it is used.
    ///
    /// # Safety
    /// The `len` bytes from `lowest` are whole words, mapped, writable, and nobody's.
    pub unsafe fn start(lowest: NonNull<u8>, len: usize) {
        for i in (0..len).step_by(8) {
            // SAFETY: the caller's promise.
            unsafe { lowest.add(i).cast().write(KernelStack::UNUSED) }
        }
    }
    /// Whatever lies above the lowest word that has changed was used, or may have been.
    ///
    /// # Safety
    /// The `len` bytes from `lowest` are whole words, and stay mapped. They were all
    /// [`KernelStack::UNUSED`] before the first use. Somebody may be on that stack now.
    pub unsafe fn of(lowest: NonNull<u8>, len: usize) -> StackUse {
        let unused = |&i: &usize| {
            #[expect(
                clippy::disallowed_methods,
                reason = "it looks for what somebody else wrote"
            )]
            // SAFETY: the caller's promise.
            let word = unsafe { lowest.add(i).cast::<u64>().read_volatile() };
            word == KernelStack::UNUSED
        };
        let untouched = (0..len).step_by(8).take_while(unused).count() * 8;
        StackUse {
            deepest: len - untouched,
            len,
        }
    }
    /// The one with less room left, for its size.
    pub fn fuller(self, other: StackUse) -> StackUse {
        if self.deepest * other.len >= other.deepest * self.len {
            self
        } else {
            other
        }
    }
    /// STACK: a quarter is never used. That is 4 of a thread's 16 KiB. The measure can be too low by less than
    /// one frame, if its lowest part was never written to. The lint keeps frames to 2 KiB, and no stack's quarter
    /// is less.
    pub fn leaves_a_quarter(self) -> bool {
        self.deepest <= self.len / 4 * 3
    }
}
// SAFETY: it is plain memory, with one owner.
unsafe impl Send for KernelStack {}
// SAFETY: a shared one only tells where it is.
unsafe impl Sync for KernelStack {}
