//! What neutral code may ask of a guest CPU. It names no instruction set.
//!
//! Interrupts stay on in the kernel. A handler only sets a bit in [`CpuHead::pending`], so nothing
//! here lets neutral code turn them off.
#![no_std]

use core::{
    ptr::NonNull,
    sync::atomic::{AtomicPtr, AtomicU32},
};

pub use carrick_wire::{CpuId, Gpa, HaltCode};

pub const PAGE: usize = 4096;

/// One kind of CPU. A leaf crate implements it for real hardware, `carrick-ladder` for tests.
/// # Safety
/// The kernel trusts every answer, above all `window`, `cpu` and `Flush::wait`.
pub unsafe trait Arch: Sized + 'static {
    /// What user code can see, saved at every entry. It can't describe kernel mode.
    type Regs: UserRegs;
    /// Vector state and thread pointers, saved only when the thread changes.
    type Extra: Default + Send;
    type Pte: PteFormat;
    /// A space's root table, and whatever tag the leaf wants.
    type Root: Send + Sync;
    type Flush: Flush;

    /// Runs the program until it needs the kernel. An ordinary call that returns.
    fn enter_user(regs: &mut Self::Regs) -> Trap;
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

    /// Turns a zeroed frame into the root of a new space, with the kernel's own part filled in.
    ///
    /// # Safety
    /// Nobody else uses `table`, and it lives as long as the root.
    unsafe fn new_root(table: Frame) -> Self::Root;
    /// # Safety
    /// `root` and every table under it live until this CPU activates something else.
    unsafe fn activate(root: &Self::Root);
    /// No user mappings at all, so nobody needs to interrupt this CPU for a flush.
    fn activate_kernel();
    /// Starts to drop every CPU's cached translations of `range`.
    fn flush(root: &Self::Root, range: VaRange) -> Self::Flush;
    /// Call it before a frame is first mapped executable.
    fn publish_code(frame: Frame);
    /// Where the kernel sees this frame. The address never changes.
    fn window(frame: Frame) -> NonNull<u8>;

    /// Copies up to the first byte that the CPU refuses, and returns how many were *not* copied.
    /// It never sleeps and never repairs a page.
    ///
    /// # Safety
    /// One side is a user address in the active space, inside the user half. The other is kernel
    /// memory that is valid for `len` bytes.
    unsafe fn copy_user(to: *mut u8, from: *const u8, len: usize) -> usize;
    /// Returns what was there.
    fn user_u32(at: UserVa, op: UserOp) -> Result<u32, Refused>;

    fn cpu() -> &'static CpuHead;
    fn now() -> Ticks;
    fn alarm(at: Option<Ticks>);
    /// Returns once `pending` is non-zero.
    fn idle();
    /// Sets [`CpuHead::WAKE`], and interrupts that CPU if it might not look.
    fn wake(cpu: CpuId);
    fn doorbell();
    fn halt(code: HaltCode) -> !;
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
    Unaligned {
        va: u64,
    },
    /// An address outside the user half, which a [`UserVa`] can't hold.
    OutOfReach {
        va: u64,
        access: Access,
    },
}

pub trait UserRegs: Clone + Send + 'static {
    /// A new program's registers. Everything else is zero.
    fn start(pc: UserVa, sp: UserVa) -> Self;
    /// Wherever the program jumped, so it may be no user address at all.
    fn pc(&self) -> u64;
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

/// The part of each CPU's own data that neutral code may see.
#[repr(C)]
pub struct CpuHead {
    pub id: CpuId,
    /// Only this CPU clears it, with one swap.
    pub pending: AtomicU32,
    /// The kernel's own record of this CPU. The leaf never looks at it.
    kernel: AtomicPtr<()>,
}
impl CpuHead {
    pub const fn new(id: CpuId) -> CpuHead {
        CpuHead {
            id,
            pending: AtomicU32::new(0),
            kernel: AtomicPtr::new(core::ptr::null_mut()),
        }
    }
    pub fn kernel(&self) -> *mut () {
        self.kernel.load(core::sync::atomic::Ordering::Relaxed)
    }
    /// # Safety
    /// `to` is this CPU's own record, of the type that the kernel expects, and is never freed.
    pub unsafe fn set_kernel(&self, to: *mut ()) {
        self.kernel.store(to, core::sync::atomic::Ordering::Relaxed)
    }
    pub const ALARM: u32 = 1;
    /// Another CPU has something for us.
    pub const WAKE: u32 = 2;
    /// The host has answered something.
    pub const HOST: u32 = 4;
}

/// A point on the machine's counter, which every CPU shares.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ticks(pub u64);

/// A 4 KiB frame of guest memory, by number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Frame(pub u64);
impl Frame {
    pub const fn start(self) -> Gpa {
        Gpa(self.0 * PAGE as u64)
    }
}

/// An address in the user half. It says nothing about whether anything is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UserVa(u64);
impl UserVa {
    /// The user half is the same size on both CPUs: 47 bits, all that x86-64 offers.
    pub const END: u64 = 1 << 47;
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
    pub pages: usize,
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

/// Memory for one thread's kernel stack.
#[derive(Debug)]
pub struct KernelStack {
    lowest: NonNull<u8>,
    len: usize,
}
impl KernelStack {
    /// # Safety
    /// These bytes are mapped, writable, and nobody else's.
    pub const unsafe fn new(lowest: NonNull<u8>, len: usize) -> KernelStack {
        KernelStack { lowest, len }
    }
    pub fn lowest(&self) -> NonNull<u8> {
        self.lowest
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}
// SAFETY: it is plain memory, with one owner.
unsafe impl Send for KernelStack {}
