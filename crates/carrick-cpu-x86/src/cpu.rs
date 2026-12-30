//! From the first instruction to the kernel, the ways in and out of user mode, and [`Arch`].
mod crash;
mod interrupts;
mod segments;
pub(crate) mod spaces;

use crate::{Extra, Pte, Regs, pte, trap};
use carrick_arch::*;
use carrick_wire::{
    BootRecord, MAX_CPUS, REACH, check,
    image::Soon,
    must, wrong,
    x86::{DOORBELL_PORT, HALT_PORT, NEVER_BRINGS, SOON_PORT, StealTime},
};
use core::{
    arch::{asm, global_asm},
    mem::offset_of,
    ptr::NonNull,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*},
};
use interrupts::{mask, unmask};
use segments::{TaskState, USER_CODE, USER_DATA};
use spaces::Active;
pub use spaces::{Flushing, Root};

/// This CPU, as [`Arch`] sees it.
pub struct X86;

/// The kernel sees guest address `n` at `DIRECT + n`, up to [`REACH`].
const DIRECT: u64 = 0xffff_8000_0000_0000;
const _: () = check(
    REACH == 512 << 30,
    "`map.s` has one table for the window, with 1 GiB in each entry",
);
fn window(at: Gpa) -> NonNull<u8> {
    if cfg!(debug_assertions) {
        check(at.0 < REACH, "outside the window");
    }
    let there = NonNull::new((DIRECT + at.0) as *mut u8);
    must(there, "the window is at zero")
}

/// What this CPU's entry code and other CPUs need to find. GS is its address.
#[repr(C, align(128))]
struct Cpu {
    head: CpuHead,
    /// While a program runs: where its registers go, and the kernel stack to return on.
    regs: AtomicU64,
    kernel_sp: AtomicU64,
    /// For two instructions, on the way in.
    program_sp: AtomicU64,
    /// The top of its trap stack.
    trap_stack: u64,
    tss: TaskState,
    active: Active,
    steal: StealTime,
}
static CPUS: [Cpu; MAX_CPUS] = {
    const fn cpu(id: u32) -> Cpu {
        let trap_stack = (STACKS + id as usize * SLOT + TRAP_STACK_END) as u64;
        Cpu {
            head: CpuHead::new(CpuId(id)),
            regs: AtomicU64::new(0),
            kernel_sp: AtomicU64::new(0),
            program_sp: AtomicU64::new(0),
            trap_stack,
            tss: TaskState::new(trap_stack),
            active: Active::new(),
            steal: StealTime::zeroed(),
        }
    }
    let mut all = [const { cpu(0) }; MAX_CPUS];
    let mut id = 1;
    while (id as usize) < MAX_CPUS {
        all[id as usize] = cpu(id);
        id += 1;
    }
    all
};
fn here() -> &'static Cpu {
    let mine: *const Cpu;
    // SAFETY: `boot` set it to this CPU's entry before anything else, and every way into the kernel
    // sets it again.
    unsafe {
        asm!("rdgsbase {}", out(reg) mine, options(nomem, nostack, preserves_flags));
        &*mine
    }
}

/// Kernel stacks have an area to themselves. Each place is half empty, so that whoever runs off the
/// lower end of a stack faults, and doesn't reach the next one with one long step. The first
/// [`MAX_CPUS`] places are the CPUs' own.
const STACKS: usize = 0xffff_8080_0000_0000;
const SLOT: usize = 2 * KernelStack::LEN;
/// As `map.s` lays out a CPU's place.
const TRAP_STACK: usize = PAGE;
const TRAP_STACK_END: usize = 3 * PAGE;
/// How many places one table of the last level covers, and how many there are.
const PLACES: usize = 512 * PAGE / SLOT;
const ALL_PLACES: usize = 512 * PLACES;

/// The bits of `RFLAGS` that the kernel keeps set or clears on entry to a program.
const INTERRUPTS: u64 = 1 << 9;
const ALWAYS_SET: u64 = 1 << 1;
use crate::regs::USER_FLAGS;

/// What `enter_user_asm` returns.
#[repr(C)]
struct Stopped {
    /// The number of an exception or interrupt, or [`trap::SYSCALL`].
    cause: u64,
    error: u64,
}
const REFUSED: u64 = 1 << 32;

global_asm!(
    include_str!("cpu/entry.s"),
    CPU_STACKS = const STACKS,
    SLOT = const SLOT,
    SLOT_SHIFT = const SLOT.trailing_zeros(),
    CPU_REGS = const offset_of!(Cpu, regs),
    CPU_KERNEL_SP = const offset_of!(Cpu, kernel_sp),
    CPU_PROGRAM_SP = const offset_of!(Cpu, program_sp),
    CPU_TRAP_STACK = const offset_of!(Cpu, trap_stack),
    REGS_RSP = const offset_of!(Regs, rsp),
    REGS_RIP = const offset_of!(Regs, rip),
    REGS_RFLAGS = const offset_of!(Regs, rflags),
    USER_CODE = const USER_CODE,
    USER_DATA = const USER_DATA,
    SYSCALL = const trap::SYSCALL,
    REFUSED = const REFUSED,
    boot = sym boot,
    on_kernel_trap = sym on_kernel_trap,
);
const BLOCK: u64 = 1 << 7;
/// A thread's stack can go away, so its pages aren't global: a CPU forgets them whenever it loads a table. That is how
/// it answers a flush.
const STACK: u64 = KERNEL & !pte::GLOBAL;
/// A block or page of the kernel's. It stays cached when the space changes, it is never executed
/// unless it says so, and the CPU has nothing to write back to it.
const KERNEL: u64 =
    pte::PRESENT | pte::WRITE | pte::ACCESSED | pte::DIRTY | pte::GLOBAL | pte::NO_EXECUTE;
global_asm!(
    include_str!("cpu/map.s"),
    DIRECT = const DIRECT,
    RAM = const crate::RAM,
    CODE_BLOCKS = const crate::CODE_BLOCKS,
    TABLE = const pte::PRESENT | pte::WRITE | pte::ACCESSED,
    DATA_BLOCK = const KERNEL | BLOCK,
    CODE_BLOCK = const (KERNEL | BLOCK) & !(pte::WRITE | pte::NO_EXECUTE),
    STACK_PAGE = const KERNEL,
    MAX_CPUS = const MAX_CPUS,
);
unsafe extern "C" {
    static recovery: u8;
    static recovery_end: u8;
    static kernel_root: [AtomicU64; 512];
    static stacks_2: [AtomicU64; 512];
    fn enter_user_asm(regs: *mut Regs, flags: u64) -> Stopped;
    fn switch_asm(from: *mut SavedSp, to: SavedSp);
    fn thread_start();
    /// Either side may be the program's.
    fn copy_user_asm(to: *mut u8, from: *const u8, len: usize) -> usize;
    fn user_load_asm(at: u64) -> u64;
    fn user_swap_asm(at: u64, old: u32, new: u32) -> u64;
}
unsafe extern "Rust" {
    /// The kernel. Every CPU calls it at once, on a stack of its own, with interrupts on.
    fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> !;
}

fn read_msr(register: u32) -> u64 {
    let (low, high): (u32, u32);
    // SAFETY: only this crate's fixed registers, and reading them has no side effect.
    unsafe {
        asm!("rdmsr", in("ecx") register, out("eax") low, out("edx") high, options(nomem, nostack))
    };
    (high as u64) << 32 | low as u64
}
fn write_msr(register: u32, value: u64) {
    let (low, high) = ((value & 0xffff_ffff) as u32, (value >> 32) as u32);
    // SAFETY: only this crate's fixed registers, with values it owns.
    unsafe { asm!("wrmsr", in("ecx") register, in("eax") low, in("edx") high, options(nostack)) }
}

/// Top of the canonical lower half (47 bits). `UserVa::END` stops one page lower, leaving a guard
/// page that the copies and `user_u32` still recover from if crossed.
const USER_HALF_END: u64 = 1 << 47;

extern "C" fn boot(record: Gpa, id: u32) -> ! {
    static READY: AtomicBool = AtomicBool::new(false);
    // SAFETY: the loader wrote the boot record before any CPU ran, and `map.s` already maps the
    // direct window. Recording `crash` first ensures an early fault (e.g. `xsetbv`) halts cleanly
    // instead of faulting recursively while writing the crash record.
    let record = unsafe { &*window(record).as_ptr().cast::<BootRecord>() };
    crash::init(record);
    let planted = carrick_wire::plant(record.planted);
    fill_own_stacks(CpuId(id));
    let cpu = &CPUS[id as usize];
    if id == 0 {
        segments::init_gates();
        READY.store(true, Release);
    }
    while !READY.load(Acquire) {
        core::hint::spin_loop();
    }
    segments::load(id as usize, &cpu.tss);
    // SAFETY: no kernel code uses GS for anything else. XCR0 gets the three parts that `Extra` has.
    unsafe {
        asm!("wrgsbase {}", in(reg) cpu);
        asm!("xsetbv", in("ecx") 0, in("eax") Extra::PARTS as u32, in("edx") 0);
    }
    segments::hide_tables();
    // After `segments::load` and `wrgsbase`, because `holds` asks `here()` which CPU this is.
    crash::holds(
        record
            .ram_base
            .checked_add(record.ram_len)
            .is_some_and(|end| end <= REACH),
        "guest RAM outside the 512 GiB direct window",
    );
    crash::holds(
        record
            .images_base
            .checked_add(record.images_len)
            .is_some_and(|end| end <= REACH),
        "guest image area outside the 512 GiB direct window",
    );
    crash::holds(
        record.cpus as usize <= MAX_CPUS,
        "more CPUs than static slots",
    );
    crash::holds(
        planted,
        "a mistake is planted, and this kernel was built without any",
    );
    spaces::init(record);
    interrupts::init();
    unmask();
    // From here on a flush of the stacks asks this CPU too. It hasn't been on any yet, and the table that it loads now
    // brings none from before.
    if !wrong!(BootLoadsNoTable) {
        spaces::activate_kernel()
    }
    // SAFETY: this is the call it was declared for.
    unsafe { kernel_main(record, CpuId(id)) }
}

/// What `kernel_trap` pushed, on top of what the CPU did.
#[repr(C)]
struct Interrupted {
    saved: [u64; 9],
    cause: u64,
    error: u64,
    rip: u64,
    code: u64,
    flags: u64,
    sp: u64,
    stack: u64,
}
extern "C" fn on_kernel_trap(frame: &mut Interrupted, rbp: u64) {
    if trap::is_interrupt(frame.cause) {
        return interrupts::on_interrupt(frame.cause, [frame.rip, frame.sp, rbp]);
    }
    let address = fault_address();
    // Only instructions in the recovery table touching the canonical user half (including the
    // unmapped guard page `[UserVa::END, 1 << 47)`) may fault.
    if frame.cause == trap::PAGE_FAULT && address < USER_HALF_END {
        let (start, end) = (&raw const recovery, &raw const recovery_end);
        let len = (end as usize - start as usize) / size_of::<[u64; 2]>();
        #[expect(
            clippy::disallowed_methods,
            reason = "only the assembler knows how long its table is"
        )]
        // SAFETY: the assembler wrote the table, and nothing changes it.
        let table = unsafe { core::slice::from_raw_parts(start.cast::<[u64; 2]>(), len) };
        if let Some(row) = table.iter().find(|row| row[0] == frame.rip) {
            frame.rip = row[1];
            return;
        }
    }
    // What lands on a trap stack may have come between two instructions that change GS, but the
    // stack says whose it is.
    let place = (&raw const *frame as usize).wrapping_sub(STACKS);
    let cpu = match CPUS.get(place / SLOT) {
        Some(cpu) if place % SLOT < TRAP_STACK_END => cpu,
        _ => here(),
    };
    let into = address.wrapping_sub(STACKS as u64);
    // The lowest bit says that there is a page, and that it refuses.
    let nothing_there = frame.error & 1 == 0;
    let why = match frame.cause {
        trap::PAGE_FAULT | trap::DOUBLE_FAULT
            if into < (ALL_PLACES * SLOT) as u64 && nothing_there =>
        {
            // The lower half of a place is below its stack, and nothing is ever mapped there but a CPU's trap stack.
            if into % (SLOT as u64) < (SLOT - KernelStack::LEN) as u64 {
                "a kernel stack overflowed"
            } else {
                "a kernel stack was used that isn't there"
            }
        }
        _ => "a fault in the kernel",
    };
    let cause = frame.cause << 32 | frame.error;
    crash::write(cpu.head.id, [frame.rip, frame.sp, rbp, cause, address], why);
    X86::halt(HaltCode::FATAL)
}
fn fault_address() -> u64 {
    let address: u64;
    // SAFETY: reads CR2.
    unsafe { asm!("mov {}, cr2", out(reg) address, options(nomem, nostack, preserves_flags)) };
    address
}

/// The lowest byte of a stack. The CPUs' own come first.
fn lowest(place: usize) -> NonNull<u8> {
    let there = NonNull::new((STACKS + place * SLOT + (SLOT - KernelStack::LEN)) as *mut u8);
    must(there, "the stacks are at zero")
}

/// A CPU's own two stacks, by their lowest byte and their length: the one that it starts on, and the one for
/// traps.
fn own_stacks(cpu: CpuId) -> [(NonNull<u8>, usize); 2] {
    let place = cpu.0 as usize;
    check(place < MAX_CPUS, "no such CPU has stacks");
    let trap = NonNull::new((STACKS + place * SLOT + TRAP_STACK) as *mut u8);
    [
        (lowest(place), KernelStack::LEN),
        (
            must(trap, "the stacks are at zero"),
            TRAP_STACK_END - TRAP_STACK,
        ),
    ]
}
/// Before anything uses much of them. Nobody is on the trap stack yet. Of the other one, all that lies below
/// this function's own frame is free.
fn fill_own_stacks(cpu: CpuId) {
    if wrong!(StackNotFilled) {
        return;
    }
    let [(start, _), (trap, len)] = own_stacks(cpu);
    // SAFETY: from the lowest byte up to where the stack pointer is now. The compiler keeps nothing below it,
    // because the kernel's targets have no red zone, and interrupts are masked.
    unsafe {
        asm!(
            "mov rcx, rsp",
            "sub rcx, rdi",
            "shr rcx, 3",
            "rep stosq",
            inout("rdi") start.as_ptr() => _,
            out("rcx") _,
            in("rax") KernelStack::UNUSED,
        )
    }
    // SAFETY: `map.s` maps it, and nothing has trapped yet.
    unsafe { StackUse::start(trap, len) }
}

// SAFETY: `here` is this CPU's own entry, the window is one fixed distance, and `spaces` has the
// argument for flushes.
unsafe impl Arch for X86 {
    type Regs = Regs;
    type Extra = Extra;
    type Pte = Pte;
    type Root = Root;
    type Flush = Flushing;

    fn enter_user(regs: &mut Regs) -> Left {
        // The way back to a program can't fault, so an address that would make it is caught here.
        // The program sees what a jump there gives it.
        if UserVa::new(regs.rip).is_none() {
            return Left {
                trap: Trap::Fault(UserFault::OutOfReach {
                    va: regs.rip,
                    access: Access::Execute,
                }),
                cause: trap::RUNS_IN_THE_KERNELS_HALF,
            };
        }
        mask();
        if here().head.pending.load(SeqCst) != 0 {
            unmask();
            return Left::without_a_fault(Trap::Pending);
        }
        let flags = regs.rflags & USER_FLAGS | INTERRUPTS | ALWAYS_SET;
        // SAFETY: nothing in `regs` can keep the kernel, and it is ours until this returns.
        let Stopped { cause, error } = unsafe { enter_user_asm(regs, flags) };
        regs.rflags &= USER_FLAGS;
        // Another fault, in a copy, would change it.
        let address = fault_address();
        if trap::is_interrupt(cause) {
            interrupts::on_interrupt(cause, [regs.rip, regs.rsp, regs.rbp]);
            unmask();
            return Left::without_a_fault(Trap::Pending);
        }
        if !wrong!(TrapLeavesInterruptsOff) {
            unmask()
        }
        let trap = trap::from_user(cause, error, address).unwrap_or_else(|| {
            let site = [regs.rip, regs.rsp, regs.rbp, cause << 32 | error, address];
            crash::write(here().head.id, site, "a program broke the machine");
            Self::halt(HaltCode::FATAL)
        });
        Left {
            trap,
            cause: trap::in_its_words(cause, error),
        }
    }
    fn save_extra(out: &mut Extra) {
        let (ds, es, fs, gs): (u16, u16, u16, u16);
        // SAFETY: writes the 832 bytes of the vector state, which are aligned. Reading DS/ES/FS/GS
        // never faults and does not change segment bases. No interrupt sees the program's GS base.
        unsafe {
            asm!("xsave64 [{}]", in(reg) out, in("eax") Extra::PARTS as u32, in("edx") 0);
            asm!(
                "mov {ds:x}, ds",
                "mov {es:x}, es",
                "mov {fs:x}, fs",
                "mov {gs:x}, gs",
                "rdfsbase {fs_base}",
                ds = out(reg) ds,
                es = out(reg) es,
                fs = out(reg) fs,
                gs = out(reg) gs,
                fs_base = out(reg) out.fs_base,
            );
            asm!("cli; swapgs; rdgsbase {}; swapgs; sti", out(reg) out.gs_base);
        }
        (out.ds, out.es, out.fs, out.gs) = (ds, es, fs, gs);
    }
    fn load_extra(from: &Extra) {
        // The CPU refuses an address that isn't canonical.
        let canonical = |base: u64| base.cast_signed() << 16 >> 16;
        // Only selectors ring 3 keeps across `iretq` on our GDT: USER_DATA (0x28..=0x2b) or readable
        // USER_CODE (0x30..=0x33). Null selectors (`0..=3`, which `iretq` clears to 0 anyway) and
        // anything else become 0 so a forged `Extra` can never fault in ring 0 or hand out a kernel
        // selector (Intel SDM Vol. 2A `IRET/IRETD/IRETQ`; AMD64 APM Vol. 2).
        const USER_DATA_BASE: u16 = USER_DATA & !3;
        const USER_CODE_BASE: u16 = USER_CODE & !3;
        let safe_sel = |sel: u16| match sel & !3 {
            USER_DATA_BASE | USER_CODE_BASE => sel,
            _ => 0,
        };
        let (mut parts, mut ds) = (Extra::PARTS, safe_sel(from.ds));
        if wrong!(UpperHalvesStay) {
            parts = 3
        }
        if wrong!(ASelectorStays) {
            // SAFETY: it only reads it.
            unsafe { asm!("mov {:x}, ds", out(reg) ds) }
        }
        let gs_base = if wrong!(GsBaseIsForgotten) {
            0
        } else {
            canonical(from.gs_base)
        };
        // Loading FS or GS resets the segment base (Intel SDM Vol. 2 `MOV`), so write the selector
        // before `wrfsbase`/`wrgsbase`.
        // SAFETY: `Extra` holds only what the CPU can load, and is aligned. No kernel code uses
        // vectors or these selectors, and interrupts are masked across `swapgs`.
        unsafe {
            asm!("xrstor64 [{}]", in(reg) from, in("eax") parts as u32, in("edx") 0);
            asm!(
                "mov ds, {ds:x}",
                "mov es, {es:x}",
                "mov fs, {fs:x}",
                "wrfsbase {fs_base}",
                ds = in(reg) u32::from(ds),
                es = in(reg) u32::from(safe_sel(from.es)),
                fs = in(reg) u32::from(safe_sel(from.fs)),
                fs_base = in(reg) canonical(from.fs_base),
            );
            asm!(
                "cli",
                "swapgs",
                "mov gs, {gs:x}",
                "wrgsbase {gs_base}",
                "swapgs",
                "sti",
                gs = in(reg) u32::from(safe_sel(from.gs)),
                gs_base = in(reg) gs_base,
            );
        }
    }

    unsafe fn switch(from: *mut SavedSp, to: SavedSp) {
        // SAFETY: the caller's promise.
        unsafe { switch_asm(from, to) }
    }
    fn prepare_stack(s: &mut KernelStack, entry: extern "C" fn(usize) -> !, arg: usize) -> SavedSp {
        // r15, r14, r13, r12, rbp, rbx and the return address, as `switch_asm` pops them, then the
        // zero that `thread_start` wants.
        let start = thread_start as *const () as usize;
        let saved = [0, 0, 0, arg, 0, entry as usize, start, 0];
        // SAFETY: the top of a stack that nobody is on.
        unsafe {
            let top = s.lowest().as_ptr().add(KernelStack::LEN);
            let top = top.cast::<[usize; 8]>().sub(1);
            top.write(saved);
            SavedSp(top as usize)
        }
    }
    const STACKS: usize = ALL_PLACES - MAX_CPUS;
    unsafe fn map_stack(
        place: usize,
        pages: [Frame; KernelStack::PAGES],
        table: Frame,
    ) -> (KernelStack, Option<Frame>) {
        check(
            place < Self::STACKS,
            "there is no room for so many kernel stacks",
        );
        let place = place + MAX_CPUS;
        // SAFETY: the assembler made it, and all its uses are atomic.
        let entry = unsafe { &stacks_2[place / PLACES] };
        let new = table.start().0 | pte::PRESENT | pte::WRITE | pte::ACCESSED;
        let (table, spare) = match entry.compare_exchange(0, new, AcqRel, Acquire) {
            Ok(_) => (table, None),
            Err(there) => (Frame((there & pte::ADDRESS) / PAGE as u64), Some(table)),
        };
        // SAFETY: a table is one frame of entries, and all its uses are atomic.
        let entries = unsafe { window(table.start()).cast::<[AtomicU64; 512]>().as_ref() };
        let first = place % PLACES * (SLOT / PAGE) + KernelStack::PAGES;
        let kind = if wrong!(StacksAreGlobal) {
            KERNEL
        } else {
            STACK
        };
        for (entry, page) in entries[first..].iter().zip(pages) {
            entry.store(page.start().0 | kind, Release);
        }
        if wrong!(APageIsBelowTheStack)
            && let Some(page) = spare
        {
            entries[first - 1].store(page.start().0 | kind, Release);
        }
        let lowest = lowest(place);
        // SAFETY: mapped just now, out of frames that are nobody else's.
        (unsafe { KernelStack::new(lowest) }, spare)
    }
    unsafe fn unmap_stack(place: usize) -> [Frame; KernelStack::PAGES] {
        let place = place + MAX_CPUS;
        // SAFETY: the assembler made it, and all its uses are atomic.
        let table = unsafe { &stacks_2[place / PLACES] }.load(Acquire);
        check(table != 0, "there is no stack in this place");
        // SAFETY: a table is one frame of entries, and all its uses are atomic.
        let entries = unsafe {
            window(Gpa(table & pte::ADDRESS))
                .cast::<[AtomicU64; 512]>()
                .as_ref()
        };
        let first = place % PLACES * (SLOT / PAGE) + KernelStack::PAGES;
        core::array::from_fn(|page| {
            let old = entries[first + page].swap(0, AcqRel);
            check(old != 0, "there is no stack in this place");
            Frame((old & pte::ADDRESS) / PAGE as u64)
        })
    }
    fn flush_stacks(_: &[usize]) -> spaces::Flushing {
        spaces::flush_stacks()
    }

    fn stack_at(place: usize) -> NonNull<u8> {
        let before = if wrong!(StackAtIsShifted) {
            0
        } else {
            MAX_CPUS
        };
        lowest(place + before)
    }
    fn own_stack_use(cpu: CpuId) -> StackUse {
        // SAFETY: `map.s` maps both for good, and `boot` has filled them.
        let used = |(lowest, len)| unsafe { StackUse::of(lowest, len) };
        let [start, trap] = own_stacks(cpu).map(used);
        start.fuller(trap)
    }

    unsafe fn new_root(table: Frame) -> Root {
        // SAFETY: the caller's promise about `table`. The kernel's first table never changes.
        unsafe { Root::new(table) }
    }
    unsafe fn activate(root: &Root) {
        spaces::activate(root)
    }
    fn activate_kernel() {
        spaces::activate_kernel()
    }
    fn flush(root: &Root, range: VaRange) -> Flushing {
        spaces::flush(root, range)
    }
    fn may_write_now(_: &Root, _: UserVa) -> Told {
        // Nothing to do. A CPU with the old entry faults, and has forgotten that entry by then (Intel SDM Vol. 3, 5.10.4.1 and
        // 5.10.4.3), or it looks at the tables again before it faults (AMD64 manual, Vol. 2, 5.5.3, "Invalidation of Table Entry
        // Upgrades": "an invalidation is not required").
        Told::Nobody
    }
    fn publish_entries() {
        // Nothing to do. The CPU remembers nothing about an absent entry (Intel SDM Vol. 3, 5.10.4.3,
        // "Optional Invalidation").
    }
    fn publish_code(_: Frame) {
        // This CPU's caches follow its stores, and so do the other CPUs'.
    }
    #[inline]
    fn store_halves(to: &[AtomicU32; 2], value: u64) {
        // SAFETY: all 8 bytes belong to atomics. The kernel never sets `CR0.AM`, so they may begin anywhere.
        unsafe {
            asm!("mov [{}], {}", in(reg) to.as_ptr(), in(reg) value, options(nostack, preserves_flags))
        }
    }
    // The kernel needs this for every table and page that it touches, and a call took longer than the addition.
    #[inline]
    fn window(frame: Frame) -> NonNull<u8> {
        window(frame.start())
    }

    unsafe fn read_user(to: *mut u8, from: UserVa, len: usize) -> usize {
        // SAFETY: the caller's promise.
        unsafe { copy_user_asm(to, from.get() as *const u8, len) }
    }
    unsafe fn write_user(to: UserVa, from: *const u8, len: usize) -> usize {
        // SAFETY: the caller's promise.
        unsafe { copy_user_asm(to.get() as *mut u8, from, len) }
    }
    unsafe fn write_user_bytes(to: UserVa, from: &[u8]) -> usize {
        // SAFETY: the caller's promise, and our side is only read.
        unsafe { copy_user_asm(to.get() as *mut u8, from.as_ptr(), from.len()) }
    }
    fn user_u32(at: UserVa, op: UserOp) -> Result<u32, Refused> {
        if at.get() > UserVa::END - 4 {
            return Err(Refused);
        }
        // SAFETY: `at..at + 4` lies strictly below `UserVa::END` (and therefore inside the
        // canonical lower half). Any fault at `user_load` or `user_swap` returns `REFUSED` via the
        // recovery table.
        let was = unsafe {
            match op {
                UserOp::Load => user_load_asm(at.get()),
                UserOp::CompareAndSwap { old, new } => user_swap_asm(at.get(), old, new),
            }
        };
        // `REFUSED` is the one answer that doesn't fit.
        u32::try_from(was).map_err(|_| Refused)
    }

    fn cpu() -> &'static CpuHead {
        &here().head
    }
    fn now() -> Ticks {
        Ticks(interrupts::now())
    }
    fn alarm(at: Option<Ticks>) {
        interrupts::set_alarm(at.map(|at| at.0))
    }
    fn idle() {
        interrupts::idle()
    }
    fn wake(cpu: CpuId) {
        // Whoever made it non-zero has sent an interrupt, or is that CPU itself.
        let to = &CPUS[cpu.0 as usize].head.pending;
        if to.fetch_or(CpuHead::WAKE, SeqCst) == 0 {
            interrupts::wake(cpu);
        }
    }
    fn wanted_soon(which: Soon) -> Hears {
        if !spaces::host_brings_images() {
            return Hears::Nothing;
        }
        let mut says = which.number();
        // SAFETY: leaves for the host, which comes back past the OUT, and changes nothing but EAX.
        unsafe { asm!("out {}, eax", const SOON_PORT, inout("eax") says) }
        if says == NEVER_BRINGS && !wrong!(ANoIsntHeard) {
            return Hears::Nothing;
        }
        Hears::ThisOne
    }
    fn doorbell() {
        // SAFETY: leaves for the host, which comes back past the OUT. The CPU finishes every store
        // before it.
        unsafe { asm!("out {}, al", const DOORBELL_PORT, in("al") 0u8) }
    }
    fn halt(code: HaltCode) -> ! {
        loop {
            // SAFETY: leaves for the host, which doesn't come back.
            unsafe { asm!("out {}, eax", const HALT_PORT, in("eax") code.0) }
        }
    }
}
