//! From the first instruction to the kernel, the ways in and out of user mode, and [`Arch`].
mod arm;
mod bytes;
mod crash;

pub(crate) use bytes::clear_by_words;

use crate::{Extra, Pte, Regs, pte, trap, zeros::ZeroBlock};
use arm::{read, write};
use carrick_arch::*;
use carrick_wire::{BootRecord, MAX_CPUS, REACH, arm64, check, must, stop, wrong};
use core::{
    arch::{asm, global_asm},
    mem::offset_of,
    ptr::NonNull,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*},
};

/// This CPU, as [`Arch`] sees it.
pub struct Arm64;

/// The kernel sees guest address `n` at `DIRECT + n`, up to [`REACH`].
const DIRECT: u64 = 0xffff_0000_0000_0000;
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

/// What this CPU's exception handlers and other CPUs need to find.
#[repr(C, align(128))]
struct Cpu {
    head: CpuHead,
    /// Where `dead` starts its stack again.
    trap_stack: u64,
    /// This CPU's address in the interrupt controller.
    affinity: AtomicU64,
    /// Its `DCZID_EL0`: what a [`ZeroBlock`] is here. No kernel thread changes its CPU while it clears.
    zeros: AtomicU64,
}
static CPUS: [Cpu; MAX_CPUS] = {
    let mut all = [const {
        Cpu {
            head: CpuHead::new(CpuId(0)),
            trap_stack: 0,
            affinity: AtomicU64::new(0),
            zeros: AtomicU64::new(ZeroBlock::PROHIBITED),
        }
    }; MAX_CPUS];
    let mut id = 0;
    while (id as usize) < MAX_CPUS {
        let place = id as usize;
        all[place].head.id = CpuId(id);
        all[place].trap_stack = (STACKS + place * SLOT + TRAP_STACK_END - 16) as u64;
        id += 1;
    }
    all
};
fn here() -> &'static Cpu {
    let mine = read!("tpidr_el1") as *const Cpu;
    // SAFETY: `boot` set it to this CPU's entry before anything else.
    unsafe { &*mine }
}

/// Kernel stacks have an area to themselves. Each place is half empty, so that whoever runs off the
/// lower end of a stack faults, and doesn't reach the next one with one long step. The first
/// [`MAX_CPUS`] places are the CPUs' own.
const STACKS: usize = 0xffff_0080_0000_0000;
const SLOT: usize = 2 * STACK;
const STACK: usize = 4 * PAGE;
/// As `map.s` lays out a CPU's place.
const TRAP_STACK: usize = PAGE;
const TRAP_STACK_END: usize = 3 * PAGE;
/// How many places one table of the last level covers.
const PLACES: usize = 512 * PAGE / SLOT;

/// The bits of the flags register that a program can set for itself: the four conditions, the two
/// hints on timing and speculation, tag checks off, and what kind of branch came last. The rest say
/// which level runs and which interrupts are masked. They never come from here.
const USER_FLAGS: u64 = 0xf << 28 | 1 << 25 | 1 << 24 | 1 << 12 | 3 << 10;

/// What `enter_user_asm` returns.
#[repr(C)]
struct Stopped {
    /// The syndrome register, or [`INTERRUPTED`].
    cause: u64,
    /// The fault address register.
    address: u64,
}
/// The top bits of a real syndrome are always zero.
const INTERRUPTED: i64 = -1;
const REFUSED: u64 = 1 << 32;
/// Interrupts, and failures of the memory itself. The fast interrupts stay masked: nothing sends
/// any.
const MASKS: u32 = 6;

global_asm!(
    include_str!("cpu/entry.s"),
    CPU_STACKS = const STACKS,
    SLOT = const SLOT,
    SLOT_SHIFT = const SLOT.trailing_zeros(),
    TRAP_STACK_END = const TRAP_STACK_END,
    CPU_TRAP_STACK = const offset_of!(Cpu, trap_stack),
    REGS_SP = const offset_of!(Regs, sp),
    REGS_FLAGS = const offset_of!(Regs, flags),
    USER_FLAGS = const USER_FLAGS,
    INTERRUPTED = const INTERRUPTED,
    REFUSED = const REFUSED,
    MASKS = const MASKS,
    boot = sym boot,
    on_interrupt = sym arm::on_interrupt,
    on_kernel_fault = sym on_kernel_fault,
    on_dead = sym on_dead,
);
/// A block or page of the kernel's: its own, coherent, and never executed unless it says so.
const KERNEL: u64 = pte::SHARED | pte::ACCESSED | pte::NO_KERNEL_EXECUTE | pte::NO_USER_EXECUTE;
const BLOCK: u64 = 1;
const DEVICE: u64 = 1 << 2; // the second kind of memory in `note.rs`'s `MAIR_EL1`
global_asm!(
    include_str!("cpu/map.s"),
    DIRECT = const DIRECT,
    RAM = const crate::RAM,
    CODE_BLOCKS = const crate::CODE_BLOCKS,
    TABLE = const pte::VALID,
    DEVICE_BLOCK = const KERNEL | BLOCK | DEVICE,
    DATA_BLOCK = const KERNEL | BLOCK,
    CODE_BLOCK = const (KERNEL | BLOCK | pte::READ_ONLY) & !pte::NO_KERNEL_EXECUTE,
    STACK_PAGE = const KERNEL | pte::VALID,
);
unsafe extern "C" {
    static vectors: u8;
    static no_user: u8;
    static recovery: u8;
    static recovery_end: u8;
    static stacks_2: [AtomicU64; 512];
    fn enter_user_asm(regs: *mut Regs) -> Stopped;
    fn switch_asm(from: *mut SavedSp, to: SavedSp);
    fn thread_start();
    fn copy_in_asm(to: *mut u8, from: u64, len: usize) -> usize;
    fn copy_out_asm(to: u64, from: *const u8, len: usize) -> usize;
    fn user_load_asm(at: u64) -> u64;
    fn user_swap_asm(at: u64, old: u32, new: u32) -> u64;
}
unsafe extern "Rust" {
    /// The kernel. Every CPU calls it at once, on a stack of its own, with interrupts on.
    fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> !;
}

extern "C" fn boot(record: Gpa, id: u32) -> ! {
    static READY: AtomicBool = AtomicBool::new(false);
    write!("tpidr_el1", &raw const CPUS[id as usize] as u64);
    write!("vbar_el1", &raw const vectors as u64);
    // There is no place for these words, so the machine just halts.
    crash::holds(
        record
            .0
            .checked_add(size_of::<BootRecord>() as u64)
            .is_some_and(|end| end <= REACH),
        "boot record outside the direct window",
    );
    // SAFETY: the loader wrote it before any CPU ran, and nobody writes it again.
    let record = unsafe { &*window(record).as_ptr().cast::<BootRecord>() };
    crash::init(record);
    let planted = carrick_wire::plant(record.planted);
    fill_own_stacks(CpuId(id));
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
    // Programs may use the vector registers, the counter, and nothing else of this kind. The
    // kernel may never touch their memory by accident.
    write!("cpacr_el1", 3 << 20);
    write!("cntkctl_el1", 2);
    // Trap EL0 accesses to DCC registers (`TDCC`, bit 12; Arm `MDSCR_EL1`).
    write!("mdscr_el1", 1 << 12);
    // Disable EL0 PMU access where PMUv3 is implemented (`PMUVer` 1..=14; Arm `ID_AA64DFR0_EL1`
    // and `PMUSERENR_EL0`).
    if (1..=14).contains(&(read!("id_aa64dfr0_el1") >> 8 & 15)) {
        write!("s3_3_c9_c14_0", 0);
    }
    write!("tpidrro_el0", 0);
    here().zeros.store(read!("dczid_el0"), Relaxed);
    // SAFETY: the kernel touches programs' memory only with instructions made for it.
    unsafe { asm!(".arch_extension pan", "msr pan, #1; isb") };
    // Drop the boot table from `TTBR0_EL1` before `init_memory` runs `tlbi vmalle1`, so plain
    // addresses cannot reach RAM with kernel rights and no global boot entry survives `tlbi aside1`
    // (Arm `TLBI ASIDE1`).
    Arm64::activate_kernel();
    arm::init_memory();
    if id == 0 {
        arm::init_controller(record);
        READY.store(true, Release);
    }
    while !READY.load(Acquire) {
        core::hint::spin_loop();
    }
    here()
        .affinity
        .store(arm::init_interrupts(record, CpuId(id)), SeqCst);
    arm::unmask();
    // SAFETY: this is the call it was declared for.
    unsafe { kernel_main(record, CpuId(id)) }
}

/// A fault in the kernel. Returns where to go on, if this instruction may fault.
extern "C" fn on_kernel_fault(frame: u64) -> u64 {
    let pc = read!("elr_el1");
    let (start, end) = (&raw const recovery, &raw const recovery_end);
    let len = (end as usize - start as usize) / size_of::<[u64; 2]>();
    #[expect(
        clippy::disallowed_methods,
        reason = "only the assembler knows how long its table is"
    )]
    // SAFETY: the assembler wrote the table, and nothing changes it.
    let table = unsafe { core::slice::from_raw_parts(start.cast::<[u64; 2]>(), len) };
    let row = table.iter().position(|row| row[0] == pc);
    let row = match row {
        // As if none of its turn's words had gone.
        Some(0..16) if wrong!(ARefusedTurnIsForgotten) => Some(0),
        row => row,
    };
    match row.and_then(|row| table.get(row)) {
        Some(row) => row[1],
        None => die(frame, read!("sp_el0")),
    }
}
/// An exception that nothing should ever cause.
extern "C" fn on_dead(frame: u64, trap_stack: u64) -> ! {
    let in_handler = read!("spsr_el1") & 1 == 1;
    die(
        frame,
        if in_handler {
            trap_stack
        } else {
            read!("sp_el0")
        },
    )
}
fn die(frame: u64, sp: u64) -> ! {
    let (cause, address) = (read!("esr_el1"), read!("far_el1"));
    let into = address.wrapping_sub(STACKS as u64);
    let nothing_there = trap::class(cause) == 0x25 && cause >> 2 & 0xf == trap::TRANSLATION;
    let why = if !nothing_there || into >= (Arm64::ALL_PLACES * SLOT) as u64 {
        "a fault in the kernel"
    } else if into % (SLOT as u64) < (SLOT - STACK) as u64 {
        // The lower half of a place is below its stack, and nothing is ever mapped there but a CPU's trap stack.
        "a kernel stack overflowed"
    } else {
        "a kernel stack was used that isn't there"
    };
    crash::write(
        here().head.id,
        [read!("elr_el1"), sp, frame, cause, address],
        why,
    );
    Arm64::halt(HaltCode::FATAL)
}

/// The lowest byte of a stack. The CPUs' own come first.
fn lowest(place: usize) -> NonNull<u8> {
    let there = NonNull::new((STACKS + place * SLOT + (SLOT - STACK)) as *mut u8);
    must(there, "the stacks are at zero")
}

/// A CPU's own two stacks, by their lowest byte and their length: the one that it starts on, and the one for
/// traps.
fn own_stacks(cpu: CpuId) -> [(NonNull<u8>, usize); 2] {
    let place = cpu.0 as usize;
    check(place < MAX_CPUS, "no such CPU has stacks");
    let trap = NonNull::new((STACKS + place * SLOT + TRAP_STACK) as *mut u8);
    [
        (lowest(place), STACK),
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
    // because the kernel's target has no red zone, and interrupts are masked.
    unsafe {
        asm!(
            "mov {end}, sp",
            "2: str {word}, [{at}], #8",
            "cmp {at}, {end}",
            "b.lo 2b",
            end = out(reg) _,
            word = in(reg) KernelStack::UNUSED,
            at = inout(reg) start.as_ptr() => _,
        )
    }
    // SAFETY: `map.s` maps it, and nothing has trapped yet.
    unsafe { StackUse::start(trap, len) }
}

impl Arm64 {
    const ALL_PLACES: usize = 512 * PLACES;
}

/// A space's first table. All spaces share one id for now, so changing to one drops what this CPU
/// remembers of the last.
pub struct Root(Frame);
const ID: u64 = 1;

/// The hardware tells every CPU, so there is nothing to remember.
pub struct Flushing(());
impl Flush for Flushing {
    fn wait(self) {
        arm::finish_flush()
    }
}

// SAFETY: `here` reads `tpidr_el1`, which `boot` set to this CPU's entry; `window` maps guest
// memory at `DIRECT`; `Flushing::wait` issues `dsb ish; isb` after broadcast invalidations.
unsafe impl Arch for Arm64 {
    type Regs = Regs;
    type Extra = Extra;
    type Pte = Pte;
    type Root = Root;
    type Flush = Flushing;
    const STACKS: usize = Self::ALL_PLACES - MAX_CPUS;

    unsafe fn map_stack(
        place: usize,
        pages: [Frame; KernelStack::PAGES],
        table: Frame,
    ) -> (KernelStack, Option<Frame>) {
        const _: () = check(
            STACK == KernelStack::LEN,
            "the assembler makes stacks of another size",
        );
        check(
            place < Self::STACKS,
            "there is no room for so many kernel stacks",
        );
        let place = place + MAX_CPUS;
        // SAFETY: the assembler made it, and all its uses are atomic.
        let entry = unsafe { &stacks_2[place / PLACES] };
        let proposed = Pte::encode(Entry::Table(table));
        let (table, spare) = match entry.compare_exchange(0, proposed, AcqRel, Acquire) {
            Ok(_) => (table, None),
            Err(existing) => match Pte::decode(existing) {
                Entry::Table(there) => (there, Some(table)),
                Entry::Absent | Entry::Page(..) => {
                    stop("the stacks' second level holds more than tables")
                }
            },
        };
        // SAFETY: a table is one frame of entries, and all its uses are atomic.
        let entries = unsafe { &*window(table.start()).as_ptr().cast::<[AtomicU64; 512]>() };
        let first = place % PLACES * (SLOT / PAGE) + (SLOT - STACK) / PAGE;
        for (entry, page) in entries[first..].iter().zip(pages) {
            entry.store(page.start().0 | KERNEL | pte::VALID, Relaxed);
        }
        if wrong!(APageIsBelowTheStack)
            && let Some(page) = spare
        {
            entries[first - 1].store(page.start().0 | KERNEL | pte::VALID, Relaxed);
        }
        // So that every CPU's next look finds the stack. These entries are ours, so our barrier is enough: see
        // `publish_entries`. The table's own entry may be another CPU's that hasn't come to its barrier yet. But we have read
        // it, before this barrier, and no later look of this CPU can miss what it has read. That is our own reasoning: we know
        // of no sentence in the manual that says so. Any other CPU gets the stack's address from the thread's record, under
        // the kernel's lock, so it looks only after all of this.
        arm::finish_flush();
        let lowest = lowest(place);
        // SAFETY: mapped above with nothing below it, and `place` is the caller's.
        (unsafe { KernelStack::new(lowest) }, spare)
    }
    unsafe fn unmap_stack(place: usize) -> [Frame; KernelStack::PAGES] {
        let place = place + MAX_CPUS;
        // SAFETY: the assembler made it, and all its uses are atomic.
        let entry = unsafe { &stacks_2[place / PLACES] };
        let Entry::Table(table) = Pte::decode(entry.load(Acquire)) else {
            stop("there is no stack in this place")
        };
        // SAFETY: a table is one frame of entries, and all its uses are atomic.
        let entries = unsafe { &*window(table.start()).as_ptr().cast::<[AtomicU64; 512]>() };
        let first = place % PLACES * (SLOT / PAGE) + (SLOT - STACK) / PAGE;
        core::array::from_fn(|page| {
            let old = entries[first + page].swap(0, Relaxed);
            check(old & pte::VALID != 0, "there is no stack in this place");
            Frame((old & pte::ADDRESS) / PAGE as u64)
        })
    }
    fn flush_stacks(places: &[usize]) -> Flushing {
        if !wrong!(StacksAreNotFlushed) {
            for place in places {
                // The kernel's entries are for every id.
                arm::start_flush(
                    ID,
                    Self::stack_at(*place).addr().get() as u64,
                    KernelStack::PAGES,
                )
            }
        }
        Flushing(())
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

    fn enter_user(regs: &mut Regs) -> Left {
        arm::mask();
        if here().head.pending.load(SeqCst) != 0 {
            arm::unmask();
            return Left::without_a_fault(Trap::Pending);
        }
        // SAFETY: nothing in `regs` can keep the kernel, and it is ours until this returns.
        let Stopped { cause, address } = unsafe { enter_user_asm(regs) };
        if cause == INTERRUPTED.cast_unsigned() {
            return Left::without_a_fault(Trap::Pending);
        }
        if wrong!(TrapLeavesInterruptsOff) {
            arm::mask()
        }
        let trap = trap::from_user(cause, address, regs.sp).unwrap_or_else(|| {
            let site = [regs.pc, regs.sp, regs.general[29], cause, address];
            crash::write(here().head.id, site, "a program broke the machine");
            Self::halt(HaltCode::FATAL)
        });
        match trap {
            Trap::PageFault { .. } | Trap::Fault(_) => Left {
                trap,
                cause: Cause(cause),
            },
            Trap::Syscall { .. } | Trap::Pending => Left::without_a_fault(trap),
        }
    }
    fn save_extra(out: &mut Extra) {
        // SAFETY: writes the 512 bytes of `vectors`. The kernel's own code never uses these.
        unsafe {
            asm!(
                ".arch_extension simd",
                "stp q0, q1, [{0}]; stp q2, q3, [{0}, #32]; stp q4, q5, [{0}, #64]",
                "stp q6, q7, [{0}, #96]; stp q8, q9, [{0}, #128]; stp q10, q11, [{0}, #160]",
                "stp q12, q13, [{0}, #192]; stp q14, q15, [{0}, #224]; stp q16, q17, [{0}, #256]",
                "stp q18, q19, [{0}, #288]; stp q20, q21, [{0}, #320]; stp q22, q23, [{0}, #352]",
                "stp q24, q25, [{0}, #384]; stp q26, q27, [{0}, #416]; stp q28, q29, [{0}, #448]",
                "stp q30, q31, [{0}, #480]",
                in(reg) &raw mut out.vectors,
            )
        }
        out.fpcr = read!("s3_3_c4_c4_0");
        out.fpsr = read!("s3_3_c4_c4_1");
        out.tpidr = read!("tpidr_el0");
    }
    fn load_extra(from: &Extra) {
        // SAFETY: reads the 512 bytes of `vectors`. The kernel's own code never uses these.
        unsafe {
            asm!(
                ".arch_extension simd",
                "ldp q0, q1, [{0}]; ldp q2, q3, [{0}, #32]; ldp q4, q5, [{0}, #64]",
                "ldp q6, q7, [{0}, #96]; ldp q8, q9, [{0}, #128]; ldp q10, q11, [{0}, #160]",
                "ldp q12, q13, [{0}, #192]; ldp q14, q15, [{0}, #224]; ldp q16, q17, [{0}, #256]",
                "ldp q18, q19, [{0}, #288]; ldp q20, q21, [{0}, #320]; ldp q22, q23, [{0}, #352]",
                "ldp q24, q25, [{0}, #384]; ldp q26, q27, [{0}, #416]; ldp q28, q29, [{0}, #448]",
                "ldp q30, q31, [{0}, #480]",
                in(reg) &raw const from.vectors,
            )
        }
        write!("s3_3_c4_c4_0", from.fpcr);
        write!("s3_3_c4_c4_1", from.fpsr);
        write!("tpidr_el0", from.tpidr);
    }

    unsafe fn switch(from: *mut SavedSp, to: SavedSp) {
        // SAFETY: the caller's promise.
        unsafe { switch_asm(from, to) }
    }
    fn prepare_stack(s: &mut KernelStack, entry: extern "C" fn(usize) -> !, arg: usize) -> SavedSp {
        let mut saved = [0; 12]; // x19 to x30, as `switch_asm` pops them
        saved[0] = entry as usize;
        saved[1] = arg;
        saved[11] = thread_start as *const () as usize;
        // SAFETY: the top of a stack that nobody is on.
        unsafe {
            let top = s
                .lowest()
                .as_ptr()
                .add(KernelStack::LEN)
                .cast::<[usize; 12]>()
                .sub(1);
            top.write(saved);
            SavedSp(top as usize)
        }
    }

    unsafe fn new_root(table: Frame) -> Root {
        Root(table) // the kernel's part has a first table of its own
    }
    unsafe fn activate(root: &Root) {
        // SAFETY: the caller guarantees `root` and its tables stay live until another activation.
        unsafe { arm::switch_space(root.0.start(), ID) }
    }
    fn activate_kernel() {
        // SAFETY: `no_user` is a zeroed static page inside the direct window for the whole run.
        unsafe { arm::switch_space(Gpa(&raw const no_user as u64 - DIRECT), ID) }
    }
    fn flush(_: &Root, range: VaRange) -> Flushing {
        arm::start_flush(ID, range.start.get(), range.pages.0);
        Flushing(())
    }
    fn may_write_now(_: &Root, page: UserVa) -> Told {
        // It's the same page, so the old entry needn't go first: rights aren't in the list of R_WHZWS (DDI 0487 N.a, D8.17.2). But
        // every CPU has to forget it. One may keep an entry that refuses (D8.15.1, R_JVXRH), and a CPU that has both could report a
        // conflict (D8.17.2, R_FVQCK), which nobody here mends.
        if wrong!(ANewRightTellsNoOther) {
            arm::publish_entries();
            return Told::Nobody;
        }
        arm::start_flush(ID, page.get(), 1);
        arm::finish_flush();
        Told::Everybody
    }
    fn publish_entries() {
        arm::publish_entries()
    }
    fn publish_code(frame: Frame) {
        arm::publish_code(frame)
    }
    #[inline]
    fn store_halves(to: &[AtomicU32; 2], value: u64) {
        // SAFETY: all 8 bytes belong to atomics, and `SCTLR_EL1.A` is off, so they may begin anywhere.
        unsafe {
            asm!("str {}, [{}]", in(reg) value, in(reg) to.as_ptr(), options(nostack, preserves_flags))
        }
    }
    // The kernel needs this for every table and page that it touches, and a call took longer than the addition.
    #[inline]
    fn window(frame: Frame) -> NonNull<u8> {
        window(frame.start())
    }
    unsafe fn clear(first: Frame, pages: Pages) {
        match ZeroBlock::of(here().zeros.load(Relaxed)) {
            // SAFETY: the caller's.
            Some(block) => unsafe { bytes::clear_by_blocks(first, pages, block) },
            // SAFETY: the caller's.
            None => unsafe { clear_by_words(first, pages) },
        }
    }

    unsafe fn read_user(to: *mut u8, from: UserVa, len: usize) -> usize {
        // SAFETY: the caller's promise.
        unsafe { copy_in_asm(to, from.get(), len) }
    }
    unsafe fn write_user(to: UserVa, from: *const u8, len: usize) -> usize {
        // SAFETY: the caller's promise.
        unsafe { copy_out_asm(to.get(), from, len) }
    }
    unsafe fn write_user_bytes(to: UserVa, from: &[u8]) -> usize {
        // SAFETY: the caller's promise, and our side is only read.
        unsafe { copy_out_asm(to.get(), from.as_ptr(), from.len()) }
    }
    fn user_u32(at: UserVa, op: UserOp) -> Result<u32, Refused> {
        if at.get() > UserVa::END - 4 {
            return Err(Refused);
        }
        // SAFETY: `at..at + 4` lies strictly below `UserVa::END`. A refusal comes back via the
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
        Ticks(arm::now())
    }
    fn alarm(at: Option<Ticks>) {
        arm::set_alarm(at.map(|at| at.0))
    }
    fn idle() {
        arm::idle()
    }
    fn wake(cpu: CpuId) {
        let to = &CPUS[cpu.0 as usize];
        // Whoever made it non-zero has sent an interrupt, or is that CPU itself.
        if to.head.pending.fetch_or(CpuHead::WAKE, SeqCst) == 0 {
            arm::interrupt(to.affinity.load(SeqCst));
        }
    }
    fn doorbell() {
        // What lies in X0 by chance may be a call that never gets to our host.
        let says = if wrong!(ABellSaysAnything) {
            0xc18c_66cf
        } else {
            arm64::BELL_X0
        };
        // SAFETY: leaves for the host, which comes back past the HVC.
        unsafe { asm!("dsb ishst; hvc #{}", const arm64::HVC_BELL, inout("x0") says => _) }
    }
    fn halt(code: HaltCode) -> ! {
        loop {
            // SAFETY: leaves for the host, which doesn't come back.
            unsafe { asm!("dsb ishst; hvc #{}", const arm64::HVC_HALT, in("x0") code.0 as u64) }
        }
    }
}
