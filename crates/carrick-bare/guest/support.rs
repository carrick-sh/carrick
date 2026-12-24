//! What the tests share: memory, address spaces, chance, and how a test ends.
pub use crate::leaf::{Extra, Regs, programs};
use carrick_arch::*;
use carrick_bare::Shared;
use carrick_wire::{BootRecord, CrashRecord};
pub use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*};
use core::{
    fmt::{self, Write},
    panic::PanicInfo,
};

pub type A = programs::Cpu;
pub type Pte = <A as Arch>::Pte;

/// What a test gets. Each runs on every CPU at once, and is over when it returns on the first.
pub struct Cx {
    pub cpu: CpuId,
    pub cpus: u32,
    pub shared: &'static Shared,
    pub chance: Chance,
}
pub const FIRST: CpuId = CpuId(0);
impl Cx {
    pub fn rounds(&self) -> u32 {
        self.shared.rounds.load(Relaxed)
    }
    /// Records this CPU's completed round count in `shared.done[cpu]`.
    pub fn record_done(&self, n: u32) {
        self.shared.done[self.cpu.0 as usize].store(n, Release);
    }
    /// Increments this CPU's counter in `shared.done[cpu]`.
    pub fn bump_done(&self) {
        self.shared.done[self.cpu.0 as usize].fetch_add(1, Release);
    }
    /// For a CPU without rounds of its own: it's still there in the first CPU's round. It writes only when
    /// that is a new one, because all CPUs share the line.
    pub fn follow_first(&self) {
        let now = self.shared.done[0].load(Relaxed);
        if self.shared.done[self.cpu.0 as usize].load(Relaxed) != now {
            self.record_done(now);
        }
    }
    /// Does nothing for a while, up to `most` turns of a loop.
    pub fn spin(&mut self, most: u64) {
        for _ in 0..self.chance.below(most) {
            core::hint::spin_loop();
        }
    }
}

/// Numbers that look random, and differ from run to run.
pub struct Chance(u64);
impl Chance {
    /// Two that start at the same moment still differ if `who` does.
    pub fn new(who: u64) -> Chance {
        Chance(A::now().0 << 8 | who | 1 << 63)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

static HOST_PAGE: AtomicU64 = AtomicU64::new(0);
static NEXT_FREE: AtomicU64 = AtomicU64::new(0);
static FRAME_LIMIT: AtomicU64 = AtomicU64::new(0);
static CRASH_RECORDS: AtomicU64 = AtomicU64::new(0);
static ARRIVED: AtomicU32 = AtomicU32::new(0);
static FINISHED: AtomicU32 = AtomicU32::new(0);
static WORDS_LOCK: AtomicBool = AtomicBool::new(false);
fn shared() -> &'static Shared {
    let page = Frame(HOST_PAGE.load(Acquire));
    // SAFETY: the host put it there before any CPU ran, and all its uses are atomic.
    unsafe { A::window(page).cast().as_ref() }
}
/// Writes the current thread id into this CPU's crash record.
pub fn set_crash_thread(cpu: CpuId, thread: u64) {
    let base = CRASH_RECORDS.load(Acquire);
    if base == 0 {
        return;
    }
    let addr = base + cpu.0 as u64 * size_of::<CrashRecord>() as u64;
    let at = Frame(addr / PAGE as u64);
    let off = (addr % PAGE as u64) as usize;
    // SAFETY: the host placed one `CrashRecord` per CPU at `record.crash`.
    let record = unsafe { &*A::window(at).add(off).cast::<CrashRecord>().as_ptr() };
    record.thread.store(thread, Release);
}

#[unsafe(no_mangle)]
fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
    // Every CPU stores the same numbers.
    let host_page = Shared::at(record).0 / PAGE as u64;
    let ram_end = record
        .ram_base
        .checked_add(record.ram_len)
        .expect("guest RAM overflows u64");
    HOST_PAGE.store(host_page, Release);
    CRASH_RECORDS.store(record.crash, Release);
    FRAME_LIMIT.store(ram_end / PAGE as u64, Release);
    NEXT_FREE.fetch_max(record.free_base / PAGE as u64, SeqCst);
    let shared = shared();
    assert!(record.cpus > 0, "record.cpus is 0");
    assert!(shared.rounds.load(Relaxed) > 0, "test asked for 0 rounds");
    // Wait until every CPU that the host promised has arrived, so a missing CPU cannot pass.
    ARRIVED.fetch_add(1, AcqRel);
    while ARRIVED.load(Acquire) < record.cpus {
        core::hint::spin_loop();
    }
    let test = crate::TESTS[shared.test.load(Relaxed) as usize].1;
    test(&mut Cx {
        cpu,
        cpus: record.cpus,
        shared,
        chance: Chance::new(cpu.0 as u64),
    });
    if cpu == FIRST {
        while FINISHED.load(Acquire) < record.cpus - 1 {
            core::hint::spin_loop();
        }
        for id in 0..record.cpus {
            let used = A::own_stack_use(CpuId(id));
            assert!(
                used.leaves_a_quarter(),
                "STACK: cpu {id} is too deep: {used:?}"
            );
        }
        A::halt(HaltCode::DONE)
    }
    FINISHED.fetch_add(1, AcqRel);
    loop {
        A::cpu().pending.swap(0, SeqCst);
        A::idle();
    }
}

/// Zeroed, because nobody has touched it. Nothing goes back.
pub fn new_frame() -> Frame {
    let frame = NEXT_FREE.fetch_add(1, SeqCst);
    let limit = FRAME_LIMIT.load(Acquire);
    assert!(
        frame < limit,
        "guest ran out of RAM (frame {frame:#x} >= limit {limit:#x})"
    );
    Frame(frame)
}
/// Zeroed memory for the kernel, of any size.
pub fn new_bytes(len: usize) -> *mut u8 {
    let frames = len.div_ceil(PAGE) as u64;
    let first = NEXT_FREE.fetch_add(frames, SeqCst);
    let limit = FRAME_LIMIT.load(Acquire);
    assert!(
        first.checked_add(frames).is_some_and(|end| end <= limit),
        "guest ran out of RAM ({len} bytes at frame {first:#x}, limit {limit:#x})"
    );
    A::window(Frame(first)).as_ptr()
}
/// A kernel stack in a place that nobody has used.
pub fn new_stack(place: usize) -> KernelStack {
    let pages = core::array::from_fn(|_| new_frame());
    // SAFETY: only the first CPU makes stacks, each in a place of its own, out of new frames.
    unsafe { A::map_stack(place, pages, new_frame()).0 }
}
fn entries(table: Frame) -> &'static [AtomicU64; PAGE / 8] {
    // SAFETY: a table is a frame of entries, and all their uses are atomic.
    unsafe { A::window(table).cast().as_ref() }
}

/// The frame behind a page of the kernel's.
pub fn frame_behind(at: usize) -> Frame {
    unsafe extern "C" {
        /// Every CPU layer's assembler calls it that.
        static kernel_root: [AtomicU64; PAGE / 8];
    }
    let next = |table: &[AtomicU64; PAGE / 8], level: u32| {
        let entry = table[at >> (12 + 9 * level) & (PAGE / 8 - 1)].load(Acquire);
        // The kernel's own pages may lack the bit by which `decode` tells them from tables.
        match Pte::decode(entry) {
            Entry::Table(next) | Entry::Page(next, _) => next,
            Entry::Absent => panic!("the kernel has nothing at {at:#x}"),
        }
    };
    // SAFETY: it lives for ever, and all its uses are atomic.
    let mut table = unsafe { &kernel_root };
    for level in [3, 2, 1] {
        table = entries(next(table, level));
    }
    next(table, 0)
}

/// Only to measure: from now on this stack's pages are global, as with the mistake `StacksAreGlobal`.
#[cfg(target_arch = "x86_64")]
pub fn stack_is_global(place: usize) {
    unsafe extern "C" {
        static kernel_root: [AtomicU64; PAGE / 8];
    }
    let lowest = A::stack_at(place).as_ptr() as usize;
    for at in (0..KernelStack::PAGES).map(|page| lowest + page * PAGE) {
        let index = |level: u32| at >> (12 + 9 * level) & (PAGE / 8 - 1);
        // SAFETY: it lives for ever, and all its uses are atomic.
        let mut table = unsafe { &kernel_root };
        for level in [3, 2, 1] {
            let Entry::Table(next) = Pte::decode(table[index(level)].load(Acquire)) else {
                panic!("no table above a stack")
            };
            table = entries(next)
        }
        table[index(0)].fetch_or(1 << 8, SeqCst);
    }
}

const CODE: Rights = Rights {
    write: false,
    execute: true,
};

/// An address space, with as much of its tables as the test has used.
pub struct Space {
    root: <A as Arch>::Root,
    table: Frame,
}
impl Space {
    pub fn new() -> Space {
        let table = new_frame();
        // SAFETY: nobody else has it, and nothing goes back.
        let root = unsafe { A::new_root(table) };
        Space { root, table }
    }
    /// The entry for the page at `va`, with every table above it made.
    pub fn entry(&self, va: UserVa) -> &'static AtomicU64 {
        let part = |level: u32| (va.get() >> (12 + 9 * level)) as usize % 512;
        let mut table = self.table;
        for level in [3, 2, 1] {
            let entry = &entries(table)[part(level)];
            table = match Pte::decode(entry.load(Acquire)) {
                Entry::Table(next) => next,
                Entry::Absent | Entry::Page(..) => {
                    let next = new_frame();
                    entry.store(Pte::encode(Entry::Table(next)), Release);
                    next
                }
            };
        }
        &entries(table)[part(0)]
    }
    pub fn map(&self, at: u64, frame: Frame, rights: Rights) {
        let page = Entry::Page(frame, rights);
        self.entry(user(at)).store(Pte::encode(page), Release);
        A::publish_entries();
    }
    pub fn unmap(&self, at: u64) {
        self.entry(user(at))
            .store(Pte::encode(Entry::Absent), SeqCst);
    }
    #[cfg(target_arch = "x86_64")]
    pub fn flush_page(&self, at: u64) {
        A::flush(
            &self.root,
            VaRange {
                start: user(at),
                pages: Pages(1),
            },
        )
        .wait();
    }
    /// Puts code at `at`, `times` over, where programs may run it and not write it. Returns the
    /// address after it, where more can follow.
    pub fn map_code(&self, at: u64, code: &[u8], times: u64) -> u64 {
        let mut left = (0..times).flat_map(|_| code).peekable();
        let mut to = at;
        while left.peek().is_some() {
            let page = match Pte::decode(self.entry(user(to)).load(Acquire)) {
                Entry::Page(page, _) => page,
                Entry::Absent | Entry::Table(_) => new_frame(),
            };
            let (start, skip) = (to, to as usize % PAGE);
            for &byte in left.by_ref().take(PAGE - skip) {
                // SAFETY: inside the frame, and no program runs it yet.
                unsafe { A::window(page).add(to as usize % PAGE).write(byte) };
                to += 1;
            }
            A::publish_code(page);
            self.map(start - skip as u64, page, CODE);
        }
        to
    }
    pub fn root(&self) -> &<A as Arch>::Root {
        &self.root
    }
    pub fn activate(&self) {
        // SAFETY: nothing goes back, so its tables live for ever.
        unsafe { A::activate(&self.root) }
    }
}
pub fn user(at: u64) -> UserVa {
    UserVa::new(at).expect("a program's address")
}

/// Runs user code until a non-`Pending` trap arrives (boot leaves `CpuHead::HOST` set on x86-64).
pub fn enter_user(regs: &mut Regs) -> Trap {
    loop {
        let trap = A::enter_user(regs);
        if trap != Trap::Pending {
            return trap;
        }
        A::cpu().pending.swap(0, SeqCst);
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // Serialize concurrent CPU panics so messages never interleave letter by letter.
    while WORDS_LOCK
        .compare_exchange_weak(false, true, Acquire, Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    if shared().words_len.load(Relaxed) > 0 {
        let _ = Words.write_str("\n");
    }
    let _ = write!(Words, "{info}");
    // `Words::write_str` cannot panic, so release explicitly before halting.
    WORDS_LOCK.store(false, Release);
    A::halt(HaltCode::FATAL)
}
/// Why the test failed, for the host. As much as fits.
struct Words;
impl Write for Words {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let shared = shared();
        let start = shared.words_len.load(Relaxed) as usize;
        let room = shared.words.len().saturating_sub(start);
        let bytes = s.as_bytes();
        let take = bytes.len().min(room);
        for (i, &byte) in bytes[..take].iter().enumerate() {
            shared.words[start + i].store(byte, Relaxed);
        }
        shared.words_len.store((start + take) as u32, Release);
        if take < bytes.len() {
            Err(fmt::Error)
        } else {
            Ok(())
        }
    }
}
