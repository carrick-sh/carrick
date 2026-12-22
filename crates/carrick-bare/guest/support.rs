//! What the tests share: memory, address spaces, chance, and how a test ends.
pub use crate::leaf::{Extra, Regs, programs};
use carrick_arch::*;
use carrick_bare::Shared;
use carrick_wire::BootRecord;
pub use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::*};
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

/// The host's page comes first, then the free frames.
static HOST_PAGE: AtomicU64 = AtomicU64::new(0);
static NEXT_FREE: AtomicU64 = AtomicU64::new(0);
static CRASH_RECORDS: AtomicU64 = AtomicU64::new(0);
static ARRIVED: AtomicU32 = AtomicU32::new(0);
fn shared() -> &'static Shared {
    let page = Frame(HOST_PAGE.load(Acquire));
    // SAFETY: the host put it there before any CPU ran, and all its uses are atomic.
    unsafe { A::window(page).cast().as_ref() }
}
/// Writes the current thread id into this CPU's crash record (offset 8 in `CrashRecord`).
pub fn set_crash_thread(cpu: CpuId, thread: u64) {
    let base = CRASH_RECORDS.load(Acquire);
    if base == 0 {
        return;
    }
    let at = Frame((base + cpu.0 as u64 * 512) / PAGE as u64);
    let off = (cpu.0 as usize * 512) % PAGE + 8;
    // SAFETY: the host placed one 512-byte `CrashRecord` per CPU at `record.crash`.
    let slot = unsafe { &*A::window(at).add(off).cast::<AtomicU64>().as_ptr() };
    slot.store(thread, Release);
}

#[unsafe(no_mangle)]
fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
    // Every CPU stores the same number, and the test starts with the frame after it.
    let host_page = record.free_base / PAGE as u64;
    HOST_PAGE.store(host_page, Release);
    CRASH_RECORDS.store(record.crash, Release);
    NEXT_FREE.fetch_max(host_page + 1, SeqCst);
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
        A::halt(HaltCode::DONE)
    }
    loop {
        A::cpu().pending.swap(0, SeqCst);
        A::idle();
    }
}

/// Zeroed, because nobody has touched it. Nothing goes back.
pub fn new_frame() -> Frame {
    Frame(NEXT_FREE.fetch_add(1, SeqCst))
}
/// Zeroed memory for the kernel, of any size.
pub fn new_bytes(len: usize) -> *mut u8 {
    let frames = len.div_ceil(PAGE) as u64;
    A::window(Frame(NEXT_FREE.fetch_add(frames, SeqCst))).as_ptr()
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
                _ => {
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
    }
    /// Puts code at `at`, `times` over, where programs may run it and not write it. Returns the
    /// address after it, where more can follow.
    pub fn map_code(&self, at: u64, code: &[u8], times: u64) -> u64 {
        let mut left = (0..times).flat_map(|_| code).peekable();
        let mut to = at;
        while left.peek().is_some() {
            let page = match Pte::decode(self.entry(user(to)).load(Acquire)) {
                Entry::Page(page, _) => page,
                _ => new_frame(),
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
    pub fn table(&self) -> Frame {
        self.table
    }
    pub fn activate(&self) {
        // SAFETY: nothing goes back, so its tables live for ever.
        unsafe { A::activate(&self.root) }
    }
}
pub fn user(at: u64) -> UserVa {
    UserVa::new(at).expect("a program's address")
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let _ = write!(Words, "{info}");
    A::halt(HaltCode::FATAL)
}
/// Why the test failed, for the host. As much as fits.
struct Words;
impl Write for Words {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let shared = shared();
        for byte in s.bytes() {
            let at = shared.words_len.load(Relaxed);
            let to = shared.words.get(at as usize).ok_or(fmt::Error)?;
            to.store(byte, Relaxed);
            shared.words_len.store(at + 1, Release);
        }
        Ok(())
    }
}
