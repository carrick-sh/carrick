//! How a kernel file of the ladder's starts and ends, and what each test gets.
use carrick_arch::{Arch, CpuId, Frame, Gpa, HaltCode, PAGE};
use carrick_bare::Shared;
#[cfg(target_arch = "aarch64")]
use carrick_cpu_arm64::note;
#[cfg(target_arch = "x86_64")]
use carrick_cpu_x86::note;
use carrick_kernel::panicked;
use carrick_ladder::one_each::{Cpu, OneEach, OwnSeat, own_errands};
use carrick_sync::{At, Current, Top, Word};
use carrick_wire::{BootRecord, ElfNote, PersonalityName};
use core::{
    hint::spin_loop,
    ops::Range,
    panic::PanicInfo,
    ptr::{self, null_mut},
    sync::atomic::{
        AtomicPtr, AtomicU32,
        Ordering::{AcqRel, Acquire, Relaxed, Release, SeqCst},
    },
};

/// What a test gets. Each runs on every CPU at once.
pub struct Cx {
    pub at: At<'static, Top>,
    /// This CPU's only thread.
    pub me: Current<'static, OneEach>,
    pub cpu: CpuId,
    pub cpus: u32,
    pub shared: &'static Shared,
    /// What the machine's memory was made of.
    pub free: Range<Frame>,
    chance: u64,
}
impl Cx {
    pub fn rounds(&self) -> u32 {
        self.shared.rounds.load(Relaxed)
    }
    pub fn round_done(&self) {
        self.shared.done[self.cpu.0 as usize].fetch_add(1, Release);
    }
    /// A number below `n` that looks random, and differs from run to run.
    pub fn below(&mut self, n: usize) -> usize {
        self.chance ^= self.chance << 13;
        self.chance ^= self.chance >> 7;
        self.chance ^= self.chance << 17;
        (self.chance % n as u64) as usize
    }
    /// What was dropped on this CPU is gone afterwards.
    pub fn drain(&mut self) {
        own_errands(&mut self.at.lend())
    }
    /// Returns once every CPU has come here as often as this one.
    pub fn meet(&self) {
        static CAME: AtomicU32 = AtomicU32::new(0);
        let ticket = CAME.fetch_add(1, AcqRel);
        let all = (ticket / self.cpus + 1) * self.cpus;
        while CAME.load(Acquire) < all {
            spin_loop()
        }
    }
}

static RECORD: AtomicPtr<BootRecord> = AtomicPtr::new(null_mut());
fn record() -> &'static BootRecord {
    // SAFETY: `kernel_main` stored it first of all, and nobody writes to it.
    unsafe { &*RECORD.load(Relaxed) }
}

#[unsafe(no_mangle)]
fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
    RECORD.store(ptr::from_ref(record).cast_mut(), Relaxed);
    let page = Frame(Shared::at(record).0 / PAGE as u64);
    // Without the last ones, so that the end isn't a round number: RAM may have any size.
    let end = record.ram_base + record.ram_len - 212 * PAGE as u64;
    let free = Gpa(record.free_base)..Gpa(end);
    // SAFETY: the runner put it there before any CPU ran, and all its uses are atomic.
    let shared: &'static Shared = unsafe { Cpu::window(page).cast().as_ref() };
    // SAFETY: the first thing that every CPU does. Nobody has used what is free.
    let at = unsafe { OneEach::enter(cpu, free.clone(), own_errands) };
    let word = Word::new(OwnSeat::default());
    let word = &raw const word;
    // SAFETY: it's this thread's, and stays where it is, because this function never returns.
    let me = unsafe { Current::new(&*word) };
    let mut cx = Cx {
        at,
        me,
        cpu,
        cpus: record.cpus,
        shared,
        free: Frame(free.start.0 / PAGE as u64)..Frame(free.end.0 / PAGE as u64),
        chance: Cpu::now().0 << 8 | u64::from(cpu.0) | 1 << 63,
    };
    // Every CPU that the runner promised is here, so a missing one can't pass.
    cx.meet();
    crate::memory_tests::run(&mut cx);
    cx.drain();
    cx.meet();
    if cpu == CpuId(0) {
        Cpu::halt(HaltCode::DONE)
    }
    loop {
        Cpu::cpu().pending.swap(0, SeqCst);
        Cpu::idle()
    }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    panicked::<Cpu>(record(), info)
}

#[used]
#[unsafe(link_section = ".note.carrick")]
static NOTE: ElfNote = note([PersonalityName::of(b"bare"); 4]);
