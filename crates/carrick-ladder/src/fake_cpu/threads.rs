//! Kernel threads on a fake CPU, and how a whole kernel starts and ends there.
//!
//! Each kernel stack has a host thread, which never ends and doesn't use the stack's own memory. `switch`
//! gives the CPU to the host thread that it names, and waits until this one gets a CPU again. If the
//! stack is prepared for another thread, its host thread is still waiting in the last one's `switch`, and
//! starts the new life from there.
//!
//! **A switch orders nothing by itself,** as on a real CPU. Whoever goes on sees what the CPU did that
//! switched to it. That one must have been told where the thread was left, and by the kernel. If the kernel
//! forgets an order there, Miri reports a race for [`HostThread::left`].
use super::{FakeCpu, HERE, Host, Machine, Setup, between, here, machine, place};
use carrick_arch::*;
use carrick_machine::{CpuCount, HostFacts, KernelFile, Start};
use carrick_wire::{BootRecord, wrong};
use std::{
    cell::{Cell, UnsafeCell},
    num::NonZeroU64,
    ptr,
    sync::{
        OnceLock,
        atomic::{
            AtomicU32, AtomicUsize,
            Ordering::{Acquire, Relaxed, Release},
        },
    },
    thread::{self, Thread},
};

/// One for each stack, and one for what each CPU does first. That has none.
pub(super) struct Threads(Vec<HostThread>);
struct HostThread {
    /// Goes up when a CPU leaves it, and when one comes. So a CPU has it while this is even, and a
    /// [`SavedSp`] is good for one return. It is relaxed, and tells nobody anything else.
    turns: AtomicUsize,
    /// What a CPU finds when it comes: a new life, or the end of its own `switch`. That's plain memory, as
    /// the registers on a real stack are.
    left: UnsafeCell<Option<Life>>,
    /// The CPU that has come.
    given: AtomicU32,
    host: OnceLock<Thread>,
}
// SAFETY: whoever moves `turns` on has `left` until the next one does.
unsafe impl Sync for HostThread {}
#[derive(Clone, Copy)]
struct Life {
    entry: extern "C" fn(usize) -> !,
    arg: usize,
}
const NOBODY: u32 = u32::MAX;

/// Address space for a host thread. Each life leaves something there, because nothing ever returns.
const ROOM: usize = 64 << 20;
/// How many words a real CPU leaves at the end of a new thread's stack, for its first registers. That's arm64,
/// which leaves more.
const REGISTERS: usize = 12;
/// A thread that starts must have so much left.
const ENOUGH: usize = 2 << 20;

std::thread_local! {
    static ME: Cell<Option<usize>> = const { Cell::new(None) };
    /// Where this host thread's stack begins.
    static TOP: Cell<usize> = const { Cell::new(0) };
}

impl Threads {
    pub(super) fn new(cpus: u32) -> Threads {
        let one = |_| HostThread {
            turns: AtomicUsize::new(0),
            left: UnsafeCell::new(None),
            given: AtomicU32::new(NOBODY),
            host: OnceLock::new(),
        };
        Threads((0..FakeCpu::STACKS + cpus as usize).map(one).collect())
    }
}
impl HostThread {
    /// From here on somebody may switch to it.
    ///
    /// # Safety
    /// It's the caller's own, or nobody is on it.
    unsafe fn leave(&self, number: usize, life: Option<Life>) -> SavedSp {
        // SAFETY: the caller's.
        unsafe { *self.left.get() = life };
        // The next odd number.
        let turn = (self.turns.load(Relaxed) + 1) | 1;
        self.turns.store(turn, Relaxed);
        SavedSp(turn << 32 | number)
    }
    /// The machine stops if that isn't where the thread was left, as a real CPU would run into nonsense.
    fn come(&self, saved: SavedSp, cpu: CpuId) {
        let turn = saved.0 >> 32;
        let is = self
            .turns
            .compare_exchange(turn, turn + 1, Relaxed, Relaxed);
        match is {
            Ok(_) => {}
            Err(0) => panic!("a CPU switches to a stack that nobody prepared"),
            Err(is) if is % 2 == 0 => panic!("a CPU switches to a stack that another one is on"),
            Err(_) => panic!("a CPU switches to where a thread was before"),
        }
        // SAFETY: ours since the exchange. A real CPU takes its registers from the stack here.
        let _registers = unsafe { *self.left.get() };
        self.given.store(cpu.0, Release);
        self.host.get().expect("it was prepared").unpark()
    }
    /// Waits for a CPU. Returns to whoever switched away, or never, if this is a new life.
    fn go_on(&self) {
        let cpu = loop {
            match self.given.swap(NOBODY, Acquire) {
                NOBODY => thread::park(),
                cpu => break CpuId(cpu),
            }
        };
        HERE.set(Some(cpu));
        between::has_a_cpu(true);
        // SAFETY: the CPU has it, and we have the CPU.
        if let Some(Life { entry, arg }) = unsafe { *self.left.get() } {
            let used = TOP.get().abs_diff(top());
            let enough = cfg!(miri) || used + ENOUGH < ROOM;
            assert!(
                enough,
                "a kernel stack had too many lives for a host thread"
            );
            between::begins();
            entry(arg)
        }
    }
}
/// The stack that this host thread stands for.
pub(super) fn my_stack() -> Option<usize> {
    ME.get().filter(|number| *number < FakeCpu::STACKS)
}
/// About where the running thread's stack is now.
fn top() -> usize {
    let here = 0_u8;
    ptr::from_ref(&here).addr()
}

/// # Safety
/// As [`Arch::switch`].
pub(super) unsafe fn switch(from: *mut SavedSp, to: SavedSp) {
    let all = &machine().threads.0;
    let cpu = here();
    let number = ME.get().unwrap_or_else(|| {
        let mine = FakeCpu::STACKS + cpu.0 as usize;
        let first = all[mine].host.set(thread::current()).is_ok();
        assert!(first, "a CPU has two threads without a stack");
        ME.set(Some(mine));
        mine
    });
    if number < FakeCpu::STACKS {
        machine().stop_if_held(Host::LEAVES, 1)
    }
    let me = &all[number];
    let next = all.get(to.0 as u32 as usize).filter(|_| to.0 >> 32 != 0);
    let next = next.expect("a CPU switches to a stack that nobody prepared");
    // SAFETY: it's ours. The rest is the caller's: whoever has the CPU next says when somebody may read it.
    unsafe { from.write(me.leave(number, None)) };
    between::has_a_cpu(false);
    next.come(to, cpu);
    HERE.set(None);
    me.go_on();
    if wrong!(AThreadKeepsItsCpu) {
        HERE.set(Some(cpu))
    }
}
pub(super) fn prepare_stack(
    s: &mut KernelStack,
    entry: extern "C" fn(usize) -> !,
    arg: usize,
) -> SavedSp {
    let first = FakeCpu::stack_at(0).addr().get();
    let number = (s.lowest().addr().get() - first) / (2 * KernelStack::LEN);
    let one = &machine().threads.0[number];
    let turns = one.turns.load(Relaxed);
    let nobody = turns == 0 || turns % 2 == 1;
    // As if a CPU had come. So from here on nobody else can, wherever the last thread was left.
    let come = || {
        let exchange = (turns | 1) + 1;
        one.turns
            .compare_exchange(turns, exchange, Relaxed, Relaxed)
    };
    assert!(
        nobody && come().is_ok(),
        "somebody is still on the stack that a new thread gets"
    );
    // SAFETY: the end of the stack, which is the caller's.
    unsafe {
        let end = s.lowest().add(KernelStack::LEN).cast::<[u64; REGISTERS]>();
        end.sub(1).write([!KernelStack::UNUSED; REGISTERS])
    }
    one.host.get_or_init(|| {
        let run = move || {
            ME.set(Some(number));
            TOP.set(top());
            one.go_on();
            unreachable!("a new thread begins with a life")
        };
        let new = thread::Builder::new().name(format!("stack {number}"));
        let new = new.stack_size(ROOM).spawn(run);
        new.expect("a host thread for each stack").thread().clone()
    });
    between::is_made(number);
    let life = Life { entry, arg };
    let old = turns != 0 && wrong!(TheOldLifeGoesOn);
    // SAFETY: nobody is on it, and `s` says that nobody else prepares it.
    unsafe { one.leave(number, (!old).then_some(life)) }
}

impl FakeCpu {
    /// Starts a machine as the loader and a CPU leaf do. Every CPU calls `main` at once, on a host thread of
    /// its own, and the record is in RAM with everything that it names.
    ///
    /// Returns when at least one CPU has halted, and each of the others has too, or sleeps and has nothing left
    /// to do. So a CPU that stops later isn't missed. **Whatever isn't `DONE` is the result,** whoever said it,
    /// and then nobody waits for the others.
    pub fn boot(
        setup: Setup,
        main: fn(&'static BootRecord, CpuId) -> !,
    ) -> (HaltCode, &'static BootRecord) {
        let (machine, record) = start(setup, main, false);
        machine.wait_until_over();
        let codes = machine.power();
        let mut codes = codes.halted.iter().map(|(_, code)| *code);
        let done = |code: &HaltCode| *code == HaltCode::DONE;
        let code = if wrong!(OneDoneIsEnough) {
            codes.find(done)
        } else {
            codes.find(|code| !done(code))
        };
        (code.unwrap_or(HaltCode::DONE), record)
    }
}
/// The first half of [`FakeCpu::boot`]. The second is the caller's.
pub(super) fn start(
    setup: Setup,
    main: fn(&'static BootRecord, CpuId) -> !,
    hosted: bool,
) -> (&'static Machine, &'static BootRecord) {
    let machine = Machine::new(&setup);
    let facts = HostFacts {
        counter_hz: const { NonZeroU64::new(FakeCpu::HZ).unwrap() },
        max_ram: setup.ram,
        images_base: machine.images.base(),
        images_len: machine.images.room(),
        platform: [0; 4],
    };
    let start = Start {
        cpus: CpuCount::new(setup.cpus).expect("a machine that can be"),
        facts: &facts,
        seed: [7; 32],
        wall: FakeCpu::WALL,
        own: 0,
    };
    let loaded = KernelFile::none().load(&machine.ram, &start);
    let at = loaded.expect("more RAM than a kernel begins with").entry;
    let at = place(Frame(at.record / PAGE as u64));
    // SAFETY: the loader wrote it to the start of a page, and nobody writes there again.
    let record: &'static BootRecord = unsafe { at.cast().as_ref() };
    if hosted {
        // Before any CPU can ring.
        machine.hosted.get_or_init(|| record);
    }
    for one in &machine.cpus {
        let id = one.head.id;
        #[cfg(carrick_planted)]
        if id != CpuId(0) && wrong!(AnEarlyWakeIsLost) {
            while one.head.pending.swap(0, Relaxed) == 0 {
                thread::yield_now()
            }
        }
        // On x86-64 a CPU looks once before it has been told anything. The CPUs before this one run already,
        // so one of them may have woken it.
        one.head.pending.fetch_or(CpuHead::HOST, Relaxed);
        let run = move || {
            HERE.set(Some(id));
            main(record, id)
        };
        let new = thread::Builder::new().name(format!("cpu {}", id.0));
        new.spawn(run).expect("a host thread for each CPU");
    }
    (machine, record)
}
pub(super) fn halt(code: HaltCode) -> ! {
    let machine = machine();
    // Nobody is left who could hear it, so the machine doesn't wait for it.
    FakeCpu::alarm(None);
    // It does nothing more, as if a test held it for ever.
    machine.cpu(here()).stops.fetch_add(1, Relaxed);
    let mut power = machine.power();
    power.halted.push((here(), code));
    // Under Miri, whoever waits for the end looks by itself.
    if !cfg!(miri) {
        machine.look_around(&power)
    }
    drop(power);
    loop {
        thread::park()
    }
}
