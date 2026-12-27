//! Kernel threads on the fake CPU, and how a kernel starts and ends there. The kernel is the test's own.
use carrick_arch::*;
use carrick_ladder::{
    alone::{alone, stops},
    fake_cpu::{FakeCpu, Setup},
};
use carrick_wire::{BootRecord, PROTOCOL};
use std::{
    cell::UnsafeCell,
    ptr::NonNull,
    sync::atomic::{
        AtomicBool, AtomicUsize,
        Ordering::{Acquire, Relaxed, Release, SeqCst},
    },
    thread,
};

/// The table of slots, with its rings, is most of what the loader puts there.
const RAM: u64 = 16 << 20;
const fn setup(cpus: u32) -> Setup {
    Setup {
        cpus,
        ram: RAM,
        // Only `Fake` has one.
        drain: |_| unreachable!("this kernel has no errands"),
    }
}
/// The stack at that place, filled as `carrick-mem` fills it.
///
/// # Safety
/// Nobody else asks for the same place, unless its last thread has left it.
unsafe fn stack(place: usize) -> KernelStack {
    let at = FakeCpu::stack_at(place).cast::<[u64; KernelStack::LEN / 8]>();
    // SAFETY: the caller's.
    unsafe {
        at.write([KernelStack::UNUSED; KernelStack::LEN / 8]);
        KernelStack::new(at.cast())
    }
}

/// What a CPU keeps while it has a thread: where its own loop was left, and then where the thread was.
struct Own([UnsafeCell<SavedSp>; 2]);
// SAFETY: each CPU uses its own.
unsafe impl Sync for Own {}
static OWN: [Own; 2] = [const { Own([const { UnsafeCell::new(SavedSp(0)) }; 2]) }; 2];
fn own() -> &'static Own {
    &OWN[FakeCpu::cpu().id.0 as usize]
}
/// Runs a thread until it comes back, and says where it was left.
///
/// # Safety
/// As [`Arch::switch`].
unsafe fn run(thread: SavedSp) -> SavedSp {
    let own = own();
    // SAFETY: the caller's, and the thread fills in the second before it gives the CPU back.
    unsafe {
        FakeCpu::switch(own.0[0].get(), thread);
        *own.0[1].get()
    }
}
/// Back to the loop of the CPU that this thread has now.
fn back() {
    let own = own();
    // SAFETY: the loop waits in `run`, and nobody else goes there.
    unsafe { FakeCpu::switch(own.0[1].get(), *own.0[0].get()) }
}

/// Threads go from CPU to CPU, and each finds its own things there, on the CPU that switched to it.
#[test]
fn two_cpus_switch_threads() {
    const THREADS: usize = 5;
    const SWITCHES: usize = if cfg!(miri) { 50 } else { 5_000 };
    /// Where each thread was left, or 0 if a CPU has it.
    static LEFT: [AtomicUsize; THREADS] = [const { AtomicUsize::new(0) }; THREADS];
    /// Which CPUs each has been on, a bit for each.
    static BEEN_ON: [AtomicUsize; THREADS] = [const { AtomicUsize::new(0) }; THREADS];
    static SWITCHED: AtomicUsize = AtomicUsize::new(0);
    static CAME_FROM: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];

    extern "C" fn lives(id: usize) -> ! {
        let mut mine = id;
        loop {
            let cpu = FakeCpu::cpu().id.0 as usize;
            assert_eq!(
                CAME_FROM[cpu].swap(0, SeqCst),
                id + 1,
                "a thread has another CPU than the one that switched to it"
            );
            BEEN_ON[id].fetch_or(1 << cpu, SeqCst);
            mine += THREADS;
            back();
            assert_eq!(mine % THREADS, id, "a thread has another one's things")
        }
    }
    fn main(_: &'static BootRecord, cpu: CpuId) -> ! {
        if cpu == CpuId(0) {
            for (id, left) in LEFT.iter().enumerate() {
                // SAFETY: each place is asked for once.
                let saved = FakeCpu::prepare_stack(&mut unsafe { stack(id) }, lives, id);
                left.store(saved.0, Release)
            }
        }
        let mut next = cpu.0 as usize;
        loop {
            let everywhere = BEEN_ON.iter().all(|cpus| cpus.load(SeqCst) == 0b11);
            if everywhere && SWITCHED.load(SeqCst) >= SWITCHES {
                FakeCpu::halt(HaltCode::DONE)
            }
            next = (next + 1) % THREADS;
            let saved = LEFT[next].swap(0, Acquire);
            if saved == 0 {
                thread::yield_now();
                continue;
            }
            CAME_FROM[cpu.0 as usize].store(next + 1, SeqCst);
            // SAFETY: the swap gave it to us alone.
            let saved = unsafe { run(SavedSp(saved)) };
            assert_eq!(FakeCpu::cpu().id, cpu, "the loop is on another CPU");
            SWITCHED.fetch_add(1, SeqCst);
            // Nobody is on its stack any more.
            LEFT[next].store(saved.0, Release)
        }
    }
    alone("two_cpus_switch_threads", || {
        assert_eq!(FakeCpu::boot(setup(2), main).0, HaltCode::DONE)
    })
}

/// And many more times, for the host thread's stack isn't used up by it.
#[test]
fn a_stack_lives_twice() {
    const LIVES: usize = if cfg!(miri) { 5 } else { 10_000 };
    const WORDS: usize = KernelStack::LEN / 8;
    /// What arm64 leaves at the end. x86-64 leaves less.
    const REGISTERS: usize = 96 / 8;
    static STEPS: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn once(life: usize) -> ! {
        STEPS.store(2 * life, Relaxed);
        back();
        assert_eq!(STEPS.load(Relaxed), 2 * life);
        STEPS.store(2 * life + 1, Relaxed);
        back();
        unreachable!("somebody came back from the dead")
    }
    fn main(_: &'static BootRecord, _: CpuId) -> ! {
        for life in 1..=LIVES {
            // SAFETY: whoever had it has left for good.
            let mut stack = unsafe { stack(3) };
            let new = FakeCpu::prepare_stack(&mut stack, once, life);
            // SAFETY: nobody is on it, now and after its last life.
            let words = || unsafe { stack.lowest().cast::<[u64; WORDS]>().as_ref() };
            let first = words()[WORDS - REGISTERS..].iter();
            assert_eq!(
                first.filter(|word| **word == KernelStack::UNUSED).count(),
                0,
                "a new thread's first registers aren't on its stack"
            );
            // SAFETY: nobody else knows these threads.
            let left = unsafe { run(new) };
            assert_eq!(STEPS.load(Relaxed), 2 * life);
            // SAFETY: as above.
            unsafe { run(left) };
            assert_eq!(STEPS.load(Relaxed), 2 * life + 1);
            let mut rest = words()[..WORDS - REGISTERS].iter();
            let unused = rest.all(|word| *word == KernelStack::UNUSED);
            assert!(unused, "a host thread uses the stack's own memory");
        }
        FakeCpu::halt(HaltCode(4))
    }
    alone("a_stack_lives_twice", || {
        assert_eq!(FakeCpu::boot(setup(1), main).0, HaltCode(4))
    })
}

/// What a kernel finds in RAM when it starts is what the loader puts there for a real one.
#[test]
fn a_kernel_starts_as_on_a_real_cpu() {
    static STARTED: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];
    fn main(record: &'static BootRecord, cpu: CpuId) -> ! {
        assert_eq!(FakeCpu::cpu().id, cpu);
        let first = FakeCpu::cpu().pending.swap(0, SeqCst);
        assert_eq!(first, CpuHead::HOST, "a CPU looks once at the start");
        let slots = FakeCpu::window(Frame(record.slots / PAGE as u64)).cast::<u8>();
        assert!(
            NonNull::from(record).cast::<u8>() < slots,
            "not in the loader's order"
        );
        STARTED[cpu.0 as usize].fetch_add(1, SeqCst);
        while STARTED.iter().any(|cpu| cpu.load(SeqCst) == 0) {
            thread::yield_now()
        }
        FakeCpu::halt(HaltCode(5))
    }
    alone("a_kernel_starts_as_on_a_real_cpu", || {
        let (code, record) = FakeCpu::boot(setup(2), main);
        assert_eq!(code, HaltCode(5));
        assert_eq!(STARTED.each_ref().map(|cpu| cpu.load(SeqCst)), [1, 1]);
        assert_eq!((record.protocol, record.cpus), (PROTOCOL, 2));
        assert_eq!(record.ram_len, RAM);
        assert_eq!(record.counter_hz, FakeCpu::HZ);
        let places = [
            record.ram_base,
            record.crash,
            record.slots,
            record.trace,
            record.free_base,
        ];
        assert!(places.is_sorted(), "{places:x?}");
    })
}

/// A machine isn't over before every CPU has halted, or sleeps with nothing left to do. CPU 1 has something left,
/// because it was woken. It may not even have begun by then.
#[test]
fn a_crash_after_a_halt_counts() {
    fn main(_: &'static BootRecord, cpu: CpuId) -> ! {
        if cpu == CpuId(0) {
            FakeCpu::wake(CpuId(1));
            FakeCpu::halt(HaltCode::DONE)
        }
        while FakeCpu::cpu().pending.swap(0, SeqCst) & CpuHead::WAKE == 0 {
            FakeCpu::idle()
        }
        panic!("CPU 1 has found a broken invariant")
    }
    let why = "CPU 1 has found a broken invariant";
    stops("a_crash_after_a_halt_counts", why, || {
        FakeCpu::boot(setup(2), main);
    })
}
/// CPU 1 waits for CPU 0, which has halted because something is wrong.
#[test]
fn a_finding_waits_for_nobody() {
    fn main(_: &'static BootRecord, cpu: CpuId) -> ! {
        if cpu == CpuId(0) {
            FakeCpu::halt(HaltCode(9))
        }
        FakeCpu::let_the_clock_run();
        // The process ends long before.
        let too_late = FakeCpu::now().0 + 10 * FakeCpu::HZ;
        while FakeCpu::now().0 < too_late {
            thread::yield_now()
        }
        panic!("the machine goes on, and a CPU has failed")
    }
    alone("a_finding_waits_for_nobody", || {
        let (code, _) = FakeCpu::boot(setup(2), main);
        assert_eq!(code, HaltCode(9))
    })
}
/// In whatever order they say it. CPU 2 says nothing and sleeps, and its alarm is far away.
#[test]
fn whatever_isnt_done_is_the_result() {
    fn main(_: &'static BootRecord, cpu: CpuId) -> ! {
        match cpu.0 {
            0 => {
                // It never hears of it.
                FakeCpu::alarm(Some(FakeCpu::now()));
                FakeCpu::halt(HaltCode::DONE)
            }
            1 => FakeCpu::halt(HaltCode(9)),
            _ => {
                let in_an_hour = FakeCpu::now().0 + 3600 * FakeCpu::HZ;
                FakeCpu::alarm(Some(Ticks(in_an_hour)));
                loop {
                    FakeCpu::idle();
                    FakeCpu::cpu().pending.swap(0, SeqCst);
                }
            }
        }
    }
    alone("whatever_isnt_done_is_the_result", || {
        let (code, _) = FakeCpu::boot(setup(3), main);
        assert_eq!(code, HaltCode(9), "one CPU hid what another said")
    })
}

// ---- what a real CPU would run into nonsense with -------------------------------------------------

extern "C" fn comes_back_once(_: usize) -> ! {
    back();
    back();
    unreachable!("nobody goes on with it")
}
#[test]
fn a_place_on_a_stack_is_good_for_one_return() {
    fn main(_: &'static BootRecord, _: CpuId) -> ! {
        // SAFETY: nobody else asks for it.
        let new = FakeCpu::prepare_stack(&mut unsafe { stack(0) }, comes_back_once, 0);
        // SAFETY: none for the last one. That's the mistake.
        unsafe {
            let left = run(new);
            run(left);
            run(left);
        }
        unreachable!("it went on from where it was before")
    }
    let why = "a CPU switches to where a thread was before";
    stops("a_place_on_a_stack_is_good_for_one_return", why, || {
        FakeCpu::boot(setup(1), main);
    })
}
#[test]
fn a_stack_is_prepared_first() {
    fn main(_: &'static BootRecord, _: CpuId) -> ! {
        // SAFETY: nobody else asks for it.
        let SavedSp(first) = FakeCpu::prepare_stack(&mut unsafe { stack(0) }, comes_back_once, 0);
        // SAFETY: none. That's the mistake.
        unsafe { run(SavedSp(first + 1)) };
        unreachable!("it went on where nobody was")
    }
    let why = "a CPU switches to a stack that nobody prepared";
    stops("a_stack_is_prepared_first", why, || {
        FakeCpu::boot(setup(1), main);
    })
}
/// CPU 0 has a thread for ever, and CPU 1 does `wrong` with its stack.
fn beside_a_thread(wrong: impl FnOnce(SavedSp)) -> ! {
    static WHERE: AtomicUsize = AtomicUsize::new(0);
    static RUNS: AtomicBool = AtomicBool::new(false);
    extern "C" fn stays(_: usize) -> ! {
        RUNS.store(true, SeqCst);
        loop {
            thread::yield_now()
        }
    }
    if FakeCpu::cpu().id == CpuId(0) {
        // SAFETY: nobody else asks for it.
        let new = FakeCpu::prepare_stack(&mut unsafe { stack(0) }, stays, 0);
        WHERE.store(new.0, SeqCst);
        // SAFETY: nobody else should.
        unsafe { run(new) };
    }
    while !RUNS.load(SeqCst) {
        thread::yield_now()
    }
    wrong(SavedSp(WHERE.load(SeqCst)));
    unreachable!("two threads are on one stack")
}
#[test]
fn a_stack_has_one_cpu() {
    fn main(_: &'static BootRecord, _: CpuId) -> ! {
        beside_a_thread(|its| {
            // SAFETY: none. That's the mistake.
            unsafe { run(its) };
        })
    }
    let why = "a CPU switches to a stack that another one is on";
    stops("a_stack_has_one_cpu", why, || {
        FakeCpu::boot(setup(2), main);
    })
}
#[test]
fn a_stack_has_one_thread() {
    fn main(_: &'static BootRecord, _: CpuId) -> ! {
        beside_a_thread(|_| {
            // SAFETY: none. That's the mistake.
            FakeCpu::prepare_stack(&mut unsafe { stack(0) }, comes_back_once, 0);
        })
    }
    let why = "somebody is still on the stack that a new thread gets";
    stops("a_stack_has_one_thread", why, || {
        FakeCpu::boot(setup(2), main);
    })
}
