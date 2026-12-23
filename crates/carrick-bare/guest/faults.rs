//! Programs that fault on every CPU at once, and one lock around what repairs it.
use crate::support::*;
use carrick_arch::*;

const CODE: u64 = 0x58_0000_0000;
const SP: u64 = 0x58_0080_0000;
/// One page for each CPU.
const DATA: u64 = 0x58_0100_0000;
const RO: Rights = Rights {
    write: false,
    execute: false,
};
const RW: Rights = Rights { write: true, ..RO };
/// What all pages say before a program writes its zero.
const BEFORE: u32 = 0xaaaa_0001;

static SPACE: AtomicU64 = AtomicU64::new(0);
static LOCK: AtomicBool = AtomicBool::new(false);
/// How many faults there have been, in all rounds and on all CPUs.
static FAULTS: AtomicU64 = AtomicU64::new(0);

fn lock() {
    while LOCK.swap(true, Acquire) {
        core::hint::spin_loop();
    }
}
fn unlock() {
    LOCK.store(false, Release);
}
fn first_word(frame: Frame) -> &'static AtomicU32 {
    // SAFETY: nothing goes back, and all the kernel's uses are atomic.
    unsafe { A::window(frame).cast().as_ref() }
}

/// Returns once an interrupt has reached this CPU.
fn hear_an_interrupt() {
    // Or it would wait for ever.
    let on = programs::interrupts_are_on();
    assert!(on, "interrupts are masked after a fault");
    A::alarm(Some(A::now()));
    while A::cpu().pending.fetch_and(!CpuHead::ALARM, SeqCst) & CpuHead::ALARM == 0 {
        core::hint::spin_loop();
    }
}

/// A program writes to a page that it may only read. Its CPU takes the lock, copies the page, and
/// flushes the old one before it opens the lock, as a kernel does. The others have faulted too and
/// wait for the lock. They must answer the flush, or nobody goes on. In every round all CPUs come from
/// their faults before anyone may take the lock, so the first flush always finds all others there.
///
/// A hypervisor hides that deadlock: once it takes a waiting CPU off its core, nobody waits for its
/// answer. Then every round only takes long. So each CPU also sees for itself that interrupts reach it, and
/// wants an answer to its flush. That takes a host that runs two of our CPUs at once.
pub fn path_answers_a_flush(cx: &mut Cx) {
    assert!(cx.cpus >= 2, "nobody else is there to answer");
    if cx.cpu == FIRST {
        let (space, old) = (Space::new(), new_frame());
        first_word(old).store(BEFORE, Relaxed);
        space.map_code(CODE, programs::write_to_arg0(), 1);
        // Here, so that nobody else has to make tables.
        for cpu in 0..cx.cpus {
            space.map(page_of(CpuId(cpu)), old, RO);
        }
        let shared = new_bytes(size_of::<Space>()).cast::<Space>();
        // SAFETY: fresh memory of its own, which nobody frees.
        unsafe { shared.write(space) };
        SPACE.store(shared as u64, Release);
    }
    let space = loop {
        let addr = SPACE.load(Acquire);
        if addr != 0 {
            // SAFETY: the first CPU wrote it before it stored the address, and it lives forever.
            break unsafe { &*(addr as *const Space) };
        }
        core::hint::spin_loop();
    };
    space.activate();

    let at = page_of(cx.cpu);
    let entry = space.entry(user(at));
    let shared = entry.load(Acquire);
    let copy = new_frame();
    let own = Pte::encode(Entry::Page(copy, RW));
    let (me, cpus) = (cx.cpu, cx.cpus);
    let others = || (0..cpus).map(CpuId).filter(|&cpu| cpu != me);
    // The caller has the lock, so nobody else flushes. Says whether anybody answered.
    let replace = |new: u64| {
        let before = programs::skipped_parked();
        entry.store(Pte::encode(Entry::Absent), SeqCst);
        let range = VaRange {
            start: user(at),
            pages: Pages(1),
        };
        A::flush(space.root(), range).wait();
        entry.store(new, Release);
        A::publish_entries();
        programs::skipped_parked() - before < u64::from(cx.cpus) - 1
    };
    for round in 1..=u64::from(cx.rounds()) {
        let mut regs = Regs::start(user(CODE), user(SP));
        programs::set_arg0(&mut regs, at);
        let mut repaired = false;
        loop {
            match enter_user(&mut regs) {
                Trap::Syscall { .. } => break,
                Trap::PageFault { va, .. } if va == user(at) => {
                    assert!(!repaired, "it faulted again after the repair");
                    hear_an_interrupt();
                    FAULTS.fetch_add(1, SeqCst);
                    while FAULTS.load(SeqCst) < round * u64::from(cx.cpus) {
                        core::hint::spin_loop();
                    }
                    lock();
                    first_word(copy).store(BEFORE, Relaxed);
                    let mut unanswered = 0;
                    while !replace(own) {
                        // Somebody was running when it began. The host would have to park them all
                        // within microseconds, each time.
                        unanswered += 1;
                        assert!(unanswered < 10, "nobody answers a flush");
                        while others().all(programs::is_parked) {
                            core::hint::spin_loop();
                        }
                    }
                    unlock();
                    repaired = true;
                }
                trap @ (Trap::PageFault { .. } | Trap::Fault(_) | Trap::Pending) => {
                    panic!("{trap:?} instead of a fault at {at:#x}")
                }
            }
        }
        assert!(repaired, "it wrote to a page that it may only read");
        assert_eq!(first_word(copy).load(Acquire), 0, "it wrote elsewhere");
        lock();
        replace(shared);
        unlock();
        cx.bump_done();
    }
}
fn page_of(cpu: CpuId) -> u64 {
    DATA + u64::from(cpu.0) * PAGE as u64
}
