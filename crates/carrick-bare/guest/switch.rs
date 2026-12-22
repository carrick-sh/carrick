//! Kernel threads that switch, and move from CPU to CPU.
use crate::support::*;
use carrick_arch::*;
use core::{array, cell::UnsafeCell};

const THREADS: usize = 5;
/// Where each thread's stack pointer is while nobody runs it, and zero while somebody does.
static PARKED: [AtomicU64; THREADS] = [const { AtomicU64::new(0) }; THREADS];
static DONE: AtomicU64 = AtomicU64::new(0);

/// One for each CPU, which nobody else touches.
struct Own {
    /// The loop that picks the next thread, while a thread runs.
    home: SavedSp,
    /// The thread that just left.
    left: SavedSp,
}
struct OwnCell(UnsafeCell<Own>);
// SAFETY: each CPU uses its own.
unsafe impl Sync for OwnCell {}
static OWN: [OwnCell; carrick_wire::MAX_CPUS] = [const {
    let zero = SavedSp(0);
    OwnCell(UnsafeCell::new(Own {
        home: zero,
        left: zero,
    }))
}; carrick_wire::MAX_CPUS];
fn own() -> *mut Own {
    OWN[A::cpu().id.0 as usize].0.get()
}

/// Threads keep every callee-saved register over a switch, whichever CPU runs them next, and
/// `load_extra`/`save_extra` round-trip vector state on the thread's own stack (`Arch::switch`
/// leaves vector state to the caller). One round is one switch to a thread.
pub fn keeps_registers(cx: &mut Cx) {
    if cx.cpu == FIRST {
        for (id, slot) in PARKED.iter().enumerate() {
            let mut stack = new_stack(id);
            let saved = A::prepare_stack(&mut stack, thread, id);
            slot.store(saved.0 as u64, Release);
        }
    }
    while DONE.load(Relaxed) < cx.rounds() as u64 {
        let id = cx.chance.below(THREADS as u64) as usize;
        let saved = PARKED[id].swap(0, Acquire);
        if saved == 0 {
            continue;
        }
        let own = own();
        // SAFETY: the swap gave us the thread. It comes back here, on this CPU, with `left` set.
        let left = unsafe {
            A::switch(&raw mut (*own).home, SavedSp(saved as usize));
            (*own).left
        };
        // Nobody is on its stack any more, so anybody may run it.
        PARKED[id].store(left.0 as u64, Release);
        let done = DONE.fetch_add(1, Relaxed) + 1;
        cx.shared.out[0].fetch_max(done, Relaxed);
        if let Ok(done) = u32::try_from(done) {
            cx.shared.done.fetch_max(done, Release);
        }
        // Somebody is always about to be interrupted.
        A::wake(CpuId(cx.chance.below(cx.cpus as u64) as u32));
        A::cpu().pending.swap(0, SeqCst);
    }
}

extern "C" fn thread(id: usize) -> ! {
    assert!(id < THREADS, "started with the wrong argument");
    let mut chance = Chance::new(id as u64);
    let mut extra = Extra::default();
    let here: [u64; 32] = array::from_fn(|_| chance.next());
    let copy = here;
    loop {
        programs::fill_extra(&mut extra, || chance.next());
        A::load_extra(&extra);
        let mut now = Extra::default();
        A::save_extra(&mut now);
        assert!(now == extra, "thread {id}: vector state doesn't come back");
        let own = own();
        // SAFETY: the loop that switched to us waits on this CPU, and nobody is on its stack.
        let wrong = unsafe {
            let (left, home) = (&raw mut (*own).left, (*own).home);
            programs::switch_with_full_registers(chance.next(), left, home)
        };
        assert_eq!(wrong, 0, "thread {id}: registers lost over a switch");
        assert_eq!(core::hint::black_box(here), copy, "thread {id}: its stack");
    }
}
