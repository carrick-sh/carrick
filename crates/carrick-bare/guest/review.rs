//! Review probes for #4433: where a stack is, a flush that this CPU needs itself, and a broken law.
use crate::support::*;
use carrick_arch::*;
use carrick_wire::check;
use core::cell::UnsafeCell;

const STEP: usize = 2 * KernelStack::LEN;

/// `stack_at` against `map_stack`, at the first place, at both edges of a table, and at the last.
pub fn stack_at_is_where_map_stack_put_it(cx: &mut Cx) {
    if cx.cpu != FIRST {
        return cx.record_done(1);
    }
    for place in [
        0,
        1,
        62,
        63,
        64,
        127,
        128,
        A::STACKS - 65,
        A::STACKS - 64,
        A::STACKS - 1,
    ] {
        let stack = new_stack(place);
        assert_eq!(A::stack_at(place), stack.lowest(), "place {place}");
        let at = A::stack_at(place).cast::<u64>();
        for i in 0..KernelStack::LEN / 8 {
            // SAFETY: mapped just now, and nobody runs on it.
            unsafe {
                assert_eq!(at.add(i).read_volatile(), 0, "place {place}: not new");
                at.add(i).write_volatile(KernelStack::UNUSED);
                assert_eq!(at.add(i).read_volatile(), KernelStack::UNUSED);
            }
        }
    }
    let at = |place| A::stack_at(place).as_ptr() as usize;
    for place in 1..A::STACKS {
        assert_eq!(at(place) - at(place - 1), STEP, "place {place}");
    }
    cx.shared.out[0].store(at(0) as u64, Relaxed);
    cx.shared.out[1].store(at(A::STACKS - 1) as u64, Relaxed);
    cx.record_done(cx.rounds());
}

/// Touches the byte below a stack. 1: the first place. 2: the last. 3: one place past the last.
pub fn below_a_stack_is_nothing(cx: &mut Cx) {
    if cx.cpu != FIRST {
        return;
    }
    let _ = (new_stack(0), new_stack(A::STACKS - 1));
    let at = match cx.rounds() {
        1 => A::stack_at(0).as_ptr() as usize - 1,
        2 => A::stack_at(A::STACKS - 1).as_ptr() as usize - 1,
        _ => A::stack_at(A::STACKS).as_ptr() as usize,
    };
    cx.shared.out[0].store(at as u64, Relaxed);
    // SAFETY: none. It has to fault.
    unsafe { (at as *mut u8).write_volatile(1) };
    panic!("{at:#x} is mapped");
}

const OWN_VA: u64 = 0x57_0000_0000;
const MOST: usize = 600;
/// One CPU changes pages that it has just used itself, flushes them as one range, and looks again.
/// No other row reads through a range on the CPU that flushes it.
pub fn a_cpu_flushes_its_own_range(cx: &mut Cx) {
    own(cx, true)
}
pub fn control_own_range_not_flushed(cx: &mut Cx) {
    own(cx, false)
}
fn own(cx: &mut Cx, flush: bool) {
    if cx.cpu != FIRST {
        return cx.record_done(1);
    }
    const RO: Rights = Rights {
        write: false,
        execute: false,
    };
    let space = Space::new();
    let frames: [Frame; 2] = core::array::from_fn(|n| {
        let frame = new_frame();
        // SAFETY: a new frame.
        unsafe { A::window(frame).cast::<AtomicU32>().as_ref() }.store(n as u32, Release);
        frame
    });
    let at = |page: usize| OWN_VA + (page * PAGE) as u64;
    for page in 0..MOST {
        space.map(at(page), frames[0], RO);
    }
    space.activate();
    for round in 1..=cx.rounds() {
        // Both leaves change their way at a number of pages: 32 on x86-64, 512 on arm64.
        for pages in [1, 2, 3, 31, 32, 33, 511, 512, 600] {
            // On arm64 the walk may not see a new entry at once, and then it refuses. An old
            // translation doesn't refuse: it answers.
            let read = |page| {
                loop {
                    if let Ok(got) = A::user_u32(user(at(page)), UserOp::Load) {
                        return got;
                    }
                    core::hint::spin_loop();
                }
            };
            let was = read(0);
            for page in 0..pages {
                assert_eq!(read(page), was, "round {round}, {pages} pages");
            }
            let new = 1 - was;
            let range = VaRange {
                start: user(at(0)),
                pages: Pages(pages),
            };
            for page in 0..pages {
                space.unmap_entry(at(page));
            }
            if flush {
                A::flush(space.root(), range).wait();
            }
            for page in 0..pages {
                space.map(at(page), frames[new as usize], RO);
            }
            for page in 0..pages {
                let got = read(page);
                assert_eq!(got, new, "stale: round {round}, page {page} of {pages}");
            }
            // The rest follows, so that every page says the same at the start of the next turn.
            for page in pages..MOST {
                space.map(at(page), frames[new as usize], RO);
            }
            A::activate_kernel();
            space.activate();
        }
        cx.record_done(round);
    }
}

struct Home(UnsafeCell<SavedSp>);
// SAFETY: only CPU 0 uses it.
unsafe impl Sync for Home {}
static HOME: Home = Home(UnsafeCell::new(SavedSp(0)));
/// The stack that the panic handler measures, or 0.
pub static MEASURE: AtomicU64 = AtomicU64::new(0);
pub static BEFORE: AtomicU64 = AtomicU64::new(0);

/// Stops on a kernel stack that was filled as `Stacks` will fill it.
pub fn a_broken_law_reaches_the_host(cx: &mut Cx) {
    if cx.cpu != FIRST {
        return;
    }
    let place = 200;
    let mut stack = new_stack(place);
    let at = A::stack_at(place).cast::<u64>();
    for i in 0..KernelStack::LEN / 8 {
        // SAFETY: mapped just now, and nobody runs on it.
        unsafe { at.add(i).write_volatile(KernelStack::UNUSED) };
    }
    MEASURE.store(at.as_ptr() as u64, Release);
    let to = A::prepare_stack(&mut stack, broken, cx.rounds() as usize);
    // SAFETY: only CPU 0 touches `HOME`, and the stack is new.
    unsafe { A::switch(HOME.0.get(), to) };
}
extern "C" fn broken(how: usize) -> ! {
    BEFORE.store(deepest(), Relaxed);
    match how {
        1 => check(core::hint::black_box(false), "R1: a law of its own"),
        2 => {
            carrick_wire::must(core::hint::black_box(None::<u32>), "R2: something is there");
        }
        _ => carrick_wire::stop("R3: it stops"),
    }
    unreachable!("it went on")
}
/// How much of the measured stack was ever used.
pub fn deepest() -> u64 {
    let at = MEASURE.load(Acquire) as *const u64;
    if at.is_null() {
        return 0;
    }
    let mut unused = 0;
    // SAFETY: a whole stack, mapped for ever.
    while unused < KernelStack::LEN / 8
        && unsafe { at.add(unused).read_volatile() } == KernelStack::UNUSED
    {
        unused += 1;
    }
    (KernelStack::LEN - 8 * unused) as u64
}
