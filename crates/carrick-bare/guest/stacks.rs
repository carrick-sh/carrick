//! How deep a CPU has ever used the two stacks that are its own.
use crate::support::*;
use carrick_arch::*;
use carrick_bare::TRAP_STACK;
use carrick_wire::MAX_CPUS;

/// What both CPU layers have for each CPU, from the bottom: a page of nothing, two for traps, nothing, and the
/// stack that it starts on. The tests run on that one.
const PLACE: usize = 2 * KernelStack::LEN;
const TRAP_END: usize = 3 * PAGE;
/// What a function may use below its own lowest variable, and an interrupt that comes just then.
const MORE: usize = 1024;

/// How deep a CPU has been: on the stack that it starts on, and on the one for traps.
#[derive(Clone, Copy, Debug)]
struct Been {
    start: usize,
    trap: usize,
}
impl Been {
    /// Does the CPU layer say so too?
    fn check(self, cpu: CpuId) {
        let StackUse { deepest, len } = A::own_stack_use(cpu);
        let right = if len == TRAP_STACK {
            deepest == self.trap && self.trap * 2 >= self.start
        } else {
            len == KernelStack::LEN
                && (self.start..self.start + MORE).contains(&deepest)
                && deepest >= self.trap * 2
        };
        assert!(right, "{deepest} of {len} on {cpu:?}, after {self:?}");
    }
}
/// What each CPU says of itself, once it goes no deeper.
static ALL: [[AtomicU64; 2]; MAX_CPUS] = [const { [const { AtomicU64::new(0) }; 2] }; MAX_CPUS];
static TOLD: AtomicU32 = AtomicU32::new(0);

/// Each CPU uses one of its two stacks down to some depth, again and again. Then the CPU layer says the
/// greatest depth so far, of the fuller stack. In the end each CPU asks about all of them.
pub fn are_measured(cx: &mut Cx) {
    let place = address(&*cx) / PLACE * PLACE;
    let top = place + PLACE;
    let fresh = A::own_stack_use(cx.cpu);
    assert!(
        (1..PAGE).contains(&fresh.deepest),
        "nobody has filled this CPU's stacks: {fresh:?}"
    );
    // Up to 11 KiB, or 5.5 of the trap stack: no deeper than STACK allows. Four CPUs in a row go to different
    // depths, so that none can pass for another.
    let most = PAGE + (cx.cpu.0 as usize % 4 + 1) * (MORE + 768);
    // All that this test itself needs is less than that.
    let mut been = Been {
        start: top - go_down(top - PAGE),
        trap: 0,
    };
    for _ in 0..cx.rounds() {
        if cx.chance.below(2) == 0 {
            let depth = PAGE + cx.chance.below((most - PAGE) as u64) as usize;
            been.start = been.start.max(top - go_down(top - depth));
        } else {
            let words = (most / 2 - 1024) / 8;
            let depth = 1024 + cx.chance.below(words as u64) as usize * 8;
            // SAFETY: this CPU's trap stack. An interrupt may be on it, but never so deep.
            unsafe { ((place + TRAP_END - depth) as *mut u64).write_volatile(0) };
            been.trap = been.trap.max(depth);
        }
        been.check(cx.cpu);
        cx.bump_done();
    }
    been.start = been.start.max(top - go_down(top - most));
    let told = &ALL[cx.cpu.0 as usize];
    told[0].store(been.start as u64, Relaxed);
    told[1].store(been.trap as u64, Relaxed);
    TOLD.fetch_add(1, AcqRel);
    while TOLD.load(Acquire) < cx.cpus {
        core::hint::spin_loop();
    }
    for (id, told) in (0..cx.cpus).zip(&ALL) {
        let [start, trap] = told.each_ref().map(|depth| depth.load(Relaxed) as usize);
        Been { start, trap }.check(CpuId(id));
    }
}
/// The last CPU goes deeper than STACK allows, and comes back as if nothing had happened. What the first CPU
/// looks at after every test has to notice.
pub fn control_too_full(cx: &mut Cx) {
    if cx.cpu.0 == cx.cpus - 1 {
        let top = address(&*cx).next_multiple_of(PLACE);
        go_down(top - 13 * 1024);
    }
    cx.record_done(cx.rounds());
}
/// Where in RAM the trap stack of the CPU is that `cx` belongs to. Its pages are neighbours there too.
pub fn trap_stack(cx: &Cx) -> u64 {
    let lowest = address(cx) / PLACE * PLACE + TRAP_END - TRAP_STACK;
    let first = frame_behind(lowest);
    assert_eq!(frame_behind(lowest + TRAP_STACK - PAGE), Frame(first.0 + 1));
    first.0 * PAGE as u64
}
/// Uses this stack down to `to`, or a little further. Returns the lowest address that it has written to.
#[inline(never)]
fn go_down(to: usize) -> usize {
    let mut here = [0u64; 16];
    let here = core::hint::black_box(&mut here);
    let lowest = address(here);
    if lowest <= to {
        return lowest;
    }
    // `min` comes after the call, so each call has a frame of its own.
    go_down(to).min(lowest)
}
fn address<T>(of: &T) -> usize {
    (&raw const *of).addr()
}
