//! Kernel threads on a fake CPU, and how a whole kernel starts and ends there.
//!
//! Each kernel stack has a host thread, which never ends and doesn't use the stack's own memory. `switch`
//! gives the CPU to the host thread that it names, and waits until this one gets a CPU again. If the
//! stack is prepared for another thread, its host thread is still waiting in the last one's `switch`, and
//! starts the new life from there.
use super::{FakeCpu, HERE, Machine, Setup, here, machine};
use carrick_arch::*;
use carrick_machine::{CpuCount, HostFacts, KernelFile, Start};
use carrick_wire::{BootRecord, wrong};
use std::{
    cell::Cell,
    num::NonZeroU64,
    ptr,
    sync::{Condvar, Mutex, MutexGuard},
    thread,
};

#[derive(Default)]
pub(super) struct Threads(Mutex<Vec<&'static HostThread>>);
struct HostThread {
    number: usize,
    /// Where its kernel stack begins. A CPU's first thread has none.
    stack: Option<usize>,
    now: Mutex<Now>,
    goes_on: Condvar,
}
struct Now {
    /// How often it was saved. A [`SavedSp`] is good for one return, so each has another number.
    saves: usize,
    state: State,
}
enum State {
    OnACpu,
    /// Whoever switches to it starts a new life, or comes back from its own `switch`.
    Saved(Option<Life>),
    Given(CpuId, Option<Life>),
}
#[derive(Clone, Copy)]
struct Life {
    entry: extern "C" fn(usize) -> !,
    arg: usize,
}

/// Address space for a host thread. Each life leaves something there, because nothing ever returns.
const ROOM: usize = 64 << 20;
/// A thread that starts must have so much left.
const ENOUGH: usize = 2 << 20;

std::thread_local! {
    static ME: Cell<Option<&'static HostThread>> = const { Cell::new(None) };
    /// Where this host thread's stack begins.
    static TOP: Cell<usize> = const { Cell::new(0) };
}

impl Threads {
    fn all(&self) -> MutexGuard<'_, Vec<&'static HostThread>> {
        self.0.lock().expect("a panic ends the process")
    }
    fn add(&self, stack: Option<usize>, state: State) -> &'static HostThread {
        let mut all = self.all();
        let new: &HostThread = Box::leak(Box::new(HostThread {
            number: all.len() + 1,
            stack,
            now: Mutex::new(Now { saves: 0, state }),
            goes_on: Condvar::new(),
        }));
        all.push(new);
        new
    }
}
impl HostThread {
    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().expect("a panic ends the process")
    }
    /// From here on somebody may switch to it.
    fn save(&self, life: Option<Life>) -> SavedSp {
        let mut now = self.now();
        now.saves += 1;
        now.state = State::Saved(life);
        SavedSp(now.saves << 32 | self.number)
    }
    /// The machine stops if that isn't where the thread was left, as a real CPU would run into nonsense.
    fn give(&self, saved: SavedSp, cpu: CpuId) {
        let mut now = self.now();
        let State::Saved(life) = now.state else {
            panic!("a CPU switches to a stack that another one is on")
        };
        let same = saved.0 >> 32 == now.saves;
        assert!(same, "a CPU switches to where a thread was before");
        now.state = State::Given(cpu, life);
        self.goes_on.notify_one()
    }
    /// Waits for a CPU. Returns to whoever switched away, or never, if this is a new life.
    fn go_on(&self) {
        let waits = |now: &mut Now| !matches!(now.state, State::Given(..));
        let now = self.goes_on.wait_while(self.now(), waits);
        let mut now = now.expect("a panic ends the process");
        let State::Given(cpu, life) = now.state else {
            unreachable!("we have just waited for it")
        };
        now.state = State::OnACpu;
        drop(now);
        HERE.set(Some(cpu));
        if let Some(Life { entry, arg }) = life {
            let used = TOP.get().abs_diff(top());
            let enough = cfg!(miri) || used + ENOUGH < ROOM;
            assert!(
                enough,
                "a kernel stack had too many lives for a host thread"
            );
            entry(arg)
        }
    }
}
/// About where the running thread's stack is now.
fn top() -> usize {
    let here = 0_u8;
    ptr::from_ref(&here).addr()
}

/// # Safety
/// As [`Arch::switch`].
pub(super) unsafe fn switch(from: *mut SavedSp, to: SavedSp) {
    let machine = machine();
    let me = ME.get().unwrap_or_else(|| {
        let new = machine.threads.add(None, State::OnACpu);
        ME.set(Some(new));
        new
    });
    let cpu = here();
    let to_whom = to.0 as u32 as usize;
    let next = machine.threads.all().get(to_whom.wrapping_sub(1)).copied();
    let next = next.expect("a CPU switches to a stack that nobody prepared");
    // SAFETY: the caller's. Whoever has the CPU next says when somebody may read it.
    unsafe { from.write(me.save(None)) };
    next.give(to, cpu);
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
    let life = Some(Life { entry, arg });
    let threads = &machine().threads;
    let stack = Some(s.lowest().addr().get());
    let old = threads.all().iter().find(|old| old.stack == stack).copied();
    if let Some(old) = old {
        let left = matches!(old.now().state, State::Saved(_));
        assert!(
            left,
            "somebody is still on the stack that a new thread gets"
        );
        return old.save(if wrong!(TheOldLifeGoesOn) { None } else { life });
    }
    let new = threads.add(stack, State::Saved(None));
    let saved = new.save(life);
    let run = move || {
        ME.set(Some(new));
        TOP.set(top());
        new.go_on();
        unreachable!("a new thread begins with a life")
    };
    let name = format!("stack {}", new.number);
    let host = thread::Builder::new().name(name).stack_size(ROOM);
    host.spawn(run).expect("a host thread for each stack");
    saved
}

impl FakeCpu {
    /// Starts a machine as the loader and a CPU leaf do. Every CPU calls `main` at once, on a host thread of
    /// its own, and the record is in RAM with everything that it names. Returns when the first CPU halts.
    /// The others aren't stopped, so whoever looks at what they did waits for them first.
    pub fn boot(
        setup: Setup,
        main: fn(&'static BootRecord, CpuId) -> !,
    ) -> (HaltCode, &'static BootRecord) {
        let machine = Machine::new(&setup);
        let facts = HostFacts {
            // `now` counts nanoseconds.
            counter_hz: const { NonZeroU64::new(1_000_000_000).unwrap() },
            max_ram: setup.ram,
            images_base: Gpa(0),
            images_len: 0,
            platform: [0; 4],
        };
        let start = Start {
            cpus: CpuCount::new(setup.cpus).expect("a machine that can be"),
            facts: &facts,
            seed: [7; 32],
            own: 0,
        };
        let loaded = KernelFile::none().load(&machine.ram, &start);
        let at = loaded.expect("more RAM than a kernel begins with").entry;
        let at = FakeCpu::window(Frame(at.record / PAGE as u64));
        // SAFETY: the loader wrote it to the start of a page, and nobody writes there again.
        let record: &'static BootRecord = unsafe { at.cast().as_ref() };
        for id in (0..setup.cpus).map(CpuId) {
            let run = move || {
                HERE.set(Some(id));
                main(record, id)
            };
            let new = thread::Builder::new().name(format!("cpu {}", id.0));
            new.spawn(run).expect("a host thread for each CPU");
        }
        let power = machine
            .finished
            .wait_while(machine.power(), |power| power.halted.is_none());
        let halted = power.expect("a panic ends the process").halted;
        (halted.expect("we have just waited for it"), record)
    }
}
pub(super) fn halt(code: HaltCode) -> ! {
    let machine = machine();
    machine.power().halted.get_or_insert(code);
    machine.finished.notify_one();
    loop {
        thread::park()
    }
}
pub(super) fn doorbell() {
    todo!("T6: a host for the kernel")
}
