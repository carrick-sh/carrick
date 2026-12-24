//! Exhaustive state-space model driving `carrick_cpu_x86::flush_protocol` directly.
//!
//! Because both `cpu::spaces` and this test execute the exact functions in `flush_protocol`,
//! changing any step order in production code breaks this test directly.
use carrick_cpu_x86::flush_protocol::{self, FlushOps, Whose};
use carrick_wire::MAX_CPUS;
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
};

const READER: usize = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Trace {
    /// Recorded results for operations executed so far in the current function call.
    values: [u8; 8],
    len: u8,
}
impl Trace {
    const EMPTY: Trace = Trace {
        values: [0; 8],
        len: 0,
    };
    fn get(&self, idx: usize) -> Option<u64> {
        (idx < self.len as usize).then(|| u64::from(self.values[idx]))
    }
    fn push(&mut self, val: u64) {
        self.values[self.len as usize] = u8::try_from(val).expect("model value fits in u8");
        self.len += 1;
    }
    fn clear(&mut self) {
        *self = Self::EMPTY;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ReaderOp {
    Idle,
    Arrive(u64),
    Answer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum AskerOp {
    Unmap,
    Start,
    Wait { asked: u64, number: u64 },
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Reader {
    next: u64,
    active: u64,
    seen: u64,
    cr3: u64,
    /// Bit `a` is set if asker `a`'s unmap happened while `cr3 == space(a)` and has not been
    /// flushed since.
    tlb_stale: u8,
    pending_ipi: bool,
    /// `0` = running, `1` = parked, `3` = parked with host flush requested.
    parked: u8,
    masked: bool,
    op: ReaderOp,
    trace: Trace,
    /// An arrival that an interrupt cut into, because nothing masked it.
    outer: Option<(u64, Trace)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Asker {
    id: usize,
    whose: Whose,
    op: AskerOp,
    trace: Trace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct State<const N: usize> {
    asked: u64,
    reader: Reader,
    askers: [Asker; N],
}

struct Paused;

/// Replays `trace.values` for earlier ops, executes the next single op against `state`, appends
/// its result, and pauses.
struct Replay<'a, const N: usize> {
    state: RefCell<&'a mut State<N>>,
    trace: RefCell<&'a mut Trace>,
    cursor: RefCell<usize>,
    /// Set when `wait_hint()` is reached so the caller resets the wait trace instead of growing it.
    reset_trace: RefCell<bool>,
}
impl<'a, const N: usize> Replay<'a, N> {
    fn new(state: &'a mut State<N>, trace: &'a mut Trace) -> Self {
        Replay {
            state: RefCell::new(state),
            trace: RefCell::new(trace),
            cursor: RefCell::new(0),
            reset_trace: RefCell::new(false),
        }
    }
    fn step(&self, f: impl FnOnce(&mut State<N>) -> u64) -> Result<u64, Paused> {
        let idx = *self.cursor.borrow();
        *self.cursor.borrow_mut() = idx + 1;
        if let Some(cached) = self.trace.borrow().get(idx) {
            return Ok(cached);
        }
        let val = f(&mut self.state.borrow_mut());
        self.trace.borrow_mut().push(val);
        Err(Paused)
    }
}
impl<const N: usize> FlushOps for Replay<'_, N> {
    type Yield = Paused;

    fn mask(&self) {
        self.state.borrow_mut().reader.masked = true;
    }
    fn unmask(&self) {
        self.state.borrow_mut().reader.masked = false;
    }
    fn load_asked(&self) -> Result<u64, Paused> {
        self.step(|s| s.asked)
    }
    fn fetch_add_asked(&self) -> Result<u64, Paused> {
        self.step(|s| {
            let old = s.asked;
            s.asked += 1;
            old
        })
    }
    fn load_next(&self, _cpu: usize) -> Result<u64, Paused> {
        self.step(|s| s.reader.next)
    }
    fn store_next(&self, _cpu: usize, space: u64) -> Result<(), Paused> {
        self.step(|s| {
            s.reader.next = space;
            0
        })
        .map(drop)
    }
    fn load_active(&self, _cpu: usize) -> Result<u64, Paused> {
        self.step(|s| s.reader.active)
    }
    fn store_active(&self, _cpu: usize, space: u64) -> Result<(), Paused> {
        self.step(|s| {
            s.reader.active = space;
            0
        })
        .map(drop)
    }
    fn load_seen(&self, _cpu: usize) -> Result<u64, Paused> {
        self.step(|s| s.reader.seen)
    }
    fn store_seen(&self, _cpu: usize, num: u64) -> Result<(), Paused> {
        self.step(|s| {
            s.reader.seen = num;
            0
        })
        .map(drop)
    }
    fn load_table(&self, space: u64) -> Result<(), Paused> {
        self.step(|s| {
            s.reader.cr3 = space;
            s.reader.tlb_stale = 0;
            0
        })
        .map(drop)
    }
    fn reload_current_table(&self) -> Result<(), Paused> {
        self.step(|s| {
            s.reader.tlb_stale = 0;
            0
        })
        .map(drop)
    }
    fn flush_local(&self) {
        panic!("model runs askers on distinct CPUs from the reader");
    }
    fn flush_if_parked(&self, _cpu: usize) -> Result<bool, Paused> {
        self.step(|s| match s.reader.parked {
            0 => 0,
            1 => {
                s.reader.parked = 3;
                1
            }
            3 => 1,
            other => panic!("unexpected parked state {other}"),
        })
        .map(|v| v != 0)
    }
    fn send_flush_ipi(&self, mask: u64) -> Result<(), Paused> {
        self.step(|s| {
            if mask & (1 << READER) != 0 {
                s.reader.pending_ipi = true;
            }
            0
        })
        .map(drop)
    }
    fn wait_hint(&self) -> Result<(), Paused> {
        *self.reset_trace.borrow_mut() = true;
        Err(Paused)
    }
}

fn check_model<const N: usize>(all: [Whose; N]) -> Result<usize, String> {
    // Note: `load_seen` / `load_next` / `load_active` inside `wait_flush` can spin; keep `Copy`
    // traces compact and use `max_space` so symmetric unused spaces are not duplicated.
    let space = |whose: &Whose| match whose {
        Whose::Space(space) => *space,
        // The kernel's own table is one too.
        Whose::Kernel => 1,
    };
    let max_space = all.iter().map(space).max().unwrap_or(1);
    let init = State {
        asked: 0,
        reader: Reader {
            next: 0,
            active: 0,
            seen: 0,
            cr3: 0,
            tlb_stale: 0,
            pending_ipi: false,
            parked: 0,
            masked: false,
            op: ReaderOp::Idle,
            trace: Trace::EMPTY,
            outer: None,
        },
        askers: core::array::from_fn(|i| Asker {
            id: i + 1,
            whose: all[i],
            op: AskerOp::Unmap,
            trace: Trace::EMPTY,
        }),
    };

    let mut seen: HashMap<State<N>, usize> = HashMap::new();
    let mut states: Vec<State<N>> = Vec::new();
    let mut reverse_edges: Vec<Vec<usize>> = Vec::new();
    let mut queue = VecDeque::new();

    seen.insert(init, 0);
    states.push(init);
    reverse_edges.push(Vec::new());
    queue.push_back(0usize);

    while let Some(id) = queue.pop_front() {
        let s = states[id];

        // Safety: once an asker finishes `wait_flush`, the reader cannot run with a stale entry
        // (`parked == 3` forces KVM to flush before re-entering the guest).
        for (a, asker) in s.askers.iter().enumerate() {
            if asker.op == AskerOp::Done
                && s.reader.parked != 3
                && s.reader.tlb_stale & (1 << a) != 0
            {
                return Err(format!(
                    "safety violation for asker {a} ({:?}): {s:?}",
                    asker.whose
                ));
            }
        }

        let (mut sure, mut maybe) = (Vec::with_capacity(6), Vec::with_capacity(4));
        push_host_steps(
            &s,
            if s.reader.parked == 0 {
                &mut maybe
            } else {
                &mut sure
            },
        );
        push_reader_steps(&s, max_space, &mut sure, &mut maybe);
        for a in 0..N {
            push_asker_steps(&s, a, &mut sure);
        }
        let nexts = sure
            .into_iter()
            .map(|n| (n, true))
            .chain(maybe.into_iter().map(|n| (n, false)));
        for (ns, sure) in nexts {
            let nid = match seen.get(&ns) {
                Some(&existing) => existing,
                None => {
                    let nid = states.len();
                    seen.insert(ns, nid);
                    states.push(ns);
                    reverse_edges.push(Vec::new());
                    queue.push_back(nid);
                    nid
                }
            };
            if sure {
                reverse_edges[nid].push(id);
            }
        }
    }

    // Liveness: from every reachable state, all askers finish by steps that are sure to come. The
    // reader may stay where it is for ever, so a new arrival or a park doesn't count.
    let mut can_finish = vec![false; states.len()];
    let mut rev_q = VecDeque::new();
    for (id, s) in states.iter().enumerate() {
        if s.askers.iter().all(|a| a.op == AskerOp::Done) {
            can_finish[id] = true;
            rev_q.push_back(id);
        }
    }
    while let Some(nid) = rev_q.pop_front() {
        for &pred in &reverse_edges[nid] {
            if !can_finish[pred] {
                can_finish[pred] = true;
                rev_q.push_back(pred);
            }
        }
    }
    if let Some((bad, _)) = can_finish.iter().enumerate().find(|(_, ok)| !**ok) {
        return Err(format!(
            "liveness violation (cannot finish): {:?}",
            states[bad]
        ));
    }

    Ok(states.len())
}

fn push_host_steps<const N: usize>(s: &State<N>, out: &mut Vec<State<N>>) {
    let mut ns = *s;
    if s.reader.parked == 0 {
        ns.reader.parked = 1;
    } else {
        if s.reader.parked == 3 {
            ns.reader.tlb_stale = 0;
        }
        ns.reader.parked = 0;
    }
    out.push(ns);
}

fn push_reader_steps<const N: usize>(
    s: &State<N>,
    max_space: u64,
    out: &mut Vec<State<N>>,
    maybe: &mut Vec<State<N>>,
) {
    if s.reader.parked != 0 {
        return;
    }
    match s.reader.op {
        ReaderOp::Idle => {
            if s.reader.pending_ipi && !s.reader.masked {
                let mut ns = *s;
                ns.reader.pending_ipi = false;
                ns.reader.op = ReaderOp::Answer;
                ns.reader.trace.clear();
                out.push(ns);
            }
            for target in 0..=max_space {
                let mut ns = *s;
                ns.reader.op = ReaderOp::Arrive(target);
                ns.reader.trace.clear();
                maybe.push(ns);
            }
        }
        ReaderOp::Arrive(target) => {
            if s.reader.pending_ipi && !s.reader.masked {
                let mut ns = *s;
                ns.reader.pending_ipi = false;
                ns.reader.outer = Some((target, ns.reader.trace));
                ns.reader.op = ReaderOp::Answer;
                ns.reader.trace.clear();
                out.push(ns);
            }
            let mut ns = *s;
            let mut trace = ns.reader.trace;
            let res = {
                let ops = Replay::new(&mut ns, &mut trace);
                flush_protocol::arrive(&ops, READER, target)
            };
            match res {
                Err(Paused) => ns.reader.trace = trace,
                Ok(()) => {
                    ns.reader.op = ReaderOp::Idle;
                    ns.reader.trace.clear();
                }
            }
            out.push(ns);
        }
        ReaderOp::Answer => {
            let mut ns = *s;
            let mut trace = ns.reader.trace;
            let res = {
                let ops = Replay::new(&mut ns, &mut trace);
                flush_protocol::answer(&ops, READER)
            };
            match res {
                Err(Paused) => ns.reader.trace = trace,
                Ok(()) => {
                    if let Some((target, trace)) = ns.reader.outer.take() {
                        ns.reader.op = ReaderOp::Arrive(target);
                        ns.reader.trace = trace;
                    } else {
                        ns.reader.op = ReaderOp::Idle;
                        ns.reader.trace.clear();
                    }
                }
            }
            out.push(ns);
        }
    }
}

fn push_asker_steps<const N: usize>(s: &State<N>, a: usize, out: &mut Vec<State<N>>) {
    let whose = s.askers[a].whose;
    let asker_id = s.askers[a].id;
    match s.askers[a].op {
        AskerOp::Unmap => {
            let mut ns = *s;
            let may = match whose {
                Whose::Space(space) => ns.reader.cr3 == space,
                // Not before its first arrival, because until then it has been on none of these stacks.
                Whose::Kernel => ns.reader.cr3 != 0,
            };
            if may {
                ns.reader.tlb_stale |= 1 << a;
            }
            ns.askers[a].op = AskerOp::Start;
            ns.askers[a].trace.clear();
            out.push(ns);
        }
        AskerOp::Start => {
            let mut ns = *s;
            let mut trace = ns.askers[a].trace;
            let res = {
                let ops = Replay::new(&mut ns, &mut trace);
                flush_protocol::start_flush(&ops, asker_id, whose, 1)
            };
            match res {
                Err(Paused) => ns.askers[a].trace = trace,
                Ok((asked, number)) => {
                    ns.askers[a].op = AskerOp::Wait { asked, number };
                    ns.askers[a].trace.clear();
                }
            }
            out.push(ns);
        }
        AskerOp::Wait { asked, number } => {
            let mut ns = *s;
            let mut trace = ns.askers[a].trace;
            let (res, reset) = {
                let ops = Replay::new(&mut ns, &mut trace);
                let res = flush_protocol::wait_flush(&ops, whose, asked, number, 1);
                (res, *ops.reset_trace.borrow())
            };
            match res {
                Err(Paused) if reset => {
                    ns.askers[a].trace.clear();
                }
                Err(Paused) => ns.askers[a].trace = trace,
                Ok(()) => {
                    ns.askers[a].op = AskerOp::Done;
                    ns.askers[a].trace.clear();
                }
            }
            out.push(ns);
        }
        AskerOp::Done => {}
    }
}

#[test]
fn flush_protocol_holds_for_one_and_two_askers() {
    let [first, second] = [1, 2].map(Whose::Space);
    let one = check_model([first]).expect("one asker must hold");
    let same = check_model([first, first]).expect("two askers on one space must hold");
    let diff = check_model([first, second]).expect("two askers on two spaces must hold");
    println!("flush_model states (direct flush_protocol): one={one} same={same} diff={diff}");
    assert!(one > 0 && same > 0 && diff > 0);
}

/// The same for the kernel's stacks, which every CPU has after its first arrival.
#[test]
fn a_flush_of_the_stacks_leaves_nobody_out() {
    let one = check_model([Whose::Kernel]).expect("one asker must hold");
    let both = check_model([Whose::Kernel, Whose::Space(2)]).expect("a program's beside it");
    println!("flush_model states: stacks={one}, beside a program's={both}");
}

/// The model above has one reader. Here every other CPU has the space, and there are as many as there may be. All
/// but one of them answer once the flush has looked, and that one after the next look. Each has its turn at being
/// the last. So if a flush doesn't wait for one of them, whichever it is, that shows in its turn.
#[test]
fn a_flush_waits_for_every_reader() {
    use std::{cell::Cell, convert::Infallible};
    const SPACE: u64 = 1;
    struct Readers {
        seen: [Cell<u64>; MAX_CPUS],
        told: Cell<u64>,
        last: usize,
        others_have_answered: Cell<bool>,
    }
    impl FlushOps for Readers {
        type Yield = Infallible;
        fn mask(&self) {}
        fn unmask(&self) {}
        fn load_asked(&self) -> Result<u64, Infallible> {
            Ok(0)
        }
        fn fetch_add_asked(&self) -> Result<u64, Infallible> {
            Ok(0)
        }
        fn load_next(&self, _: usize) -> Result<u64, Infallible> {
            Ok(0)
        }
        fn store_next(&self, _: usize, _: u64) -> Result<(), Infallible> {
            unreachable!()
        }
        fn load_active(&self, cpu: usize) -> Result<u64, Infallible> {
            Ok(if cpu == 0 { 0 } else { SPACE })
        }
        fn store_active(&self, _: usize, _: u64) -> Result<(), Infallible> {
            unreachable!()
        }
        fn load_seen(&self, cpu: usize) -> Result<u64, Infallible> {
            Ok(self.seen[cpu].get())
        }
        fn store_seen(&self, _: usize, _: u64) -> Result<(), Infallible> {
            unreachable!()
        }
        fn load_table(&self, _: u64) -> Result<(), Infallible> {
            unreachable!()
        }
        fn reload_current_table(&self) -> Result<(), Infallible> {
            unreachable!()
        }
        fn flush_local(&self) {
            unreachable!()
        }
        fn flush_if_parked(&self, _: usize) -> Result<bool, Infallible> {
            Ok(false)
        }
        fn send_flush_ipi(&self, mask: u64) -> Result<(), Infallible> {
            self.told.set(mask);
            Ok(())
        }
        fn wait_hint(&self) -> Result<(), Infallible> {
            let last = self.others_have_answered.replace(true);
            let now = (1..MAX_CPUS).filter(|cpu| (*cpu == self.last) == last);
            now.for_each(|cpu| self.seen[cpu].set(1));
            Ok(())
        }
    }
    let both = [Whose::Space(SPACE), Whose::Kernel];
    for (whose, last) in both
        .into_iter()
        .flat_map(|w| (1..MAX_CPUS).map(move |n| (w, n)))
    {
        let readers = Readers {
            seen: [const { Cell::new(0) }; MAX_CPUS],
            told: Cell::new(0),
            last,
            others_have_answered: Cell::new(false),
        };
        let Ok((asked, number)) = flush_protocol::start_flush(&readers, 0, whose, MAX_CPUS);
        let all = (!1, !1, 1);
        assert_eq!(
            (readers.told.get(), asked, number),
            all,
            "it didn't ask every CPU"
        );
        let Ok(()) = flush_protocol::wait_flush(&readers, whose, asked, number, MAX_CPUS);
        let seen = readers.seen[last].get();
        assert_eq!(
            seen, 1,
            "it went on before all had answered: CPU {last} hadn't"
        );
    }
}
