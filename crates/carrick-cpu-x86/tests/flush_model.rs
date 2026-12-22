//! Exhaustive state-space model of `src/cpu/spaces.rs` and `carrick_wire::x86::StealTime`.
//!
//! Covers one or two askers, one reader arriving/leaving spaces, flush IPIs (masked during
//! `arrive`), and host parking/unparking with `StealTime::flush_if_parked`. Asserts that:
//! 1. Once any asker finishes `wait()`, no reader still holds a stale translation for that unmap.
//! 2. From every reachable state, all askers can finish (no deadlock).
//! 3. Each planted protocol mistake violates the invariant.
use std::collections::{HashMap, VecDeque};

const NUM_SPACES: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Mistake {
    None,
    /// `has()` reads `active` before `next`.
    ActiveBeforeNext,
    /// `arrive()` omits `next = target`.
    NoNext,
    /// `arrive()` reads `ASKED` after reloading `CR3`.
    ReadAskedAfterLoad,
    /// `arrive()` clears `next = 0` before storing `active = target`.
    DropNextBeforeActive,
    /// `flush_if_parked()` skips a parked CPU without asking the host (`1` instead of `3`).
    SkipParkedWithoutHostFlush,
    /// Asker increments `ASKED` before removing the page-table entry.
    AskBeforeUnmap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ReaderPc {
    Idle,
    ArriveReadAsked { target: u8 },
    ArriveLoadCr3 { target: u8, local_seen: u8 },
    ArriveWriteSeen { target: u8, local_seen: u8 },
    ArriveWriteActive { target: u8 },
    ArriveClearNext,
    IpiLoadCr3 { local_seen: u8 },
    IpiWriteSeen { local_seen: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Reader {
    next: u8,
    active: u8,
    seen: u8,
    cr3: u8,
    /// Bit `a` is set if asker `a`'s unmap happened while `cr3 == space(a)` and has not been
    /// flushed since.
    tlb_stale: u8,
    /// Bitmask of pending flush IPIs (coalesced into one x2APIC vector).
    pending_ipi: bool,
    /// `0` = running, `1` = parked, `3` = parked and host asked to flush on unpark.
    parked: u8,
    pc: ReaderPc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum AskerPc {
    Start,
    AfterFirstStep { my_num: u8 },
    ScanReadFirst,
    ScanReadSecond { saw_first: bool },
    ScanCheckParked,
    Wait,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Asker {
    space: u8,
    my_num: u8,
    asked_reader: bool,
    pc: AskerPc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct State<const N: usize> {
    asked: u8,
    /// Bit `a` is set once asker `a` has removed the page-table entry for its space.
    unmapped: u8,
    reader: Reader,
    askers: [Asker; N],
}

fn check_model<const N: usize>(spaces: [u8; N], mistake: Mistake) -> Result<usize, String> {
    let init = State {
        asked: 0,
        unmapped: 0,
        reader: Reader {
            next: 0,
            active: 0,
            seen: 0,
            cr3: 0,
            tlb_stale: 0,
            pending_ipi: false,
            parked: 0,
            pc: ReaderPc::Idle,
        },
        askers: core::array::from_fn(|i| Asker {
            space: spaces[i],
            my_num: 0,
            asked_reader: false,
            pc: AskerPc::Start,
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

        // Safety invariant: no finished asker may leave a stale translation on a reader that can
        // run without the host flushing it first (`parked == 3` flushes before re-entry).
        for (a, asker) in s.askers.iter().enumerate() {
            if asker.pc == AskerPc::Done
                && s.reader.parked != 3
                && s.reader.tlb_stale & (1 << a) != 0
            {
                return Err(format!(
                    "safety violation for asker {a} (space {}): {s:?}",
                    asker.space
                ));
            }
        }

        let mut nexts = Vec::new();
        push_reader_steps(&s, mistake, &mut nexts);
        push_host_steps(&s, &mut nexts);
        for a in 0..N {
            push_asker_steps(&s, a, mistake, &mut nexts);
        }

        for ns in nexts {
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
            reverse_edges[nid].push(id);
        }
    }

    // Liveness: every reachable state must have a path to a state where all askers are `Done`.
    let mut can_finish = vec![false; states.len()];
    let mut rev_q = VecDeque::new();
    for (id, s) in states.iter().enumerate() {
        if s.askers.iter().all(|a| a.pc == AskerPc::Done) {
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
        out.push(ns);
    } else {
        // Host unparks the reader; if bit 1 (`ASKED`) was set via `flush_if_parked`, KVM flushes
        // the guest TLB before re-entering the guest.
        if s.reader.parked == 3 {
            ns.reader.tlb_stale = 0;
        }
        ns.reader.parked = 0;
        out.push(ns);
    }
}

fn push_reader_steps<const N: usize>(s: &State<N>, mistake: Mistake, out: &mut Vec<State<N>>) {
    // A parked CPU executes no guest instructions until the host unparks it.
    if s.reader.parked != 0 {
        return;
    }

    let r = s.reader;
    match r.pc {
        ReaderPc::Idle => {
            // An unmasked flush IPI fires before the next instruction.
            if r.pending_ipi {
                let mut ns = *s;
                ns.reader.pending_ipi = false;
                ns.reader.pc = ReaderPc::IpiLoadCr3 {
                    local_seen: s.asked,
                };
                out.push(ns);
            }
            // Start `arrive(target)` (kernel `0` or user space `1..=NUM_SPACES`).
            for target in 0..=NUM_SPACES {
                let mut ns = *s;
                if mistake == Mistake::NoNext {
                    ns.reader.pc = ReaderPc::ArriveReadAsked { target };
                } else {
                    ns.reader.next = target;
                    ns.reader.pc = if mistake == Mistake::ReadAskedAfterLoad {
                        ReaderPc::ArriveLoadCr3 {
                            target,
                            local_seen: 0,
                        }
                    } else {
                        ReaderPc::ArriveReadAsked { target }
                    };
                }
                out.push(ns);
            }
        }
        ReaderPc::ArriveReadAsked { target } => {
            let mut ns = *s;
            let local_seen = s.asked;
            ns.reader.pc = if mistake == Mistake::ReadAskedAfterLoad {
                ReaderPc::ArriveWriteSeen { target, local_seen }
            } else {
                ReaderPc::ArriveLoadCr3 { target, local_seen }
            };
            out.push(ns);
        }
        ReaderPc::ArriveLoadCr3 { target, local_seen } => {
            let mut ns = *s;
            ns.reader.cr3 = target;
            ns.reader.tlb_stale = 0;
            // Any unmap that already happened for `target` before this reload is reflected in the
            // new translation; unmaps happening later will set `tlb_stale`.
            ns.reader.pc = if mistake == Mistake::ReadAskedAfterLoad {
                ReaderPc::ArriveReadAsked { target }
            } else {
                ReaderPc::ArriveWriteSeen { target, local_seen }
            };
            out.push(ns);
        }
        ReaderPc::ArriveWriteSeen { target, local_seen } => {
            let mut ns = *s;
            ns.reader.seen = local_seen;
            if mistake == Mistake::DropNextBeforeActive {
                ns.reader.next = 0;
            }
            ns.reader.pc = ReaderPc::ArriveWriteActive { target };
            out.push(ns);
        }
        ReaderPc::ArriveWriteActive { target } => {
            let mut ns = *s;
            ns.reader.active = target;
            ns.reader.pc = if mistake == Mistake::DropNextBeforeActive {
                ReaderPc::Idle
            } else {
                ReaderPc::ArriveClearNext
            };
            out.push(ns);
        }
        ReaderPc::ArriveClearNext => {
            let mut ns = *s;
            ns.reader.next = 0;
            ns.reader.pc = ReaderPc::Idle;
            out.push(ns);
        }
        ReaderPc::IpiLoadCr3 { local_seen } => {
            let mut ns = *s;
            ns.reader.tlb_stale = 0;
            ns.reader.pc = ReaderPc::IpiWriteSeen { local_seen };
            out.push(ns);
        }
        ReaderPc::IpiWriteSeen { local_seen } => {
            let mut ns = *s;
            ns.reader.seen = local_seen;
            ns.reader.pc = ReaderPc::Idle;
            out.push(ns);
        }
    }
}

fn flush_if_parked(reader: &mut Reader, mistake: Mistake) -> bool {
    match reader.parked {
        0 => false,
        1 if mistake == Mistake::SkipParkedWithoutHostFlush => true,
        1 => {
            reader.parked = 3;
            true
        }
        3 => true,
        _ => unreachable!(),
    }
}

fn do_unmap<const N: usize>(ns: &mut State<N>, a: usize, space: u8) {
    ns.unmapped |= 1 << a;
    if ns.reader.cr3 == space {
        ns.reader.tlb_stale |= 1 << a;
    }
}

fn push_asker_steps<const N: usize>(
    s: &State<N>,
    a: usize,
    mistake: Mistake,
    out: &mut Vec<State<N>>,
) {
    let asker = s.askers[a];
    match asker.pc {
        AskerPc::Start => {
            let mut ns = *s;
            if mistake == Mistake::AskBeforeUnmap {
                ns.asked += 1;
                ns.askers[a].my_num = ns.asked;
                ns.askers[a].pc = AskerPc::AfterFirstStep { my_num: ns.asked };
            } else {
                do_unmap(&mut ns, a, asker.space);
                ns.askers[a].pc = AskerPc::AfterFirstStep { my_num: 0 };
            }
            out.push(ns);
        }
        AskerPc::AfterFirstStep { my_num } => {
            let mut ns = *s;
            if mistake == Mistake::AskBeforeUnmap {
                do_unmap(&mut ns, a, asker.space);
                ns.askers[a].my_num = my_num;
            } else {
                ns.asked += 1;
                ns.askers[a].my_num = ns.asked;
            }
            ns.askers[a].pc = AskerPc::ScanReadFirst;
            out.push(ns);
        }
        AskerPc::ScanReadFirst => {
            let mut ns = *s;
            let saw_first = if mistake == Mistake::ActiveBeforeNext {
                s.reader.active == asker.space
            } else {
                s.reader.next == asker.space
            };
            ns.askers[a].pc = if saw_first {
                AskerPc::ScanCheckParked
            } else {
                AskerPc::ScanReadSecond { saw_first }
            };
            out.push(ns);
        }
        AskerPc::ScanReadSecond { saw_first } => {
            let mut ns = *s;
            let saw_second = if mistake == Mistake::ActiveBeforeNext {
                s.reader.next == asker.space
            } else {
                s.reader.active == asker.space
            };
            if saw_first || saw_second {
                ns.askers[a].pc = AskerPc::ScanCheckParked;
            } else {
                ns.askers[a].asked_reader = false;
                ns.askers[a].pc = AskerPc::Wait;
            }
            out.push(ns);
        }
        AskerPc::ScanCheckParked => {
            let mut ns = *s;
            if flush_if_parked(&mut ns.reader, mistake) {
                ns.askers[a].asked_reader = false;
            } else {
                ns.reader.pending_ipi = true;
                ns.askers[a].asked_reader = true;
            }
            ns.askers[a].pc = AskerPc::Wait;
            out.push(ns);
        }
        AskerPc::Wait => {
            let mut ns = *s;
            if !asker.asked_reader
                || ns.reader.seen >= asker.my_num
                || (ns.reader.next != asker.space && ns.reader.active != asker.space)
                || flush_if_parked(&mut ns.reader, mistake)
            {
                ns.askers[a].pc = AskerPc::Done;
                out.push(ns);
            }
        }
        AskerPc::Done => {}
    }
}

#[test]
fn flush_protocol_holds_for_one_and_two_askers() {
    let one = check_model([1], Mistake::None).expect("one asker must hold");
    let same = check_model([1, 1], Mistake::None).expect("two askers on one space must hold");
    let diff = check_model([1, 2], Mistake::None).expect("two askers on two spaces must hold");
    println!("flush_model states: one={one} same={same} diff={diff}");
    assert!(one > 0 && same > 0 && diff > 0);
}

#[test]
fn flush_model_catches_every_planted_mistake() {
    for mistake in [
        Mistake::ActiveBeforeNext,
        Mistake::NoNext,
        Mistake::ReadAskedAfterLoad,
        Mistake::DropNextBeforeActive,
        Mistake::SkipParkedWithoutHostFlush,
        Mistake::AskBeforeUnmap,
    ] {
        let got = check_model([1], mistake);
        assert!(got.is_err(), "model failed to catch {mistake:?}: {got:?}");
    }
}
