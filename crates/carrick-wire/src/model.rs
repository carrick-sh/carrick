//! The ring's protocol under loom: the `push` and `pop` that ship, with two or four places instead of
//! [`SLOTS`](crate::SLOTS). `carrick-model` says what a limit is, and `src/mistakes.rs` which mistakes each
//! scenario must notice.
//!
//! A ring takes only numbers that are below its places. So with two places, 0 and 1 are all there is to
//! send. What such a number stands for, a request or its reply, is a word or two beside the ring.
//!
//! What it leaves out:
//! - What only a CPU does that finishes a store before an earlier load (load buffering).
//! - What a `yield_now` hides, in the two scenarios that wait: `a_slot_goes_round_twice` and
//!   `the_counters_wrap`. `third_party/loom/WHAT_WE_CHANGED.md` says what that is.
//! - `impl Shared for AtomicU32` in `ring.rs`, because loom has numbers of its own. `tests/slots.rs` runs
//!   that one on real CPUs. But x86-64 orders every load, so there nobody notices one that forgets to.
extern crate std;
use crate::{BadSlot, Ends, Shared, wrong};
use loom::{
    sync::{
        Arc, Condvar, Mutex,
        atomic::{
            AtomicU32,
            Ordering::{self, Acquire, Relaxed, Release, SeqCst},
            fence,
        },
    },
    thread::{self, JoinHandle, yield_now},
};
use std::{vec, vec::Vec};

mod holds {
    carrick_model::scenarios! {
        a_push_beside_the_last_look = super::a_push_beside_the_last_look, None;
        two_pushes_beside_the_last_look = super::two_pushes_beside_the_last_look, None;
        a_request_is_whole = super::a_request_is_whole, None;
        a_reply_is_whole = super::a_reply_is_whole, None;
        a_slot_goes_round_twice = super::a_slot_goes_round_twice, Some(3);
        two_host_threads_answer_one_cpu = super::two_host_threads_answer_one_cpu, Some(5);
        the_counters_wrap = super::the_counters_wrap, Some(4);
        a_cpu_goes_to_sleep_as_a_reply_comes = super::a_cpu_goes_to_sleep_as_a_reply_comes, None;
        a_cpu_clears_its_interrupt_as_a_reply_comes = super::a_cpu_clears_its_interrupt_as_a_reply_comes, None;
    }
}

impl Shared for AtomicU32 {
    fn load(&self, o: Ordering) -> u32 {
        self.load(o)
    }
    fn store(&self, v: u32, o: Ordering) {
        self.store(v, o)
    }
    fn fence() {
        fence(SeqCst)
    }
}
struct Ring {
    tail: AtomicU32,
    head: AtomicU32,
    places: Vec<AtomicU32>,
}
/// In a place that nobody has written. No ring takes it.
const NOTHING: u32 = 99;
impl Ring {
    /// Empty, after `n` have gone through.
    fn new(n: u32, places: usize) -> Ring {
        Ring {
            tail: AtomicU32::new(n),
            head: AtomicU32::new(n),
            places: (0..places).map(|_| AtomicU32::new(NOTHING)).collect(),
        }
    }
    /// Empty, but `number` has been in every place before. So reading it there again says nothing about
    /// what it stands for.
    fn used(number: u32) -> Ring {
        let ring = Ring::new(0, 2);
        ring.places.iter().for_each(|p| p.store(number, Relaxed));
        ring
    }
    fn ends(&self) -> Ends<'_, AtomicU32> {
        Ends {
            tail: &self.tail,
            head: &self.head,
            places: &self.places,
        }
    }
    fn push(&self, value: u32) -> bool {
        self.ends().push(value)
    }
    fn pop(&self) -> Option<u32> {
        self.ends().pop().expect("nobody sent this")
    }
    /// Takes all there is, until the last look finds nothing. That look has a fence, so whoever wants to
    /// know what a bare `pop` shows them reads it before the next one.
    fn drain(&self) -> Vec<u32> {
        std::iter::from_fn(|| self.pop()).collect()
    }
    /// Waits for one.
    fn next(&self) -> u32 {
        loop {
            match self.pop() {
                Some(value) => return value,
                None => yield_now(),
            }
        }
    }
}
/// Another thread with the same things.
fn beside<T: 'static, R: 'static>(
    all: &Arc<T>,
    f: impl FnOnce(&T) -> R + 'static,
) -> JoinHandle<R> {
    let all = all.clone();
    thread::spawn(move || f(&all))
}

/// The receiver has taken one already, so its last look comes after it has moved the head.
fn a_push_beside_the_last_look() {
    let ring = Arc::new(Ring::new(0, 2));
    assert!(ring.push(1), "it was empty");
    let sender = beside(&ring, |r| r.push(0));
    let got = ring.drain();
    let told = sender.join().unwrap();
    assert!([1, 0].starts_with(&got), "not what was sent: {got:?}");
    assert!(got.len() == 2 || told, "neither found nor told");
}
fn two_pushes_beside_the_last_look() {
    let ring = Arc::new(Ring::new(0, 4));
    assert!(ring.push(1), "it was empty");
    let sender = beside(&ring, |r| [r.push(2), r.push(3)]);
    let got = ring.drain();
    let told = sender.join().unwrap();
    assert!([1, 2, 3].starts_with(&got), "not what was sent: {got:?}");
    let missed = &told[got.len() - 1..];
    assert!(
        missed.is_empty() || missed.contains(&true),
        "missed {}, and nobody was told",
        missed.len()
    );
}
fn a_request_is_whole() {
    let all = Arc::new((Ring::used(1), [AtomicU32::new(0), AtomicU32::new(0)]));
    let guest = beside(&all, |(ring, slot)| {
        slot[0].store(7, Relaxed);
        slot[1].store(8, Relaxed);
        ring.push(1)
    });
    let (ring, slot) = &*all;
    while let Some(id) = ring.pop() {
        let got = (id, slot[0].load(Relaxed), slot[1].load(Relaxed));
        assert_eq!(got, (1, 7, 8), "a request in pieces");
    }
    guest.join().unwrap();
}
/// Writes the answer into the slot, and says so.
fn answer(slot: &AtomicU32, replies: &Ring, what: u32) {
    if wrong!(AnswerAfterPush) {
        replies.push(1);
        slot.store(what, Relaxed)
    } else {
        slot.store(what, Relaxed);
        replies.push(1);
    }
}
fn a_reply_is_whole() {
    let all = Arc::new((Ring::used(1), AtomicU32::new(0)));
    let host = beside(&all, |(replies, slot)| answer(slot, replies, 5));
    let (replies, slot) = &*all;
    while replies.pop().is_some() {
        assert_eq!(slot.load(Relaxed), 5, "a reply that isn't there yet");
    }
    host.join().unwrap();
}
/// Asked, answered, asked again, in the same slot.
fn a_slot_goes_round_twice() {
    struct All {
        outbox: Ring,
        replies: Ring,
        asked: AtomicU32,
        answered: AtomicU32,
    }
    let all = Arc::new(All {
        outbox: Ring::new(0, 2),
        replies: Ring::new(0, 2),
        asked: AtomicU32::new(0),
        answered: AtomicU32::new(0),
    });
    let host = beside(&all, |all| {
        for round in [1, 2] {
            all.outbox.next();
            assert_eq!(all.asked.load(Relaxed), round, "an old request");
            answer(&all.answered, &all.replies, round * 10);
        }
    });
    for round in [1, 2] {
        all.asked.store(round, Relaxed);
        all.outbox.push(1);
        all.replies.next();
        assert_eq!(all.answered.load(Relaxed), round * 10, "an old reply");
    }
    host.join().unwrap();
}
/// They share the sender's end, so they share a lock.
fn two_host_threads_answer_one_cpu() {
    let all = Arc::new((Ring::new(0, 2), Mutex::new(())));
    let threads = [0, 1].map(|id| {
        beside(&all, move |(replies, lock)| {
            let _held = (!wrong!(TwoSendersNoLock)).then(|| lock.lock().unwrap());
            replies.push(id)
        })
    });
    let mut got = all.0.drain();
    let told = threads.map(|t| t.join().unwrap());
    // Whoever was told of the one that it found has not been told of the other.
    let missed: Vec<bool> = (0..)
        .zip(told)
        .filter_map(|(id, told)| (!got.contains(&id)).then_some(told))
        .collect();
    assert!(
        missed.is_empty() || missed.contains(&true),
        "neither found nor told"
    );
    got.extend(all.0.drain());
    got.sort_unstable();
    assert_eq!(got, [0, 1], "each arrives once");
}
/// Three go through two places, while both counts pass 2³².
fn the_counters_wrap() {
    let all = Arc::new((Ring::new(u32::MAX - 1, 2), AtomicU32::new(0)));
    let sender = beside(&all, |(ring, back)| {
        ring.push(1);
        ring.push(0);
        // A number is sent again only after it has come back, and then its place is free.
        while back.load(Acquire) == 0 {
            yield_now()
        }
        ring.push(1);
    });
    let (ring, back) = &*all;
    let first = ring.next();
    back.store(1, Release);
    assert_eq!(
        [first, ring.next(), ring.next()],
        [1, 0, 1],
        "not what was sent"
    );
    sender.join().unwrap();
}

/// A CPU whose program runs, or that sleeps, until somebody interrupts it.
struct Cpu {
    replies: Ring,
    /// The handler's note that the host has something.
    pending: Mutex<bool>,
    interrupt: Condvar,
}
impl Cpu {
    fn new() -> Arc<Cpu> {
        Arc::new(Cpu {
            replies: Ring::new(0, 2),
            pending: Mutex::new(false),
            interrupt: Condvar::new(),
        })
    }
    fn reply(&self, id: u32) {
        if self.replies.push(id) && !wrong!(TrueIsIgnored) {
            *self.pending.lock().unwrap() = true;
            self.interrupt.notify_one()
        }
    }
    /// What the kernel does at a drain point.
    fn drain(&self) -> Vec<u32> {
        let early = if wrong!(LooksThenClears) {
            self.replies.drain()
        } else {
            vec![]
        };
        *self.pending.lock().unwrap() = false;
        if wrong!(LooksThenClears) {
            early
        } else {
            self.replies.drain()
        }
    }
    fn until_interrupted(&self) {
        let mut pending = self.pending.lock().unwrap();
        while !*pending {
            pending = self.interrupt.wait(pending).unwrap()
        }
    }
}
/// The CPU takes the only reply, finds no other, and goes to sleep.
fn a_cpu_goes_to_sleep_as_a_reply_comes() {
    let cpu = Cpu::new();
    // Without this one the ring would be empty, and then `push` says true whatever the CPU does.
    assert!(cpu.replies.push(1), "it was empty");
    let host = beside(&cpu, |cpu| cpu.reply(0));
    let mut got = cpu.replies.drain();
    if got.len() < 2 {
        cpu.until_interrupted();
        got.extend(cpu.replies.drain());
    }
    assert_eq!(got, [1, 0], "it woke for nothing");
    host.join().unwrap();
}
/// One reply interrupts it, and the next comes while it deals with that.
fn a_cpu_clears_its_interrupt_as_a_reply_comes() {
    let cpu = Cpu::new();
    let host = beside(&cpu, |cpu| {
        cpu.reply(0);
        cpu.reply(1);
    });
    let mut got = vec![];
    while got.len() < 2 {
        cpu.until_interrupted();
        got.extend(cpu.drain());
    }
    assert_eq!(got, [0, 1]);
    host.join().unwrap();
}

/// The real numbers aren't loom's, and one thread is enough to break them.
#[test]
fn a_tail_too_far_ahead_is_refused() {
    use core::sync::atomic::AtomicU32;
    let places = [const { AtomicU32::new(3) }; 4];
    for head in [0, 3, u32::MAX] {
        for ahead in [5, 6, 1 << 31, u32::MAX] {
            let ends = Ends {
                tail: &AtomicU32::new(head.wrapping_add(ahead)),
                head: &AtomicU32::new(head),
                places: &places,
            };
            assert_eq!(ends.pop(), Err(BadSlot), "{ahead} ahead of {head}");
        }
        // As far as it may be. What follows is a table's worth of work, and no more.
        let ends = Ends {
            tail: &AtomicU32::new(head.wrapping_add(4)),
            head: &AtomicU32::new(head),
            places: &places,
        };
        let taken = std::iter::from_fn(|| ends.pop().unwrap()).count();
        assert_eq!(taken, 4);
    }
}
