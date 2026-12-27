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
//! - `impl Shared` for the real numbers in `ring.rs`, because loom has its own. `tests/slots.rs` runs those on real
//!   CPUs. But x86-64 orders every load, so there nobody notices one that forgets to.
//! - That the host looks no further once half a ring has gone, or after so many looks. That is so that others get their
//!   turn, and no order of anything depends on it.
extern crate std;
use crate::{BadSlot, Ends, Gpa, Setting, Shared, Span, WallClock, WallTime, Written, index};
use loom::{
    sync::{
        Arc, Condvar, Mutex,
        atomic::{
            AtomicU32, AtomicU64,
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
        a_line_beside_the_last_look = super::a_line_beside_the_last_look, None;
        room_comes_with_the_answer = super::room_comes_with_the_answer, Some(4);
        a_line_that_has_gone_waits_for_no_reader = super::a_line_that_has_gone_waits_for_no_reader, None;
        a_kill_at_any_point = super::a_kill_at_any_point, Some(3);
        a_setting_is_whole = super::a_setting_is_whole, None;
        a_sleeper_never_misses_a_wall_setting = super::a_sleeper_never_misses_a_wall_setting, None;
    }
}

impl Shared for AtomicU32 {
    fn load(&self, o: Ordering) -> u32 {
        self.load(o)
    }
    fn store(&self, v: u32, o: Ordering) {
        self.store(v, o)
    }
    fn fetch_add(&self, v: u32, o: Ordering) -> u32 {
        self.fetch_add(v, o)
    }
    fn fetch_sub(&self, v: u32, o: Ordering) -> u32 {
        self.fetch_sub(v, o)
    }
    fn fence() {
        fence(SeqCst)
    }
}
impl Shared<u64> for AtomicU64 {
    fn load(&self, o: Ordering) -> u64 {
        self.load(o)
    }
    fn store(&self, v: u64, o: Ordering) {
        self.store(v, o)
    }
    fn fetch_add(&self, v: u64, o: Ordering) -> u64 {
        self.fetch_add(v, o)
    }
    fn fetch_sub(&self, v: u64, o: Ordering) -> u64 {
        self.fetch_sub(v, o)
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
    slot.store(what, Relaxed);
    replies.push(1);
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
            let _held = lock.lock().unwrap();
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
        if self.replies.push(id) {
            *self.pending.lock().unwrap() = true;
            self.interrupt.notify_one()
        }
    }
    /// What the kernel does at a drain point.
    fn drain(&self) -> Vec<u32> {
        *self.pending.lock().unwrap() = false;
        self.replies.drain()
    }
    fn until_interrupted(&self) {
        let mut pending = self.pending.lock().unwrap();
        while !*pending {
            pending = self.interrupt.wait(pending).unwrap()
        }
    }
    /// Sleeps until there is one. Nobody sends another before it has been dealt with.
    fn next(&self) -> u32 {
        loop {
            self.until_interrupted();
            match self.drain()[..] {
                [] => {}
                [one] => return one,
                ref many => panic!("one at a time: {many:?}"),
            }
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

/// A program's output on its way to a pipe, two bytes at a time. A byte is a number of its own here, so that an old one
/// is noticed.
struct Stream {
    places: [AtomicU32; 2],
    written: AtomicU64,
    /// What a `Send` says: its first byte.
    first: AtomicU64,
    /// What its answer says: how many went, and whether nobody takes any more.
    count: AtomicU64,
    closed: AtomicU32,
    host: Arc<Cpu>,
    kernel: Arc<Cpu>,
    /// The program has been ended, so nobody waits for the reader any more.
    let_go: Mutex<bool>,
    changed: Condvar,
}
const RING: Span = Span { at: Gpa(0), len: 2 };
/// The slots that the stream sends and closes with.
const SEND: u32 = 0;
const CLOSE: u32 = 1;
/// Whoever gets the memory next writes this.
const ANOTHERS: u32 = 77;
impl Stream {
    /// Nothing has been written yet.
    fn new() -> Arc<Stream> {
        let stream = Stream {
            places: [NOTHING, NOTHING].map(AtomicU32::new),
            written: AtomicU64::new(0),
            first: AtomicU64::new(0),
            count: AtomicU64::new(0),
            closed: AtomicU32::new(0),
            host: Cpu::new(),
            kernel: Cpu::new(),
            let_go: Mutex::new(false),
            changed: Condvar::new(),
        };
        Arc::new(stream)
    }
    fn place(&self, at: Gpa) -> &AtomicU32 {
        &self.places[index(at.0)]
    }
    fn let_go(&self) {
        *self.let_go.lock().unwrap() = true;
        self.changed.notify_one()
    }
    fn until_let_go(&self) {
        let mut let_go = self.let_go.lock().unwrap();
        while !*let_go {
            let_go = self.changed.wait(let_go).unwrap()
        }
    }
    /// What the host's thread for the pipes does, until the stream closes. Nobody reads this pipe, and it has room for
    /// so many bytes.
    fn serve(&self, mut room: usize) -> Vec<u32> {
        let mut pipe = vec![];
        while self.host.next() == SEND {
            let first = self.first.load(Relaxed);
            let (mut taken, mut closed) = (0, false);
            loop {
                let waiting = Written(&self.written).waiting(RING, first + taken);
                let piece = waiting.expect("no more than a ring holds");
                if piece.len == 0 || room == 0 && taken > 0 {
                    break;
                }
                if room == 0 {
                    self.until_let_go();
                    closed = true;
                    break;
                }
                // One at a time, as if the pipe had room for no more.
                pipe.push(self.place(piece.at).load(Relaxed));
                room -= 1;
                taken += 1;
            }
            self.count.store(taken, Relaxed);
            self.closed.store(closed.into(), Relaxed);
            self.kernel.reply(SEND)
        }
        self.kernel.reply(CLOSE);
        pipe
    }
}
/// The kernel's end, which has a lock around it. So it is only ever one thread.
struct Outgoing<'a> {
    stream: &'a Stream,
    written: u64,
    taken: u64,
    /// A `Send` is out.
    asked: bool,
    closed: bool,
}
impl Outgoing<'_> {
    fn new(stream: &Stream) -> Outgoing<'_> {
        Outgoing {
            stream,
            written: 0,
            taken: 0,
            asked: false,
            closed: false,
        }
    }
    /// If there is room.
    fn write(&mut self, byte: u32) {
        let place = RING.piece(self.written, 1).at;
        self.stream.place(place).store(byte, Relaxed);
        self.written += 1;
        Written(&self.stream.written).wrote(self.written);
        if self.closed {
            self.taken = self.written
        }
        self.ask()
    }
    fn is_full(&self) -> bool {
        self.written - self.taken == RING.len.into()
    }
    fn ask(&mut self) {
        if !self.asked && self.taken < self.written {
            self.asked = true;
            self.stream.first.store(self.taken, Relaxed);
            self.stream.host.reply(SEND)
        }
    }
    /// Sleeps until the host has answered, and asks for what came meanwhile.
    fn hear(&mut self) {
        assert_eq!(self.stream.kernel.next(), SEND);
        self.asked = false;
        self.taken += self.stream.count.load(Relaxed);
        assert!(self.taken <= self.written, "more than there was");
        if self.stream.closed.load(Relaxed) == 1 {
            self.closed = true;
            self.taken = self.written
        }
        self.ask()
    }
    /// As soon as everything has gone. Then the memory is somebody else's.
    fn close(mut self) {
        while self.taken < self.written {
            self.hear()
        }
        self.stream.host.reply(CLOSE);
        assert_eq!(self.stream.kernel.next(), CLOSE);
        for place in &self.stream.places {
            place.store(ANOTHERS, Relaxed)
        }
    }
}
fn is_what_was_written(pipe: &[u32]) -> bool {
    [1, 2, 3].starts_with(pipe)
}
/// The host has taken the first line and looks once more, and the program writes its second one. The host finds it, or
/// the kernel asks again. Then the program is over.
fn a_line_beside_the_last_look() {
    let stream = Stream::new();
    let mut out = Outgoing::new(&stream);
    out.write(1);
    let host = beside(&stream, |stream| stream.serve(9));
    out.write(2);
    out.close();
    let pipe = host.join().unwrap();
    assert!(
        is_what_was_written(&pipe),
        "not what the program wrote: {pipe:?}"
    );
    assert_eq!(pipe.len(), 2, "a line is lost");
}
/// Three go through two places. The third takes the place of the first, once the kernel knows that the host has that.
/// Meanwhile the host may be at the second.
fn room_comes_with_the_answer() {
    let stream = Stream::new();
    let mut out = Outgoing::new(&stream);
    out.write(1);
    let host = beside(&stream, |stream| stream.serve(9));
    out.write(2);
    while out.is_full() {
        out.hear()
    }
    out.write(3);
    out.close();
    let pipe = host.join().unwrap();
    assert!(
        is_what_was_written(&pipe),
        "not what the program wrote: {pipe:?}"
    );
    assert_eq!(pipe.len(), 3, "a line is lost");
}
/// The pipe has room for one line, and nobody reads it. A program's last line has gone, and another one writes to the
/// same stream. The kernel must hear of the first line, or nobody ever hears that its program is over.
fn a_line_that_has_gone_waits_for_no_reader() {
    let stream = Stream::new();
    let mut out = Outgoing::new(&stream);
    out.write(1);
    let host = beside(&stream, |stream| stream.serve(1));
    out.write(2);
    while out.taken == 0 {
        out.hear()
    }
    // Only now the embedder ends the other program too.
    stream.let_go();
    out.close();
    assert_eq!(host.join().unwrap(), [1]);
}
/// The same, and the embedder ends them all at any point.
fn a_kill_at_any_point() {
    let stream = Stream::new();
    let mut out = Outgoing::new(&stream);
    out.write(1);
    let host = beside(&stream, |stream| stream.serve(1));
    let embedder = beside(&stream, Stream::let_go);
    out.write(2);
    out.close();
    embedder.join().unwrap();
    let pipe = host.join().unwrap();
    assert!(
        is_what_was_written(&pipe),
        "not what the program wrote: {pipe:?}"
    );
    assert_eq!(pipe.len(), 1, "there was room for one");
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

/// The host sets the clock twice, so it comes back to the place where the first setting was. A CPU that looks meanwhile finds one of the
/// three, in one piece, and never an older one than before.
fn a_setting_is_whole() {
    let settings = [1, 2, 3].map(|zero| Setting::always(WallTime(zero)));
    let clock = Arc::new(WallClock::new(AtomicU32::new, AtomicU64::new));
    let [first, second, third] = settings;
    clock.set(first);
    let host = beside(&clock, move |clock| {
        clock.set(second);
        clock.set(third);
    });
    let mut last = 0;
    for _ in 0..2 {
        let found = clock.get();
        let nth = settings.iter().position(|one| *one == found);
        let nth = nth.unwrap_or_else(|| panic!("a setting in pieces: {found:?}"));
        assert!(nth >= last, "an older setting than before");
        last = nth;
    }
    host.join().unwrap();
    assert_eq!(clock.get(), third, "the last one is lost");
}

/// The host sets a new wall-clock setting and checks `has_waiters()` while a guest sleeper
/// calls `enter_wait()` and reads `get_versioned()`. In every interleaving, either the sleeper
/// sees the new setting or the host sees `waiters > 0` and sends `Verb::WallClock`.
fn a_sleeper_never_misses_a_wall_setting() {
    let first = Setting::always(WallTime(1));
    let second = Setting::always(WallTime(2));
    let clock = Arc::new(WallClock::new(AtomicU32::new, AtomicU64::new));
    clock.set(first);
    let host_saw_waiter = Arc::new(AtomicU32::new(0));
    let saw = host_saw_waiter.clone();
    let host = beside(&clock, move |clock| {
        clock.set(second);
        if clock.has_waiters() {
            saw.store(1, SeqCst);
        }
    });
    clock.enter_wait();
    let (seen, _) = clock.get_versioned();
    host.join().unwrap();
    clock.leave_wait();
    assert!(
        seen == second || host_saw_waiter.load(SeqCst) == 1,
        "sleeper missed setting: seen={seen:?}"
    );
}
