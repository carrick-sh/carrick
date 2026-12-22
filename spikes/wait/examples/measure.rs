//! What a hand-over costs, against `std`. Run it on a quiet machine. About a minute.
//! `measure lock` runs only the tables whose name contains "lock".
//! Every figure is the median of `REPS` runs, and the runs of one group are interleaved.
#[path = "../tests/support/os.rs"]
mod os;
use carrick_sync::level::ObjectL;
use carrick_sync::*;
use os::Os;
use std::collections::VecDeque;
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

const REPS: usize = 5;
const SPAN: Duration = Duration::from_millis(300);
const FOREVER: Until = Until { deadline: None, accept: 0 };
type Design = Os<false, 0>;
type Late = Os<true, 0>;
type Linger = Os<true, 3000>;
type G<T, P> = Gate<T, ObjectL, P>;

struct Turn(usize);
impl State for Turn {
    type Want = usize;
    type Got = ();
    const NAME: &'static str = "turn";
    fn ready(&self, who: &usize) -> bool {
        self.0 == *who
    }
    fn take(&mut self, _: &usize) {}
}
struct Ring(VecDeque<u64>);
const ROOM: usize = 64;
impl State for Ring {
    type Want = Option<u64>; // put this, or get one
    type Got = u64;
    const NAME: &'static str = "ring";
    fn ready(&self, w: &Option<u64>) -> bool {
        if w.is_some() { self.0.len() < ROOM } else { !self.0.is_empty() }
    }
    fn take(&mut self, w: &Option<u64>) -> u64 {
        match w {
            Some(v) => (self.0.push_back(*v), *v).1,
            None => self.0.pop_front().unwrap(),
        }
    }
}
struct Round(u64);
impl State for Round {
    type Want = u64;
    type Got = ();
    const NAME: &'static str = "round";
    fn ready(&self, r: &u64) -> bool {
        self.0 >= *r
    }
    fn take(&mut self, _: &u64) {}
}
struct Key(bool);
impl State for Key {
    type Want = ();
    type Got = ();
    const NAME: &'static str = "key";
    const FIFO: bool = true;
    fn ready(&self, _: &()) -> bool {
        !self.0
    }
    fn take(&mut self, _: &()) {
        self.0 = true
    }
}
impl Prompt for Key {}

/// Run `body(i, stop)` on `n` threads for `SPAN`. Nanoseconds for each operation of the whole group.
fn race(n: usize, body: impl Fn(usize, &AtomicBool) -> u64 + Sync, end: impl Fn()) -> f64 {
    let (stop, start) = (AtomicBool::new(false), Instant::now());
    let done: u64 = std::thread::scope(|s| {
        let t: Vec<_> = (0..n)
            .map(|i| {
                s.spawn({
                    let (b, stop) = (&body, &stop);
                    move || b(i, stop)
                })
            })
            .collect();
        std::thread::sleep(SPAN);
        stop.store(true, SeqCst);
        end();
        t.into_iter().map(|t| t.join().unwrap()).sum()
    });
    start.elapsed().as_nanos() as f64 / done as f64
}

fn ping_gate<P: Platform>() -> f64 {
    let (g, timers) = (G::<_, P>::new(Turn(0)), Gate::new(Clock { now: 0 }));
    let t = [Thread::default(), Thread::default()];
    let body = |i: usize, stop: &AtomicBool| {
        let (me, mut at, mut n) = (Current { thread: &t[i], timers: &timers }, At::top(), 0);
        while !stop.load(Relaxed) && g.wait(&mut at, &me, i, FOREVER).is_ok() {
            g.with(&mut at, |t, _| t.0 = 1 - i);
            n += 1
        }
        n
    };
    race(2, body, || t.iter().for_each(|t| t.alert(KILL)))
}
fn ping_std() -> f64 {
    let (m, c) = (Mutex::new(0), [Condvar::new(), Condvar::new()]);
    let body = |i: usize, stop: &AtomicBool| {
        let mut n = 0;
        while !stop.load(Relaxed) {
            let mut turn = c[i].wait_while(m.lock().unwrap(), |t| *t != i && *t < 2).unwrap();
            if *turn == 2 {
                break;
            }
            *turn = 1 - i;
            drop(turn);
            c[1 - i].notify_one();
            n += 1
        }
        n
    };
    race(2, body, || {
        *m.lock().unwrap() = 2;
        c.iter().for_each(|c| c.notify_all())
    })
}

fn ring_gate<P: Platform>(n: usize) -> f64 {
    let (g, timers) = (G::<_, P>::new(Ring(VecDeque::with_capacity(ROOM))), Gate::new(Clock { now: 0 }));
    let t: Vec<Thread<P>> = (0..n).map(|_| Thread::default()).collect();
    let body = |i: usize, stop: &AtomicBool| {
        let (me, mut at, mut n) = (Current { thread: &t[i], timers: &timers }, At::top(), 0);
        while !stop.load(Relaxed) && g.wait(&mut at, &me, (i % 2 == 0).then_some(7), FOREVER).is_ok() {
            n += (i % 2) as u64
        }
        n
    };
    race(n, body, || t.iter().for_each(|t| t.alert(KILL)))
}
fn ring_std(n: usize) -> f64 {
    let (m, room, data) = (Mutex::new((VecDeque::with_capacity(ROOM), false)), Condvar::new(), Condvar::new());
    let body = |i: usize, stop: &AtomicBool| {
        let mut n = 0;
        while !stop.load(Relaxed) {
            if i % 2 == 0 {
                let mut q = room.wait_while(m.lock().unwrap(), |q| q.0.len() == ROOM && !q.1).unwrap();
                q.0.push_back(7u64);
                drop(q);
                data.notify_one();
            } else {
                let mut q = data.wait_while(m.lock().unwrap(), |q| q.0.is_empty() && !q.1).unwrap();
                n += q.0.pop_front().is_some() as u64;
                drop(q);
                room.notify_one();
            }
        }
        n
    };
    race(n, body, || {
        m.lock().unwrap().1 = true;
        room.notify_all();
        data.notify_all()
    })
}

fn work(n: u32) {
    (0..n).for_each(|i| {
        std::hint::black_box(i);
    })
}
/// `first`: how often to try for the lock before joining the queue.
fn lock_gate<P: Platform>(n: usize, hold: u32, first: u32) -> f64 {
    let (g, timers) = (G::<_, P>::new(Key(false)), Gate::new(Clock { now: 0 }));
    let t: Vec<Thread<P>> = (0..n).map(|_| Thread::default()).collect();
    let body = |i: usize, stop: &AtomicBool| {
        let (me, mut at, mut n) = (Current { thread: &t[i], timers: &timers }, At::top(), 0);
        while !stop.load(Relaxed) {
            let early = (0..first).any(|_| g.try_now(&mut at, &()).is_some() || (work(20), false).1);
            if !early {
                g.wait_prompt(&mut at, &me, ())
            }
            work(hold);
            g.with(&mut at, |k, _| k.0 = false);
            work(200);
            n += 1
        }
        n
    };
    race(n, body, || {})
}
fn lock_std(n: usize, hold: u32) -> f64 {
    let m = Mutex::new(());
    let body = |_: usize, stop: &AtomicBool| {
        let mut n = 0;
        while !stop.load(Relaxed) {
            let held = m.lock().unwrap();
            work(hold);
            drop(held);
            work(200);
            n += 1
        }
        n
    };
    race(n, body, || {})
}

/// Wake 100 sleepers. Microseconds until the call returns, and until the last one is running.
fn all(open: impl Fn(u64) + Sync, wait: impl Fn(usize, u64) + Sync) -> [f64; 2] {
    const ROUNDS: u64 = 40;
    let (back, mut times) = (AtomicU64::new(0), [Vec::new(), Vec::new()]);
    std::thread::scope(|s| {
        for i in 0..100 {
            let (wait, back) = (&wait, &back);
            s.spawn(move || {
                (1..=ROUNDS).for_each(|r| {
                    wait(i, r);
                    back.fetch_add(1, SeqCst);
                })
            });
        }
        for r in 1..=ROUNDS {
            std::thread::sleep(Duration::from_millis(3)); // they are all asleep long before this
            let start = Instant::now();
            open(r);
            times[0].push(start.elapsed().as_nanos() as f64 / 1000.0);
            while back.load(SeqCst) < r * 100 {
                std::hint::spin_loop()
            }
            times[1].push(start.elapsed().as_nanos() as f64 / 1000.0);
        }
    });
    times.map(median)
}
fn all_gate<P: Platform>() -> [f64; 2] {
    let (g, timers) = (G::<_, P>::new(Round(0)), Gate::new(Clock { now: 0 }));
    let t: Vec<Thread<P>> = (0..100).map(|_| Thread::default()).collect();
    let wait = |i: usize, r| g.wait(&mut At::top(), &Current { thread: &t[i], timers: &timers }, r, FOREVER).unwrap();
    all(|r| g.with(&mut At::top(), |s, _| s.0 = r), wait)
}
fn all_std() -> [f64; 2] {
    let (m, c) = (Mutex::new(0), Condvar::new());
    all(
        |r| {
            *m.lock().unwrap() = r;
            c.notify_all()
        },
        |_, r| drop(c.wait_while(m.lock().unwrap(), |s| *s < r).unwrap()),
    )
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}
/// Interleave the configurations, and print the median and the range of each.
fn table(what: &str, unit: &str, runs: &[(&str, &dyn Fn() -> f64)]) {
    if !what.contains(&std::env::args().nth(1).unwrap_or_default()) {
        return;
    }
    let mut v = vec![Vec::new(); runs.len()];
    for _ in 0..REPS {
        runs.iter().zip(&mut v).for_each(|((_, f), v)| v.push(f()))
    }
    let base = median(v[0].clone());
    for ((name, _), v) in runs.iter().zip(v) {
        let (lo, hi) = (v.iter().cloned().fold(f64::MAX, f64::min), v.iter().cloned().fold(0.0, f64::max));
        let m = median(v);
        println!("{what:<26} {name:<26} {m:>9.1} {unit:<3} ({lo:.1} to {hi:.1})  {:.2}x", m / base);
    }
}
fn each(n: u32, f: impl Fn()) -> f64 {
    let start = Instant::now();
    (0..n).for_each(|_| f());
    start.elapsed().as_nanos() as f64 / n as f64
}
/// The cost of `with` on a gate where `n` threads sleep for something else.
fn strangers(n: usize) -> f64 {
    let (g, timers) = (G::<_, Late>::new(Turn(0)), Gate::new(Clock { now: 0 }));
    let t: Vec<Thread<Late>> = (0..n).map(|_| Thread::default()).collect();
    std::thread::scope(|s| {
        for t in &t {
            let me = Current { thread: t, timers: &timers };
            let g = &g;
            s.spawn(move || g.wait(&mut At::top(), &me, 1, FOREVER));
        }
        std::thread::sleep(Duration::from_millis(30));
        let cost = each(100_000, || g.with(&mut At::top(), |t, _| t.0 = 0));
        t.iter().for_each(|t| t.alert(KILL));
        cost
    })
}

fn locks() {
    println!(
        "held for {:.0} ns or {:.0} ns, and a try is {:.0} ns",
        each(100_000, || work(100)),
        each(100_000, || work(8000)),
        each(100_000, || work(20))
    );
    for (hold, n) in [100, 8000].into_iter().flat_map(|h| [2, 4, 8].map(|n| (h, n))) {
        table(
            &format!("lock, {n} threads, hold {hold}"),
            "ns",
            &[
                ("std Mutex (barges)", &|| lock_std(n, hold)),
                ("as designed", &|| lock_gate::<Design>(n, hold, 0)),
                ("queued, then lingers", &|| lock_gate::<Linger>(n, hold, 0)),
                ("tries first, then queued", &|| lock_gate::<Late>(n, hold, 1000)),
            ],
        );
    }
}
fn main() {
    let start = Instant::now();
    locks();
    rest();
    println!("took {:.0?}", start.elapsed())
}
fn rest() {
    table(
        "one hand-over",
        "ns",
        &[
            ("std Condvar", &ping_std),
            ("as designed", &ping_gate::<Design>),
            ("queued after unlock", &ping_gate::<Late>),
            ("... and lingers", &ping_gate::<Linger>),
        ],
    );
    for n in [2, 4, 8] {
        table(
            &format!("pipe, {n} threads"),
            "ns",
            &[
                ("std Condvar", &|| ring_std(n)),
                ("as designed", &|| ring_gate::<Design>(n)),
                ("queued after unlock", &|| ring_gate::<Late>(n)),
                ("... and lingers", &|| ring_gate::<Linger>(n)),
            ],
        );
    }
    for (i, what) in ["wake 100: the call", "wake 100: the last runs"].iter().enumerate() {
        table(
            what,
            "us",
            &[("std Condvar", &|| all_std()[i]), ("as designed", &|| all_gate::<Design>()[i]), ("queued after unlock", &|| all_gate::<Late>()[i])],
        );
    }
    let (g, m) = (G::<_, Late>::new(Turn(0)), Mutex::new(0));
    let (t, timers) = (Thread::default(), Gate::new(Clock { now: 0 }));
    let me = Current { thread: &t, timers: &timers };
    table(
        "nobody else there",
        "ns",
        &[
            ("std Mutex", &|| each(2_000_000, || *std::hint::black_box(m.lock().unwrap()) = 1)),
            ("Gate::with", &|| each(2_000_000, || g.with(&mut At::top(), |t, _| std::hint::black_box(t).0 = 0))),
            ("Gate::wait, already true", &|| each(2_000_000, || g.wait(&mut At::top(), &me, 0, FOREVER).unwrap())),
            ("Thread::post and take", &|| {
                each(2_000_000, || {
                    t.alert(2);
                    t.take_attention();
                })
            }),
        ],
    );
    table(
        "Gate::with, and asleep on it",
        "ns",
        &[
            ("nobody", &|| strangers(0)),
            ("10 strangers", &|| strangers(10)),
            ("100 strangers", &|| strangers(100)),
            ("1000 strangers", &|| strangers(1000)),
        ],
    );
}
