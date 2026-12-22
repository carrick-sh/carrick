//! The same wait code on real threads, under load, for millions of rounds.
#[path = "support/os.rs"]
mod os;
use carrick_sync::level::ObjectL;
use carrick_sync::*;
use os::Os;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::SeqCst;
use std::time::{Duration, Instant};

struct Tokens(u64);
impl State for Tokens {
    type Want = ();
    type Got = ();
    const NAME: &'static str = "tokens";
    fn ready(&self, _: &()) -> bool {
        self.0 > 0
    }
    fn take(&mut self, _: &()) {
        self.0 -= 1
    }
}
/// Two futex words in one bucket or two. A wake is a budget for one lock hold.
#[derive(Default)]
struct Bucket {
    key: u8,
    budget: u32,
    woken: u32,
}
impl State for Bucket {
    type Want = u8;
    type Got = ();
    const NAME: &'static str = "futex";
    fn ready(&self, key: &u8) -> bool {
        self.budget > 0 && self.key == *key
    }
    fn take(&mut self, _: &u8) {
        self.budget -= 1;
        self.woken += 1
    }
}
const SIG: u8 = 2;

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

/// Six sleepers with deadlines and signals, against granters, movers, a clock and a poster.
/// Returns the finished waits, or what went wrong.
fn storm<const LATE: bool, const LINGER: u32, const BUG: u8>(time: Duration) -> Result<u64, String> {
    type P<const L: bool, const S: u32, const B: u8> = Os<L, S, true, B>;
    let threads: &[Thread<P<LATE, LINGER, BUG>>] = Box::leak(Box::new([(); 6].map(|_| Thread::default())));
    let timers: &Timers<P<LATE, LINGER, BUG>> = Box::leak(Box::new(Gate::new(Clock { now: 0 })));
    let tokens: &Gate<Tokens, ObjectL, P<LATE, LINGER, BUG>> = Box::leak(Box::new(Gate::new(Tokens(0))));
    let futex: &[Gate<Bucket, ObjectL, P<LATE, LINGER, BUG>>; 2] = Box::leak(Box::new([(); 2].map(|_| Gate::new(Bucket::default()))));
    // made, woken, moved, took, woke, late, waits, finished sleepers
    let n: &[AtomicU64; 8] = Box::leak(Box::default());
    let add = |i: usize, by: u64| n[i].fetch_add(by, SeqCst);
    let end = Instant::now() + time;
    let mut all = Vec::new();
    for (i, me) in threads.iter().enumerate() {
        all.push(std::thread::spawn(move || {
            let (cx, mut rng) = (Current { thread: me, timers }, Rng(i as u64 + 1));
            let mut at = At::top();
            loop {
                let now = timers.with(&mut at, |c, _| c.now);
                let deadline = (rng.below(4) != 0).then(|| now + rng.below(3));
                let until = Until { deadline, accept: if rng.below(2) == 0 { SIG } else { 0 } };
                let key = rng.below(2) as u8;
                let r = match rng.below(3) {
                    0 => tokens.wait(&mut at, &cx, (), until).map(|()| add(3, 1)),
                    1 => futex[0].wait(&mut at, &cx, key, until).map(|()| add(4, 1)),
                    _ => {
                        let a = std::pin::pin!(Watch::new(tokens, &cx, ()));
                        let b = std::pin::pin!(Watch::new(&futex[1], &cx, key));
                        wait_any(&mut at, &cx, &[a.as_ref(), b.as_ref()], until).map(|i| add(3 + i, 1))
                    }
                };
                add(6, 1);
                match r {
                    Err(Ended::Killed) => break,
                    Err(Ended::TimedOut) => {
                        let now = timers.with(&mut at, |c, _| c.now);
                        assert!(deadline.is_some_and(|d| now >= d), "I3: timed out early");
                        add(5, 1);
                    }
                    Err(Ended::Attention(_)) => drop(me.take_attention()),
                    Ok(_) => {}
                }
            }
            add(7, 1);
        }));
    }
    for i in 0..2 {
        all.push(std::thread::spawn(move || {
            let (mut rng, mut at) = (Rng(i + 100), At::top());
            while Instant::now() < end {
                for _ in 0..64 {
                    let (from, to, key) = (rng.below(2) as usize, rng.below(2) as usize, rng.below(2) as u8);
                    let (wakes, moves) = (rng.below(3) as u32, rng.below(3) as u32);
                    match rng.below(4) {
                        // Scarce, so that most waits really sleep.
                        0 => tokens.with(&mut at, |t, _| {
                            if t.0 < 2 {
                                t.0 += 1;
                                add(0, 1);
                            }
                        }),
                        1 => threads[rng.below(6) as usize].alert(SIG),
                        2 => timers.with(&mut at, |c, _| c.now += 1),
                        _ => {
                            let set = |b: &mut Bucket| Ok::<_, ()>(*b = Bucket { key, budget: wakes, woken: 0 });
                            let done = |b: &mut Bucket| (std::mem::take(&mut b.budget), b.woken).1;
                            let r = futex[from].pulse_and_requeue(&futex[to], &mut at, moves, set, |k| (*k == key).then_some(1 - key), done);
                            let (woken, moved) = r.unwrap();
                            add(1, woken as u64);
                            add(2, moved as u64);
                        }
                    }
                }
            }
        }));
    }
    // Nobody may be stuck. Kills end every wait, so all the sleepers must finish.
    while Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5))
    }
    threads.iter().for_each(|t| t.alert(KILL));
    let limit = Instant::now() + Duration::from_secs(5);
    while n[7].load(SeqCst) < 6 {
        if Instant::now() > limit {
            return Err(format!("{} of 6 threads finished: the rest are stuck or have panicked", n[7].load(SeqCst)));
        }
        std::thread::sleep(Duration::from_millis(1))
    }
    for t in all {
        t.join().map_err(|_| "a thread panicked".to_string())?
    }
    let [made, woken, moved, took, woke, late, waits, _] = std::array::from_fn(|i| n[i].load(SeqCst));
    let left = tokens.with(&mut At::top(), |t, _| t.0);
    println!("waits {waits}, tokens {took}+{left} of {made}, wakes {woke} of {woken}, moved {moved}, timed out {late}");
    if (took + left, woke) == (made, woken) { Ok(waits) } else { Err("I4 or I9: the counts don't add up".into()) }
}

const TIME: Duration = Duration::from_secs(15);
/// Miri runs this too, slowly, to look for undefined behaviour.
const ENOUGH: u64 = if cfg!(miri) { 1_000 } else { 1_000_000 };
#[test]
fn storm_as_designed() {
    assert!(storm::<false, 0, 0>(TIME).unwrap() > ENOUGH)
}
#[test]
fn storm_queued_late() {
    assert!(storm::<true, 0, 0>(TIME).unwrap() > ENOUGH)
}
#[test]
fn storm_lingering() {
    assert!(storm::<true, 2000, 0>(TIME).unwrap() > ENOUGH)
}
/// Known answers: the storm must fail when the code is wrong.
#[test]
fn storm_catches_planted_bugs() {
    let time = Duration::from_secs(3);
    storm::<false, 0, { bug::PARK_STORES }>(time).unwrap_err();
    storm::<false, 0, { bug::COUNT_LOST }>(time).unwrap_err();
}
