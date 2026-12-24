//! Who hears of the host's writes. The soft CPUs have to, because they keep translations of the guest's code. Their own
//! tests run code. Here a [`Toy`] takes their place, so these need no engine: its code is one number in RAM, and its
//! translation is a copy of that number.
use carrick_machine::{GuestRam, OutsideRam};
use carrick_wire::Gpa;
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
        mpsc::{Receiver, TryRecvError, channel},
    },
    thread,
    time::{Duration, Instant},
};

const BLOCK: u64 = 2 << 20;
/// Whoever waits so long waits for ever.
const NEVER: Duration = Duration::from_secs(30);

fn ram() -> GuestRam {
    GuestRam::new(Gpa(4 << 30), BLOCK).unwrap()
}
/// The first place in a page of it.
const fn page(n: u64) -> Gpa {
    Gpa((4 << 30) + n * 4096)
}
fn put(ram: &GuestRam, at: Gpa, code: u64) {
    ram.bytes(at, 8).unwrap().write(0, &code).unwrap();
}
fn get(ram: &GuestRam, at: Gpa) -> u64 {
    ram.bytes(at, 8).unwrap().read(0).unwrap()
}

/// What happens to a write, in the order in which it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum News {
    /// The listener was called.
    Heard(Gpa),
    /// `wrote` came back.
    Returned(Gpa),
}
use News::{Heard, Returned};
fn next(news: &Receiver<News>) -> News {
    news.recv_timeout(NEVER).expect("nothing happens any more")
}

#[test]
fn a_write_is_heard() {
    let ram = Arc::new(ram());
    // As on hardware: nobody listens.
    ram.wrote(page(0), 8);
    let heard = Arc::new(Mutex::new(Vec::new()));
    let (told, there) = (heard.clone(), Arc::downgrade(&ram));
    ram.listen(move |at, len| {
        let code = get(&there.upgrade().unwrap(), at);
        let who = thread::current().id();
        told.lock().unwrap().push((at, len, code, who));
    });
    assert_eq!(heard.lock().unwrap().len(), 0, "it hears what came before");
    let end = Gpa(page(0).0 + BLOCK - 8);
    let writes = [
        (page(0), 8),
        (page(1), 4096),
        (page(2), 0),
        (page(3), 3 * 4096 + 5),
        (end, 8),
    ];
    for (code, (at, len)) in (1..).zip(writes) {
        put(&ram, at, code);
        ram.wrote(at, len);
        // At once, on this thread, and when the bytes were there.
        let once = [(at, len, code, thread::current().id())];
        let heard = std::mem::take(&mut *heard.lock().unwrap());
        assert_eq!(heard, once, "a write isn't heard as it was made");
    }
}

/// All of the parts are heard as one. If they don't all fit, nothing is written, so there is nothing to hear.
#[test]
fn a_write_is_whole_or_none() {
    let ram = ram();
    let heard = Arc::new(Mutex::new(Vec::new()));
    let told = heard.clone();
    ram.listen(move |at, len| told.lock().unwrap().push((at, len)));
    let at = Gpa(page(0).0 + BLOCK - 16);
    let parts: [&[u8]; 3] = [&[1; 11], &[], &[2; 5]];
    assert_eq!(ram.write(at, &parts), Ok(16));
    assert_eq!(std::mem::take(&mut *heard.lock().unwrap()), [(at, 16)]);
    let there = || {
        let mut bytes = [0; 16];
        ram.bytes(at, 16).unwrap().copy_to(&mut bytes);
        bytes
    };
    let before = there();
    assert_eq!(before[..], parts.concat());
    let too_long = ram.write(at, &[&[3; 11], &[4; 6]]);
    assert_eq!(too_long, Err(OutsideRam));
    assert_eq!(there(), before, "some of it is there");
    assert_eq!(heard.lock().unwrap().len(), 0, "nothing was written");
}

#[test]
fn only_one_may_listen() {
    let ram = ram();
    let heard = Arc::new(AtomicU64::new(0));
    let count = heard.clone();
    ram.listen(move |_, _| {
        count.fetch_add(1, SeqCst);
    });
    let second = catch_unwind(AssertUnwindSafe(|| ram.listen(|_, _| ())));
    assert!(
        second.is_err(),
        "a second one isn't told that nobody calls it"
    );
    ram.wrote(page(0), 8);
    assert_eq!(heard.load(SeqCst), 1, "the first one is gone");
}

#[test]
fn the_listener_goes_with_the_ram() {
    let ram = ram();
    let kept = Arc::new(());
    let its = kept.clone();
    ram.listen(move |_, _| assert_ne!(Arc::strong_count(&its), 0));
    assert_eq!(Arc::strong_count(&kept), 2);
    drop(ram);
    assert_eq!(Arc::strong_count(&kept), 1, "nobody frees the listener");
}

/// The first write is still with the listener when the second one comes. Nobody waits for somebody else's.
#[test]
fn two_may_write_at_once() {
    let ram = ram();
    let (tell, news) = channel();
    let (go, may_go) = channel::<()>();
    let (to, may_go) = (tell.clone(), Mutex::new(may_go));
    ram.listen(move |at, _| {
        to.send(Heard(at)).unwrap();
        if at == page(0) {
            // Until the test says so, or has failed.
            let _over = may_go.lock().unwrap().recv();
        }
    });
    let ram = &ram;
    thread::scope(move |s| {
        let write = |at| {
            let tell = tell.clone();
            s.spawn(move || {
                ram.wrote(at, 8);
                tell.send(Returned(at)).unwrap();
            });
        };
        write(page(0));
        assert_eq!(next(&news), Heard(page(0)), "the first write isn't heard");
        write(page(1));
        for wanted in [Heard(page(1)), Returned(page(1))] {
            assert_eq!(next(&news), wanted, "one write waits for another");
        }
        go.send(()).unwrap();
        assert_eq!(next(&news), Returned(page(0)));
    });
}

/// What the CPUs and the listener of a soft machine share.
#[derive(Default)]
struct Toy {
    /// Goes up when code changes. A CPU that finds another one than it began with leaves its translation.
    version: AtomicU64,
    /// For each CPU, odd while it may run a translation. It goes up as the CPU comes in, and as it leaves.
    stays: [AtomicU64; 2],
}
/// A CPU that is in. It leaves when this goes, also if its test fails, or the listener would wait for it for ever.
struct In<'a>(&'a AtomicU64);
impl<'a> In<'a> {
    fn new(stay: &'a AtomicU64) -> In<'a> {
        stay.fetch_add(1, SeqCst);
        In(stay)
    }
}
impl Drop for In<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, SeqCst);
    }
}
/// How far a CPU has come that starts to run code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    In,
    KnowsTheVersion,
    Translated,
}
impl Toy {
    /// What [`GuestRam::listen`] asks for: it returns once no CPU runs what was there before.
    fn hears(&self) {
        self.version.fetch_add(1, SeqCst);
        for cpu in &self.stays {
            let stay = cpu.load(SeqCst);
            while stay % 2 == 1 && cpu.load(SeqCst) == stay {
                thread::yield_now();
            }
        }
    }
    /// Until one is in.
    fn waits_for_a_cpu(&self) {
        let start = Instant::now();
        while self.stays.iter().all(|cpu| cpu.load(SeqCst) % 2 == 0) {
            assert!(start.elapsed() < NEVER, "no CPU comes in any more");
            thread::yield_now();
        }
    }
    /// A CPU comes in, translates what is there now, runs that, and leaves. `run` gets the version and the translation.
    fn stay<const N: usize>(
        &self,
        cpu: usize,
        (ram, code): (&GuestRam, [Gpa; N]),
        reached: impl Fn(Step),
        run: impl FnOnce(u64, [u64; N]),
    ) {
        let _in = In::new(&self.stays[cpu]);
        reached(Step::In);
        let version = self.version.load(SeqCst);
        reached(Step::KnowsTheVersion);
        let translation = code.map(|at| get(ram, at));
        reached(Step::Translated);
        run(version, translation);
    }
}

/// The host writes while a CPU starts, at each step of that. And once the CPU starts between the write and `wrote`. As
/// long as the CPU is in, `wrote` doesn't return. After that, nobody runs the old code.
#[test]
fn wrote_returns_once_nobody_runs_the_old_code() {
    let code = page(3);
    let steps = [Step::In, Step::KnowsTheVersion, Step::Translated];
    for (step, early) in (steps.map(|step| (step, false)).into_iter()).chain([(Step::In, true)]) {
        let (ram, toy) = (ram(), Arc::new(Toy::default()));
        let (tell, news) = channel();
        let (its, to) = (toy.clone(), tell.clone());
        ram.listen(move |at, _| {
            to.send(Heard(at)).unwrap();
            its.hears();
        });
        put(&ram, code, 1);
        if early {
            put(&ram, code, 2);
        }
        let (go, may_write) = channel::<()>();
        let ram = &ram;
        thread::scope(move |s| {
            s.spawn(move || {
                if may_write.recv().is_ok() {
                    put(ram, code, 2);
                    ram.wrote(code, 8);
                    tell.send(Returned(code)).unwrap();
                }
            });
            let now = |reached| {
                if reached == step {
                    go.send(()).unwrap();
                    let first = next(&news);
                    assert_eq!(first, Heard(code), "nobody told a CPU at {step:?}");
                }
            };
            toy.stay(0, (ram, [code]), now, |_, [translation]| {
                let old = step == Step::Translated;
                assert_eq!(translation, if old { 1 } else { 2 }, "at {step:?}");
                for _ in 0..100 {
                    let more = news.try_recv();
                    assert_eq!(more, Err(TryRecvError::Empty), "a CPU is still in");
                    thread::yield_now();
                }
            });
            assert_eq!(next(&news), Returned(code));
            toy.stay(0, (ram, [code]), drop, |_, [translation]| {
                assert_eq!(translation, 2, "the old code still runs");
            });
        });
    }
}

/// The same in whatever order it comes: two CPUs start and leave again and again, and two threads write. A CPU never
/// runs what was there before a write that `wrote` has seen to.
///
/// Where they meet is up to the host. So a writer waits until a CPU is in, and the writers go on until it has happened
/// often enough that a write came while a CPU was running a translation. The test above has each step for certain.
#[test]
fn a_cpu_never_runs_what_was_replaced() {
    const MEETINGS: u64 = 50;
    let code = [page(5), page(6)];
    let (ram, toy) = (ram(), Arc::new(Toy::default()));
    let its = toy.clone();
    ram.listen(move |_, _| its.hears());
    // For each writer, the last of its numbers that `wrote` has seen to.
    let done = [const { AtomicU64::new(0) }; 2];
    let over = AtomicBool::new(false);
    let (met, stale) = (AtomicU64::new(0), AtomicU64::new(0));
    let writes = thread::scope(|s| {
        let (ram, toy, done, over) = (&ram, &toy, &done, &over);
        let (met, stale) = (&met, &stale);
        let writers = [0, 1].map(|w| {
            s.spawn(move || {
                let (mut n, mut last) = (0, (0, Instant::now()));
                loop {
                    let now = met.load(SeqCst);
                    if now >= MEETINGS {
                        break n;
                    }
                    if now != last.0 {
                        last = (now, Instant::now());
                    }
                    assert!(last.1.elapsed() < NEVER, "they don't meet any more");
                    toy.waits_for_a_cpu();
                    n += 1;
                    let version = toy.version.load(SeqCst);
                    put(ram, code[w], n);
                    ram.wrote(code[w], 8);
                    let heard = toy.version.load(SeqCst) > version;
                    assert!(heard, "not each was heard");
                    done[w].store(n, SeqCst);
                    // A host with one CPU lets the others go on here, and below.
                    thread::yield_now();
                }
            })
        });
        for cpu in [0, 1] {
            s.spawn(move || {
                while !over.load(SeqCst) {
                    toy.stay(cpu, (ram, code), drop, |version, translation| {
                        for _ in 0..50 {
                            let wanted = [0, 1].map(|w| done[w].load(SeqCst));
                            let old = (translation.iter().zip(wanted)).any(|(&n, d)| n < d);
                            stale.fetch_add(old.into(), SeqCst);
                            if toy.version.load(SeqCst) != version {
                                met.fetch_add(1, SeqCst);
                                break;
                            }
                            thread::yield_now();
                        }
                    });
                    thread::yield_now();
                }
            });
        }
        let writes = writers.map(|writer| writer.join());
        // Also if one has failed, or the CPUs would go on for ever.
        over.store(true, SeqCst);
        writes.map(|n| n.unwrap_or_else(|why| resume_unwind(why)))
    });
    assert_eq!(code.map(|at| get(&ram, at)), writes);
    let heard = toy.version.load(SeqCst);
    assert_eq!(heard, writes[0] + writes[1], "not each was heard");
    let stale = stale.into_inner();
    assert_eq!(stale, 0, "so often a CPU ran what was replaced");
}
