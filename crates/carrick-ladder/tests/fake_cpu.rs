//! The fake CPU itself, and the process that each test gets.
use carrick_arch::{Arch, CpuHead, CpuId, Frame, Gpa, HaltCode, KernelStack, PAGE, Ticks};
use carrick_ladder::{
    alone::{alone, stops},
    fake_cpu::{Fake, FakeCpu, Host, Setup},
    one_each::{OwnSeat, own_errands},
    plant::{How, watch},
};
use carrick_machine::RAM_BASE;
use carrick_mem::{Pool, Pooled, Ref, Sys};
use carrick_sync::*;
use carrick_wire::BootRecord;
use std::{
    array, env,
    mem::{self, MaybeUninit},
    panic,
    process::Command,
    sync::{
        LazyLock,
        atomic::{
            AtomicBool, AtomicU32, AtomicU64,
            Ordering::{Acquire, Relaxed, Release, SeqCst},
        },
    },
    thread,
    time::{Duration, Instant},
};

const fn setup(cpus: u32) -> Setup {
    Setup {
        cpus,
        ram: 2 << 20,
        drain: own_errands,
    }
}
/// So long from now.
fn after(time: Duration) -> Ticks {
    let ticks = time.as_micros() as u64 * FakeCpu::HZ / 1_000_000;
    Ticks(FakeCpu::now().0 + ticks)
}
fn wait_for(what: &AtomicBool) {
    while !what.load(Acquire) {
        thread::yield_now()
    }
}

/// Counts how many of them have ended.
struct Dropped;
static ENDED: AtomicU32 = AtomicU32::new(0);
impl Pooled for Dropped {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        ENDED.fetch_add(1, SeqCst);
    }
}
static POOL: LazyLock<Pool<Dropped>> = LazyLock::new(Pool::new::<Fake>);

/// The list is the CPU's, so whichever host thread has the CPU finds what is on it. No other CPU does.
#[test]
fn the_drain_list_follows_the_cpu() {
    alone("the_drain_list_follows_the_cpu", || {
        static PUT: AtomicBool = AtomicBool::new(false);
        static LOOKED: AtomicBool = AtomicBool::new(false);
        Fake::run(setup(2), |cpu, at, _| {
            if cpu == CpuId(1) {
                wait_for(&PUT);
                own_errands(&mut at.lend());
                assert_eq!(ENDED.load(SeqCst), 0, "CPU 1 has CPU 0's list");
                LOOKED.store(true, Release);
                return;
            }
            drop(Ref::new(at, &POOL, Dropped).expect("room for one"));
            PUT.store(true, Release);
            wait_for(&LOOKED);
            FakeCpu::on_another_thread(|| {
                // SAFETY: this thread's first token, and the other one waits.
                #[expect(clippy::disallowed_methods, reason = "here a stack begins")]
                own_errands(&mut unsafe { At::<Top>::enter() }.lend())
            });
            assert_eq!(ENDED.load(SeqCst), 1, "the list stayed with the thread");
        });
    })
}

#[test]
fn idle_returns_for_a_wake_that_came_first() {
    alone("idle_returns_for_a_wake_that_came_first", || {
        static WOKEN: AtomicBool = AtomicBool::new(false);
        Fake::run(setup(2), |cpu, _, _| {
            if cpu == CpuId(1) {
                FakeCpu::wake(CpuId(0));
                WOKEN.store(true, Release)
            } else {
                wait_for(&WOKEN);
                FakeCpu::idle();
                assert_eq!(FakeCpu::cpu().pending.swap(0, SeqCst), CpuHead::WAKE)
            }
        });
    })
}

/// Each of two CPUs sleeps until the other wakes it, over and over. Now and then a wake comes after the last
/// look at `pending` and before the sleep. If one got lost there, only the alarm would end that sleep.
#[test]
fn no_wake_falls_between_the_last_look_and_the_sleep() {
    const TURNS: u32 = if cfg!(miri) { 30 } else { 100_000 };
    alone("no_wake_falls_between_the_last_look_and_the_sleep", || {
        static TURN: AtomicU32 = AtomicU32::new(0);
        Fake::run(setup(2), |cpu, _, _| {
            FakeCpu::let_the_clock_run();
            for turn in (0..TURNS).filter(|turn| turn % 2 == cpu.0) {
                if turn % 64 < 2 {
                    FakeCpu::alarm(Some(after(Duration::from_secs(10))))
                }
                while TURN.load(SeqCst) != turn {
                    FakeCpu::idle();
                    let why = FakeCpu::cpu().pending.swap(0, SeqCst);
                    assert_eq!(why & CpuHead::ALARM, 0, "a wake got lost");
                }
                TURN.store(turn + 1, SeqCst);
                FakeCpu::wake(CpuId(1 - cpu.0))
            }
            FakeCpu::alarm(None)
        });
    })
}

/// A second reason doesn't take the first one's place.
#[test]
fn an_alarm_and_a_wake_are_both_there() {
    alone("an_alarm_and_a_wake_are_both_there", || {
        static RANG: AtomicBool = AtomicBool::new(false);
        Fake::run(setup(2), |cpu, _, _| {
            if cpu == CpuId(1) {
                wait_for(&RANG);
                // The seat of a thread on CPU 0.
                return Fake::nudge(&OwnSeat::default());
            }
            let pending = &FakeCpu::cpu().pending;
            FakeCpu::let_the_clock_run();
            FakeCpu::alarm(Some(FakeCpu::now()));
            while pending.load(SeqCst) == 0 {
                thread::yield_now()
            }
            RANG.store(true, Release);
            while pending.load(SeqCst) & CpuHead::WAKE == 0 {
                thread::yield_now()
            }
            let both = CpuHead::ALARM | CpuHead::WAKE;
            assert_eq!(pending.swap(0, SeqCst), both);
        });
    })
}

/// Miri lets a load return an old value, unless something orders it after the new one. So whoever sees one
/// here has been told nothing, as on a real CPU. If the machine told more, Miri would miss a kernel that
/// relies on it.
///
/// CPU 1 writes and says so, but not in a way that orders anything. Then it either sets its alarm, and CPU 0
/// falls asleep for a moment. Or it falls asleep itself, and CPU 0 wakes it.
#[test]
#[cfg_attr(not(miri), ignore = "only Miri shows an old value whenever it may")]
fn a_cpu_is_told_nothing_that_nobody_promised() {
    const ROUNDS: u32 = 60;
    static DATA: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(0) }; ROUNDS as usize];
    static WROTE: AtomicU32 = AtomicU32::new(0);
    static READ: AtomicU32 = AtomicU32::new(0);
    let wait_until = |what: &AtomicU32, is: u32| {
        while what.load(Relaxed) != is {
            thread::yield_now()
        }
    };
    alone("a_cpu_is_told_nothing_that_nobody_promised", || {
        Fake::run(setup(2), |cpu, _, _| {
            let mut old = [0; 2];
            let sleep = || {
                FakeCpu::idle();
                FakeCpu::cpu().pending.swap(0, SeqCst);
            };
            for round in 0..ROUNDS {
                let data = &DATA[round as usize];
                let alarm = round % 2 == 0;
                if cpu == CpuId(1) {
                    wait_until(&READ, round);
                    data.store(1, Relaxed);
                    if alarm {
                        FakeCpu::alarm(None)
                    } else {
                        // Every kernel looks here before it sleeps. Whoever wakes it isn't told of that.
                        FakeCpu::cpu().pending.swap(0, SeqCst);
                    }
                    WROTE.store(round + 1, Relaxed);
                    if !alarm {
                        sleep()
                    }
                } else {
                    wait_until(&WROTE, round + 1);
                    if alarm {
                        FakeCpu::cpu().pending.fetch_or(CpuHead::ALARM, Relaxed);
                        sleep()
                    } else {
                        // It has gone to sleep by then.
                        (0..50).for_each(|_| thread::yield_now());
                        FakeCpu::wake(CpuId(1))
                    }
                    old[usize::from(alarm)] += 1 - data.load(Relaxed);
                    READ.store(round + 1, Relaxed)
                }
            }
            if cpu == CpuId(0) {
                assert_ne!(old[0], 0, "whoever wakes a CPU sees what that one did");
                assert_ne!(old[1], 0, "whoever sleeps sees what others did before");
            }
        });
    })
}

/// `run` waits, however long this takes. Whoever doesn't has returned by then.
fn goes_wrong() -> ! {
    let end = after(Duration::from_millis(20));
    while FakeCpu::now() < end {
        thread::yield_now()
    }
    panic!("the last errand went wrong")
}
/// What a CPU still does for another once all have finished may stop the machine. Then the test has failed.
#[test]
fn the_last_errand_counts() {
    static DONE: AtomicBool = AtomicBool::new(false);
    static LAST: AtomicBool = AtomicBool::new(false);
    fn drain(at: &mut At<'_, Drain>) {
        own_errands(at);
        if FakeCpu::cpu().id != CpuId(0) {
            return;
        }
        // CPU 0 comes here first when its own work is done.
        let last = LAST.load(Acquire);
        DONE.store(true, Release);
        if last {
            goes_wrong()
        }
    }
    stops(
        "the_last_errand_counts",
        "the last errand went wrong",
        || {
            Fake::run(Setup { drain, ..setup(2) }, |cpu, _, _| {
                FakeCpu::let_the_clock_run();
                if cpu == CpuId(1) {
                    wait_for(&DONE);
                    LAST.store(true, Release);
                    FakeCpu::wake(CpuId(0))
                }
            });
        },
    )
}

/// So may what it does for an alarm whose time has come, even if its clock hasn't said so yet.
#[test]
fn an_alarm_that_is_due_counts() {
    fn drain(at: &mut At<'_, Drain>) {
        static AFTER_ITS_OWN_WORK: AtomicBool = AtomicBool::new(false);
        own_errands(at);
        if AFTER_ITS_OWN_WORK.swap(true, Relaxed) {
            goes_wrong()
        }
    }
    let why = "the last errand went wrong";
    stops("an_alarm_that_is_due_counts", why, || {
        Fake::run(Setup { drain, ..setup(1) }, |_, _, _| {
            FakeCpu::let_the_clock_run();
            FakeCpu::alarm(Some(FakeCpu::now()))
        });
    })
}
/// A CPU looks at the clock again and again while the test stops it. No look is earlier than the one before. Once the test has said where
/// the clock stands, the CPU sees that too. Both have to hold without any other order between the two, so Miri tries it as well.
#[test]
fn a_clock_that_stops_never_goes_back() {
    static LAST: AtomicU64 = AtomicU64::new(0);
    static STANDS: AtomicU64 = AtomicU64::new(0);
    static SEEN: AtomicBool = AtomicBool::new(false);
    fn in_time(what: &str, is_so: impl Fn() -> bool) {
        let began = Instant::now();
        while !is_so() {
            assert!(
                began.elapsed() < Duration::from_secs(60),
                "after 60 s {what}"
            );
            thread::yield_now()
        }
    }
    fn looks(_: &'static BootRecord, _: CpuId) -> ! {
        while !SEEN.load(Relaxed) {
            let stands = STANDS.load(Relaxed);
            let Ticks(now) = FakeCpu::now();
            let before = LAST.swap(now, Relaxed);
            assert!(before <= now, "time went back from {before} to {now}");
            if stands != 0 {
                assert_eq!(now, stands, "the clock runs on");
                SEEN.store(true, Relaxed)
            }
            thread::yield_now()
        }
        loop {
            thread::park()
        }
    }
    alone("a_clock_that_stops_never_goes_back", || {
        let ram = 16 << 20;
        let mut host = Host::boot(Setup { ram, ..setup(1) }, looks);
        host.let_the_clock_run();
        in_time("no CPU has looked at the clock", || LAST.load(Relaxed) != 0);
        let Ticks(stands) = host.stop_the_clock();
        STANDS.store(stands, Relaxed);
        in_time("no CPU has seen where it stands", || SEEN.load(Relaxed))
    })
}
/// Also under Miri, which can't run a test that stops.
#[test]
fn run_returns_once_nothing_is_left() {
    static FINISHES: AtomicBool = AtomicBool::new(false);
    static LAST: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicBool = AtomicBool::new(false);
    fn drain(at: &mut At<'_, Drain>) {
        own_errands(at);
        if FakeCpu::cpu().id != CpuId(0) {
            return;
        }
        let last = LAST.load(Acquire);
        FINISHES.store(true, Release);
        if last {
            (0..200).for_each(|_| thread::yield_now());
            DONE.store(true, Relaxed)
        }
    }
    alone("run_returns_once_nothing_is_left", || {
        Fake::run(Setup { drain, ..setup(2) }, |cpu, _, _| {
            if cpu == CpuId(1) {
                wait_for(&FINISHES);
                LAST.store(true, Release);
                FakeCpu::wake(CpuId(0))
            }
        });
        assert!(DONE.load(Relaxed), "a CPU still had something to do");
    })
}

struct Open(bool);
impl State for Open {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "a door";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.0
    }
    fn take(&mut self, _: &(), _: &()) {}
}

/// Nothing but `queue` wakes the thread.
#[test]
fn a_thread_sleeps_until_it_is_queued() {
    alone("a_thread_sleeps_until_it_is_queued", || {
        let door = Gate::<Open, ObjectL, Fake>::new(Open(false));
        Fake::run(setup(2), |cpu, at, me| {
            if cpu == CpuId(0) {
                door.wait(at, me, (), Until::default())
                    .expect("nobody kills it")
            } else {
                door.with(at, |door, _| door.0 = true)
            }
        });
    })
}

/// `queue` lets the thread run, and it may end before `queue` returns. Then something else is where its seat
/// was. CPU 2 wakes the thread's CPU all the time, so that the thread needn't wait for `queue` to do it.
///
/// The door opens only once the thread is asleep, because otherwise nobody would queue it.
///
/// Miri also sees a late look whose answer nobody uses. CI asks it.
#[test]
fn a_seat_may_go_before_queue_returns() {
    alone("a_seat_may_go_before_queue_returns", || {
        static GONE: AtomicBool = AtomicBool::new(false);
        static WAITS: AtomicBool = AtomicBool::new(false);
        static ASLEEP: AtomicBool = AtomicBool::new(false);
        /// A thread that waits does the CPU's errands once before it has parked, and from then on after.
        fn drain(at: &mut At<'_, Drain>) {
            static BEFORE: AtomicBool = AtomicBool::new(false);
            own_errands(at);
            if FakeCpu::cpu().id == CpuId(0) && WAITS.load(Relaxed) && BEFORE.swap(true, Relaxed) {
                ASLEEP.store(true, Release)
            }
        }
        let door = Gate::<Open, ObjectL, Fake>::new(Open(false));
        Fake::run(Setup { drain, ..setup(3) }, |cpu, at, _| match cpu.0 {
            0 => {
                let mut place = Box::new(MaybeUninit::<Word<Fake>>::uninit());
                // SAFETY: this thread's word, and it uses no other meanwhile.
                let me = unsafe { Current::new(place.write(Word::new(OwnSeat::default()))) };
                WAITS.store(true, Relaxed);
                door.wait(at, &me, (), Until::default())
                    .expect("nobody kills it");
                // SAFETY: the word was there, and the thread doesn't wait with it any more.
                unsafe {
                    place.assume_init_drop();
                    place.as_mut_ptr().write_bytes(0xff, 1)
                }
                GONE.store(true, Release);
                if cfg!(miri) {
                    drop(place)
                } else {
                    // Somebody who looks too late finds something else, and not nothing.
                    Box::leak(place);
                }
            }
            1 => {
                wait_for(&ASLEEP);
                door.with(at, |door, _| door.0 = true)
            }
            _ => {
                while !GONE.load(Acquire) {
                    FakeCpu::wake(CpuId(0));
                    thread::yield_now()
                }
            }
        });
    })
}

/// The clock reaches a CPU whether it sleeps or not. Not before its time, not twice, and not for an alarm
/// that another has replaced.
#[test]
fn an_alarm_comes_in_time_and_once() {
    alone("an_alarm_comes_in_time_and_once", || {
        Fake::run(setup(1), |_, _, _| {
            FakeCpu::let_the_clock_run();
            let pending = &FakeCpu::cpu().pending;
            let soon = || after(Duration::from_millis(1));
            let nothing_comes = |within: Duration, what: &str| {
                let end = after(within);
                while FakeCpu::now() < end {
                    thread::yield_now()
                }
                assert_eq!(pending.load(SeqCst), 0, "{what}");
            };
            for sleeps in [true, false] {
                let (began, at) = (Instant::now(), soon());
                FakeCpu::alarm(Some(at));
                if sleeps {
                    FakeCpu::idle()
                }
                while pending.load(SeqCst) == 0 {
                    thread::yield_now()
                }
                assert!(FakeCpu::now() >= at, "it came too early");
                let most_of_it = Duration::from_micros(900);
                assert!(began.elapsed() > most_of_it, "a second has fewer ticks");
                assert_eq!(pending.swap(0, SeqCst), CpuHead::ALARM);
                nothing_comes(Duration::from_millis(5), "it came twice");
            }
            let in_an_hour = after(Duration::from_secs(3600));
            // Many times, because the clock's own thread may come so late that nobody sees the old alarm any more.
            for new in [Some(in_an_hour), None].repeat(10) {
                let mut far = Duration::from_millis(1);
                loop {
                    let old = after(far);
                    FakeCpu::alarm(Some(old));
                    FakeCpu::alarm(new);
                    if pending.swap(0, SeqCst) == 0 {
                        break;
                    }
                    // On a busy machine the old one may have come before the new one took its place. Then nobody
                    // could tell which one it was, so we set both again. But its time must have come.
                    assert!(FakeCpu::now() >= old, "an alarm came before its time");
                    // Under Miri each step takes time, and a millisecond is never enough for both.
                    far *= 2
                }
                // The old one would have come by then.
                nothing_comes(far + Duration::from_millis(4), "the old alarm came");
            }
        });
    })
}

/// It is set before the CPU has looked whether the old one came. So the CPU has to set it again, and this one
/// doesn't.
#[test]
fn an_alarm_that_rings_takes_the_next_one_along() {
    let why = "every CPU is idle, and nothing will wake one";
    stops("an_alarm_that_rings_takes_the_next_one_along", why, || {
        Fake::run(setup(1), |_, _, _| {
            FakeCpu::let_the_clock_run();
            let pending = &FakeCpu::cpu().pending;
            FakeCpu::alarm(Some(FakeCpu::now()));
            FakeCpu::alarm(Some(after(Duration::from_millis(1))));
            assert_eq!(pending.swap(0, SeqCst), CpuHead::ALARM);
            FakeCpu::idle()
        });
    })
}

/// First only CPU 1 has one. Then both do, over and over, and many go off just as the last CPU falls asleep.
/// Even then nobody takes that for a wake that got lost.
#[test]
fn each_cpu_has_an_alarm_of_its_own() {
    const ALARMS: u64 = if cfg!(miri) { 5 } else { 10_000 };
    const ANOTHERS: &str = "it has another's alarm";
    alone("each_cpu_has_an_alarm_of_its_own", || {
        Fake::run(setup(2), |cpu, _, _| {
            FakeCpu::let_the_clock_run();
            let sleep = || {
                FakeCpu::idle();
                FakeCpu::cpu().pending.swap(0, SeqCst)
            };
            if cpu == CpuId(0) {
                assert_eq!(sleep(), CpuHead::WAKE, "{ANOTHERS}")
            } else {
                FakeCpu::alarm(Some(FakeCpu::now()));
                assert_eq!(sleep(), CpuHead::ALARM);
                FakeCpu::wake(CpuId(0))
            }
            for n in 0..ALARMS {
                let mine = after(Duration::from_micros(n * 7 % 50));
                FakeCpu::alarm(Some(mine));
                assert_eq!(sleep(), CpuHead::ALARM);
                assert!(FakeCpu::now() >= mine, "{ANOTHERS}")
            }
        });
    })
}

/// What a CPU writes through the window is in the RAM that the host side sees. A stack is where `stack_at`
/// says, beside RAM, and no two are in one place.
#[test]
fn memory_is_where_it_should_be() {
    alone("memory_is_where_it_should_be", || {
        static WROTE: AtomicU32 = AtomicU32::new(0);
        let ram = Fake::run(setup(1), |_, at, _| {
            let frame = Fake::memory().frames.take(at).expect("room for one");
            let place = FakeCpu::window(frame.frame()).cast::<[u8; 8]>();
            // SAFETY: the frame is ours.
            unsafe { place.write(*b"from CPU") };
            WROTE.store(frame.frame().0 as u32, SeqCst);
            let next = FakeCpu::window(Frame(frame.frame().0 + 1));
            assert_eq!(next.addr().get() - place.addr().get(), PAGE);
            // Whoever gets it back writes to it.
            mem::forget(frame);

            let stacks = [0, 1].map(|n| {
                let stack = Fake::memory().stacks.take(at).expect("room for one");
                assert_eq!(stack.lowest(), FakeCpu::stack_at(n));
                stack
            });
            let [a, b] = stacks.map(|stack| stack.lowest().addr().get());
            assert!(b - a >= 2 * KernelStack::LEN, "nothing is between them");
        });
        let at = Frame(WROTE.load(SeqCst).into()).start();
        let mut bytes = [0; 8];
        ram.ram().bytes(at, 8).expect("in RAM").copy_to(&mut bytes);
        assert_eq!(&bytes, b"from CPU");
    })
}

#[test]
fn ram_has_an_end() {
    stops("ram_has_an_end", "is outside RAM", || {
        Fake::run(setup(1), |_, _, _| {
            let end = Gpa(RAM_BASE.0 + setup(1).ram);
            FakeCpu::window(Frame(end.0 / PAGE as u64));
        });
    })
}
/// The host ends the process, so there are no last words.
#[test]
fn a_stack_that_overflows_is_a_stop() {
    stops("a_stack_that_overflows_is_a_stop", "", || {
        Fake::run(setup(1), |_, at, _| {
            let stack = Fake::memory().stacks.take(at).expect("room for one");
            // SAFETY: none. That's the mistake.
            unsafe { stack.lowest().sub(1).write(0) }
        });
    })
}
#[test]
fn a_place_has_one_stack() {
    let why = "there is a stack at place 0 already";
    stops("a_place_has_one_stack", why, || {
        Fake::run(setup(1), |_, _, _| {
            // SAFETY: none for the second one. That's the mistake.
            let _both = [0, 1].map(|n| unsafe { map_stack(0, n) });
        });
    })
}
/// With the frames for stack number `n`. They are at the end of RAM, which no kernel gets.
///
/// # Safety
/// As [`Arch::map_stack`], and `n` is new too.
unsafe fn map_stack(place: usize, n: u64) -> (KernelStack, Option<Frame>) {
    let last = Frame((RAM_BASE.0 + setup(1).ram) / PAGE as u64 - 5 * n - 1);
    let pages = array::from_fn(|page| Frame(last.0 - 1 - page as u64));
    // SAFETY: the caller's.
    unsafe { FakeCpu::map_stack(place, pages, last) }
}
#[test]
fn one_table_is_for_64_stacks() {
    alone("one_table_is_for_64_stacks", || {
        Fake::run(setup(1), |_, _, _| {
            for (n, place) in [0, 1, 63, 64, 127].into_iter().enumerate() {
                // SAFETY: another place and other frames each time.
                let (_, unused) = unsafe { map_stack(place, n as u64) };
                let new = place % 64 == 0;
                assert_eq!(unused.is_none(), new, "nobody needed a table at {place}");
            }
        });
    })
}
#[test]
fn a_frame_is_in_one_stack() {
    let why = "belongs to a stack already";
    stops("a_frame_is_in_one_stack", why, || {
        Fake::run(setup(1), |_, _, _| {
            // SAFETY: two new places. That they get the same frames is the mistake.
            let _both = [0, 1].map(|place| unsafe { map_stack(place, 0) });
        });
    })
}
#[test]
fn a_process_has_one_machine() {
    let why = "one machine for each process";
    stops("a_process_has_one_machine", why, || {
        for _ in 0..2 {
            Fake::run(setup(1), |_, _, _| ());
        }
    })
}

/// What it still had to do is never done. A kernel halts, and is started with [`FakeCpu::boot`].
///
/// That ends the process. If it unwound, what CPU 0 still uses would be gone.
#[test]
fn whoever_halts_hasnt_finished() {
    let why = "a CPU has halted, and what it should do isn't done";
    stops("whoever_halts_hasnt_finished", why, || {
        // If it unwinds, this goes on and passes, and `stops` says so.
        let _ = panic::catch_unwind(|| {
            Fake::run(setup(2), |cpu, _, _| {
                if cpu == CpuId(1) {
                    FakeCpu::halt(HaltCode::DONE)
                }
                FakeCpu::alarm(Some(after(Duration::from_secs(3600))));
                FakeCpu::idle()
            });
        });
    })
}

/// A wake that got lost shows at once.
#[test]
fn everybody_asleep_for_ever_is_a_stop() {
    stops(
        "everybody_asleep_for_ever_is_a_stop",
        "every CPU is idle, and nothing will wake one",
        || {
            Fake::run(setup(2), |cpu, _, _| {
                if cpu == CpuId(0) {
                    FakeCpu::idle()
                }
            });
        },
    )
}

/// An alarm on the default standing clock never rings, so sleeping with one stops at once.
#[test]
fn an_alarm_on_a_standing_clock_is_a_stop() {
    stops(
        "an_alarm_on_a_standing_clock_is_a_stop",
        "every CPU is idle, and nothing will wake one",
        || {
            Fake::run(setup(1), |_, _, _| {
                FakeCpu::alarm(Some(FakeCpu::now()));
                FakeCpu::idle()
            });
        },
    )
}

/// Two CPUs starting the clock at the exact same moment both find a running clock and neither panics.
#[test]
fn two_cpus_start_the_clock_together() {
    alone("two_cpus_start_the_clock_together", || {
        let meet = std::sync::Barrier::new(2);
        Fake::run(setup(2), |_, _, _| {
            meet.wait();
            FakeCpu::let_the_clock_run();
            FakeCpu::alarm(Some(FakeCpu::now()));
            let pending = &FakeCpu::cpu().pending;
            while pending.load(SeqCst) == 0 {
                thread::yield_now()
            }
        });
    })
}

// ---- the process for each test ------------------------------------------------------------------

const STOP: &str = "CPU 1 has had enough";
fn cpu_1_stops() {
    Fake::run(setup(2), |cpu, _, _| assert!(cpu == CpuId(0), "{STOP}"));
}
#[test]
#[ignore = "a_stop_fails_its_own_test_only runs it"]
fn one_that_stops() {
    alone("one_that_stops", cpu_1_stops)
}
#[test]
#[ignore = "a_stop_fails_its_own_test_only runs it"]
fn one_that_passes() {
    alone("one_that_passes", || {
        Fake::run(setup(2), |_, _, _| ());
    })
}
#[test]
#[ignore = "a_stop_fails_its_own_test_only runs it"]
fn one_that_should_stop_and_passes() {
    stops("one_that_should_stop_and_passes", STOP, || {
        Fake::run(setup(2), |_, _, _| ());
    })
}
#[test]
#[ignore = "a_stop_fails_its_own_test_only runs it"]
fn one_that_stops_for_another_reason() {
    stops("one_that_stops_for_another_reason", "a reason", cpu_1_stops)
}
#[test]
#[ignore = "a_stop_fails_its_own_test_only runs it"]
fn one_that_gives_a_wrong_name() {
    alone("one_that_isnt_there", || {
        unreachable!("nobody has that name")
    })
}

/// Five tests in one process, and only the four that should fail do.
#[test]
fn a_stop_fails_its_own_test_only() {
    let mut all = Command::new(env::current_exe().unwrap());
    all.args(["one_that_", "--include-ignored"]);
    let ran = watch(all, Duration::from_secs(120));
    let said = ran.said;
    assert_eq!(ran.how, How::NotOne(5), "{said}");
    for (name, says) in [
        ("one_that_stops", STOP),
        ("one_that_should_stop_and_passes", "passes, and should stop"),
        (
            "one_that_stops_for_another_reason",
            "should stop with \"a reason\"",
        ),
        ("one_that_gives_a_wrong_name", "isn't there, or is ignored"),
    ] {
        assert!(
            said.contains(&format!("test {name} ... FAILED")),
            "{name}: {said}"
        );
        let of_its_own = said.split(&format!("---- {name} stdout ----")).nth(1);
        let of_its_own = of_its_own.and_then(|rest| rest.split("\n---- ").next());
        assert!(
            of_its_own.is_some_and(|words| words.contains(says)),
            "{name} doesn't say {says:?}: {said}"
        );
    }
    assert!(said.contains("test one_that_passes ... ok"), "{said}");
}
