//! A CPU thread's life, on a backend that only counts. It has no RAM and starts nothing.
use carrick_machine::*;
use std::{
    io,
    sync::{
        Arc, Condvar, Mutex,
        mpsc::{RecvTimeoutError, channel},
    },
    thread::{self, ThreadId},
    time::Duration,
};

const CPUS: u32 = 4;
const LAST: CpuId = CpuId(CPUS - 1);
/// How long the others are given to go on too early, while the last CPU is slow.
const TOO_EARLY: Duration = Duration::from_millis(200);
const NEVER: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Bound,
    Ran,
    Told(Next),
    Kicked,
    Dropped,
}

type Bind = fn(CpuId) -> Result<(), CpuError>;
type KickHook = Box<dyn Fn(&Fake, CpuId) + Send + Sync>;
type RunHook = Box<dyn Fn(&Fake, CpuId) -> Stop + Send + Sync>;

struct Fake {
    bind: Bind,
    seen: Mutex<Vec<(Event, CpuId, ThreadId)>>,
    kicked: Vec<(Mutex<bool>, Condvar)>,
    on_kick: Option<KickHook>,
    on_run: Option<RunHook>,
}
impl Fake {
    fn new(cpus: u32, bind: Bind) -> Arc<Fake> {
        Arc::new(Fake {
            bind,
            seen: Mutex::default(),
            kicked: (0..cpus)
                .map(|_| (Mutex::new(false), Condvar::new()))
                .collect(),
            on_kick: None,
            on_run: None,
        })
    }
    fn saw(&self, event: Event, cpu: CpuId) {
        let here = thread::current().id();
        self.seen.lock().unwrap().push((event, cpu, here));
    }
    fn notify_kick(&self, cpu: CpuId) {
        let (lock, cv) = &self.kicked[cpu.0 as usize];
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    fn wait_kick(&self, cpu: CpuId) {
        let (lock, cv) = &self.kicked[cpu.0 as usize];
        let mut flag = lock.lock().unwrap();
        flag = cv.wait_while(flag, |f| !*f).unwrap();
        *flag = false;
    }
}
struct FakeCpu {
    vm: Arc<Fake>,
    seat: Seated,
}
impl Backend for Fake {
    type Cpu = FakeCpu;
    type Options = ();
    const MACHINE: Machine = Machine::X86_64;
    fn create(_: &VmConfig, _: (), _: Arc<dyn Bell>) -> Result<(Fake, HostFacts), CreateError> {
        unreachable!()
    }
    fn ram(&self) -> &Arc<GuestRam> {
        unreachable!()
    }
    fn now(&self) -> Ticks {
        unreachable!()
    }
    fn map_image(&self, _: ImageFile) -> Result<Gpa, MapError> {
        unreachable!()
    }
    fn bind(self: &Arc<Self>, seat: Seat, entry: &EntryState) -> Result<FakeCpu, CpuError> {
        assert_eq!(entry.pc, 0x1000);
        (self.bind)(seat.id())?;
        self.saw(Event::Bound, seat.id());
        Ok(FakeCpu {
            vm: self.clone(),
            seat: seat.sit(),
        })
    }
    fn interrupt(&self, _: CpuId) {
        unreachable!()
    }
    fn kick(&self, cpu: CpuId) {
        self.saw(Event::Kicked, cpu);
        if let Some(hook) = &self.on_kick {
            hook(self, cpu);
        } else {
            self.notify_kick(cpu);
        }
    }
    fn entry_refusals(&self) -> u64 {
        0
    }
    fn entry_moves(&self) -> u64 {
        0
    }
    fn image_misses(&self) -> u64 {
        0
    }
    fn exits(&self) -> u64 {
        0
    }
}
impl Cpu for FakeCpu {
    fn seat(&self) -> &Seated {
        &self.seat
    }
    fn run(&mut self, _: &Sealed) -> Stop {
        self.vm.saw(Event::Ran, self.seat.id());
        match &self.vm.on_run {
            Some(hook) => hook(&self.vm, self.seat.id()),
            None => Stop::Kicked,
        }
    }
    fn registers(&mut self) -> Result<RegisterFile, CpuError> {
        unreachable!()
    }
}
impl Drop for FakeCpu {
    fn drop(&mut self) {
        self.vm.saw(Event::Dropped, self.seat.id());
    }
}

struct Lived {
    seen: Vec<(Event, CpuId, ThreadId)>,
    failure: Option<(CpuId, CpuError)>,
    panicked: Vec<CpuId>,
}
impl Lived {
    fn places(&self, event: Event) -> Vec<usize> {
        let all = self.seen.iter().enumerate();
        all.filter(|(_, seen)| seen.0 == event)
            .map(|(i, _)| i)
            .collect()
    }
}
fn entry() -> EntryState {
    EntryState {
        pc: 0x1000,
        record: 0,
        registers: Vec::new(),
    }
}
/// Runs every CPU on a thread of its own. `on_stop` also gets how often this CPU has stopped.
fn live(bind: Bind, on_stop: fn(CpuId, u32) -> Next) -> Lived {
    let vm = Fake::new(CPUS, bind);
    let (roster, seats) = Roster::new(CpuCount::new(CPUS).unwrap());
    let (done, news) = channel::<()>();
    let threads: Vec<_> = (seats.into_iter())
        .map(|seat| {
            let (vm, roster, done) = (vm.clone(), roster.clone(), done.clone());
            thread::spawn(move || {
                let _done = done;
                let stops = std::cell::Cell::new(0);
                run_cpu(vm.clone(), roster, seat, &entry(), &|cpu, stop| {
                    let id = cpu.seat().id();
                    assert!(matches!(stop, Stop::Kicked));
                    stops.set(stops.get() + 1);
                    let next = on_stop(id, stops.get());
                    vm.saw(Event::Told(next), id);
                    next
                });
            })
        })
        .collect();
    drop(done);
    // The channel closes when the last thread ends, however it ends.
    let end = news.recv_timeout(NEVER);
    assert_eq!(end, Err(RecvTimeoutError::Disconnected), "a CPU is stuck");
    let ended = (0..).map(CpuId).zip(threads);
    let panicked = ended.filter_map(|(id, thread)| thread.join().is_err().then_some(id));
    Lived {
        panicked: panicked.collect(),
        failure: roster.failure(),
        seen: std::mem::take(&mut vm.seen.lock().unwrap()),
    }
}
fn run_with_vm(
    vm: Arc<Fake>,
    roster: Arc<Roster>,
    seats: Vec<Seat>,
    on_stop: impl Fn(&Arc<Roster>, CpuId, Stop) -> Next + Send + Sync + 'static,
    timeout: Duration,
    msg: &str,
) {
    let on_stop = Arc::new(on_stop);
    let (done_tx, done_rx) = channel::<()>();
    let threads: Vec<_> = seats
        .into_iter()
        .map(|seat| {
            let (vm, roster, on_stop, done_tx) =
                (vm.clone(), roster.clone(), on_stop.clone(), done_tx.clone());
            thread::spawn(move || {
                let _done = done_tx;
                let r = roster.clone();
                run_cpu(vm, roster, seat, &entry(), &|cpu, stop| {
                    on_stop(&r, cpu.seat().id(), stop)
                });
            })
        })
        .collect();
    drop(done_tx);
    assert_eq!(
        done_rx.recv_timeout(timeout),
        Err(RecvTimeoutError::Disconnected),
        "{msg}"
    );
    for t in threads {
        let _ = t.join();
    }
}
fn slow(cpu: CpuId) {
    if cpu == LAST {
        #[expect(
            clippy::disallowed_methods,
            reason = "it gives the others time to go on without it, which is the mistake"
        )]
        thread::sleep(TOO_EARLY);
    }
}

#[test]
fn all_start_together_and_stop_together() {
    let lived = live(
        |cpu| {
            slow(cpu);
            Ok(())
        },
        |cpu, stops| {
            slow(cpu);
            // CPU 0 leaves after one stop, CPU 1 after two, and so on.
            if stops > cpu.0 {
                Next::Leave
            } else {
                Next::Again
            }
        },
    );
    assert!(lived.failure.is_none() && lived.panicked.is_empty());
    let [bound, ran, leave, dropped] = [
        Event::Bound,
        Event::Ran,
        Event::Told(Next::Leave),
        Event::Dropped,
    ]
    .map(|event| lived.places(event));
    assert_eq!(bound, [0, 1, 2, 3], "one ran before all were bound");
    assert_eq!(ran.len(), 1 + 2 + 3 + 4);
    let last = lived.seen.len();
    assert_eq!(leave.len(), 4);
    assert_eq!(
        dropped,
        (last - 4..last).collect::<Vec<_>>(),
        "one went before all had left"
    );
    // Each CPU stays on one thread.
    for (_, cpu, thread) in &lived.seen {
        let first = lived.seen.iter().find(|seen| seen.1 == *cpu).unwrap();
        assert_eq!(first.2, *thread, "{cpu:?}");
    }
}

#[test]
fn a_cpu_that_cannot_be_made_stops_all() {
    let lived = live(
        |cpu| match cpu {
            LAST => Err(CpuError(io::Error::other("no room"))),
            _ => Ok(()),
        },
        |_, _| Next::Leave,
    );
    let (id, CpuError(why)) = lived.failure.as_ref().expect("a reason");
    assert_eq!((*id, why.to_string().as_str()), (LAST, "no room"));
    assert!(lived.panicked.is_empty());
    assert_eq!(lived.places(Event::Ran), []);
    assert_eq!(lived.places(Event::Dropped).len(), 3);
}

#[test]
fn a_panic_does_not_leave_the_others_waiting() {
    let while_binding = live(
        |cpu| {
            assert_ne!(cpu, LAST);
            Ok(())
        },
        |_, _| Next::Leave,
    );
    assert_eq!(while_binding.panicked, [LAST]);
    assert_eq!(while_binding.failure.as_ref().expect("a reason").0, LAST);
    assert_eq!(while_binding.places(Event::Ran), []);

    let while_running = live(
        |_| Ok(()),
        |cpu, _| {
            assert_ne!(cpu, LAST);
            Next::Again
        },
    );
    assert_eq!(while_running.panicked, [LAST]);
    let mut kicked: Vec<u32> = while_running
        .seen
        .iter()
        .filter(|(ev, _, _)| *ev == Event::Kicked)
        .map(|(_, cpu, _)| cpu.0)
        .collect();
    kicked.sort_unstable();
    assert_eq!(kicked, [0, 1, 2], "panic must kick every peer");
    let last_ran = while_running.places(Event::Ran).into_iter().max().unwrap();
    let dropped = while_running.places(Event::Dropped);
    assert_eq!(dropped.len(), 4);
    assert!(
        dropped.iter().all(|&at| at > last_ran),
        "a CPU was dropped while another was still running: {:?}",
        while_running.seen
    );
}

#[test]
fn panic_is_visible_in_failure_before_peers_leave() {
    let (roster, seats) = Roster::new(CpuCount::new(2).unwrap());
    let saw_failure = Arc::new(Mutex::new(None));
    let (roster_hook, saw_hook) = (roster.clone(), saw_failure.clone());
    let vm = Fake {
        bind: |_| Ok(()),
        seen: Mutex::default(),
        kicked: (0..2)
            .map(|_| (Mutex::new(false), Condvar::new()))
            .collect(),
        on_kick: Some(Box::new(move |_, _| {
            *saw_hook.lock().unwrap() = roster_hook.failure().map(|(id, _)| id);
        })),
        on_run: None,
    };
    run_with_vm(
        Arc::new(vm),
        roster,
        seats,
        |_, id, _| {
            assert_ne!(id, CpuId(1), "boom");
            Next::Leave
        },
        NEVER,
        "peer did not leave",
    );
    assert_eq!(
        *saw_failure.lock().unwrap(),
        Some(CpuId(1)),
        "failure() must report the panicking CPU before peers leave"
    );
}

#[test]
fn real_stop_after_panic_still_reaches_on_stop() {
    let (roster, seats) = Roster::new(CpuCount::new(2).unwrap());
    let saw_broken = Arc::new(Mutex::new(None));
    let vm = Arc::new(Fake {
        bind: |_| Ok(()),
        seen: Mutex::default(),
        kicked: (0..2)
            .map(|_| (Mutex::new(false), Condvar::new()))
            .collect(),
        on_kick: None,
        on_run: Some(Box::new(|vm, id| {
            if id == CpuId(1) {
                return Stop::Kicked;
            }
            vm.wait_kick(id);
            Stop::Broken(BackendFault("triple fault".into()))
        })),
    });
    let saw_cb = saw_broken.clone();
    run_with_vm(
        vm,
        roster,
        seats,
        move |_, id, stop| {
            if id == CpuId(1) {
                panic!("peer boom");
            }
            if let Stop::Broken(BackendFault(why)) = stop {
                *saw_cb.lock().unwrap() = Some(why);
            }
            Next::Again
        },
        NEVER,
        "peer did not leave after non-kicked stop during panic",
    );
    assert_eq!(
        saw_broken.lock().unwrap().as_deref(),
        Some("triple fault"),
        "non-kicked stop after panic must still reach on_stop"
    );
}

#[test]
fn kick_after_panic_wakes_cpus_that_wait_for_a_kick() {
    for round in 0..200 {
        let (roster, seats) = Roster::new(CpuCount::new(CPUS).unwrap());
        let vm = Arc::new(Fake {
            bind: |_| Ok(()),
            seen: Mutex::default(),
            kicked: (0..CPUS)
                .map(|_| (Mutex::new(false), Condvar::new()))
                .collect(),
            on_kick: None,
            on_run: Some(Box::new(|vm, id| {
                if id == LAST {
                    panic!("boom");
                }
                vm.wait_kick(id);
                Stop::Kicked
            })),
        });
        run_with_vm(
            vm,
            roster,
            seats,
            |_, _, _| Next::Again,
            Duration::from_secs(2),
            &format!(
                "round {round}: a CPU re-entered run after kick because panicked was not set first"
            ),
        );
    }
}

#[test]
fn first_panic_wins_and_failure_answers_once() {
    for round in 0..100 {
        let (roster, seats) = Roster::new(CpuCount::new(2).unwrap());
        let first_seen = Arc::new(Mutex::new(None));
        let first_cb = first_seen.clone();
        let vm = Arc::new(Fake {
            bind: |_| Ok(()),
            seen: Mutex::default(),
            kicked: (0..2)
                .map(|_| (Mutex::new(false), Condvar::new()))
                .collect(),
            on_kick: None,
            on_run: Some(Box::new(|vm, id| {
                if id == CpuId(1) {
                    vm.wait_kick(id);
                    return Stop::Broken(BackendFault("after first panic".into()));
                }
                Stop::Kicked
            })),
        });
        let roster_cb = roster.clone();
        run_with_vm(
            vm,
            roster.clone(),
            seats,
            move |roster, id, _| {
                if id == CpuId(0) {
                    panic!("first panic");
                }
                *first_cb.lock().unwrap() = roster.failure().map(|(who, _)| who);
                panic!("second panic");
            },
            NEVER,
            &format!("round {round}: a CPU did not exit"),
        );
        assert_eq!(
            *first_seen.lock().unwrap(),
            Some(CpuId(0)),
            "round {round}: first panic was not recorded"
        );
        assert!(
            roster_cb.failure().is_none(),
            "round {round}: failure() answered more than once"
        );
    }
    // Also verify without draining failure() before the second panic: CPU 0 still wins over CPU 1.
    for round in 0..100 {
        let (roster, seats) = Roster::new(CpuCount::new(2).unwrap());
        let vm = Arc::new(Fake {
            bind: |_| Ok(()),
            seen: Mutex::default(),
            kicked: (0..2)
                .map(|_| (Mutex::new(false), Condvar::new()))
                .collect(),
            on_kick: None,
            on_run: Some(Box::new(|vm, id| {
                if id == CpuId(1) {
                    vm.wait_kick(id);
                    return Stop::Broken(BackendFault("after first panic".into()));
                }
                Stop::Kicked
            })),
        });
        let roster_cb = roster.clone();
        run_with_vm(
            vm,
            roster.clone(),
            seats,
            |_, id, _| {
                if id == CpuId(0) {
                    panic!("first panic");
                }
                panic!("second panic");
            },
            NEVER,
            &format!("round {round}: a CPU did not exit"),
        );
        assert_eq!(
            roster_cb.failure().map(|(id, _)| id),
            Some(CpuId(0)),
            "round {round}: later panic overwrote the first panicking CPU"
        );
        assert!(
            roster_cb.failure().is_none(),
            "round {round}: failure() answered more than once"
        );
    }
}

#[test]
fn two_paused_cpus_both_see_is_panicked() {
    let (roster, seats) = Roster::new(CpuCount::new(3).unwrap());
    let paused = Arc::new(std::sync::Barrier::new(2));
    let both_paused = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (p_cb, bp_cb) = (paused.clone(), both_paused.clone());
    let vm = Arc::new(Fake {
        bind: |_| Ok(()),
        seen: Mutex::default(),
        kicked: (0..3)
            .map(|_| (Mutex::new(false), Condvar::new()))
            .collect(),
        on_kick: None,
        on_run: Some(Box::new(move |_, id| {
            if id == CpuId(2) {
                while bp_cb.load(std::sync::atomic::Ordering::Acquire) < 2 {
                    std::hint::spin_loop();
                }
                panic!("third cpu boom");
            }
            Stop::Kicked
        })),
    });
    let bp_cb = both_paused.clone();
    run_with_vm(
        vm,
        roster,
        seats,
        move |roster, id, _| {
            assert_ne!(id, CpuId(2));
            p_cb.wait();
            bp_cb.fetch_add(1, std::sync::atomic::Ordering::Release);
            while !roster.is_panicked() {
                std::hint::spin_loop();
            }
            Next::Leave
        },
        Duration::from_secs(2),
        "paused CPUs did not both observe is_panicked()",
    );
}

#[test]
fn panic_in_one_kick_still_kicks_the_rest() {
    let (roster, seats) = Roster::new(CpuCount::new(3).unwrap());
    let vm = Arc::new(Fake {
        bind: |_| Ok(()),
        seen: Mutex::default(),
        kicked: (0..3)
            .map(|_| (Mutex::new(false), Condvar::new()))
            .collect(),
        on_kick: Some(Box::new(|vm, cpu| {
            if cpu == CpuId(0) {
                panic!("kick failed on cpu 0");
            }
            vm.notify_kick(cpu);
        })),
        on_run: Some(Box::new(|vm, id| match id {
            CpuId(0) => Stop::Kicked,
            CpuId(1) => {
                vm.wait_kick(id);
                Stop::Kicked
            }
            _ => panic!("cpu 2 boom"),
        })),
    });
    run_with_vm(
        vm,
        roster,
        seats,
        |_, _, _| Next::Again,
        Duration::from_secs(2),
        "panic in kick(0) prevented kicking cpu 1",
    );
}
