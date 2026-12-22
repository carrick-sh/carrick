//! A CPU thread's life, on a backend that only counts. It has no RAM and starts nothing.
use carrick_machine::*;
use std::{
    io,
    sync::{
        Arc, Mutex,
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
struct Fake {
    bind: Bind,
    seen: Mutex<Vec<(Event, CpuId, ThreadId)>>,
}
impl Fake {
    fn saw(&self, event: Event, cpu: CpuId) {
        let here = thread::current().id();
        self.seen.lock().unwrap().push((event, cpu, here));
    }
}
struct FakeCpu {
    vm: Arc<Fake>,
    seat: Seated,
}
impl Backend for Fake {
    type Cpu = FakeCpu;
    type Options = ();
    const ELF_MACHINE: u32 = 62;
    fn create(_: &VmConfig, _: (), _: Arc<dyn Bell>) -> Result<(Fake, HostFacts), CreateError> {
        unreachable!()
    }
    fn ram(&self) -> &Arc<GuestRam> {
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
    }
}
impl Cpu for FakeCpu {
    fn seat(&self) -> &Seated {
        &self.seat
    }
    fn run(&mut self, _: &Sealed) -> Stop {
        self.vm.saw(Event::Ran, self.seat.id());
        Stop::Kicked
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
/// Runs every CPU on a thread of its own. `on_stop` also gets how often this CPU has stopped.
fn live(bind: Bind, on_stop: fn(CpuId, u32) -> Next) -> Lived {
    let seen = Mutex::default();
    let vm = Arc::new(Fake { bind, seen });
    let (roster, seats) = Roster::new(CpuCount::new(CPUS).unwrap());
    let (done, news) = channel();
    let threads: Vec<_> = (seats.into_iter())
        .map(|seat| {
            let (vm, roster, done) = (vm.clone(), roster.clone(), done.clone());
            thread::spawn(move || {
                let _done = done;
                let stops = std::cell::Cell::new(0);
                let entry = EntryState {
                    pc: 0x1000,
                    record: 0,
                    registers: Vec::new(),
                };
                run_cpu(vm.clone(), roster, seat, &entry, &|id, stop| {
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
    let end: Result<(), _> = news.recv_timeout(NEVER);
    assert_eq!(end, Err(RecvTimeoutError::Disconnected), "a CPU is stuck");
    let ended = (0..).map(CpuId).zip(threads);
    let panicked = ended.filter_map(|(id, thread)| thread.join().is_err().then_some(id));
    Lived {
        panicked: panicked.collect(),
        failure: roster.failure(),
        seen: std::mem::take(&mut vm.seen.lock().unwrap()),
    }
}
fn slow(cpu: CpuId) {
    if cpu == LAST {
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
    struct ProbeVm {
        roster: Mutex<Option<Arc<Roster>>>,
        saw_failure: Mutex<Option<CpuId>>,
    }
    struct ProbeCpu {
        seat: Seated,
    }
    impl Backend for ProbeVm {
        type Cpu = ProbeCpu;
        type Options = ();
        const ELF_MACHINE: u32 = 62;
        fn create(_: &VmConfig, _: (), _: Arc<dyn Bell>) -> Result<(Self, HostFacts), CreateError> {
            unreachable!()
        }
        fn ram(&self) -> &Arc<GuestRam> {
            unreachable!()
        }
        fn map_image(&self, _: ImageFile) -> Result<Gpa, MapError> {
            unreachable!()
        }
        fn bind(self: &Arc<Self>, seat: Seat, _: &EntryState) -> Result<Self::Cpu, CpuError> {
            Ok(ProbeCpu { seat: seat.sit() })
        }
        fn interrupt(&self, _: CpuId) {
            unreachable!()
        }
        fn kick(&self, _: CpuId) {
            let failure = self
                .roster
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .failure()
                .map(|(id, _)| id);
            *self.saw_failure.lock().unwrap() = failure;
        }
    }
    impl Cpu for ProbeCpu {
        fn seat(&self) -> &Seated {
            &self.seat
        }
        fn run(&mut self, _: &Sealed) -> Stop {
            Stop::Kicked
        }
        fn registers(&mut self) -> Result<RegisterFile, CpuError> {
            unreachable!()
        }
    }
    let vm = Arc::new(ProbeVm {
        roster: Mutex::new(None),
        saw_failure: Mutex::new(None),
    });
    let (roster, seats) = Roster::new(CpuCount::new(2).unwrap());
    *vm.roster.lock().unwrap() = Some(roster.clone());
    let entry = EntryState {
        pc: 0x1000,
        record: 0,
        registers: Vec::new(),
    };
    let threads: Vec<_> = seats
        .into_iter()
        .map(|seat| {
            let (vm, roster, entry) = (vm.clone(), roster.clone(), entry.clone());
            thread::spawn(move || {
                run_cpu(vm, roster, seat, &entry, &|id, _| {
                    assert_ne!(id, CpuId(1), "boom");
                    Next::Leave
                });
            })
        })
        .collect();
    for t in threads {
        let _ = t.join();
    }
    assert_eq!(
        *vm.saw_failure.lock().unwrap(),
        Some(CpuId(1)),
        "failure() must report the panicking CPU before peers leave"
    );
}

#[test]
fn real_stop_after_panic_still_reaches_on_stop() {
    let (roster, seats) = Roster::new(CpuCount::new(2).unwrap());
    let saw_broken = Arc::new(Mutex::new(None));
    let (done_tx, done_rx) = channel::<()>();

    struct FaultVm {
        release: (Mutex<bool>, std::sync::Condvar),
    }
    struct FaultCpu {
        vm: Arc<FaultVm>,
        seat: Seated,
    }
    impl Backend for FaultVm {
        type Cpu = FaultCpu;
        type Options = ();
        const ELF_MACHINE: u32 = 62;
        fn create(_: &VmConfig, _: (), _: Arc<dyn Bell>) -> Result<(Self, HostFacts), CreateError> {
            unreachable!()
        }
        fn ram(&self) -> &Arc<GuestRam> {
            unreachable!()
        }
        fn map_image(&self, _: ImageFile) -> Result<Gpa, MapError> {
            unreachable!()
        }
        fn bind(self: &Arc<Self>, seat: Seat, _: &EntryState) -> Result<Self::Cpu, CpuError> {
            Ok(FaultCpu {
                vm: self.clone(),
                seat: seat.sit(),
            })
        }
        fn interrupt(&self, _: CpuId) {
            unreachable!()
        }
        fn kick(&self, _: CpuId) {
            let mut ready = self.release.0.lock().unwrap();
            *ready = true;
            self.release.1.notify_all();
        }
    }
    impl Cpu for FaultCpu {
        fn seat(&self) -> &Seated {
            &self.seat
        }
        fn run(&mut self, _: &Sealed) -> Stop {
            if self.seat.id() == CpuId(1) {
                return Stop::Kicked;
            }
            let ready = self.vm.release.0.lock().unwrap();
            drop(self.vm.release.1.wait_while(ready, |r| !*r).unwrap());
            Stop::Broken(BackendFault("triple fault".into()))
        }
        fn registers(&mut self) -> Result<RegisterFile, CpuError> {
            unreachable!()
        }
    }

    let vm = Arc::new(FaultVm {
        release: (Mutex::new(false), std::sync::Condvar::new()),
    });
    let entry = EntryState {
        pc: 0x1000,
        record: 0,
        registers: Vec::new(),
    };
    let mut threads = Vec::new();
    for seat in seats {
        let (vm, roster, entry) = (vm.clone(), roster.clone(), entry.clone());
        let (saw_broken, done_tx) = (saw_broken.clone(), done_tx.clone());
        threads.push(thread::spawn(move || {
            let _done = done_tx;
            run_cpu(vm, roster, seat, &entry, &|id, stop| {
                if id == CpuId(1) {
                    panic!("peer boom");
                }
                if let Stop::Broken(BackendFault(why)) = stop {
                    *saw_broken.lock().unwrap() = Some(why);
                }
                Next::Again
            });
        }));
    }
    drop(done_tx);
    assert_eq!(
        done_rx.recv_timeout(NEVER),
        Err(RecvTimeoutError::Disconnected),
        "peer did not leave after non-kicked stop during panic"
    );
    for t in threads {
        let _ = t.join();
    }
    assert_eq!(
        saw_broken.lock().unwrap().as_deref(),
        Some("triple fault"),
        "non-kicked stop after panic must still reach on_stop"
    );
}

#[test]
fn kick_after_panic_wakes_cpus_that_wait_for_a_kick() {
    struct BlockingVm {
        kicked: Vec<(Mutex<bool>, std::sync::Condvar)>,
    }
    struct BlockingCpu {
        vm: Arc<BlockingVm>,
        seat: Seated,
    }
    impl Backend for BlockingVm {
        type Cpu = BlockingCpu;
        type Options = ();
        const ELF_MACHINE: u32 = 62;
        fn create(_: &VmConfig, _: (), _: Arc<dyn Bell>) -> Result<(Self, HostFacts), CreateError> {
            unreachable!()
        }
        fn ram(&self) -> &Arc<GuestRam> {
            unreachable!()
        }
        fn map_image(&self, _: ImageFile) -> Result<Gpa, MapError> {
            unreachable!()
        }
        fn bind(self: &Arc<Self>, seat: Seat, _: &EntryState) -> Result<Self::Cpu, CpuError> {
            Ok(BlockingCpu {
                vm: self.clone(),
                seat: seat.sit(),
            })
        }
        fn interrupt(&self, _: CpuId) {
            unreachable!()
        }
        fn kick(&self, cpu: CpuId) {
            let (lock, cv) = &self.kicked[cpu.0 as usize];
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
    }
    impl Cpu for BlockingCpu {
        fn seat(&self) -> &Seated {
            &self.seat
        }
        fn run(&mut self, _: &Sealed) -> Stop {
            if self.seat.id() == LAST {
                panic!("boom");
            }
            let (lock, cv) = &self.vm.kicked[self.seat.id().0 as usize];
            let mut flag = lock.lock().unwrap();
            flag = cv.wait_while(flag, |f| !*f).unwrap();
            *flag = false;
            Stop::Kicked
        }
        fn registers(&mut self) -> Result<RegisterFile, CpuError> {
            unreachable!()
        }
    }

    for round in 0..200 {
        let vm = Arc::new(BlockingVm {
            kicked: (0..CPUS)
                .map(|_| (Mutex::new(false), std::sync::Condvar::new()))
                .collect(),
        });
        let (roster, seats) = Roster::new(CpuCount::new(CPUS).unwrap());
        let (done_tx, done_rx) = channel::<()>();
        let entry = EntryState {
            pc: 0x1000,
            record: 0,
            registers: Vec::new(),
        };
        let threads: Vec<_> = seats
            .into_iter()
            .map(|seat| {
                let (vm, roster, entry, done_tx) =
                    (vm.clone(), roster.clone(), entry.clone(), done_tx.clone());
                thread::spawn(move || {
                    let _done = done_tx;
                    run_cpu(vm, roster, seat, &entry, &|_, _| Next::Again);
                })
            })
            .collect();
        drop(done_tx);
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(2)),
            Err(RecvTimeoutError::Disconnected),
            "round {round}: a CPU re-entered run after kick because panicked was not set first"
        );
        for t in threads {
            let _ = t.join();
        }
    }
}
