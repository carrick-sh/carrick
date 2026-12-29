//! A look at the CPUs of a machine that ends. This backend has no hypervisor, and all else is real: the CPUs' threads, their kicks and the questions.
use carrick_machine::*;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::SeqCst},
        mpsc::{Receiver, channel},
    },
    thread,
    time::Duration,
};

/// Whoever waits so long waits for ever.
const NEVER: Duration = Duration::from_secs(30);

/// Its CPUs halt as soon as they run.
struct Halts {
    kicks: [Kick<()>; 2],
    lookout: Lookout,
    /// Goes on by one each time that somebody reads it.
    clock: AtomicU64,
}
impl Halts {
    fn new() -> Arc<Halts> {
        Arc::new(Halts {
            kicks: Default::default(),
            lookout: Lookout::new(CpuCount::new(2).unwrap()),
            clock: AtomicU64::new(1),
        })
    }
}
struct HaltsCpu {
    vm: Arc<Halts>,
    seat: Seated,
}
impl Backend for Halts {
    type Cpu = HaltsCpu;
    type Options = ();
    const MACHINE: Machine = Machine::X86_64;
    fn create(_: &VmConfig, _: (), _: Arc<dyn Bell>) -> Result<(Halts, HostFacts), CreateError> {
        unreachable!()
    }
    fn ram(&self) -> &Arc<GuestRam> {
        unreachable!()
    }
    fn now(&self) -> Ticks {
        Ticks(self.clock.fetch_add(1, SeqCst))
    }
    fn map_image(&self, _: ImageFile) -> Result<Gpa, MapError> {
        unreachable!()
    }
    fn bind(self: &Arc<Self>, seat: Seat, _: &EntryState) -> Result<HaltsCpu, CpuError> {
        self.kicks[seat.id().0 as usize].listen(()).unwrap();
        Ok(HaltsCpu {
            vm: self.clone(),
            seat: seat.sit(),
        })
    }
    fn interrupt(&self, _: CpuId) {
        unreachable!()
    }
    fn kick(&self, cpu: CpuId) {
        self.kicks[cpu.0 as usize].send(|()| {})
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
impl LooksAtCpus for Halts {
    fn lookout(&self) -> &Lookout {
        &self.lookout
    }
    fn come_out(&self, cpu: CpuId) -> bool {
        self.kicks[cpu.0 as usize].only_interrupt(|()| {})
    }
}
impl Cpu for HaltsCpu {
    fn seat(&self) -> &Seated {
        &self.seat
    }
    fn run(&mut self, _: &Sealed) -> Stop {
        self.vm.answer(self.seat.id(), || Ok(Seen::Idle));
        Stop::Halted(HaltCode(0))
    }
    fn registers(&mut self) -> Result<RegisterFile, CpuError> {
        unreachable!()
    }
}
impl Drop for HaltsCpu {
    fn drop(&mut self) {
        self.vm.kicks[self.seat.id().0 as usize].stop_listening()
    }
}

#[derive(Default)]
struct Heard(Mutex<Vec<CpuLook>>);
impl Sees for Heard {
    fn saw(&self, look: CpuLook) {
        self.0.lock().unwrap().push(look)
    }
}

/// Whoever asks may have a lock, such as the machine's own. So nobody hears anything before that is free.
#[test]
fn asking_tells_nobody() {
    let vm = Halts::new();
    let heard = Arc::new(Heard::default());
    let to: Arc<dyn Sees> = heard.clone();
    let count = || heard.0.lock().unwrap().len();
    // No thread runs either of them.
    let ended = vm.ask([0, 1].map(CpuId), &to);
    assert_eq!(count(), 0, "somebody has heard of it already");
    drop(ended);
    assert_eq!(count(), 2);
}
/// CPU 0 has halted, and waits for CPU 1 before its thread ends. It still listens, so it can be asked, and it never runs again. Then the machine
/// goes, and takes the question with it.
#[test]
fn a_question_at_the_end_has_an_end() {
    let vm = Halts::new();
    let (roster, seats) = Roster::new(CpuCount::new(2).unwrap());
    let (halted, has_halted) = channel();
    let (let_go, may_go) = channel();
    let may_go: Mutex<Receiver<()>> = Mutex::new(may_go);
    let heard = Arc::new(Heard::default());
    thread::scope(|all| {
        for seat in seats {
            let (vm, roster, halted, may_go) = (vm.clone(), roster.clone(), &halted, &may_go);
            all.spawn(move || {
                let entry = EntryState {
                    pc: 0,
                    record: 0,
                    registers: Vec::new(),
                };
                run_cpu(vm, roster, seat, &entry, &|cpu, _| {
                    if cpu.seat().id() == CpuId(0) {
                        halted.send(()).unwrap()
                    } else {
                        may_go.lock().unwrap().recv_timeout(NEVER).unwrap()
                    }
                    Next::Leave
                });
            });
        }
        has_halted.recv_timeout(NEVER).unwrap();
        let to: Arc<dyn Sees> = heard.clone();
        drop(vm.ask([CpuId(0)], &to));
        let early = heard.0.lock().unwrap().len();
        let_go.send(()).unwrap();
        assert_eq!(early, 0, "CPU 0 still listens, so nobody can say yet");
    });
    assert_eq!(Arc::strong_count(&vm), 1, "all CPUs have gone");
    drop(vm);
    let all = heard.0.lock().unwrap();
    assert_eq!(all.len(), 1, "a question got no end");
    assert_eq!((all[0].cpu, &all[0].saw), (CpuId(0), &Err(Missed::Late)));
}

/// This thread is CPU 0, and CPU 1 isn't there. Both are asked in one round, and CPU 0 answers later.
#[test]
fn a_round_has_one_time_and_an_answer_its_own() {
    let (vm, heard) = (Halts::new(), Arc::new(Heard::default()));
    vm.kicks[0].listen(()).unwrap();
    let to: Arc<dyn Sees> = heard.clone();
    drop(vm.ask([0, 1].map(CpuId), &to));
    vm.answer(CpuId(0), || Ok(Seen::Idle));
    vm.kicks[0].stop_listening();
    let all = heard.0.lock().unwrap();
    let [gone, here] = &all[..] else {
        panic!("not each has an end: {all:?}")
    };
    assert_eq!((gone.cpu, here.cpu), (CpuId(1), CpuId(0)));
    assert_eq!(gone.asked, here.asked, "one round has two times");
    assert_eq!(gone.answered, None);
    assert!(
        here.answered > Some(here.asked),
        "when it answered: {here:?}"
    );
}
