//! A machine with our own kernel, whose CPUs are asked where they are while it works (#5429). Each question has one answer, and neither the
//! program nor the kernel's own laws notice anything.
//!
//! **Only a Mac's CPUs are asked as yet.** On Linux this says no more than that nobody can be asked there. It's red once KVM can answer.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Inside, Machine, NotAsked, Running, System};
use carrick_bare::{HangLimit, alone, build_kernel};
use carrick_ladder::{
    native::RecordStatus,
    run::{launch_timed, status},
    times::timed,
};
use carrick_machine::{CpuLook, Seen, Sees};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
        mpsc::{Receiver, Sender, channel},
    },
    thread,
    time::Duration,
};

const LIMIT: HangLimit = HangLimit::secs(120);
const CPUS: u32 = 4;

/// Whoever waits hears each answer.
struct Tells(Sender<CpuLook>);
impl Sees for Tells {
    fn saw(&self, look: CpuLook) {
        self.0.send(look).expect("somebody waits for each answer")
    }
}
/// Asks every CPU, and waits until all have answered. How many were in a program.
fn round(inside: &Inside, to: &Arc<dyn Sees>, answers: &Receiver<CpuLook>) -> usize {
    inside.ask_cpus(to).expect("a CPU can't be asked");
    let mut round: Vec<_> = answers.iter().take(CPUS as usize).collect();
    round.sort_by_key(|look| look.cpu.0);
    let who: Vec<_> = round.iter().map(|look| look.cpu.0).collect();
    assert_eq!(who, (0..CPUS).collect::<Vec<_>>(), "each answers once");
    let saw = round
        .into_iter()
        .map(|look| look.saw.expect("it says where it is"));
    saw.filter(|seen| matches!(seen, Seen::InAProgram)).count()
}

/// First nobody has anything to do, so all of them sleep. Then a program forks 2,000 times, and is asked until it has ended.
#[test]
fn a_machine_answers_while_it_sleeps_and_while_it_works() {
    let kernel = build_kernel("carrick-ladder", "kernel-test");
    alone(LIMIT, move || {
        let machine = Machine::builder(System::from_kernel_file(kernel)).cpus(CPUS);
        let machine = machine.memory(carrick_ladder::times::MEMORY);
        let machine = machine.start(LIMIT.time() / 2).expect("a machine");
        let (tells, answers) = channel();
        let to: Arc<dyn Sees> = Arc::new(Tells(tells));
        let inside = machine.inside().expect("it has started");
        if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
            let not_here = Err(NotAsked::NotOnThisHost);
            assert_eq!(inside.ask_cpus(&to), not_here, "the soft CPU can say it");
            return;
        }
        for _ in 0..200 {
            assert_eq!(round(&inside, &to, &answers), 0, "nobody runs a program");
        }
        let over = AtomicBool::new(false);
        thread::scope(|all| {
            all.spawn(|| {
                let forks = launch_timed(&timed("forks=2000").expect("it's timed"));
                let output = machine
                    .run(forks.expect("its image"))
                    .and_then(Running::wait_with_output);
                over.store(true, SeqCst);
                assert_eq!(
                    status(output.expect("it runs").end),
                    RecordStatus::Exited(0)
                );
            });
            while !over.load(SeqCst) {
                round(&inside, &to, &answers);
            }
        });
        inside.ask_no_more();
        let halted = machine.shutdown_counted(Duration::ZERO);
        halted.expect("every CPU halts, and the kernel has nothing left");
        assert!(
            answers.try_recv().is_err(),
            "an answer that nobody asked for"
        );
        assert_eq!(inside.ask_cpus(&to), Err(NotAsked::NoMachine));
    })
}
