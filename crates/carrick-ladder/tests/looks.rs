//! A machine with our own kernel, whose CPUs are asked where they are while it works (#5429). Each question has one answer, and neither the
//! program nor the kernel's own laws notice anything.
//!
//! arm64's soft CPU can't say it as yet. There each question ends with that reason, and only what needs an answer is left out.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Inside, Machine, NotAsked, Running, System};
use carrick_bare::{HangLimit, alone, build_kernel};
use carrick_ladder::{
    native::RecordStatus,
    run::{ANSWERS, launch_timed, status},
    soft_arm64::cpus_say_where_they_are,
    times::timed,
};
use carrick_machine::{CpuLook, Seen, Sees};
use std::{
    sync::{
        Arc,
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
    let answer = |_| {
        let answer = answers.recv_timeout(LIMIT.time() / 4);
        answer.expect("a question that never ends")
    };
    let mut round: Vec<_> = (0..CPUS).map(answer).collect();
    round.sort_by_key(|look| look.cpu.0);
    let who: Vec<_> = round.iter().map(|look| look.cpu.0).collect();
    assert_eq!(who, (0..CPUS).collect::<Vec<_>>(), "each answers once");
    let saw = round
        .into_iter()
        .map(|look| look.saw.expect("it says where it is"));
    saw.filter(|seen| matches!(seen, Seen::InAProgram)).count()
}

fn machine(kernel: Vec<u8>) -> Machine {
    let machine = Machine::builder(System::from_kernel_file(kernel)).cpus(CPUS);
    let machine = machine.memory(carrick_ladder::times::MEMORY);
    machine.start(LIMIT.time() / 2).expect("a machine")
}
/// It forks so many times, and ends well.
fn forks(machine: &Machine, times: u32) {
    let forks = launch_timed(&timed(&format!("forks={times}")).expect("it's timed"));
    let output = machine
        .run(forks.expect("its image"))
        .and_then(Running::wait_with_output);
    assert_eq!(
        status(output.expect("it runs").end),
        RecordStatus::Exited(0)
    );
}

/// With an answer of each CPU, or at once with the reason why there is none. That goes for a machine that sleeps, for one that works, and for one
/// that is over. If its CPUs can't say it, the program and the machine don't notice that somebody asks.
#[test]
fn each_question_ends_once() {
    let kernel = build_kernel("carrick-ladder", "kernel-test");
    alone(LIMIT, move || {
        let machine = machine(kernel);
        let (tells, answers) = channel();
        let to: Arc<dyn Sees> = Arc::new(Tells(tells));
        let inside = machine.inside().expect("it has started");
        let asks = || {
            for _ in 0..100 {
                if cpus_say_where_they_are() {
                    round(&inside, &to, &answers);
                } else {
                    let not_here = Err(NotAsked::NotOnThisHost);
                    let says = inside.ask_cpus(&to);
                    assert_eq!(says, not_here, "how a question to a soft CPU ends");
                }
            }
        };
        asks();
        thread::scope(|all| {
            let program = all.spawn(|| forks(&machine, 20));
            asks();
            program.join().expect("the program ends well");
        });
        inside.ask_no_more();
        let halted = machine.shutdown_counted(Duration::ZERO, ANSWERS.time());
        halted.expect("every CPU halts, and the kernel has nothing left");
        let more = answers.try_recv();
        assert!(more.is_err(), "an answer that nobody asked for: {more:?}");
        assert_eq!(inside.ask_cpus(&to), Err(NotAsked::NoMachine));
    })
}
/// First nobody has anything to do, so all of them sleep. Then a program forks 2,000 times, and is asked until it has ended.
#[test]
#[cfg_attr(
    all(target_os = "linux", target_arch = "aarch64"),
    ignore = "the soft CPU can't say where it is yet"
)]
fn a_machine_answers_while_it_sleeps_and_while_it_works() {
    let kernel = build_kernel("carrick-ladder", "kernel-test");
    alone(LIMIT, move || {
        let machine = machine(kernel);
        let (tells, answers) = channel();
        let to: Arc<dyn Sees> = Arc::new(Tells(tells));
        let inside = machine.inside().expect("it has started");
        for _ in 0..200 {
            assert_eq!(round(&inside, &to, &answers), 0, "nobody runs a program");
        }
        thread::scope(|all| {
            let program = all.spawn(|| forks(&machine, 2000));
            // Also if it has panicked. Then that is what the test says.
            while !program.is_finished() {
                round(&inside, &to, &answers);
            }
        });
        inside.ask_no_more();
        let halted = machine.shutdown_counted(Duration::ZERO, ANSWERS.time());
        halted.expect("every CPU halts, and the kernel has nothing left");
        assert!(
            answers.try_recv().is_err(),
            "an answer that nobody asked for"
        );
        assert_eq!(inside.ask_cpus(&to), Err(NotAsked::NoMachine));
    })
}
