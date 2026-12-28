//! A machine with our own kernel, whose CPUs are asked where they are while it works (#5429). Each question has one answer, and neither the
//! program nor the kernel's own laws notice anything.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Machine, Running, System};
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
fn round(machine: &Machine, to: &Arc<dyn Sees>, answers: &Receiver<CpuLook>) -> usize {
    assert!(machine.ask_cpus(to), "a CPU can't be asked");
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
        // KVM's half of this comes with its own look.
        if !cfg!(target_os = "macos") {
            assert!(
                !machine.ask_cpus(&to),
                "it can be asked: take this line out"
            );
            return;
        }
        for _ in 0..200 {
            assert_eq!(round(&machine, &to, &answers), 0, "nobody runs a program");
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
                round(&machine, &to, &answers);
            }
        });
        machine.ask_no_more();
        let halted = machine.shutdown_counted(Duration::ZERO);
        halted.expect("every CPU halts, and the kernel has nothing left");
        assert!(
            answers.try_recv().is_err(),
            "an answer that nobody asked for"
        );
    })
}

/// For measuring only. If it hasn't ended after 15 s, it says how all stands at two moments, a second apart, while the questions go on. Then
/// nobody asks any more, and it says whether that helps.
#[cfg(target_os = "macos")]
#[test]
fn experiment_why_it_hangs() {
    static STEP: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
    static ROUNDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static ENOUGH: AtomicBool = AtomicBool::new(false);
    let step = |now: &str| {
        STEP.lock().unwrap().clear();
        STEP.lock().unwrap().push_str(now)
    };
    let kernel = build_kernel("carrick-ladder", "kernel-test");
    let machine = Machine::builder(System::from_kernel_file(kernel)).cpus(CPUS);
    let machine = machine.memory(carrick_ladder::times::MEMORY);
    let machine = machine.start(LIMIT.time() / 2).expect("a machine");
    let (tells, answers) = channel();
    let to: Arc<dyn Sees> = Arc::new(Tells(tells));
    let (over, is_over) = channel::<()>();
    let watched = machine.clone();
    let watcher = thread::spawn(move || {
        let ended = |time| is_over.recv_timeout(Duration::from_secs(time)).is_ok();
        if ended(15) {
            return;
        }
        for moment in ["first", "second"] {
            println!(
                "HANGS {moment} moment, at {}, {} rounds",
                STEP.lock().unwrap(),
                ROUNDS.load(SeqCst)
            );
            println!("{}", carrick_hvf::watch::says(CPUS));
            println!("{}", watched.all_that_stands().join("\n"));
            thread::park_timeout(Duration::from_secs(1));
        }
        let me = std::process::id().to_string();
        let sample = std::process::Command::new("sample")
            .args([&me, "1", "-mayDie"])
            .output();
        println!(
            "SAMPLE {}",
            String::from_utf8_lossy(&sample.expect("it samples").stdout)
        );
        ENOUGH.store(true, SeqCst);
        println!(
            "HANGS nobody asks any more. It ends by itself then: {}",
            ended(5)
        );
        println!("{}", carrick_hvf::watch::says(CPUS));
        println!("{}", watched.all_that_stands().join("\n"));
        std::process::exit(9)
    });
    // `false`: a CPU owes its answer, and the watcher has said enough.
    let round = || {
        assert!(machine.ask_cpus(&to), "a CPU can't be asked");
        for _ in 0..CPUS {
            while answers.recv_timeout(Duration::from_millis(100)).is_err() {
                if ENOUGH.load(SeqCst) {
                    return;
                }
            }
        }
        ROUNDS.fetch_add(1, SeqCst);
    };
    step("asleep");
    (0..200).for_each(|_| round());
    step("forks");
    let done = AtomicBool::new(false);
    thread::scope(|all| {
        all.spawn(|| {
            let forks = launch_timed(&timed("forks=2000").expect("it's timed"));
            let output = machine
                .run(forks.expect("its image"))
                .and_then(Running::wait_with_output);
            done.store(true, SeqCst);
            assert_eq!(
                status(output.expect("it runs").end),
                RecordStatus::Exited(0)
            );
        });
        while !done.load(SeqCst) && !ENOUGH.load(SeqCst) {
            round()
        }
    });
    step("the end");
    machine.ask_no_more();
    let halted = machine.shutdown_counted(Duration::ZERO);
    halted.expect("every CPU halts, and the kernel has nothing left");
    over.send(()).expect("the watcher");
    watcher.join().expect("the watcher");
    println!("ENDED {} rounds", ROUNDS.load(SeqCst));
}
