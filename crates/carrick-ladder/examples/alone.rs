//! Runs one timed program on carrick, without Docker beside it, so that a trace of the host has nothing else in it.
//!
//! ```sh
//! cargo run --locked --release -p carrick-ladder --example alone pingpong=300000 3    # three times
//! ```
//!
//! Each start has a machine of its own with two CPUs. The time begins when the machine is up, as in `against-docker`. `taskset` says
//! which of the host's CPUs it may have.
use carrick::{LaunchSpec, Machine, Running, Stdio, System};
use carrick_bare::build_kernel_as;
use carrick_ladder::{
    programs::{Rounds, TIMED, Timed},
    run::launch_timed,
};
use carrick_wire::Count;
use std::{
    env,
    time::{Duration, Instant},
};

fn main() {
    let words: Vec<String> = env::args().skip(1).collect();
    let [what, times] = &words[..] else {
        panic!("say which program, and how often: pingpong=300000 3")
    };
    let (name, rounds) = match what.split_once('=') {
        Some((name, rounds)) => (name, Some(rounds.parse().expect("a number of rounds"))),
        None => (&what[..], None),
    };
    let timed = TIMED.iter().find(|timed| timed.name == name);
    let timed = *timed.unwrap_or_else(|| panic!("{name} isn't timed"));
    let timed = Timed {
        rounds: rounds.map(Rounds).or(timed.rounds),
        ..timed
    };
    let ships = "carrick-kernel-linux";
    let kernel = System::from_kernel_file(build_kernel_as("release", ships, ships));
    println!("ready");
    for _ in 0..times.parse().expect("so often") {
        let machine = Machine::builder(kernel.clone()).cpus(2).memory(1 << 30);
        let machine = machine.start(Duration::from_secs(60)).expect("a machine");
        let launch = LaunchSpec {
            stdout: Stdio::Piped,
            ..launch_timed(&timed).expect("its image")
        };
        let (start, busy) = (Instant::now(), cpu_time());
        let output = machine.run(launch).and_then(Running::wait_with_output);
        let (took, cpu) = (start.elapsed(), cpu_time() - busy);
        let end = output.expect("it runs").end;
        let all = [
            Count::UnknownCall,
            Count::HandlerMissed,
            Count::Fault,
            Count::Switch,
            Count::Wake,
            Count::Request,
            Count::Doorbell,
            Count::Reply,
            Count::Flush,
            Count::PageCopied,
            Count::FrameOut,
            Count::FrameBack,
            Count::PieceOut,
            Count::PieceBack,
            Count::StackOut,
            Count::StackBack,
            Count::Copy,
            Count::FrameUnused,
            Count::ListCopied,
            Count::GaveWay,
            Count::Slept,
            Count::SliceEnd,
            Count::LeftCpu,
            Count::Preempted,
            Count::Alarm,
            Count::WantedSoon,
            Count::RightBack,
        ];
        let rounds = timed.rounds.map_or(1, |Rounds(rounds)| rounds) as f64;
        let each =
            all.map(|what| format!("{what:?} {:.3}", machine.count_so_far(what) as f64 / rounds));
        println!("  in each round, as the kernel counts: {}", each.join(", "));
        machine.shutdown(Duration::ZERO).expect("every CPU halts");
        println!("{name} took {took:.3?}, CPU time {cpu:.3?}, {end:?}");
    }
}
/// How long this process has had a CPU, with all its threads and the machine's CPUs.
fn cpu_time() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: it writes one `timespec`, and that's ours.
    let done = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut time) };
    assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}
