//! For measuring only: one timed row on carrick alone, so that `dtrace -p` can watch it. `mac-trace ROW ROUNDS RUNS WAIT`
use carrick::{LaunchSpec, Machine, Running, Stdio, System};
use carrick_ladder::{
    programs::{MEASURED, Rounds, TIMED, Timed},
    run::launch_timed,
    times::MEMORY,
};
use std::time::{Duration, Instant};

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let number = |at: usize| words[at].parse::<u32>().expect("a number");
    let timed = TIMED
        .iter()
        .chain(MEASURED)
        .find(|timed| timed.name == words[0]);
    let timed = Timed {
        rounds: Some(Rounds(number(1))),
        ..*timed.expect("a row")
    };
    let ships = "carrick-kernel-linux";
    let kernel = carrick_bare::build_kernel_as("release", ships, ships);
    std::fs::write("/tmp/mac-trace.kernel", &kernel).expect("it can be written");
    let kernel = System::from_kernel_file(kernel);
    println!("pid {}", std::process::id());
    std::thread::sleep(Duration::from_secs(number(3).into()));
    for _ in 0..number(2) {
        let machine = Machine::builder(kernel.clone()).cpus(8).memory(MEMORY);
        let machine = machine.start(Duration::from_secs(60)).expect("a machine");
        let launch = LaunchSpec {
            stdout: Stdio::Piped,
            ..launch_timed(&timed).expect("its image")
        };
        let start = Instant::now();
        let output = machine.run(launch).and_then(Running::wait_with_output);
        println!("{:?} {:?}", start.elapsed(), output.expect("it runs").end);
        machine.shutdown(Duration::ZERO).expect("every CPU halts");
    }
}
