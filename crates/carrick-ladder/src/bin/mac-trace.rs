//! For measuring only: one timed row on carrick alone, so that `dtrace -p` can watch it. `mac-trace ROW ROUNDS RUNS WAIT [CPUS]`
//!
//! After each run it says how often each function held a spinlock, and how the CPUs that had to wait for the kernel's one lock got it.
use carrick::{LaunchSpec, Machine, Running, Stdio, System};
use carrick_ladder::{
    programs::{MEASURED, Rounds, TIMED, Timed},
    run::launch_timed,
    times::MEMORY,
};
use carrick_wire::Count;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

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
    let file = kernel.clone();
    let cpus = words.get(4).map_or(8, |n| n.parse().expect("a number"));
    let kernel = System::from_kernel_file(kernel);
    println!("pid {}", std::process::id());
    std::thread::sleep(Duration::from_secs(number(3).into()));
    for _ in 0..number(2) {
        let machine = Machine::builder(kernel.clone()).cpus(cpus).memory(MEMORY);
        let machine = machine.start(Duration::from_secs(60)).expect("a machine");
        let launch = LaunchSpec {
            stdout: Stdio::Piped,
            ..launch_timed(&timed).expect("its image")
        };
        let start = Instant::now();
        let output = machine.run(launch).and_then(Running::wait_with_output);
        println!("{:?} {:?}", start.elapsed(), output.expect("it runs").end);
        println!(
            "calls {}, switches {}",
            machine.count_so_far(Count::Call),
            machine.count_so_far(Count::Switch)
        );
        says(&file, machine.holds());
        machine.shutdown(Duration::ZERO).expect("every CPU halts");
    }
}

/// The text at this address of a kernel file.
fn text(file: &[u8], at: u64, len: u64) -> String {
    let word = |from: usize| {
        let bytes = file[from..from + 8].try_into();
        u64::from_le_bytes(bytes.expect("eight bytes"))
    };
    let (parts, many) = (word(32) as usize, u16::from_le_bytes([file[56], file[57]]));
    let from = (0..usize::from(many)).find_map(|nth| {
        let part = parts + 56 * nth;
        let (offset, start, size) = (word(part + 8), word(part + 16), word(part + 32));
        (start..start + size)
            .contains(&at)
            .then(|| (offset + at - start) as usize)
    });
    from.map_or(format!("{at:#x}"), |from| {
        String::from_utf8_lossy(&file[from..from + len as usize]).into_owned()
    })
}
fn says(file: &[u8], holds: Vec<[u64; 7]>) {
    let mut all = BTreeMap::<(u64, String), [u64; 4]>::new();
    for [at, len, is_the_one, many, waited, held, waits] in holds {
        let sum = all.entry((is_the_one, text(file, at, len))).or_default();
        for (sum, more) in sum.iter_mut().zip([many, waited, held, waits]) {
            *sum += more
        }
    }
    for ((_, name), [many, ..]) in all
        .iter()
        .filter(|((_, name), _)| name.starts_with("line: "))
    {
        println!("  {many:>12} {name}")
    }
    all.retain(|(_, name), _| !name.starts_with("line: "));
    for (is_the_one, whose) in [(1, "the kernel's one lock"), (0, "objects' own locks")] {
        let mut sum = [0; 4];
        let its = all.iter().filter(|((one, _), _)| *one == is_the_one);
        its.for_each(|(_, more)| {
            sum.iter_mut()
                .zip(more)
                .for_each(|(sum, more)| *sum += more)
        });
        let [many, waited, held, waits] = sum;
        println!(
            "  {whose}: {many} holds, {waited} had to wait, ticks held {held}, ticks waited {waits}"
        )
    }
    let mut all: Vec<_> = all.into_iter().collect();
    all.sort_by_key(|(_, [many, ..])| std::cmp::Reverse(*many));
    println!("  holds, waited, ticks held, ticks waited, whose lock, by whom");
    for ((is_the_one, name), [many, waited, held, waits]) in all.iter().take(40) {
        let whose = if *is_the_one == 1 { "one" } else { "own" };
        println!("  {many:>9} {waited:>9} {held:>12} {waits:>13} {whose} {name}")
    }
}
