//! Only a measurement for #5482, and nothing that lands: how often does a real CPU refuse one write twice, in two programs whose places
//! have names? With one CPU nobody else can have repaired the page, so each such refusal is one by an old entry.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use carrick::{Machine, System};
use carrick_bare::build_kernel;
use carrick_ladder::{cpus, programs::Case, run::launch_case_once};
use carrick_wire::Count;
use std::{
    fmt::Write as _,
    io::{self, Write as _},
    time::{Duration, Instant},
};

const TIME: Duration = Duration::from_secs(150);
const WHAT: [Count; 7] = [
    Count::Fault,
    Count::RightBack,
    Count::StaleRefusal,
    Count::Call,
    Count::SliceEnd,
    Count::Preempted,
    Count::PageCopied,
];

fn runs(name: &'static str, args: &'static [&'static str], kernel: &[u8]) -> String {
    let case = Case {
        name,
        args,
        ..Case::plain("lent")
    };
    let machine = Machine::builder(System::from_kernel_file(kernel.to_vec()))
        .cpus(1)
        .memory(256 << 20)
        .start(Duration::from_secs(60))
        .expect("a machine");
    let launch = launch_case_once(&case);
    let has = || {
        let counts = machine.counts();
        WHAT.map(|what| counts[what as usize])
    };
    let begin = Instant::now();
    let (mut all, mut sums, mut twice) = (0u64, [0u64; WHAT.len()], 0u64);
    let mut said = String::new();
    let mut usual = None;
    while begin.elapsed() < TIME {
        let before = has();
        let running = machine.run(carrick::LaunchSpec {
            payload: launch.payload.clone(),
            image: launch.image.clone(),
            stdin: launch.stdin.clone(),
            ..launch
        });
        running
            .expect("it runs")
            .wait_with_output()
            .expect("it ends");
        let after = has();
        let did: [u64; WHAT.len()] = std::array::from_fn(|n| after[n] - before[n]);
        all += 1;
        for (sum, one) in sums.iter_mut().zip(did) {
            *sum += one
        }
        let [faults, _, old, ..] = did;
        if old == 0 {
            usual.get_or_insert(did);
            continue;
        }
        twice += 1;
        if twice <= 3 {
            writeln!(said, "  run {all}: {faults} faults, {old} by an old entry; {WHAT:?} {did:?}, usually {usual:?}").expect("a string");
            let ring = machine.trace().remove(0);
            // The same thread leaves its program twice from one place, and was in no call between.
            for four in ring.windows(4) {
                let [a, b, c, d] = four else { continue };
                let same = [b, c, d]
                    .iter()
                    .all(|note| (note.thread, note.about) == (a.thread, a.about));
                let words = [a, b, c, d].map(|note| format!("{:?}", note.event));
                if same && words == ["LeaveUser", "EnterUser", "LeaveUser", "EnterUser"] {
                    let times = [a, b, c, d].map(|note| note.time - a.time);
                    writeln!(
                        said,
                        "    thread {} at {:#x}: {words:?} at {times:?}",
                        a.thread, a.about
                    )
                    .expect("a string")
                }
            }
        }
    }
    let [faults, rights, old, _, slices, interrupts, _] = sums;
    format!(
        "MEASURED {name}: {all} runs, {rights} rights that came back, {old} refusals by an old entry in {twice} runs, {faults} faults, {slices} slices ended, {interrupts} interrupts took a CPU\n{said}"
    )
}

#[test]
fn how_often_a_cpu_refuses_twice() {
    // AMD's had none in 676,000 rights that came back, on three models.
    let cpu = cpus::name().expect("a name");
    if cpu.contains("AMD") {
        let said = format!("MEASURED on {cpu}: nothing\n");
        return io::stderr()
            .write_all(said.as_bytes())
            .expect("our own stderr");
    }
    let kernel = build_kernel("carrick-ladder", "kernel-test");
    let kernel = &kernel;
    let said = std::thread::scope(|scope| {
        let all = [
            ("lent-numbers", &["numbers"] as &[_]),
            ("lent-register", &["register"]),
        ]
        .map(|(name, args)| scope.spawn(move || runs(name, args, kernel)));
        all.map(|one| one.join().expect("it's measured")).concat()
    });
    let said = format!("MEASURED on {cpu}\n{said}");
    io::stderr()
        .write_all(said.as_bytes())
        .expect("our own stderr")
}
