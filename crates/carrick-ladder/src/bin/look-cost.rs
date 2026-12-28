//! What it costs to ask a machine's CPUs where they are while it works (#5429). The same program runs without looks and with them, by turns,
//! each time on a new machine. The same command on every host whose CPUs can be asked.
//!
//! ```sh
//! cargo run --locked --release -p carrick-ladder --bin look-cost pairs-4 forks=20000 idle=5
//! cargo run --locked --release -p carrick-ladder --bin look-cost --rates=99,499 --turns=7 --cpus=8 pairs-4
//! ```
//!
//! A program is one of the ladder's timed ones, with its rounds if you like. `idle=5` is a machine that has nothing to do for 5 seconds: there
//! only the CPU time says something. Each line compares every turn with the same turn without looks. It says the median, and the least and the
//! most. If that goes from below 0 to above it, nobody has seen a difference.
//!
//! It ends with 0, or with 2 if there is no measure, and says why. A question that ends without an answer and without a reason is a panic.
use carrick::{LaunchSpec, Machine, Running, Stdio, System};
use carrick_bare::build_kernel_as;
use carrick_ladder::{
    look_cost::{Cost, Looks, Ran, Rate, order},
    native::RecordStatus,
    programs::Timed,
    run::{launch_timed, status},
    times::{Alone, MEMORY, commit_of, cpu_time, timed},
};
use carrick_machine::{CpuLook, Missed, Seen, Sees};
use std::{
    collections::BTreeMap,
    env,
    num::NonZeroU32,
    path::Path,
    process::{Command, ExitCode},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::SeqCst},
        mpsc::{Receiver, RecvTimeoutError, channel},
    },
    thread,
    time::{Duration, Instant},
};

/// Whoever hasn't come up by then hangs.
const LIMIT: Duration = Duration::from_secs(60);

fn main() -> ExitCode {
    match measures() {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("no measure: {why}");
            ExitCode::from(2)
        }
    }
}
/// What runs meanwhile.
enum Work {
    Program(Box<Timed>),
    Nothing(Duration),
}
struct Asked {
    /// Without looks first, always.
    rates: Vec<Rate>,
    turns: usize,
    cpus: u32,
    work: Vec<(String, Work)>,
}
fn asked() -> Result<Asked, String> {
    let mut asked = Asked {
        rates: [0, 99, 499].map(Rate).to_vec(),
        turns: 5,
        cpus: 8,
        work: Vec::new(),
    };
    for word in env::args().skip(1) {
        let number = |text: &str| -> Result<u32, String> {
            let number: Result<NonZeroU32, _> = text.parse();
            number
                .map(u32::from)
                .map_err(|why| format!("{word}: {why}"))
        };
        match word.split_once('=') {
            Some(("--rates", "none")) => asked.rates = vec![Rate(0)],
            Some(("--rates", rates)) => {
                let rates = rates.split(',').map(|rate| number(rate).map(Rate));
                asked.rates = [Ok(Rate(0))]
                    .into_iter()
                    .chain(rates)
                    .collect::<Result<_, _>>()?
            }
            Some(("--turns", turns)) => asked.turns = number(turns)? as usize,
            Some(("--cpus", cpus)) => asked.cpus = number(cpus)?,
            Some(("idle", seconds)) => {
                let time = Duration::from_secs(number(seconds)?.into());
                asked.work.push((word.clone(), Work::Nothing(time)))
            }
            _ => {
                let work = Work::Program(Box::new(timed(&word)?));
                asked.work.push((word.clone(), work))
            }
        }
    }
    if asked.work.is_empty() {
        return Err("what should run? For example: pairs-4 idle=5".into());
    }
    Ok(asked)
}
fn measures() -> Result<(), String> {
    if cfg!(debug_assertions) {
        return Err("carrick's own threads are slow without `--release`".into());
    }
    let asked = asked()?;
    let _alone = Alone::new(Path::new(Alone::PLACE)).map_err(|why| why.to_string())?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    println!(
        "carrick {}",
        commit_of(&root).map_err(|why| why.to_string())?
    );
    let load = || {
        let said = Command::new("uptime").output();
        said.map(|said| String::from_utf8_lossy(&said.stdout).trim().to_owned())
    };
    println!("{}", load().map_err(|why| why.to_string())?);
    println!("{} CPUs, {} turns", asked.cpus, asked.turns);
    let ships = "carrick-kernel-linux";
    let kernel = build_kernel_as("release", ships, ships);
    let kept = kernel.clone();
    let kernel = System::from_kernel_file(kernel);
    std::fs::write("/tmp/look-cost.kernel", &kept).unwrap();
    println!("pid {}", std::process::id());
    if let Ok(wait) = env::var("LOOK_WAIT") {
        thread::sleep(Duration::from_secs(wait.parse().unwrap()))
    }
    println!("\n{}", Cost::COLUMNS);
    for (name, work) in &asked.work {
        let mut all: BTreeMap<Rate, Vec<Ran>> = BTreeMap::new();
        for turn in 0..asked.turns {
            for rate in order(&asked.rates, turn) {
                let machine = Machine::builder(kernel.clone())
                    .cpus(asked.cpus)
                    .memory(MEMORY);
                let machine = machine.start(LIMIT).map_err(|why| why.to_string())?;
                let ran = once(machine, asked.cpus, work, rate)?;
                all.entry(rate).or_default().push(ran)
            }
        }
        let without = all.get(&Rate(0)).cloned().unwrap_or_default();
        for (rate, with) in &all {
            let cost = Cost::new(*rate, &without, with).expect("there is a turn");
            println!("{}", cost.line(name));
            let took: Vec<_> = with.iter().map(|ran| ran.took).collect();
            println!("TOOK {name} {} {took:.3?}", rate.0);
        }
    }
    for ((pc, lr), n) in PLACES.lock().unwrap().iter() {
        println!("LOOK {pc:x} {lr:x} {n}")
    }
    println!("\n{}", load().map_err(|why| why.to_string())?);
    Ok(())
}
fn once(machine: Machine, cpus: u32, work: &Work, rate: Rate) -> Result<Ran, String> {
    let launch = match work {
        Work::Nothing(_) => None,
        Work::Program(timed) => Some(LaunchSpec {
            stdout: Stdio::Piped,
            ..launch_timed(timed).expect("its image")
        }),
    };
    let sums = Arc::new(Sums::default());
    let (over, is_over) = channel::<()>();
    let asks = (NonZeroU32::new(rate.0)).map(|rate| {
        let (machine, to) = (machine.clone(), sums.clone());
        thread::spawn(move || asks(&machine, to, rate, &is_over))
    });
    let (start, busy) = (Instant::now(), cpu_time());
    match (launch, work) {
        (Some(launch), _) => {
            let output = machine.run(launch).and_then(Running::wait_with_output);
            let end = status(output.expect("it runs").end);
            assert_eq!(end, RecordStatus::Exited(0), "how the program ends");
        }
        (None, Work::Nothing(time)) => {
            let (_nobody, nothing) = channel::<()>();
            let waited = nothing.recv_timeout(*time);
            assert_eq!(waited, Err(RecvTimeoutError::Timeout));
        }
        (None, Work::Program(_)) => unreachable!("a program has something to launch"),
    }
    let (took, cpu) = (start.elapsed(), cpu_time() - busy);
    drop(over);
    let rounds = asks.map(|asks| asks.join().expect("it asks"));
    let Rounds { asked, left_out } = rounds.transpose()?.unwrap_or_default();
    let counts = machine.shutdown_counted(Duration::ZERO);
    let exits = counts.expect("every CPU halts").exits;
    // Only now: a CPU may still have been in the middle of its answer, and its thread has ended since.
    let looks = sums.looks(asked * u64::from(cpus), left_out);
    assert!(looks.all_ended(), "a question got lost: {looks:?}");
    Ok(Ran {
        took,
        cpu,
        exits,
        looks,
    })
}
/// How often all CPUs were asked.
#[derive(Default)]
struct Rounds {
    asked: u64,
    left_out: u64,
}
/// Asks all CPUs so many times a second, until `is_over`.
fn asks(
    machine: &Machine,
    to: Arc<dyn Sees>,
    rate: NonZeroU32,
    is_over: &Receiver<()>,
) -> Result<Rounds, String> {
    let every = Duration::from_secs(1) / rate.get();
    let (mut rounds, mut next) = (Rounds::default(), Instant::now());
    loop {
        let now = Instant::now();
        next += every;
        if next < now {
            rounds.left_out += 1;
            next = now
        }
        if is_over.recv_timeout(next - now) != Err(RecvTimeoutError::Timeout) {
            break;
        }
        if !machine.ask_cpus(&to) {
            return Err("this host's CPUs can't be asked where they are yet".into());
        }
        rounds.asked += 1
    }
    machine.ask_no_more();
    Ok(rounds)
}
/// For measuring only: where each look was, and the return address.
static PLACES: std::sync::Mutex<BTreeMap<(u64, u64), u64>> = std::sync::Mutex::new(BTreeMap::new());
static KEEPS: std::sync::LazyLock<bool> =
    std::sync::LazyLock::new(|| env::var_os("LOOK_PLACES").is_some());
/// Each look adds to one of these, on the CPU's own thread.
#[derive(Default)]
struct Sums {
    in_a_program: AtomicU64,
    in_the_kernel: AtomicU64,
    idle: AtomicU64,
    late: AtomicU64,
    failed: AtomicU64,
}
impl Sums {
    fn looks(&self, asked: u64, left_out: u64) -> Looks {
        let read = |one: &AtomicU64| one.load(SeqCst);
        Looks {
            asked,
            in_a_program: read(&self.in_a_program),
            in_the_kernel: read(&self.in_the_kernel),
            idle: read(&self.idle),
            late: read(&self.late),
            failed: read(&self.failed),
            left_out,
        }
    }
}
impl Sees for Sums {
    fn saw(&self, look: CpuLook) {
        let one = match look.saw {
            Ok(Seen::InAProgram) => &self.in_a_program,
            Ok(Seen::InTheKernel(all)) => {
                let from = all.get(carrick_machine::TableRegister(30)).unwrap_or(0);
                if *KEEPS {
                    *PLACES
                        .lock()
                        .unwrap()
                        .entry((all.pc.0, from))
                        .or_insert(0u64) += 1;
                }
                &self.in_the_kernel
            }
            Ok(Seen::Idle) => &self.idle,
            Err(Missed::Late) => &self.late,
            Err(Missed::NotRunning | Missed::Refused(_)) => &self.failed,
        };
        one.fetch_add(1, SeqCst);
    }
}
