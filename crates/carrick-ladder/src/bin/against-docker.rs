//! Is carrick at most twice as slow as Docker? The timed programs of the ladder run on both, on this host and by
//! turns, ten times each. A slice closes only when this ends with 0 for all of them, on KVM and on a Mac: DESIGN.md, D7.
//!
//! ```sh
//! cargo run --locked --release -p carrick-ladder --bin against-docker            # all of them
//! cargo run --locked --release -p carrick-ladder --bin against-docker calls      # only these
//! cargo run --locked --release -p carrick-ladder --bin against-docker forks=90000   # with so many rounds
//! ```
//!
//! It needs Docker, and nothing from the internet. Nothing else may run beside it.
use carrick::{LaunchSpec, Machine, Running, Stdio, System};
use carrick_bare::build_kernel_as;
use carrick_ladder::{
    cpus::{self, Known, TwoCpus},
    programs::{self, Rounds, Spec, TIMED, TIMES, TargetArch, Timed, committed_path, programs_dir},
    run::{launch, status},
    times::{Asked, Right, Run, TURNS, Times, judge},
};
use std::{
    array, env,
    num::NonZeroU32,
    process::{Command, ExitCode, Stdio as Pipe, exit},
    sync::mpsc::{RecvTimeoutError, channel},
    thread,
    time::{Duration, Instant},
};

/// On each side.
const CPUS: u32 = 2;
/// Whoever hasn't come back by then hangs. Far longer than any step takes.
const LIMIT: Duration = Duration::from_secs(600);

fn main() -> ExitCode {
    if cfg!(debug_assertions) {
        eprintln!(
            "Only a build with `--release` is a measure. In this one carrick's own threads are slow."
        );
        return ExitCode::FAILURE;
    }
    let asked: Result<Vec<Timed>, String> = env::args().skip(1).map(|word| timed(&word)).collect();
    let asked = match asked {
        Ok(asked) => Asked::new(asked),
        Err(why) => {
            eprintln!("{why}");
            return ExitCode::FAILURE;
        }
    };
    let others = docker(&["ps", "--quiet"]);
    if !others.is_empty() {
        eprintln!("Another container runs here, and takes time from both sides:\n{others}");
        return ExitCode::FAILURE;
    }

    println!("{}", said(Command::new("uname").arg("-srm")).trim());
    println!("{}", cpu().trim());
    println!("{}", said(&mut Command::new("uptime")).trim());
    let about = "Docker {{.ServerVersion}} on Linux {{.KernelVersion}} with {{.NCPU}} CPUs";
    println!("{}", docker(&["info", "--format", about]).trim());
    let options = docker(&["info", "--format", "{{.SecurityOptions}}"]);
    let two = two_cpus();
    let what = match two.known {
        Known::ShareACache => "two cores of this host with one cache",
        Known::ShareNothing => "two cores of this host, and no two here share a cache",
        Known::Virtual => "the first two of its virtual machine",
    };
    println!(
        "Each side has {CPUS} CPUs. Docker's are {two}: {what}.
carrick's are those of its machine. They run wherever this host puts them, and its own threads come on top.
Docker runs its containers as it does for everybody: {}.
Where that has `seccomp`, and not `unconfined`, Linux looks at each of their calls first.",
        options.trim()
    );

    let ships = "carrick-kernel-linux";
    let kernel = System::from_kernel_file(build_kernel_as("release", ships, ships));
    let image = Image::new(two);
    let mut good = true;
    for timed in asked.programs() {
        let name = said_as(&timed);
        let right = image.right(&timed);
        println!("\n{name}, {TURNS} times each, by turns:");
        let turns: [_; TURNS] = array::from_fn(|turn| {
            // Whoever goes second has a warmer CPU, so each does that as often as the other.
            let sides = if turn.is_multiple_of(2) {
                let docker = image.run(&timed, &right);
                [docker, on_carrick(&kernel, &timed, &right)]
            } else {
                let carrick = on_carrick(&kernel, &timed, &right);
                [image.run(&timed, &right), carrick]
            };
            let [docker, carrick] = sides.map(|run| run.took);
            println!("  Docker {docker:.3?}, carrick {carrick:.3?}");
            sides
        });
        let took = [0, 1].map(|side| Times::new(turns.map(|sides| sides[side].took)));
        let cpu = [0, 1].map(|side| Times::new(turns.map(|sides| sides[side].cpu)));
        let [docker, carrick] = &took;
        let (ratio, verdict) = judge(carrick, docker, timed.rounds);
        println!("  Docker:  {docker}\n  carrick: {carrick}\n  {ratio:.2} times Docker's median");
        let [docker, carrick] = &cpu;
        println!("  CPU time in Docker:  {docker}\n  CPU time on carrick: {carrick}");
        if let Err(why) = verdict {
            println!("  NOT GOOD ENOUGH: {why}");
            good = false
        }
    }
    for (name, why) in asked.missing() {
        println!("\n{name} isn't timed yet, because {why}. So no slice can close with this.");
        good = false
    }
    if good {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// `forks`, or `forks=90000`.
fn timed(word: &str) -> Result<Timed, String> {
    let (name, rounds) = match word.split_once('=') {
        Some((name, rounds)) => (name, Some(rounds)),
        None => (word, None),
    };
    let Some(&timed) = TIMED.iter().find(|timed| timed.program == name) else {
        let all: Vec<_> = TIMED.iter().map(|timed| timed.program).collect();
        return Err(format!("{name} isn't one of the timed programs: {all:?}"));
    };
    let Some(rounds) = rounds else {
        return Ok(timed);
    };
    if timed.rounds.is_none() {
        return Err(format!("{name} always does the same, and takes no number"));
    }
    let rounds: NonZeroU32 = rounds.parse().map_err(|why| format!("{word}: {why}"))?;
    Ok(Timed {
        rounds: Some(Rounds(rounds.get())),
        ..timed
    })
}
/// On a Mac Docker's Linux is in a virtual machine of its own.
fn two_cpus() -> TwoCpus {
    if cfg!(target_os = "macos") {
        return TwoCpus::of_a_virtual_machine();
    }
    let all = cpus::of_this_linux().expect("Linux says what its CPUs are");
    TwoCpus::of(&all).unwrap_or_else(|| panic!("this host has only one core: {all:?}"))
}
/// The same for people.
fn said_as(timed: &Timed) -> String {
    match timed.rounds {
        Some(Rounds(rounds)) => format!("{} with {rounds} rounds", timed.program),
        None => timed.program.to_owned(),
    }
}
/// Its arguments, in Docker and on carrick.
fn args(timed: &Timed) -> Vec<String> {
    let rounds = timed.rounds.map(|Rounds(rounds)| rounds.to_string());
    rounds.into_iter().collect()
}

/// On a machine of its own, so that nothing of ours runs while it is Docker's turn. Starting and stopping that
/// isn't in the time, as starting a container isn't.
fn on_carrick(kernel: &System, timed: &Timed, right: &Right) -> Run {
    let name = said_as(timed);
    within(&format!("carrick, with `{name}`,"), || {
        let machine = Machine::builder(kernel.clone()).cpus(CPUS);
        let machine = machine.start(LIMIT).expect("a machine");
        let args = args(timed);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let launch = LaunchSpec {
            // As in Docker, where `times` reads a pipe.
            stdout: Stdio::Piped,
            ..launch(programs::named(timed.program), &args)
        };
        let (start, busy) = (Instant::now(), cpu_time());
        let output = machine.run(launch).and_then(Running::wait_with_output);
        let (took, cpu) = (start.elapsed(), cpu_time() - busy);
        let output = output.expect("it runs");
        machine.shutdown(Duration::ZERO).expect("every CPU halts");
        let status = status(output.end);
        if let Err(why) = right.is(status, &output.stdout.bytes) {
            panic!("{name} on carrick: {why}")
        }
        Run {
            took,
            cpu,
            status,
            bytes: output.stdout.bytes.len() as u64,
        }
    })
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

/// The timed programs and `times`, as they are committed and with nothing around them. It goes when this does.
struct Image {
    id: String,
    /// All that a container of it may use.
    cpus: TwoCpus,
}
impl Image {
    fn new(cpus: TwoCpus) -> Image {
        let timed = TIMED.iter().map(|timed| programs::named(timed.program));
        let programs = [&TIMES].into_iter().chain(timed);
        let mut tar = Command::new("tar")
            // Or a Mac puts files of its own beside ours.
            .env("COPYFILE_DISABLE", "1")
            .current_dir(programs_dir())
            .arg("-c")
            .args(programs.map(file))
            .stdout(Pipe::piped())
            .spawn()
            .expect("tar");
        let files = tar.stdout.take().expect("its output");
        let id = said(Command::new("docker").args(["import", "-"]).stdin(files));
        assert!(tar.wait().expect("tar").success(), "tar failed");
        let id = id.trim().to_owned();
        Image { id, cpus }
    }
    /// A container that runs this, and what it writes.
    fn says(&self, words: &[&str]) -> String {
        let cpus = self.cpus.to_string();
        // Docker would also keep what it writes, in a file on this host.
        let options = ["run", "--rm", "--network", "none", "--log-driver", "none"];
        let options = options
            .into_iter()
            .chain(["--cpuset-cpus", &cpus, &self.id]);
        docker(&options.chain(words.iter().copied()).collect::<Vec<_>>())
    }
    /// The program alone, without `times`. Nobody times it, so all that it writes can come out here.
    fn right(&self, timed: &Timed) -> Right {
        let program = format!("/{}", file(programs::named(timed.program)));
        let args = args(timed);
        let args = args.iter().map(String::as_str);
        let words: Vec<_> = [program.as_str()].into_iter().chain(args).collect();
        Right::new(self.says(&words).into_bytes())
    }
    /// `times` starts it and reads what it writes, all inside the container.
    fn run(&self, timed: &Timed, right: &Right) -> Run {
        let (times, program) = (file(&TIMES), file(programs::named(timed.program)));
        let (times, program) = (format!("/{times}"), format!("/{program}"));
        let args = args(timed);
        let args = args.iter().map(String::as_str);
        let words = [times.as_str(), &program].into_iter().chain(args);
        let words = self.says(&words.collect::<Vec<_>>());
        let run = Run::read(&words).unwrap_or_else(|| panic!("`times` said {words:?}"));
        if let Err(why) = right.is_as_long(&run) {
            panic!("{} in Docker: {why}", said_as(timed))
        }
        run
    }
}
impl Drop for Image {
    fn drop(&mut self) {
        docker(&["rmi", &self.id]);
    }
}
/// Its name in the folder and in the image.
fn file(spec: &Spec) -> String {
    let path = committed_path(spec, TargetArch::host().expect("one of our two CPUs"));
    let name = path.file_name().expect("a file");
    name.to_str().expect("we named it").to_owned()
}

fn docker(args: &[&str]) -> String {
    said(Command::new("docker").args(args))
}
/// Does this step. If it hangs, everything ends here, and says whose fault that is. What hangs in Docker stays there, for
/// somebody to look at.
fn within<T>(who: &str, step: impl FnOnce() -> T) -> T {
    let (done, over) = channel::<()>();
    thread::scope(|all| {
        all.spawn(move || {
            if over.recv_timeout(LIMIT) == Err(RecvTimeoutError::Timeout) {
                eprintln!("{who} hasn't come back after {LIMIT:?}");
                exit(1)
            }
        });
        let did = step();
        drop(done);
        did
    })
}
/// What it writes. What it complains about goes where our own complaints go.
fn said(command: &mut Command) -> String {
    command.stderr(Pipe::inherit());
    let ran = within(&format!("{command:?}"), || command.output());
    let ran = ran.unwrap_or_else(|why| panic!("{command:?}: {why}"));
    assert!(ran.status.success(), "{command:?}: {}", ran.status);
    String::from_utf8(ran.stdout).expect("text")
}
/// Its name, as its maker gave it.
fn cpu() -> String {
    if cfg!(target_os = "macos") {
        return said(Command::new("sysctl").args(["-n", "machdep.cpu.brand_string"]));
    }
    let about = std::fs::read_to_string("/proc/cpuinfo").expect("Linux says what its CPUs are");
    let name = about
        .lines()
        .find_map(|line| line.strip_prefix("model name"));
    let name = name.map(|name| name.trim_start_matches([' ', '\t', ':']));
    name.unwrap_or("a CPU without a name").to_owned()
}
