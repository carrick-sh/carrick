//! Is carrick at most twice as slow as Docker? The timed programs of the ladder run on both, on this host and by
//! turns, ten times each. A slice closes only when this ends with 0, on KVM and on a Mac: DESIGN.md, D7.
//!
//! ```sh
//! cargo run --locked --release -p carrick-ladder --bin against-docker            # all of them
//! cargo run --locked --release -p carrick-ladder --bin against-docker calls      # only these
//! ```
//!
//! It needs Docker, and nothing from the internet. Nothing else may run beside it.
use carrick::{LaunchSpec, Machine, Running, Stdio, System};
use carrick_bare::build_kernel_as;
use carrick_ladder::{
    native::RecordStatus,
    programs::{self, Spec, TIMES, TargetArch, committed_path, programs_dir},
    run::{launch, status},
    times::{Run, TURNS, Times, judge},
};
use std::{
    array, env,
    process::{Command, ExitCode, Stdio as Pipe, exit},
    sync::mpsc::{RecvTimeoutError, channel},
    thread,
    time::{Duration, Instant},
};

/// And how many bytes each writes. A run that does anything else is no measure.
const TIMED: [(&str, u64); 3] = [
    // Slice 1.
    ("calls", 0),
    ("lines", 4_000_000 * 23),
    // Slice 2.
    ("forks", 35),
];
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
    let asked: Vec<String> = env::args().skip(1).collect();
    let known = |name: &String| TIMED.iter().any(|(timed, _)| timed == name);
    if let Some(name) = asked.iter().find(|name| !known(name)) {
        eprintln!("{name} isn't one of the timed programs: {TIMED:?}");
        return ExitCode::FAILURE;
    }
    let others = docker(&["ps", "--quiet"]);
    if !others.is_empty() {
        eprintln!("Another container runs here, and takes time from both sides:\n{others}");
        return ExitCode::FAILURE;
    }
    let timed = TIMED.map(|(name, bytes)| (listed(name), bytes));
    let timed = timed
        .iter()
        .filter(|(spec, _)| asked.is_empty() || asked.iter().any(|name| *name == spec.name));

    println!("{}", said(Command::new("uname").arg("-srm")).trim());
    println!("{}", cpu().trim());
    println!("{}", said(&mut Command::new("uptime")).trim());
    let about = "Docker {{.ServerVersion}} on Linux {{.KernelVersion}} with {{.NCPU}} CPUs";
    println!("{}", docker(&["info", "--format", about]).trim());
    let options = docker(&["info", "--format", "{{.SecurityOptions}}"]);
    println!(
        "Each side has {CPUS} CPUs. For Docker that is as much time as so many have, on any of this host's: `--cpus`.
For carrick it is a machine with so many, and its own threads on this host come on top.
Docker runs its containers as it does for everybody: {}.
Where that has `seccomp`, and not `unconfined`, Linux looks at each of their calls first.",
        options.trim()
    );

    let ships = "carrick-kernel-linux";
    let kernel = System::from_kernel_file(build_kernel_as("release", ships, ships));
    let image = Image::new();
    let mut good = true;
    for &(spec, bytes) in timed {
        println!("\n{}, {TURNS} times each, by turns:", spec.name);
        let turns: [_; TURNS] = array::from_fn(|turn| {
            // Whoever goes second has a warmer CPU, so each does that as often as the other.
            let sides = if turn.is_multiple_of(2) {
                let docker = image.run(spec);
                [docker, on_carrick(&kernel, spec)]
            } else {
                let carrick = on_carrick(&kernel, spec);
                [image.run(spec), carrick]
            };
            let right = (RecordStatus::Exited(0), bytes);
            for run in sides {
                assert_eq!((run.status, run.bytes), right, "{} went wrong", spec.name);
            }
            let [docker, carrick] = sides.map(|run| run.took);
            println!("  Docker {docker:.3?}, carrick {carrick:.3?}");
            sides
        });
        let took = [0, 1].map(|side| Times::new(turns.map(|sides| sides[side].took)));
        let cpu = [0, 1].map(|side| Times::new(turns.map(|sides| sides[side].cpu)));
        let [docker, carrick] = &took;
        let (ratio, verdict) = judge(carrick, docker);
        println!("  Docker:  {docker}\n  carrick: {carrick}\n  {ratio:.2} times Docker's median");
        let [docker, carrick] = &cpu;
        println!("  CPU time in Docker:  {docker}\n  CPU time on carrick: {carrick}");
        if let Err(why) = verdict {
            println!("  NOT GOOD ENOUGH: {why}");
            good = false
        }
    }
    if good {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn listed(name: &str) -> &'static Spec {
    let spec = programs::all().find(|spec| spec.name == name);
    spec.expect("it is on the list")
}

/// On a machine of its own, so that nothing of ours runs while it is Docker's turn. Starting and stopping that
/// isn't in the time, as starting a container isn't.
fn on_carrick(kernel: &System, spec: &Spec) -> Run {
    within(&format!("carrick, with `{}`,", spec.name), || {
        let machine = Machine::builder(kernel.clone()).cpus(CPUS);
        let machine = machine.start(LIMIT).expect("a machine");
        let launch = LaunchSpec {
            // As in Docker, where `times` reads a pipe.
            stdout: Stdio::Piped,
            ..launch(spec, &[])
        };
        let (start, busy) = (Instant::now(), cpu_time());
        let output = machine.run(launch).and_then(Running::wait_with_output);
        let (took, cpu) = (start.elapsed(), cpu_time() - busy);
        let output = output.expect("it runs");
        machine.shutdown(Duration::ZERO).expect("every CPU halts");
        Run {
            took,
            cpu,
            status: status(output.end),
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
struct Image(String);
impl Image {
    fn new() -> Image {
        let programs = [&TIMES]
            .into_iter()
            .chain(TIMED.map(|(name, _)| listed(name)));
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
        Image(id.trim().to_owned())
    }
    /// `times` starts it and reads what it writes, all inside the container.
    fn run(&self, spec: &Spec) -> Run {
        let (cpus, times) = (CPUS.to_string(), format!("/{}", file(&TIMES)));
        let words = docker(&[
            "run",
            "--rm",
            "--network",
            "none",
            "--cpus",
            &cpus,
            &self.0,
            &times,
            &format!("/{}", file(spec)),
        ]);
        Run::read(&words).unwrap_or_else(|| panic!("`times` said {words:?}"))
    }
}
impl Drop for Image {
    fn drop(&mut self) {
        docker(&["rmi", &self.0]);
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
