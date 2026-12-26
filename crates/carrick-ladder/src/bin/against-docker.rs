//! Is carrick at most twice as slow as Docker? The timed programs of the ladder run on both, on this host and by
//! turns, ten times each. A slice closes only when this ends with 0 for all of them, on KVM and on a Mac: DESIGN.md, D7.
//!
//! ```sh
//! cargo run --locked --release -p carrick-ladder --bin against-docker            # all of them
//! cargo run --locked --release -p carrick-ladder --bin against-docker calls      # only these
//! cargo run --locked --release -p carrick-ladder --bin against-docker forks=90000   # with so many rounds
//! ```
//!
//! A program that has much memory in use runs once more without a round. So what the first touch of that memory takes is said by
//! itself. It is in the program's time too.
//!
//! If a program has 64 MiB in use or more, Docker's Linux has to give huge pages to everybody: a fork takes many times as long
//! without them, and carrick would look good beside it. `/sys/kernel/mm/transparent_hugepage/enabled` has to say `[always]` there. If
//! it doesn't, these programs have no measure and don't run. With `--without-huge-pages` they run all the same, for whoever wants to
//! look. That is never good.
//!
//! It needs Docker. The lines of a shell run in Debian's and Alpine's official images: `src/images.rs`. Those come from the internet the
//! first time, and nothing else does. Nothing else may run beside it.
//!
//! | It ends with | which means |
//! |---|---|
//! | 0 | good: carrick took at most twice as long |
//! | 1 | too slow |
//! | 2 | no measure: nobody knows, and it says why |
//!
//! A panic, with 101, is a fault of carrick's, of Docker's or of the tool's.
use carrick::{Builder, LaunchSpec, Machine, Running, Stdio, System};
use carrick_bare::build_kernel_as;
use carrick_ladder::{
    cpus::{self, Counted, Known, TwoCpus},
    images::Official,
    native::Linux,
    programs::{self, Rounds, Runs, Spec, TIMED, TIMES, TargetArch, Timed},
    run::{launch_timed, status},
    times::{
        Alone, Answer, Asked, InDocker, MEMORY, OnCarrick, Right, Run, Setting, TURNS, by_turns,
        commit_of, has_small_pages, judge,
    },
};
use std::{
    env,
    num::NonZeroU32,
    path::Path,
    process::{Command, ExitCode, Stdio as Pipe, exit},
    sync::mpsc::{RecvTimeoutError, channel},
    thread,
    time::{Duration, Instant},
};

/// On each side.
const CPUS: u32 = 2;
/// Whoever hasn't come back by then hangs. Every step needs far less.
const LIMIT: Duration = Duration::from_secs(600);

fn main() -> ExitCode {
    let answer = times_them().unwrap_or_else(|why| {
        eprintln!("{}: {why}", Answer::NoMeasure);
        Answer::NoMeasure
    });
    ExitCode::from(answer.code())
}
/// An error is why this can't be a measure.
fn times_them() -> Result<Answer, String> {
    if cfg!(debug_assertions) {
        return Err("carrick's own threads are slow without `--release`".into());
    }
    let (looks, words): (Vec<_>, Vec<_>) =
        (env::args().skip(1)).partition(|word| word == "--without-huge-pages");
    let asked: Result<Vec<Timed>, String> = words.iter().map(|word| timed(word)).collect();
    let asked = Asked::new(asked?);
    let _alone = Alone::new(Path::new(Alone::PLACE)).map_err(|why| why.to_string())?;
    let others = docker(&["ps", "--quiet"]);
    if !others.is_empty() {
        return Err(format!(
            "another container runs here, and takes time from both sides:\n{others}"
        ));
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    println!("{}", said(Command::new("date").arg("-u")).trim());
    println!("carrick {}", commit_of(&root).expect("git"));
    println!("{}", said(Command::new("uname").arg("-srm")).trim());
    println!("{}", cpu().trim());
    println!("{}", said(&mut Command::new("uptime")).trim());
    let about = "Docker {{.ServerVersion}} on Linux {{.KernelVersion}} with {{.NCPU}} CPUs";
    println!("{}", docker(&["info", "--format", about]).trim());
    let options = docker(&["info", "--format", "{{.SecurityOptions}}"]);

    // Before anybody is tied to two CPUs, because it takes all that there are.
    let ships = "carrick-kernel-linux";
    let kernel = System::from_kernel_file(build_kernel_as("release", ships, ships));
    let two = two_cpus()?;
    let what = match two.known {
        Known::ShareACache => "two cores of this host with one cache",
        Known::ShareNothing => "two cores of this host, and no two here share a cache",
        Known::Virtual => "the first two of its virtual machine",
    };
    println!("Each side has {CPUS} CPUs. Docker's are {two}: {what}.");
    println!(
        "{}",
        if two.known == Known::Virtual {
            "The threads of that machine and of carrick's run wherever this host puts them."
        } else {
            "carrick runs on the same two, with all threads of its own. So what else runs there slows both down."
        }
    );
    println!(
        "carrick's machine has {} MiB of memory. A container may take all that Docker's Linux has, which is {} MiB.",
        MEMORY >> 20,
        bytes(&docker(&["info", "--format", "{{.MemTotal}}"])) >> 20,
    );
    if two.known == Known::Virtual {
        println!(
            "Nobody measures what this host takes from the virtual machine that Docker is in, nor from carrick. The first can make
a slow carrick GOOD, and the second a good one TOO SLOW. So note the load yourself, before and after."
        )
    }
    println!(
        "Docker runs its containers as it does for everybody: {}.
Where that has `seccomp`, and not `unconfined`, Linux looks at each of their calls first.",
        options.trim()
    );

    // Or somebody without KVM would hear of that only after Docker's first turn.
    let first = machine(&kernel).start(LIMIT);
    let first = first.map_err(|why| format!("carrick can't start a machine here: {why}"))?;
    let halted = first.shutdown(Duration::ZERO);
    halted.map_err(|why| format!("carrick's first machine doesn't halt: {why}"))?;

    let images = Images::new(two, &asked.programs());
    let setting = images.setting();
    println!(
        "Docker's Linux gives huge pages: {setting:?}. Each turn says how many it handed out meanwhile, to anybody. If another program
got some of them, the timed one had fewer, and nobody can tell."
    );
    let time = |timed: &Timed| {
        let right = images.right(timed);
        println!("\n{}, {TURNS} times each, by turns:", said_as(timed));
        by_turns(
            || images.run(timed, &right),
            || on_carrick(&kernel, timed, &right, two),
            |turn| println!("  {turn}"),
        )
    };
    let mut answers = Vec::new();
    for timed in asked.programs() {
        if let Some(why) = has_small_pages(&timed, setting)
            && looks.is_empty()
        {
            let answer = Answer::NoMeasure;
            println!("\n{}:\n  {answer}: {why}", said_as(&timed));
            answers.push(answer);
            continue;
        }
        let turns = time(&timed);
        let judged = judge(&turns, timed.rounds).beside_huge_pages(&timed, &turns);
        println!("{judged}");
        answers.push(judged.answer);
        if let Some(touch) = timed.first_touch() {
            println!("{}", judged.first_touch(&time(&touch)))
        }
    }
    for (name, why) in asked.missing() {
        println!("\n{name} isn't timed yet, because {why}. So no slice can close with this.");
        answers.push(Answer::NoMeasure)
    }
    println!("\n{}", said(&mut Command::new("uptime")).trim());
    if let Asked::These(_) = asked {
        println!("\nThese are only some. A slice closes when all of them are good.")
    }
    Ok(Answer::of_all(&answers))
}

/// `forks`, or `forks=90000`.
fn timed(word: &str) -> Result<Timed, String> {
    let (name, rounds) = match word.split_once('=') {
        Some((name, rounds)) => (name, Some(rounds)),
        None => (word, None),
    };
    let Some(&timed) = TIMED.iter().find(|timed| timed.name == name) else {
        let all: Vec<_> = TIMED.iter().map(|timed| timed.name).collect();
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
/// For both sides. On Linux this thread is tied to them, and with it all that it starts from here on, carrick's machines too.
fn two_cpus() -> Result<TwoCpus, String> {
    if cfg!(target_os = "macos") {
        // Docker's Linux is in a virtual machine of its own.
        return Ok(TwoCpus::of_a_virtual_machine());
    }
    let here = said(Command::new("uname").arg("-r"));
    let dockers = docker(&["info", "--format", "{{.KernelVersion}}"]);
    if here.trim() != dockers.trim() {
        return Err(format!(
            "Docker's Linux is another one, {}, so its CPUs aren't ours",
            dockers.trim()
        ));
    }
    let all = cpus::of_this_linux().map_err(|why| format!("Linux doesn't say its CPUs: {why}"))?;
    let two = TwoCpus::of(&all).ok_or("this host has only one core")?;
    let tied = two.tie();
    tied.map_err(|why| format!("carrick may not run on CPUs {two}: {why}"))?;
    Ok(two)
}
/// The same for people.
fn said_as(timed: &Timed) -> String {
    match timed.rounds {
        Some(Rounds(0)) => format!("the first touch of the memory of {}, no round", timed.name),
        Some(Rounds(rounds)) => format!("{} with {rounds} rounds", timed.name),
        None => timed.name.to_owned(),
    }
}

fn machine(kernel: &System) -> Builder {
    Machine::builder(kernel.clone()).cpus(CPUS).memory(MEMORY)
}
/// On a machine of its own, so that nothing of ours runs while it is Docker's turn. Starting and stopping that
/// isn't in the time, as starting a container isn't.
fn on_carrick(kernel: &System, timed: &Timed, right: &Right, two: TwoCpus) -> OnCarrick {
    let name = said_as(timed);
    within(&format!("carrick, with `{name}`,"), || {
        let machine = machine(kernel).start(LIMIT).expect("a machine");
        let on_our_cpus = two.known != Known::Virtual;
        if on_our_cpus {
            // The one that watches for a machine that hangs is among them.
            let ours = cpus::of_our_threads().expect("Linux says where they may run");
            assert!(
                two.have(&ours),
                "a thread of carrick's isn't tied: {ours:?}"
            );
        }
        let look = || on_our_cpus.then(counted);
        let launch = LaunchSpec {
            // As in Docker, where `times` reads a pipe.
            stdout: Stdio::Piped,
            ..launch_timed(timed).expect("its image")
        };
        let before = look();
        let (start, busy) = (Instant::now(), cpu_time());
        let output = machine.run(launch).and_then(Running::wait_with_output);
        let (took, cpu) = (start.elapsed(), cpu_time() - busy);
        let after = look();
        let output = output.expect("it runs");
        let refused = machine.entry_refusals();
        machine.shutdown(Duration::ZERO).expect("every CPU halts");
        let status = status(output.end);
        if let Err(why) = right.is(status, &output.stdout.bytes) {
            panic!("{name} on carrick: {why}")
        }
        let taken = before.zip(after).map(|(before, after)| {
            let taken = two.taken(&before, &after, cpu);
            taken.expect("Linux counts for both CPUs")
        });
        let run = Run {
            took,
            cpu,
            status,
            bytes: output.stdout.bytes.len() as u64,
            taken,
        };
        OnCarrick { run, refused }
    })
}

/// As `times` does it in the container.
fn counted() -> Vec<Counted> {
    let text = std::fs::read_to_string("/proc/stat").expect("Linux says what it has counted");
    cpus::counted(&text).unwrap_or_else(|| panic!("Linux has counted {text:?}"))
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

/// What Docker runs: our timed programs and `times`, and those of others with `times` beside them. All of it goes when this does.
struct Images {
    ours: Linux,
    others: Vec<(Official, Linux)>,
    /// All that a container of them may use.
    cpus: TwoCpus,
}
impl Images {
    /// `asked` needs no more than these. So whoever asks for one of our own programs needs nothing from the internet.
    fn new(cpus: TwoCpus, asked: &[Timed]) -> Images {
        let arch = TargetArch::host().expect("one of our two CPUs");
        let image = |which, files: &[&'static Spec]| {
            let image = Linux::to_time(arch, which, files);
            image.unwrap_or_else(|why| panic!("an image for Docker: {why}"))
        };
        // `setting` runs it.
        let mut ours = vec![&TIMES, programs::named(SMALLEST)];
        ours.extend(asked.iter().flat_map(Timed::files));
        ours.sort_unstable_by_key(|spec| spec.name);
        ours.dedup_by_key(|spec| spec.name);
        let mut others = Vec::new();
        for timed in asked {
            if let Runs::Line(which, _) = timed.runs
                && others.iter().all(|&(have, _)| have != which)
            {
                others.push((which, image(Some(which), &[&TIMES])))
            }
        }
        Images {
            ours: image(None, &ours),
            others,
            cpus,
        }
    }
    fn of(&self, runs: Runs) -> &Linux {
        let Runs::Line(which, _) = runs else {
            return &self.ours;
        };
        let mut others = self.others.iter();
        let its = others.find(|&&(other, _)| other == which);
        &its.expect("all that are asked for are here").1
    }
    /// A container that runs this, and what it writes.
    fn says(&self, image: &Linux, words: &[String]) -> String {
        let cpus = self.cpus.to_string();
        // Docker would also keep what it writes, in a file on this host.
        let options = ["run", "--rm", "--network", "none", "--log-driver", "none"];
        let options = options
            .into_iter()
            .chain(["--cpuset-cpus", &cpus, image.image()]);
        docker(
            &options
                .chain(words.iter().map(String::as_str))
                .collect::<Vec<_>>(),
        )
    }
    /// The program alone, without `times`. Nobody times it, so all that it writes can come out here.
    fn right(&self, timed: &Timed) -> Right {
        let said = self.says(self.of(timed.runs), &timed.words());
        Right::new(said.into_bytes())
    }
    /// What the Linux says that runs our containers. On a Mac that is another one than anybody can ask from outside.
    fn setting(&self) -> Setting {
        // Any program will do.
        let words = [format!("/{SMALLEST}"), "1".to_owned()];
        self.time(&self.ours, &words).huge.setting
    }
    /// `times` starts this program and reads what it writes, all inside the container.
    fn time(&self, image: &Linux, words: &[String]) -> InDocker {
        let all = [&[format!("/{}", TIMES.name)], words].concat();
        let said = self.says(image, &all);
        InDocker::read(&said, &self.cpus).unwrap_or_else(|| panic!("`times` said {said:?}"))
    }
    fn run(&self, timed: &Timed, right: &Right) -> InDocker {
        let run = self.time(self.of(timed.runs), &timed.words());
        if let Err(why) = right.is_as_long(&run) {
            panic!("{} in Docker: {why}", said_as(timed))
        }
        run
    }
}
const SMALLEST: &str = "forks";

fn bytes(number: &str) -> u64 {
    let number = number.trim();
    let bytes = number.parse();
    bytes.unwrap_or_else(|why| panic!("{number:?}: {why}"))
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
                exit(Answer::NoMeasure.code().into())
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
