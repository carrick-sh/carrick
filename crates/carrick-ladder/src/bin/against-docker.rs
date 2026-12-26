//! Is carrick at most twice as slow as Docker? The timed programs of the ladder run on both, on this host and by
//! turns, ten times each. A slice closes only when this ends with 0 for all of them, on KVM and on a Mac: DESIGN.md, D7.
//!
//! ```sh
//! cargo run --locked --release -p carrick-ladder --bin against-docker            # all of them
//! cargo run --locked --release -p carrick-ladder --bin against-docker calls      # only these
//! cargo run --locked --release -p carrick-ladder --bin against-docker forks=90000   # with so many rounds
//! ```
//!
//! A program that has much memory in use runs once more without a round. So what the first touch of that memory takes is watched by
//! itself. It is in the program's time too. That is over at once, so in each turn it starts many times, one after the other. On carrick
//! each start has a machine of its own. The 2x Docker limit counts for a machine that is already running (`first-touch-later-each`,
//! where both sides rest 50 ms before each start, backed by up to 192 MiB kept ready; see #5138). A brand-new machine (`first-touch`)
//! loses the 2x limit: on arm64 it keeps a watch against getting worse than now (2.8x for 64 MiB from 2.4x, 3.8x for 512 MiB from
//! 3.3x on an M4, 26 December 2026), while on x86-64 it prints without a verdict until a steady baseline exists (#5138). On Linux each
//! turn also prints how many 2 MiB transparent huge pages stood behind carrick's guest RAM (read from `/proc/self/smaps` outside the
//! timer). Once for each large memory size (64 and 512 MiB), `first-touch-later` is also printed for reference without a say in the
//! verdict (Docker rests once per container while carrick rests before each start, moving carrick onto slow cores on macOS); both
//! rested rows print the pre-touched stock beside the time.
//! Each start runs on its own rested machine; a second program right after the first on the same machine may find less stock.
//!
//! If a program has 64 MiB in use or more, Docker's Linux has to give huge pages to everybody: a fork takes many times as long
//! without them, and carrick would look good beside it. `/sys/kernel/mm/transparent_hugepage/enabled` has to say `[always]` there. If
//! it doesn't, these programs have no measure and don't run. With `--without-huge-pages` they run all the same, for whoever wants to
//! look. That is never good.
//!
//! Each of carrick's machines is new, so the host hands out its memory while the program runs. With `--used-memory` another program
//! has had 512 MiB before and has ended. Then the host has nothing to do any more, and carrick has to clear what the next one gets.
//!
//! It needs Docker. The lines of a shell run in Debian's and Alpine's official images: `src/images.rs`. Those come from the internet the
//! first time, and nothing else does. Nothing else may run beside it.
//!
//! | It ends with | which means |
//! |---|---|
//! | 0 | good: carrick is within every limit and watch |
//! | 1 | too slow (or a brand-new `first-touch` is worse than it was) |
//! | 2 | no measure: nobody knows, and it says why |
//!
//! A panic, with 101, is a fault of carrick's, of Docker's or of the tool's.
use carrick::{Builder, LaunchSpec, Machine, Running, Stdio, System};
use carrick_bare::build_kernel_as;
use carrick_ladder::{
    cpus::{self, Counted, Known, TwoCpus},
    images::Official,
    native::{Linux, RecordStatus},
    programs::{self, Rounds, Runs, Spec, Starts, TIMED, TIMES, TargetArch, Timed},
    run::{launch, launch_timed, status},
    times::{
        Alone, Answer, Asked, InDocker, LATER_REST, MEMORY, OnCarrick, Right, Run, Setting,
        StockAtStart, TURNS, by_turns, commit_of, has_small_pages, judge,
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
    let (used, words): (Vec<_>, Vec<_>) =
        (words.into_iter()).partition(|word| word == "--used-memory");
    let has_been = if used.is_empty() {
        HasBeen::New
    } else {
        HasBeen::Used
    };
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
    if let HasBeen::Used = has_been {
        println!("Each of carrick's machines has had 512 MiB in use before the time begins.")
    }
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
    let time = |timed: &Timed, when: When| {
        let right = images.right(timed);
        println!("\n{}, {TURNS} times each, by turns:", said_as(timed, when));
        by_turns(
            || images.run(timed, &right, when),
            || on_carrick(&kernel, timed, &right, two, has_been, when),
            |turn| println!("  {turn}"),
        )
    };
    let arch = TargetArch::host().expect("one of our two CPUs");
    let mut answers = Vec::new();
    for timed in asked.programs() {
        if let Some(why) = has_small_pages(&timed, setting)
            && looks.is_empty()
        {
            let answer = Answer::NoMeasure;
            println!("\n{}:\n  {answer}: {why}", said_as(&timed, When::AtOnce));
            answers.push(answer);
            continue;
        }
        let turns = time(&timed, When::AtOnce);
        let judged = judge(&turns, timed.rounds).beside_huge_pages(&timed, &turns);
        println!("{judged}");
        answers.push(judged.answer);
        if let Some(touch) = timed.first_touch() {
            let touch = judged.first_touch(&touch, &time(&touch, When::AtOnce), arch);
            println!("{touch}");
            if let Some(answer) = touch.verdict() {
                answers.push(answer);
            }
        }
        if let Some(later) = timed.first_touch_later() {
            let turns = time(&later, When::AfterRest(LATER_REST));
            let later_once = judge(&turns, None).beside_huge_pages(&later, &turns);
            println!("{later_once}");
            println!(
                "  (not in the verdict: Docker rests once per container while carrick rests before each start, so macOS moves carrick to slow cores; first-touch-later-each holds the 2x limit)"
            );
            let turns = time(&later, When::RestEach(LATER_REST));
            let later_each = judge(&turns, None).beside_huge_pages(&later, &turns);
            println!("{later_each}");
            answers.push(later_each.answer);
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
/// Whether the touching starts right after the machine/container comes up or after an idle rest.
#[derive(Clone, Copy)]
enum When {
    AtOnce,
    /// Fixed rest once per fresh carrick machine and once per Docker container before touching begins.
    AfterRest(Duration),
    /// Fixed rest before each start on both sides, by turns (#4821).
    RestEach(Duration),
}
impl When {
    fn docker_rest_arg(self) -> Option<String> {
        match self {
            When::AtOnce => None,
            When::AfterRest(rest) if !rest.is_zero() => Some(format!("rest={}", rest.as_millis())),
            When::RestEach(rest) if !rest.is_zero() => {
                Some(format!("rest-each={}", rest.as_millis()))
            }
            When::AfterRest(_) | When::RestEach(_) => None,
        }
    }
}
/// The same for people.
fn said_as(timed: &Timed, when: When) -> String {
    match (timed.rounds, when) {
        (Some(Rounds(0)), When::AfterRest(rest)) => {
            let Starts(starts) = timed.starts;
            format!(
                "first-touch-later of {} (after a rest of {} ms per fresh carrick machine and per Docker container; a second program right after the first on the same machine may find less), {starts} starts",
                timed.name,
                rest.as_millis()
            )
        }
        (Some(Rounds(0)), When::RestEach(rest)) => {
            let Starts(starts) = timed.starts;
            format!(
                "first-touch-later-each of {} (after a rest of {} ms before each start on both sides; a second program right after the first on the same machine may find less), {starts} starts",
                timed.name,
                rest.as_millis()
            )
        }
        (Some(Rounds(0)), When::AtOnce) => {
            let Starts(starts) = timed.starts;
            format!(
                "the first touch of the memory of {}, {starts} starts",
                timed.name
            )
        }
        (Some(Rounds(rounds)), _) => format!("{} with {rounds} rounds", timed.name),
        (None, _) => timed.name.to_owned(),
    }
}

fn machine(kernel: &System) -> Builder {
    Machine::builder(kernel.clone()).cpus(CPUS).memory(MEMORY)
}
/// What a machine's memory was before a program is timed there.
#[derive(Clone, Copy)]
enum HasBeen {
    New,
    /// [`uses_much`] ran there.
    Used,
}
/// `forks` writes to 512 MiB, and ends without a fork.
fn uses_much(machine: &Machine) {
    let uses = LaunchSpec {
        stdout: Stdio::Piped,
        ..launch(programs::named("forks"), &["0", "512"])
    };
    let output = machine.run(uses).and_then(Running::wait_with_output);
    let end = status(output.expect("it runs").end);
    assert_eq!(
        end,
        RecordStatus::Exited(0),
        "how it ends that has 512 MiB in use"
    );
}
/// Each start on a machine of its own, so that nothing of ours runs while it is Docker's turn, and so that nobody has had its memory.
/// Starting and stopping that isn't in the time, as starting a container isn't.
fn on_carrick(
    kernel: &System,
    timed: &Timed,
    right: &Right,
    two: TwoCpus,
    has_been: HasBeen,
    when: When,
) -> OnCarrick {
    let name = said_as(timed, when);
    within(&format!("carrick, with `{name}`,"), || {
        let look = || (two.known != Known::Virtual).then(counted);
        let (before, busy) = (look(), cpu_time());
        let runs = (0..timed.starts.0).map(|_| once_on_carrick(kernel, timed, two, has_been, when));
        let runs: Vec<_> = runs.collect();
        let (after, busy) = (look(), cpu_time() - busy);
        for once in &runs {
            if let Err(why) = right.is(once.status, &once.output) {
                panic!("{name} on carrick: {why}")
            }
        }
        // Linux counts in tens of milliseconds, and a start may take less. So nobody can tell what was taken from one of them.
        let taken = before.zip(after).map(|(before, after)| {
            let taken = two.taken(&before, &after, busy);
            taken.expect("Linux counts for both CPUs")
        });
        let run = Run {
            took: runs.iter().map(|once| once.took).sum(),
            cpu: runs.iter().map(|once| once.cpu).sum(),
            status: runs.last().expect("it starts at least once").status,
            bytes: runs.iter().map(|once| once.output.len() as u64).sum(),
            taken,
        };
        let huge_pages = runs
            .iter()
            .all(|once| once.huge_pages.is_some())
            .then(|| runs.iter().filter_map(|once| once.huge_pages).sum());
        let stock = match when {
            When::AtOnce => None,
            When::AfterRest(_) | When::RestEach(_) => {
                let pages: Vec<u64> = runs.iter().filter_map(|once| once.stock_pages).collect();
                StockAtStart::of(&pages)
            }
        };
        OnCarrick {
            run,
            refused: runs.iter().map(|once| once.refused).sum(),
            huge_pages,
            stock,
        }
    })
}
/// What one start took.
struct Once {
    took: Duration,
    cpu: Duration,
    status: RecordStatus,
    output: Vec<u8>,
    refused: u64,
    huge_pages: Option<u64>,
    stock_pages: Option<u64>,
}
fn once_on_carrick(
    kernel: &System,
    timed: &Timed,
    two: TwoCpus,
    has_been: HasBeen,
    when: When,
) -> Once {
    let machine = machine(kernel).start(LIMIT).expect("a machine");
    if two.known != Known::Virtual {
        // The one that watches for a machine that hangs is among them.
        let ours = cpus::of_our_threads().expect("Linux says where they may run");
        assert!(
            two.have(&ours),
            "a thread of carrick's isn't tied: {ours:?}"
        );
    }
    if let HasBeen::Used = has_been {
        uses_much(&machine)
    }
    let stock_pages = match when {
        When::AtOnce => None,
        When::AfterRest(rest) | When::RestEach(rest) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "fixed 50 ms idle rest before first-touch-later (#4821)"
            )]
            thread::sleep(rest);
            Some(machine.stock_pages())
        }
    };
    let launch = LaunchSpec {
        // As in Docker, where `times` reads a pipe.
        stdout: Stdio::Piped,
        ..launch_timed(timed).expect("its image")
    };
    let (start, busy) = (Instant::now(), cpu_time());
    let output = machine.run(launch).and_then(Running::wait_with_output);
    let (took, cpu) = (start.elapsed(), cpu_time() - busy);
    let output = output.expect("it runs");
    let refused = machine.entry_refusals();
    let huge_pages = machine
        .huge_pages()
        .expect("Linux says how many huge pages back guest RAM");
    machine.shutdown(Duration::ZERO).expect("every CPU halts");
    Once {
        took,
        cpu,
        status: status(output.end),
        output: output.stdout.bytes,
        refused,
        huge_pages,
        stock_pages,
    }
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
        self.time(&self.ours, Starts(1), When::AtOnce, &words)
            .huge
            .setting
    }
    /// `times` starts this program and reads what it writes, all inside the container.
    fn time(
        &self,
        image: &Linux,
        Starts(starts): Starts,
        when: When,
        words: &[String],
    ) -> InDocker {
        let mut args = vec![format!("/{}", TIMES.name)];
        if let Some(rest) = when.docker_rest_arg() {
            args.push(rest);
        }
        args.push(starts.to_string());
        args.extend_from_slice(words);
        let said = self.says(image, &args);
        InDocker::read(&said, &self.cpus).unwrap_or_else(|| panic!("`times` said {said:?}"))
    }
    fn run(&self, timed: &Timed, right: &Right, when: When) -> InDocker {
        let run = self.time(self.of(timed.runs), timed.starts, when, &timed.words());
        if let Err(why) = right.is_as_long(&run.run, timed.starts) {
            panic!("{} in Docker: {why}", said_as(timed, when))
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
