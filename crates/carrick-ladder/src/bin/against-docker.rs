//! Is carrick at most twice as slow as Docker? The timed programs of the ladder run on both, on this host and by
//! turns, ten times each. A slice closes only when this ends with 0 for all of them, on KVM and on a Mac: DESIGN.md, D7.
//!
//! ```sh
//! cargo run --locked --release -p carrick-ladder --bin against-docker            # all of them
//! cargo run --locked --release -p carrick-ladder --bin against-docker calls      # only these
//! cargo run --locked --release -p carrick-ladder --bin against-docker forks=90000   # with so many rounds
//! ```
//!
//! A program that has much memory in use runs once more without a round. So what the first touch of that memory takes is judged by
//! itself. It is in the program's time too. That is over at once, so in each turn it starts many times, one after the other. On carrick
//! each start has a machine of its own. Once for each large memory size (64 and 512 MiB), `first-touch-later` runs the same touching
//! after a rest of 50 ms (once per fresh carrick machine and once per Docker container), printing the pre-touched stock beside the time.
//!
//! If a program has 64 MiB in use or more, Docker's Linux has to give huge pages to everybody: a fork takes many times as long
//! without them, and carrick would look good beside it. `/sys/kernel/mm/transparent_hugepage/enabled` has to say `[always]` there. If
//! it doesn't, these programs have no measure and don't run. With `--without-huge-pages` they run all the same, for whoever wants to
//! look. That is never good.
//!
//! Each of carrick's machines is new, so the host hands out its memory while the program runs. With `--used-memory` another program
//! has had 512 MiB before and has ended. Then the host has nothing to do any more, and carrick has to clear what the next one gets.
//!
//! It needs Docker, and nothing from the internet. Nothing else may run beside it.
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
    native::RecordStatus,
    programs::{
        self, Rounds, Spec, Starts, TIMED, TIMES, TargetArch, Timed, committed_path, programs_dir,
    },
    run::{launch, status},
    times::{
        Alone, Answer, Asked, InDocker, LATER_REST, MEMORY, OnCarrick, Right, Run, Setting,
        StockAtStart, TURNS, by_turns, commit_of, has_small_pages, judge,
    },
};
use std::{
    collections::BTreeSet,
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
    let (rested, words): (Vec<_>, Vec<_>) = (words.into_iter()).partition(|word| word == "rested");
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

    let image = Image::new(two);
    let setting = image.setting();
    println!(
        "Docker's Linux gives huge pages: {setting:?}. Each turn says how many it handed out meanwhile, to anybody. If another program
got some of them, the timed one had fewer, and nobody can tell."
    );
    let time = |timed: &Timed, when: When| {
        let right = image.right(timed);
        println!("\n{}, {TURNS} times each, by turns:", said_as(timed, when));
        by_turns(
            || image.run(timed, &right, when),
            || on_carrick(&kernel, timed, &right, two, has_been, when),
            |turn| println!("  {turn}"),
        )
    };
    if !rested.is_empty() {
        study(&kernel, &image, two);
        return Ok(Answer::NoMeasure);
    }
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
            let touch = judged.first_touch(&touch, &time(&touch, When::AtOnce));
            println!("{touch}");
            answers.push(touch.answer())
        }
        if let Some(later) = timed.first_touch_later() {
            let turns = time(&later, When::AfterRest(LATER_REST));
            let later = judge(&turns, None).beside_huge_pages(&later, &turns);
            println!("{later}");
            answers.push(later.answer)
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

/// Only for the study of #4821: both sides rest before each start, by turns.
fn study(kernel: &System, image: &Image, two: TwoCpus) {
    let mut file = build_kernel_as("release", "carrick-kernel-linux", "carrick-kernel-linux");
    let mark: Vec<u8> = [0x7374_756b_2d34_3821u64, 0x5374_6f63_6b21_2126].iter().flat_map(|word| word.to_le_bytes()).collect();
    let at = file.windows(16).position(|b| b == mark).expect("the mark") + 16;
    file[at..at + 8].copy_from_slice(&(64u64 * 256).to_le_bytes());
    let full = System::from_kernel_file(file);
    let median = |all: &mut Vec<f64>| {
        all.sort_by(f64::total_cmp);
        format!("{:.3} ms ({:.2} to {:.2})", all[all.len() / 2], all[0], all[all.len() - 1])
    };
    for name in ["forks-64-mib", "forks-512-mib"] {
        let timed = TIMED.iter().find(|timed| timed.name == name).expect("it is timed");
        let touch = timed.first_touch().expect("it touches");
        let one = Timed { starts: Starts(1), ..touch };
        let mut all: [Vec<f64>; 6] = Default::default();
        for turn in 0..21 {
            let docker = |rest| image.time(Starts(1), rest, programs::named(one.program), &one.args()).run.took.as_secs_f64() * 1e3;
            let ours = |kernel, when| once_on_carrick(kernel, &one, two, HasBeen::New, when).took.as_secs_f64() * 1e3;
            let took = [
                docker(LATER_REST),
                docker(Duration::ZERO),
                ours(kernel, When::AfterRest(LATER_REST)),
                ours(&full, When::AfterRest(LATER_REST)),
                ours(kernel, When::AtOnce),
                {
                    let many = Starts(20);
                    image.time(many, Duration::ZERO, programs::named(one.program), &one.args()).run.took.as_secs_f64() * 1e3 / 20.0
                },
            ];
            if turn > 0 {
                all.iter_mut().zip(took).for_each(|(all, took)| all.push(took))
            }
        }
        for (what, all) in ["Docker, a rest before each start", "Docker, one start and no rest", "carrick, a rest, 32 MiB", "carrick, a rest, 64 MiB", "carrick, one start and no rest, 32 MiB", "Docker, each of 20 in a row"].iter().zip(&mut all) {
            println!("good {name}: {what}: {}", median(all))
        }
    }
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
}
impl When {
    fn rest(self) -> Duration {
        match self {
            When::AtOnce => Duration::ZERO,
            When::AfterRest(rest) => rest,
        }
    }
}
/// The same for people.
fn said_as(timed: &Timed, when: When) -> String {
    match (timed.rounds, when) {
        (Some(Rounds(0)), When::AfterRest(rest)) => {
            let Starts(starts) = timed.starts;
            format!(
                "first-touch-later of {} (after a rest of {} ms per fresh carrick machine and per Docker container), {starts} starts",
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
        let on = cores();
        let runs: Vec<_> = runs.collect();
        let is = cores();
        let [time, fast, cycles, fast_cycles]: [f64; 4] = std::array::from_fn(|n| is[n] - on[n]);
        println!(
            "  good: on fast cores {:.2} at {:.2} GHz, slow ones {:.2} GHz; first {:.2} ms, last {:.2} ms",
            fast / time, fast_cycles / fast * 0.024, (cycles - fast_cycles) / (time - fast) * 0.024,
            runs[0].took.as_secs_f64() * 1e3, runs[runs.len() - 1].took.as_secs_f64() * 1e3
        );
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
        let stock = match when {
            When::AtOnce => None,
            When::AfterRest(_) => {
                let pages: Vec<u64> = runs.iter().filter_map(|once| once.stock_pages).collect();
                StockAtStart::of(&pages)
            }
        };
        OnCarrick {
            run,
            refused: runs.iter().map(|once| once.refused).sum(),
            stock,
        }
    })
}
#[cfg(target_os = "macos")]
fn cores() -> [f64; 4] {
    unsafe extern "C" {
        fn proc_pid_rusage(pid: i32, flavor: i32, to: *mut u64) -> i32;
    }
    let mut all = [0u64; 128];
    // SAFETY: only for the study: it writes less than that.
    assert_eq!(unsafe { proc_pid_rusage(libc::getpid(), 6, all.as_mut_ptr()) }, 0);
    let at = |n: usize| all[n + 2] as f64;
    [at(0) + at(1), at(36) + at(37), at(30), at(39)]
}
#[cfg(not(target_os = "macos"))]
fn cores() -> [f64; 4] {
    [0.0; 4]
}
/// What one start took.
struct Once {
    took: Duration,
    cpu: Duration,
    status: RecordStatus,
    output: Vec<u8>,
    refused: u64,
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
        When::AfterRest(rest) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "fixed 50 ms idle rest before first-touch-later (#4821)"
            )]
            thread::sleep(rest);
            Some(machine.stock_pages())
        }
    };
    let args = timed.args();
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
    let refused = machine.entry_refusals();
    machine.shutdown(Duration::ZERO).expect("every CPU halts");
    Once {
        took,
        cpu,
        status: status(output.end),
        output: output.stdout.bytes,
        refused,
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

/// The timed programs and `times`, as they are committed and with nothing around them. It goes when this does.
struct Image {
    id: String,
    /// All that a container of it may use.
    cpus: TwoCpus,
}
impl Image {
    fn new(cpus: TwoCpus) -> Image {
        let timed = TIMED.iter().map(|timed| programs::named(timed.program));
        // Each file once: `tar` makes the second one a link to itself.
        let files: BTreeSet<_> = [&TIMES].into_iter().chain(timed).map(file).collect();
        let mut tar = Command::new("tar")
            // Or a Mac puts files of its own beside ours.
            .env("COPYFILE_DISABLE", "1")
            .current_dir(programs_dir())
            .arg("-c")
            .args(files)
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
        let args = timed.args();
        let args = args.iter().map(String::as_str);
        let words: Vec<_> = [program.as_str()].into_iter().chain(args).collect();
        Right::new(self.says(&words).into_bytes())
    }
    /// What the Linux says that runs our containers. On a Mac that is another one than anybody can ask from outside.
    fn setting(&self) -> Setting {
        // Any program will do.
        let run = self.time(
            Starts(1),
            Duration::ZERO,
            programs::named("forks"),
            &["1".to_owned()],
        );
        run.huge.setting
    }
    /// `times` starts this program and reads what it writes, all inside the container.
    fn time(
        &self,
        Starts(starts): Starts,
        rest: Duration,
        program: &Spec,
        args: &[String],
    ) -> InDocker {
        let (times, program) = (format!("/{}", file(&TIMES)), format!("/{}", file(program)));
        let args = args.iter().map(String::as_str);
        let starts = starts.to_string();
        let rest_arg = (!rest.is_zero()).then(|| format!("rest={}", rest.as_millis()));
        let words = [times.as_str()]
            .into_iter()
            .chain(rest_arg.as_deref())
            .chain([starts.as_str(), program.as_str()])
            .chain(args);
        let words = self.says(&words.collect::<Vec<_>>());
        InDocker::read(&words, &self.cpus).unwrap_or_else(|| panic!("`times` said {words:?}"))
    }
    fn run(&self, timed: &Timed, right: &Right, when: When) -> InDocker {
        let run = self.time(
            timed.starts,
            when.rest(),
            programs::named(timed.program),
            &timed.args(),
        );
        if let Err(why) = right.is_as_long(&run.run, timed.starts) {
            panic!("{} in Docker: {why}", said_as(timed, when))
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
