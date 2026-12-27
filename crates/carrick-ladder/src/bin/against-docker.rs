//! Is carrick at most twice as slow as Docker? The timed programs of the ladder run on both, on this host and by
//! turns, ten times each. A slice closes only when this ends with 0 for all of them, on KVM and on a Mac: DESIGN.md, D7.
//!
//! ```sh
//! cargo run --locked --release -p carrick-ladder --bin against-docker            # all of them
//! cargo run --locked --release -p carrick-ladder --bin against-docker calls      # only these
//! cargo run --locked --release -p carrick-ladder --bin against-docker forks=90000   # with so many rounds
//! cargo run --locked --release -p carrick-ladder --bin against-docker --cpus=4 touches-1 touches-4    # what a new page costs
//! ```
//!
//! Each side has two CPUs, unless whoever names the programs also says `--cpus=4`, or another number.
//!
//! **`touches-1` to `touches-8`** aren't judged, and run only for whoever names them: `programs::MEASURED`. They say how long one new
//! page took on each side. `docs/design/SLICE4.md`, section 4, says what is good enough.
//!
//! A program that has much memory in use runs once more without a round. So what the first touch of that memory takes is judged by
//! itself. It is in the program's time too. That is over at once, so in each turn it starts many times, one after the other. On carrick
//! each start has a machine of its own.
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
//! | 0 | good: carrick took at most twice as long. Or nobody judges what was asked for |
//! | 1 | too slow |
//! | 2 | no measure: nobody knows, and it says why |
//!
//! A panic, with 101, is a fault of carrick's, of Docker's or of the tool's.
use carrick::{Builder, LaunchSpec, Machine, Running, Stdio, System};
use carrick_bare::build_kernel_as;
use carrick_ladder::{
    cpus::{self, Counted, Known, SideCpus},
    images::Official,
    native::{Linux, RecordStatus},
    programs::{self, MEASURED, Rounds, Runs, Spec, Starts, TIMED, TIMES, TargetArch, Timed},
    run::{launch, launch_timed, status},
    times::{
        Alone, Answer, Asked, InDocker, MEMORY, Measured, OnCarrick, Right, Run, Setting, TURNS,
        by_turns, commit_of, has_small_pages, judge,
    },
};
use std::{
    env,
    num::{NonZeroU32, NonZeroUsize},
    path::Path,
    process::{Command, ExitCode, Stdio as Pipe, exit},
    sync::mpsc::{RecvTimeoutError, channel},
    thread,
    time::{Duration, Instant},
};

/// On each side, if nobody says something else.
const CPUS: NonZeroUsize = NonZeroUsize::new(2).expect("it isn't 0");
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
    let (cpus, words): (Vec<_>, Vec<_>) =
        (words.into_iter()).partition(|word| word.starts_with("--cpus="));
    let asked: Result<Vec<Timed>, String> = words.iter().map(|word| timed(word)).collect();
    let asked = Asked::new(asked?);
    let cpus = match &cpus[..] {
        [] => CPUS,
        [word] => {
            let count = word.trim_start_matches("--cpus=").parse();
            count.map_err(|why| format!("{word}: {why}"))?
        }
        [..] => return Err(format!("{cpus:?}: how many does a side have?")),
    };
    if cpus != CPUS && matches!(asked, Asked::All) {
        return Err(format!(
            "a slice closes with {CPUS} CPUs on each side. Name the programs that should have {cpus}"
        ));
    }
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

    // Before anybody is tied to some of the CPUs, because it takes all that there are.
    let ships = "carrick-kernel-linux";
    let kernel = System::from_kernel_file(build_kernel_as("release", ships, ships));
    let side = side_cpus(cpus)?;
    let what = match side.known {
        Known::ShareACache => "cores of this host with one cache".to_owned(),
        Known::ShareNothing => format!("cores of this host, and no {cpus} here share a cache"),
        Known::Virtual => "the first ones of its virtual machine".to_owned(),
    };
    println!("Each side has {cpus} CPUs. Docker's are {side}: {what}.");
    println!(
        "{}",
        if side.known == Known::Virtual {
            "The threads of that machine and of carrick's run wherever this host puts them."
        } else {
            "carrick runs on the same ones, with all threads of its own. So what else runs there slows both down."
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
    if side.known == Known::Virtual {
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
    let first = machine(&kernel, &side).start(LIMIT);
    let first = first.map_err(|why| format!("carrick can't start a machine here: {why}"))?;
    let halted = first.shutdown(Duration::ZERO);
    halted.map_err(|why| format!("carrick's first machine doesn't halt: {why}"))?;

    let images = Images::new(side.clone(), &asked.programs());
    let setting = images.setting();
    println!(
        "Docker's Linux gives huge pages: {setting:?}. Each turn says how many it handed out meanwhile, to anybody. If another program
got some of them, the timed one had fewer, and nobody can tell."
    );
    let time = |timed: &Timed| {
        let right = images.right(timed);
        println!("\n{}, {TURNS} times each, by turns:", said_as(timed));
        let row_stats =
            std::sync::Mutex::new((0u64, Vec::<carrick_machine::CpuLockStats>::new(), 0usize));
        let turns = by_turns(
            || images.run(timed, &right),
            || on_carrick(&kernel, timed, &right, &side, has_been, &row_stats),
            |turn| println!("  {turn}"),
        );
        let (hz, per_cpu, n) = row_stats.into_inner().expect("stats lock");
        print_lock_stats(timed.name, hz, &per_cpu, n);
        turns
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
        if let Some(measured) = Measured::new(&timed, &turns) {
            println!("{measured}");
            continue;
        }
        let judged = judge(&turns, timed.rounds).beside_huge_pages(&timed, &turns);
        println!("{judged}");
        answers.push(judged.answer);
        if let Some(touch) = timed.first_touch() {
            let touch = judged.first_touch(&touch, &time(&touch));
            println!("{touch}");
            answers.push(touch.answer())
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
    if answers.is_empty() {
        println!("Nobody judges any of these.");
        return Ok(Answer::Good);
    }
    Ok(Answer::of_all(&answers))
}

/// `forks`, or `forks=90000`.
fn timed(word: &str) -> Result<Timed, String> {
    let (name, rounds) = match word.split_once('=') {
        Some((name, rounds)) => (name, Some(rounds)),
        None => (word, None),
    };
    let all = || TIMED.iter().chain(MEASURED);
    let Some(&timed) = all().find(|timed| timed.name == name) else {
        let all: Vec<_> = all().map(|timed| timed.name).collect();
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
fn side_cpus(count: NonZeroUsize) -> Result<SideCpus, String> {
    if cfg!(target_os = "macos") {
        // Docker's Linux is in a virtual machine of its own.
        let has = bytes(&docker(&["info", "--format", "{{.NCPU}}"]));
        if has < count.get() as u64 {
            return Err(format!("Docker's Linux has only {has} CPUs"));
        }
        return Ok(SideCpus::of_a_virtual_machine(count));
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
    let side = SideCpus::of(&all, count);
    let side = side.ok_or_else(|| format!("this host doesn't have {count} cores"))?;
    let tied = side.tie();
    tied.map_err(|why| format!("carrick may not run on CPUs {side}: {why}"))?;
    Ok(side)
}
/// The same for people.
fn said_as(timed: &Timed) -> String {
    match timed.rounds {
        Some(Rounds(0)) => {
            let Starts(starts) = timed.starts;
            format!(
                "the first touch of the memory of {}, {starts} starts",
                timed.name
            )
        }
        Some(Rounds(rounds)) => format!("{} with {rounds} rounds", timed.name),
        None => timed.name.to_owned(),
    }
}

fn machine(kernel: &System, cpus: &SideCpus) -> Builder {
    let count = u32::try_from(cpus.numbers.len()).expect("no host has so many");
    Machine::builder(kernel.clone()).cpus(count).memory(MEMORY)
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
    side: &SideCpus,
    has_been: HasBeen,
    row_stats: &std::sync::Mutex<(u64, Vec<carrick_machine::CpuLockStats>, usize)>,
) -> OnCarrick {
    let name = said_as(timed);
    within(&format!("carrick, with `{name}`,"), || {
        let look = || (side.known != Known::Virtual).then(counted);
        let (before, busy) = (look(), cpu_time());
        let runs =
            (0..timed.starts.0).map(|_| once_on_carrick(kernel, timed, side, has_been, row_stats));
        let runs: Vec<_> = runs.collect();
        let (after, busy) = (look(), cpu_time() - busy);
        for once in &runs {
            if let Err(why) = right.is(once.status, &once.output) {
                panic!("{name} on carrick: {why}")
            }
        }
        // Linux counts in tens of milliseconds, and a start may take less. So nobody can tell what was taken from one of them.
        let taken = before.zip(after).map(|(before, after)| {
            let taken = side.taken(&before, &after, busy);
            taken.expect("Linux counts for both CPUs")
        });
        let run = Run {
            took: runs.iter().map(|once| once.took).sum(),
            cpu: runs.iter().map(|once| once.cpu).sum(),
            status: runs.last().expect("it starts at least once").status,
            bytes: runs.iter().map(|once| once.output.len() as u64).sum(),
            taken,
        };
        OnCarrick {
            run,
            refused: runs.iter().map(|once| once.refused).sum(),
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
}
fn once_on_carrick(
    kernel: &System,
    timed: &Timed,
    side: &SideCpus,
    has_been: HasBeen,
    row_stats: &std::sync::Mutex<(u64, Vec<carrick_machine::CpuLockStats>, usize)>,
) -> Once {
    let machine = machine(kernel, side).start(LIMIT).expect("a machine");
    if side.known != Known::Virtual {
        // The one that watches for a machine that hangs is among them.
        let ours = cpus::of_our_threads().expect("Linux says where they may run");
        assert!(
            side.have(&ours),
            "a thread of carrick's isn't tied: {ours:?}"
        );
    }
    if let HasBeen::Used = has_been {
        uses_much(&machine)
    }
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
    let (hz, per_cpu) = machine.lock_stats();
    {
        let mut acc = row_stats.lock().expect("stats lock");
        acc.0 = hz;
        if acc.1.len() < per_cpu.len() {
            acc.1
                .resize(per_cpu.len(), carrick_machine::CpuLockStats::default());
        }
        for (dst, src) in acc.1.iter_mut().zip(&per_cpu) {
            for (d, s) in dst.locks.iter_mut().zip(&src.locks) {
                d.holds += s.holds;
                d.wait_ticks += s.wait_ticks;
                d.hold_ticks += s.hold_ticks;
                d.max_wait = d.max_wait.max(s.max_wait);
            }
            dst.clear_count += src.clear_count;
            dst.clear_ticks += src.clear_ticks;
            dst.fault_count += src.fault_count;
            dst.fault_ticks += src.fault_ticks;
            dst.flush_count += src.flush_count;
            dst.flush_ticks += src.flush_ticks;
            dst.shared_ok += src.shared_ok;
            dst.shared_lost_cas += src.shared_lost_cas;
            dst.shared_try_read_busy += src.shared_try_read_busy;
            dst.shared_fallback_write += src.shared_fallback_write;
        }
        acc.2 += 1;
    }
    machine.shutdown(Duration::ZERO).expect("every CPU halts");
    Once {
        took,
        cpu,
        status: status(output.end),
        output: output.stdout.bytes,
        refused,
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
    cpus: SideCpus,
}
impl Images {
    /// `asked` needs no more than these. So whoever asks for one of our own programs needs nothing from the internet.
    fn new(cpus: SideCpus, asked: &[Timed]) -> Images {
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
        self.time(&self.ours, Starts(1), &words).huge.setting
    }
    /// `times` starts this program and reads what it writes, all inside the container.
    fn time(&self, image: &Linux, Starts(starts): Starts, words: &[String]) -> InDocker {
        let times = [format!("/{}", TIMES.name), starts.to_string()];
        let said = self.says(image, &[&times, words].concat());
        InDocker::read(&said, &self.cpus).unwrap_or_else(|| panic!("`times` said {said:?}"))
    }
    fn run(&self, timed: &Timed, right: &Right) -> InDocker {
        let run = self.time(self.of(timed.runs), timed.starts, &timed.words());
        if let Err(why) = right.is_as_long(&run.run, timed.starts) {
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

fn print_lock_stats(name: &str, hz: u64, per_cpu: &[carrick_machine::CpuLockStats], turns: usize) {
    if turns == 0 || per_cpu.is_empty() {
        return;
    }
    let n = turns as f64;
    let to_ms = |ticks: u64| -> f64 {
        if hz == 0 {
            0.0
        } else {
            (ticks as f64) * 1_000.0 / (hz as f64)
        }
    };
    let to_us = |ticks: u64| -> f64 {
        if hz == 0 {
            0.0
        } else {
            (ticks as f64) * 1_000_000.0 / (hz as f64)
        }
    };
    println!(
        "\n  === lock & fault stats for {name} (avg per turn over {turns} turns, counter_hz={hz}) ==="
    );
    println!(
        "  {:<12} {:>4} {:>10} {:>14} {:>9} {:>14} {:>9} {:>12} {:>9}",
        "Lock",
        "CPU",
        "holds",
        "wait_ticks",
        "wait_ms",
        "hold_ticks",
        "hold_ms",
        "max_wait_tk",
        "max_us"
    );
    for (i, lock_name) in carrick_wire::LOCK_NAMES.iter().enumerate() {
        let mut tot = carrick_machine::LockStatSnapshot::default();
        for c in per_cpu {
            tot.holds += c.locks[i].holds;
            tot.wait_ticks += c.locks[i].wait_ticks;
            tot.hold_ticks += c.locks[i].hold_ticks;
            tot.max_wait = tot.max_wait.max(c.locks[i].max_wait);
        }
        if tot.holds == 0 {
            continue;
        }
        for (cpu, c) in per_cpu.iter().enumerate() {
            let s = c.locks[i];
            if s.holds == 0 {
                continue;
            }
            println!(
                "  {:<12} {:>4} {:>10.0} {:>14.0} {:>9.2} {:>14.0} {:>9.2} {:>12} {:>9.2}",
                lock_name,
                cpu,
                s.holds as f64 / n,
                s.wait_ticks as f64 / n,
                to_ms(s.wait_ticks) / n,
                s.hold_ticks as f64 / n,
                to_ms(s.hold_ticks) / n,
                s.max_wait,
                to_us(s.max_wait),
            );
        }
        println!(
            "  {:<12} {:>4} {:>10.0} {:>14.0} {:>9.2} {:>14.0} {:>9.2} {:>12} {:>9.2}",
            lock_name,
            "ALL",
            tot.holds as f64 / n,
            tot.wait_ticks as f64 / n,
            to_ms(tot.wait_ticks) / n,
            tot.hold_ticks as f64 / n,
            to_ms(tot.hold_ticks) / n,
            tot.max_wait,
            to_us(tot.max_wait),
        );
    }
    println!(
        "\n  {:<12} {:>4} {:>10} {:>14} {:>9} {:>9}",
        "Op", "CPU", "count", "ticks", "ms", "ns/op"
    );
    for (op, get) in [
        (
            "clear",
            (|c: &carrick_machine::CpuLockStats| (c.clear_count, c.clear_ticks))
                as fn(&carrick_machine::CpuLockStats) -> (u64, u64),
        ),
        ("fault", |c| (c.fault_count, c.fault_ticks)),
        ("flush", |c| (c.flush_count, c.flush_ticks)),
    ] {
        let mut tc = 0u64;
        let mut tt = 0u64;
        for (cpu, c) in per_cpu.iter().enumerate() {
            let (cnt, ticks) = get(c);
            tc += cnt;
            tt += ticks;
            let ns_op = if cnt > 0 && hz > 0 {
                (ticks as f64) * 1e9 / (hz as f64) / (cnt as f64)
            } else {
                0.0
            };
            println!(
                "  {:<12} {:>4} {:>10.0} {:>14.0} {:>9.2} {:>9.1}",
                op,
                cpu,
                cnt as f64 / n,
                ticks as f64 / n,
                to_ms(ticks) / n,
                ns_op,
            );
        }
        let ns_op = if tc > 0 && hz > 0 {
            (tt as f64) * 1e9 / (hz as f64) / (tc as f64)
        } else {
            0.0
        };
        println!(
            "  {:<12} {:>4} {:>10.0} {:>14.0} {:>9.2} {:>9.1}",
            op,
            "ALL",
            tc as f64 / n,
            tt as f64 / n,
            to_ms(tt) / n,
            ns_op,
        );
    }
    println!(
        "\n  {:<4} {:>12} {:>12} {:>14} {:>14}",
        "CPU", "shared_ok", "lost_cas", "try_read_busy", "fallback_wr"
    );
    let (mut sok, mut scas, mut sbusy, mut sfb) = (0u64, 0u64, 0u64, 0u64);
    for (cpu, c) in per_cpu.iter().enumerate() {
        sok += c.shared_ok;
        scas += c.shared_lost_cas;
        sbusy += c.shared_try_read_busy;
        sfb += c.shared_fallback_write;
        println!(
            "  {:<4} {:>12.0} {:>12.0} {:>14.0} {:>14.0}",
            cpu,
            c.shared_ok as f64 / n,
            c.shared_lost_cas as f64 / n,
            c.shared_try_read_busy as f64 / n,
            c.shared_fallback_write as f64 / n,
        );
    }
    println!(
        "  {:<4} {:>12.0} {:>12.0} {:>14.0} {:>14.0}",
        "ALL",
        sok as f64 / n,
        scas as f64 / n,
        sbusy as f64 / n,
        sfb as f64 / n,
    );
}
