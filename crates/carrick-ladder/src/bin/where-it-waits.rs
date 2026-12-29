//! Who waits for a lock of the kernel while a program runs, by whoever wanted it (#5401, #5429). The host asks the machine's CPUs where they are.
//!
//! ```sh
//! cargo run --locked --release -p carrick-ladder --bin where-it-waits -- pairs-4
//! cargo run --locked --release -p carrick-ladder --bin where-it-waits -- pairs-4 --script=crates/carrick-d/scripts/thread-waits.d
//! cargo run --locked --release -p carrick-ladder --bin where-it-waits -- pairs-4 --kernel=FILE --cpus=8 --runs=5 --a-second=99 --callers=4 --limit=60
//! cargo run --locked --release -p carrick-ladder --bin where-it-waits -- --program=FILE ITS ARGUMENTS
//! ```
//!
//! It takes one of the programs that `against-docker` times, by its name. With `--program=FILE` it takes any other one that needs no library, and then
//! the words are its arguments. A program that still runs after `--limit` seconds is ended, and the answer is about the time until then.
//!
//! It builds this tree's kernel with its names, or takes the one in a file that `kernel-with-names` has made. A question of your own is a small script
//! in D (`carrick-d`), and then each run shows the script's answer instead. It goes to the threads too if the script wants to know of them.
//!
//! Each run has a new machine. With `--a-second=0` nobody asks, and it only says how long each run took. So two kernels can be compared.
//!
//! **The looks say for how long, and never how often.** How often threads left their CPU is the kernel's own count, for all of the machine's life. All CPUs are asked at once and each answers a little later than the
//! next, so nobody can say here who had the lock while another one waited. And one that stands for a look with the lock in its hands keeps the
//! others waiting for as long.
//!
//! A look that failed and a stack that ends too early are counted, and shown first. A stack may end before
//! the place where its CPU waits. Then that one is in none of the lines below. If it ends further up, it's in them, with fewer callers.
use carrick::{Inside, LaunchSpec, Machine, Running, Stdio, System};
use carrick_bare::build_kernel_with_names;
use carrick_d::{KernelNames, Known, Limits, Script, Seen, ThreadRounds, parse, run};
use carrick_inspect::{KernelImage, Named, Names, StackEnd};
use carrick_ladder::{
    look_cost::{Beat, Rate},
    native::RecordStatus,
    programs::{MEASURED, TIMED, Timed},
    run::{launch_file, launch_timed, status},
    times::MEMORY,
};
use carrick_look::{
    Caller, LockLevel, Looker, RoundsASecond, State, Waiters, Wanted, Watch, Why, waiters,
};
use carrick_machine::Sees;
use carrick_sync::has_locks_apart;
use carrick_wire::Count;
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    env,
    error::Error,
    fs, io,
    num::{NonZeroU32, NonZeroUsize},
    path::Path,
    sync::{
        Arc,
        mpsc::{Receiver, RecvTimeoutError, channel},
    },
    thread,
    time::{Duration, Instant},
};

type Fails<T> = Result<T, Box<dyn Error>>;
/// Whoever hasn't come up by then hangs.
const LIMIT: Duration = Duration::from_secs(60);

/// What runs on the machine.
enum Runs {
    Timed(Timed),
    File {
        name: String,
        bytes: Vec<u8>,
        args: Vec<String>,
    },
}
impl Runs {
    fn name(&self) -> &str {
        match self {
            Runs::Timed(timed) => timed.name,
            Runs::File { name, .. } => name,
        }
    }
    fn launch(&self) -> io::Result<LaunchSpec> {
        match self {
            Runs::Timed(timed) => launch_timed(timed),
            Runs::File { name, bytes, args } => {
                let args: Vec<_> = args.iter().map(String::as_str).collect();
                Ok(launch_file(bytes.clone(), name, &args))
            }
        }
    }
}
struct Asked {
    kernel: Vec<u8>,
    program: Runs,
    /// Whoever still runs then is ended.
    limit: Duration,
    cpus: u32,
    runs: u32,
    /// `None` if nobody asks.
    a_second: Option<NonZeroU32>,
    callers: usize,
    script: Option<Script>,
}
impl Asked {
    fn new() -> Fails<Asked> {
        let (mut cpus, mut runs, mut callers) = (8, None, None);
        let (mut kernel, mut script, mut program) = (None, None, None);
        let mut limit = 60;
        let mut a_second = NonZeroU32::new(99);
        let mut words = Vec::new();
        for word in env::args().skip(1) {
            match word.split_once('=') {
                Some(("--cpus", number)) => cpus = number.parse()?,
                Some(("--runs", number)) => runs = Some(number.parse()?),
                Some(("--a-second", number)) => a_second = NonZeroU32::new(number.parse()?),
                Some(("--callers", number)) => callers = Some(number.parse()?),
                Some(("--limit", seconds)) => limit = seconds.parse()?,
                Some(("--program", file)) => program = Some(file.to_owned()),
                Some(("--kernel", file)) => kernel = Some(fs::read(file)?),
                Some(("--script", file)) => script = Some(parse(&fs::read_to_string(file)?)?),
                _ => words.push(word),
            }
        }
        // All that can't be is refused here, before anybody builds a kernel or waits for a program.
        if runs == Some(0) {
            return Err("with --runs=0 nothing would run".into());
        }
        if limit == 0 {
            return Err("with --limit=0 no program would run".into());
        }
        if a_second.is_some_and(|rate| Rate(rate.get()) > Rate::MOST) {
            return Err(format!("--a-second: at most {}", Rate::MOST.0).into());
        }
        if let Some(script) = &script {
            let Some(a_second) = a_second else {
                return Err("a script has nothing to say if nobody asks the CPUs".into());
            };
            script.fits(RoundsASecond(a_second))?;
            if callers.is_some() {
                return Err(
                    "--callers is for the answer without a script. A script says `caller` itself"
                        .into(),
                );
            }
        }
        let program = match (program, &words[..]) {
            (Some(file), args) => Runs::File {
                name: Path::new(&file)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or("--program wants a file with a name")?
                    .to_owned(),
                bytes: fs::read(&file).map_err(|why| format!("{file}: {why}"))?,
                args: args.to_vec(),
            },
            (None, [name]) => {
                let mut all = TIMED.iter().chain(MEASURED);
                let timed = all.find(|timed| timed.name == name);
                Runs::Timed(*timed.ok_or_else(|| {
                    format!(
                        "{name} is none of the timed programs. --program=FILE takes any other one"
                    )
                })?)
            }
            (None, _) => {
                return Err("this takes a program, and behind it what its first page says".into());
            }
        };
        let ours = "carrick-kernel-linux";
        Ok(Asked {
            kernel: kernel.unwrap_or_else(|| build_kernel_with_names("release", ours, ours)),
            program,
            limit: Duration::from_secs(limit),
            cpus,
            // A script answers for each run by itself.
            runs: runs.unwrap_or(if script.is_some() { 1 } else { 5 }),
            a_second,
            callers: callers.unwrap_or(4),
            script,
        })
    }
}
fn main() -> Fails<()> {
    let asked = Asked::new()?;
    let image = KernelImage::parse(&asked.kernel)?;
    let names = Names::of(&image)?;
    println!("kernel {}", image.id());
    let mut sums = Sums::default();
    for _ in 0..asked.runs {
        sums.adds(once(&asked, &image, &names)?)
    }
    if asked.a_second.is_some() && asked.script.is_none() {
        sums.shows()
    }
    Ok(())
}
/// What one run gave, or all of them.
#[derive(Default)]
struct Sums {
    found: Waiters,
    states: BTreeMap<State, usize>,
    /// How many CPUs should have answered and didn't, by the reason.
    lost: BTreeMap<String, usize>,
    /// Where the stacks end that nobody could follow further.
    cut_at: BTreeMap<String, usize>,
    /// How many rounds were due while nobody could ask.
    left_out: u64,
}
impl Sums {
    fn adds(&mut self, other: Sums) {
        fn add<K: Ord>(to: &mut BTreeMap<K, usize>, from: BTreeMap<K, usize>) {
            for (what, count) in from {
                *to.entry(what).or_default() += count
            }
        }
        let Waiters {
            looks,
            in_the_kernel,
            cut,
            waited,
            by,
        } = other.found;
        self.found.looks += looks;
        self.found.in_the_kernel += in_the_kernel;
        self.found.waited += waited;
        add(&mut self.found.cut, cut);
        add(&mut self.found.by, by);
        add(&mut self.states, other.states);
        add(&mut self.lost, other.lost);
        add(&mut self.cut_at, other.cut_at);
        self.left_out += other.left_out
    }
    fn shows(&self) {
        let Waiters {
            looks,
            in_the_kernel,
            waited,
            ..
        } = self.found;
        let share = |part: usize, of: usize| part as f64 * 100.0 / of.max(1) as f64;
        println!("\n{looks} looks at a CPU");
        for (state, count) in &self.states {
            println!("{count:8} {:5.1} %  {state:?}", share(*count, looks))
        }
        let lost: usize = self.lost.values().sum();
        println!("{lost} answers missing, {} rounds left out", self.left_out);
        for (why, count) in &self.lost {
            println!("{count:8}  {why}")
        }
        let cut: usize = self.found.cut.values().sum();
        let of = share(cut, in_the_kernel);
        println!("{cut} of {in_the_kernel} stacks in the kernel end too early, {of:.2} %");
        for (why, count) in most_first(&self.cut_at) {
            println!("{count:8}  {why}")
        }
        let of = share(waited, in_the_kernel);
        println!("{waited} wait for a lock, {of:.1} % of those in the kernel");
        let which = |wanted: &Wanted| match &wanted.lock {
            None => "a lock that no name says",
            Some(lock) if has_locks_apart(lock.level.0) => "an object's own lock",
            Some(_) => "the kernel's one lock",
        };
        let mut locks = BTreeMap::<&str, usize>::new();
        for (wanted, count) in &self.found.by {
            *locks.entry(which(wanted)).or_default() += count
        }
        for (lock, count) in locks {
            println!("{count:8} {:5.1} %  {lock}", share(count, waited))
        }
        // The same functions may be there for several types, and look alike without them.
        let (mut of, mut by) = (BTreeMap::new(), BTreeMap::new());
        for (wanted, count) in &self.found.by {
            let callers: Vec<_> = wanted.callers.iter().map(Caller::to_string).collect();
            let what = wanted.lock.as_ref().map_or_else(String::new, |lock| {
                let LockLevel(level) = lock.level;
                format!("{} at level {level}", lock.of)
            });
            *by.entry(format!("{what}: {}", callers.join(" < ")))
                .or_default() += count;
            *of.entry(what).or_default() += count
        }
        for (title, lines) in [("by what it guards", of), ("by who wanted it", by)] {
            println!("{title}:");
            for (what, count) in most_first(&lines) {
                println!("{count:8} {:5.1} %  {what}", share(count, waited))
            }
        }
    }
}
fn most_first(counts: &BTreeMap<String, usize>) -> Vec<(&str, usize)> {
    let mut all: Vec<_> = counts.iter().map(|(what, n)| (what.as_str(), *n)).collect();
    all.sort_by_key(|(_, count)| Reverse(*count));
    all
}
fn once(asked: &Asked, image: &KernelImage<'_>, names: &Names) -> Fails<Sums> {
    let machine = Machine::builder(System::from_kernel_file(asked.kernel.clone()));
    let machine = machine.cpus(asked.cpus).memory(MEMORY).start(LIMIT)?;
    let inside = machine
        .inside()
        .ok_or("it has started, and has no inside")?;
    let looker = Looker::new(image, inside.ram().clone(), *inside.record())?;
    let looker = Arc::new(looker);
    // Nobody looks at what it writes, but for its last words if it fails. However much that is, it never waits for a reader.
    let words = Stdio::Captured { most: 1 << 12 };
    let launch = LaunchSpec {
        stdout: words,
        stderr: words,
        ..asked.program.launch()?
    };
    let (over, is_over) = channel::<()>();
    let asks = asked.a_second.map(|a_second| {
        let to = looker.clone();
        let threads = asked.script.as_ref().is_some_and(Script::asks_for_threads);
        thread::spawn(move || asks(&inside, to, a_second, threads, &is_over))
    });
    let start = Instant::now();
    let running = machine.run(launch)?;
    let was_ended = ended_after(&running, asked.limit)?;
    let took = start.elapsed();
    drop(over);
    let output = running.wait_with_output()?;
    let asks = asks.map(thread::JoinHandle::join).transpose();
    let asked_them = asks.map_err(|_| "whoever asks has panicked")?.transpose()?;
    // Only then has every CPU answered that was in the middle of it.
    let counts = machine.shutdown_counted(Duration::ZERO)?;
    let name = asked.program.name();
    let end = status(output.end);
    // It may have ended by itself in the last moment.
    let was_ended = was_ended && !matches!(end, RecordStatus::Exited(_));
    if !was_ended && end != RecordStatus::Exited(0) {
        let said = [output.stdout.bytes, output.stderr.bytes].concat();
        let said = String::from_utf8_lossy(&said).escape_debug().to_string();
        return Err(format!("{name} ended with {end:?} and said \"{said}\"").into());
    }
    println!("{name} took {:.3} s", took.as_secs_f64());
    if was_ended {
        println!(
            "  it still ran after {} s and was ended then. --limit=SECONDS gives it longer",
            asked.limit.as_secs()
        )
    }
    let count = |what: Count| counts.kernel[what as usize];
    println!(
        "  the kernel's own counts: a thread slept or ended {} times, gave way {}, had used up its time {}. A CPU was woken or interrupted for a thread {} times",
        count(Count::Slept),
        count(Count::GaveWay),
        count(Count::SliceEnd),
        count(Count::Wake),
    );
    let mut looks = looker.taken();
    let mut threads = ThreadRounds::None;
    if let Some(asked) = asked_them {
        looks.watch = Some(asked.watch);
        threads = asked.threads;
        if asked.only_after_the_end {
            println!(
                "  it was over before the first round. All that follows is one round after its end, and says nothing about it"
            )
        } else if let Some(reached) = looks.reached() {
            println!("  {reached:.1} rounds a second of {}", asked.wanted.0)
        }
    }
    if let Some(script) = &asked.script {
        let names = KernelNames::of(image)?;
        let seen = Seen {
            looks: &looks,
            threads,
            names: Some(&names),
        };
        println!("{}", run(script, seen, &Limits::default())?.to_text());
        return Ok(Sums::default());
    }
    let mut sums = Sums {
        found: waiters(&looks, names, asked.callers),
        ..Sums::default()
    };
    for look in &looks.seen {
        *sums.states.entry(look.state).or_default() += 1;
        if let (StackEnd::Cut(why), Some(last)) = (look.stack.end, look.stack.calls.last()) {
            let functions = names.at(*last);
            let last = functions
                .last()
                .map_or_else(|| format!("{last:?}"), Named::to_string);
            let calls = look.stack.calls.len();
            let at = format!("{why:?} after {calls} at {last}");
            *sums.cut_at.entry(at).or_default() += 1
        }
    }
    for lost in &looks.lost {
        let why = match &lost.why {
            Why::Cpu(_, missed) => format!("{missed:?}"),
            Why::LeftOut(rounds) => {
                sums.left_out += rounds;
                continue;
            }
            why @ (Why::Moved(_)
            | Why::ListChanged
            | Why::TooManyThreads
            | Why::ListUnreadable(_)
            | Why::NoList) => format!("{why:?}"),
        };
        *sums.lost.entry(why).or_default() += 1
    }
    Ok(sums)
}
/// Waits for the program's end. If it still runs after `limit`, it is ended here, and that's `true`.
fn ended_after(running: &Running, limit: Duration) -> Result<bool, carrick::Error> {
    let (over, is_over) = channel::<()>();
    thread::scope(|scope| {
        let ends = scope.spawn(move || {
            let late = is_over.recv_timeout(limit) == Err(RecvTimeoutError::Timeout);
            if late {
                running.kill()?
            }
            Ok(late)
        });
        let ended = running.wait();
        drop(over);
        let was_ended = ends.join().expect("it only waits");
        ended.and(was_ended)
    })
}
/// What whoever asks knows of its rounds.
struct Rounds {
    watch: Watch,
    wanted: RoundsASecond,
    threads: ThreadRounds,
    /// The program was so short that no round was due while it ran.
    only_after_the_end: bool,
}
/// Asks every CPU so many times a second, until `is_over`, and goes to the other `threads` right before if somebody wants to know of them.
fn asks(
    inside: &Inside,
    looker: Arc<Looker>,
    a_second: NonZeroU32,
    threads: bool,
    is_over: &Receiver<()>,
) -> Result<Rounds, String> {
    let now = || {
        let gone = || "the machine is gone".to_owned();
        inside.now().ok_or_else(gone)
    };
    let to: Arc<dyn Sees> = looker.clone();
    let beat = Beat::new(Rate(a_second.get()), Instant::now());
    let mut beat = beat.ok_or_else(|| format!("at most {} a second", Rate::MOST.0))?;
    let began = now()?;
    let mut rounds = 0usize;
    let (mut asked, mut only_after_the_end) = (false, false);
    loop {
        let (wait, missed) = beat.wait(Instant::now());
        if missed > 0 {
            looker.leaves_out(now()?, missed)
        }
        // However short the program is, there is one round. The machine is still there after it.
        let over = is_over.recv_timeout(wait) != Err(RecvTimeoutError::Timeout);
        if over && asked {
            break;
        }
        asked = true;
        only_after_the_end = over;
        if threads {
            looker.at_threads(now()?);
            rounds = rounds.saturating_add(1)
        }
        inside.ask_cpus(&to).map_err(|why| why.to_string())?;
    }
    let ended = now()?;
    inside.ask_no_more();
    let wanted = RoundsASecond(a_second);
    let threads = NonZeroUsize::new(rounds).map_or(ThreadRounds::None, |rounds| {
        let wanted = Known::Is(wanted);
        ThreadRounds::Some { wanted, rounds }
    });
    let watch = Watch {
        wanted,
        began,
        ended,
    };
    Ok(Rounds {
        watch,
        wanted,
        threads,
        only_after_the_end,
    })
}
