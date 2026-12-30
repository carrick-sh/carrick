//! Who waits for a lock of the kernel while a program runs, by whoever wanted it (#5401, #5429). The host asks the machine's CPUs where they are.
//!
//! ```sh
//! cargo run --locked --release -p carrick-ladder --bin kernel-with-names -- FILE
//! cargo run --locked --release -p carrick-ladder --bin where-it-waits -- FILE pairs-4 --cpus=8 --runs=5 --a-second=99 --callers=4
//! ```
//!
//! Each run has a new machine. With `--a-second=0` nobody asks, and it only says how long each run took. So two kernels can be compared.
//!
//! **It says for how long, and never how often.** All CPUs are asked at once and each answers a little later than the
//! next, so nobody can say here who had the lock while another one waited. And one that stands for a look with the lock in its hands keeps the
//! others waiting for as long.
//!
//! A look that failed and a stack that ends too early are counted, and shown first. A stack may end before
//! the place where its CPU waits. Then that one is in none of the lines below. If it ends further up, it's in them, with fewer callers.
use carrick::{Inside, LaunchSpec, Machine, Running, Stdio, System};
use carrick_inspect::{KernelImage, Named, Names, StackEnd};
use carrick_ladder::{
    look_cost::{Beat, Rate},
    native::RecordStatus,
    programs::{MEASURED, TIMED, Timed},
    run::{ANSWERS, launch_timed, status},
    times::MEMORY,
};
use carrick_look::{
    Caller, LockLevel, Looker, RoundsASecond, State, Waiters, Wanted, Watch, Why, waiters,
};
use carrick_machine::Sees;
use carrick_sync::has_locks_apart;
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    env,
    error::Error,
    fs,
    num::NonZeroU32,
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

struct Asked {
    kernel: Vec<u8>,
    timed: Timed,
    cpus: u32,
    runs: u32,
    /// `None` if nobody asks.
    a_second: Option<NonZeroU32>,
    callers: usize,
}
impl Asked {
    fn new() -> Fails<Asked> {
        let (mut cpus, mut runs, mut callers) = (8, 5, 4);
        let mut a_second = NonZeroU32::new(99);
        let mut words = Vec::new();
        for word in env::args().skip(1) {
            match word.split_once('=') {
                Some(("--cpus", number)) => cpus = number.parse()?,
                Some(("--runs", number)) => runs = number.parse()?,
                Some(("--a-second", number)) => a_second = NonZeroU32::new(number.parse()?),
                Some(("--callers", number)) => callers = number.parse()?,
                _ => words.push(word),
            }
        }
        let [kernel, name] = &words[..] else {
            return Err("this takes a kernel's file with its names, and a program".into());
        };
        let mut all = TIMED.iter().chain(MEASURED);
        let timed = all.find(|timed| timed.name == name);
        Ok(Asked {
            kernel: fs::read(kernel)?,
            timed: *timed.ok_or_else(|| format!("{name} is none of the timed programs"))?,
            cpus,
            runs,
            a_second,
            callers,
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
    if asked.a_second.is_some() {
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
    let launch = LaunchSpec {
        stdout: Stdio::Piped,
        ..launch_timed(&asked.timed)?
    };
    let (over, is_over) = channel::<()>();
    let asks = asked.a_second.map(|a_second| {
        let to = looker.clone();
        thread::spawn(move || asks(&inside, to, a_second, &is_over))
    });
    let start = Instant::now();
    let output = machine.run(launch).and_then(Running::wait_with_output)?;
    let took = start.elapsed();
    drop(over);
    let watch = match asks.map(thread::JoinHandle::join) {
        Some(asked) => Some(asked.map_err(|_| "whoever asks has panicked")??),
        None => None,
    };
    // Only then has every CPU answered that was in the middle of it.
    machine.shutdown(Duration::ZERO, ANSWERS.time())?;
    let end = status(output.end);
    if end != RecordStatus::Exited(0) {
        return Err(format!("the program ended with {end:?}").into());
    }
    let mut looks = looker.taken();
    looks.watch = watch;
    println!("{} took {:.3} s", asked.timed.name, took.as_secs_f64());
    if let (Some(watch), Some(reached)) = (&looks.watch, looks.reached()) {
        println!("  {reached:.1} rounds a second of {}", watch.wanted.0)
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
/// Asks every CPU so many times a second, until `is_over`.
fn asks(
    inside: &Inside,
    looker: Arc<Looker>,
    a_second: NonZeroU32,
    is_over: &Receiver<()>,
) -> Result<Watch, String> {
    let now = || {
        let gone = || "the machine is gone".to_owned();
        inside.now().ok_or_else(gone)
    };
    let to: Arc<dyn Sees> = looker.clone();
    let beat = Beat::new(Rate(a_second.get()), Instant::now());
    let mut beat = beat.ok_or_else(|| format!("at most {} a second", Rate::MOST.0))?;
    let began = now()?;
    loop {
        let (wait, missed) = beat.wait(Instant::now());
        if missed > 0 {
            looker.leaves_out(now()?, missed)
        }
        if is_over.recv_timeout(wait) != Err(RecvTimeoutError::Timeout) {
            break;
        }
        inside.ask_cpus(&to).map_err(|why| why.to_string())?;
    }
    let ended = now()?;
    inside.ask_no_more();
    Ok(Watch {
        wanted: RoundsASecond(a_second),
        began,
        ended,
    })
}
