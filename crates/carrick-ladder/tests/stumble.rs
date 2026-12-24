//! What hardly ever happens to a program happens at one place after another: there is no memory, or a wait takes a while. A
//! machine runs the program again and again, and each time it stumbles somewhere else.
//!
//! The kernel itself says where that can be, so nobody has to think of the places: [`carrick_wire::Stumbling`]. It does so
//! only in a build with planted mistakes:
//! `RUSTFLAGS="--cfg carrick_planted" CARGO_TARGET_DIR=target/planted cargo test -p carrick-ladder --test stumble`.
//!
//! **Which places are tried.** A short program stumbles at every one, until a run never gets to its place. `forks` has
//! hundreds of thousands, because it does the same thousands of times. Such a program stumbles in three ways, for as long as
//! its [`Budget`] lasts: at the first place of a [`Kind`], at the last one, and anywhere. The test prints the seed for what it
//! does by chance.
//!
//! **Often in one run.** Each program also runs with a wait that takes a while at every place, and at one place of 8, of 64
//! and of 512. If it has 100,000, the last two are hundreds of waits that have nothing to do with each other, and nobody may
//! notice one. With memory that is missing so often, nobody can say what the program does. But nothing may be left of it.
//!
//! **On several CPUs** the places come in another order each time, so a number says nothing about one. A kind does: who comes
//! there, and what about. So there a program stumbles at the first place of each kind that it has, and it may be that a run
//! never gets there, because another CPU was faster. Then it has to do what it does on Linux.
//!
//! **Which programs.** All of the slice's that carrick can run. Those that it can't are in [`NOT_YET`], and
//! `whoever_runs_stumbles_too` fails as soon as one of them does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Error, LaunchSpec, Machine, Output, Running, System};
use carrick_bare::build_kernel;
use carrick_ladder::{
    native::{NativeRecord, RunDigest, compare_run, record_of},
    programs::{Case, LINUX, TargetArch, slice_2},
    run::{launch, status},
};
use carrick_linux_abi::{Call, aarch64, x86_64};
use carrick_wire::{
    Count, Doing, How, Kind, Noted, Place, StartError, Stumble, Stumbling, Turns, Where,
};
use std::{
    env, fmt,
    ops::Range,
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// It checks its own laws whenever every CPU is idle.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Far longer than any test takes.
const LIMIT: Duration = Duration::from_secs(240);
/// Far longer than a kernel needs to clean up after a program.
const CLEANS_UP: Duration = Duration::from_secs(10);

fn host() -> TargetArch {
    TargetArch::host().expect("one of our two CPUs")
}

/// What somebody in the kernel has, and has to give back.
const HAS: [(&str, Count, Count); 3] = [
    ("frames", Count::FrameOut, Count::FrameBack),
    ("pieces of the heap", Count::PieceOut, Count::PieceBack),
    ("kernel stacks", Count::StackOut, Count::StackBack),
];

/// Those of the slice's programs that stumble nowhere.
const NOT_HERE: [(&str, &str); 3] = [
    (
        "calls",
        "it makes 25 million calls that Linux doesn't have, and none of them wants anything. The rest is `hello`",
    ),
    (
        "lines",
        "each of its 4 million lines is a trip to the host, and all are alike",
    ),
    ("limits", "its record is of another CPU"),
];
/// Those that carrick can't run yet, by what they wait for. Whoever builds that takes them out.
#[rustfmt::skip]
const NOT_YET: &[&str] = &[
    // Pipes.
    "exitfork", "init", "pages", "pingpong", "pipes", "sleepers", "storm", "thousand",
    // `execve`.
    "first_program",
    // Signals and families.
    "clones", "kills", "kills-abort", "kills-sigpipe", "waits",
    // Memory calls.
    "maps", "rewrite", "untouched",
    // Whatever comes with a C library needs those too.
    "bigallocfree", "bigread", "brkheapgrow", "budget_two_proc", "clonestack", "ctrel0", "dsrconstantpool",
    "dupclosestdin", "execpermitchurn", "execpermitchurn-execve", "exitstatus127", "fcntlstdio", "forkaltstack",
    "forkcow", "forkfpregs", "forkheapalloc", "forkhighva", "forksnapshot", "getrandomflags", "mailboxregs",
    "mmapanonreuse", "mmapcage", "mmaprecl", "mmapreuse", "mmapzerofill", "nativex18", "nofiledefault",
    "pagetablegrow", "pidnsroot", "pipeszcrossend", "ppid", "rlimitresource", "rlimitroundtrip", "robustlist",
    "syscallregpreserve", "waitexitstorm", "waitpgid",
];

/// A program, and all that each run of it needs.
struct Program {
    name: &'static str,
    launch: LaunchSpec,
    linux: NativeRecord,
}
impl Program {
    fn new(case: &Case) -> Program {
        Program {
            name: case.name,
            launch: launch(case.spec(), case.args),
            linux: record_of(case, host()).expect("its record"),
        }
    }
    /// All of the slice's that may be on one of these lists or not.
    fn all(may: impl Fn(&str) -> bool) -> Vec<Program> {
        let first = LINUX.iter().map(|spec| Case::plain(spec.name));
        let all = first.chain(slice_2(host()).copied());
        let here = all.filter(|case| !NOT_HERE.iter().any(|(name, _)| *name == case.name));
        here.filter(|case| may(case.name))
            .map(|case| Program::new(&case))
            .collect()
    }
    fn runs_in(&self, machine: &Machine) -> Result<Running, Error> {
        machine.run(LaunchSpec {
            payload: self.launch.payload.clone(),
            ..self.launch
        })
    }
    fn is_as_on_linux(&self, output: &Output) -> Result<(), String> {
        let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
        let here = RunDigest::of(status(output.end), out, err);
        compare_run(&self.linux, &self.linux.kernel, &here)
            .map_err(|why| format!("not as on Linux: {why:?}\n{}", String::from_utf8_lossy(out)))
    }
}
fn machine(cpus: u32) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    // `touches` has 100 MiB of its own.
    let machine = Machine::builder(kernel).cpus(cpus).memory(256 << 20);
    machine.start(LIMIT / 4).expect("a machine")
}

/// One machine, and what it had when nobody had run in it yet.
struct Stumbles {
    machine: Machine,
    launches: u32,
    had: [u64; HAS.len()],
    hello: Program,
}
/// One run of a program, and what the kernel says about it.
struct Ran {
    end: Result<Output, StartError>,
    /// How often a page was missing, a process was ended for want of memory, and a call said that there is none.
    memory: [u64; 3],
    /// How often a thread queued for what was there.
    queued: u64,
}
impl Stumbles {
    fn new(cpus: u32) -> Stumbles {
        let mut new = Stumbles {
            machine: machine(cpus),
            launches: 0,
            had: [0; HAS.len()],
            hello: Program::new(&Case::plain("hello")),
        };
        new.greets().expect("the first program runs");
        new.had = new.has();
        new
    }
    fn test(&self) -> &Stumbling {
        self.machine.stumbling().expect("the loader made room")
    }
    fn has(&self) -> [u64; HAS.len()] {
        let counts = self.machine.counts();
        HAS.map(|(_, out, back)| counts[out as usize] - counts[back as usize])
    }
    /// All the calls and faults that this machine has ever seen to.
    fn work(&self) -> u64 {
        let counts = self.machine.counts();
        counts[Count::Call as usize] + counts[Count::Fault as usize]
    }
    /// The next program does what it always does.
    fn greets(&mut self) -> Result<(), String> {
        self.test().begin(None);
        let ran = self.ends(self.hello.runs_in(&self.machine))?;
        ran.is_as_on_linux(&self.hello)
    }
    /// An error is the end of this machine.
    fn run(&mut self, program: &Program, what: Stumble, place: Where) -> Result<Ran, String> {
        self.test().begin(Some((what, place)));
        self.ends(program.runs_in(&self.machine))
    }
    /// Returns once nothing of the program is left, and every CPU is idle again.
    fn ends(&mut self, running: Result<Running, Error>) -> Result<Ran, String> {
        self.launches += 1;
        let end = match running.and_then(Running::wait_with_output) {
            Ok(output) => Ok(output),
            Err(Error::NotStarted(why)) => Err(why),
            Err(Error::Kernel(wreck)) => {
                let why = wreck.crashes.iter().map(|crash| crash.why.as_str());
                return Err(format!("the kernel gives up: {}", why.collect::<String>()));
            }
            Err(why) => return Err(format!("the machine is no good any more: {why:?}")),
        };
        let since = Instant::now();
        // The kernel tells nobody that it has nothing to do. So this looks, until it hasn't.
        while !self.test().is_quiet_after(self.launches) {
            if since.elapsed() > CLEANS_UP {
                let has = self.has();
                return Err(format!(
                    "after {CLEANS_UP:?} it hasn't cleaned up: {has:?} of {HAS:?} are out"
                ));
            }
            thread::yield_now()
        }
        let noted = |what| self.test().noted(what);
        Ok(Ran {
            end,
            memory: [Noted::NoPage, Noted::Ended, Noted::Refused].map(noted),
            queued: noted(Noted::Queued),
        })
    }
    /// The program does what it does on Linux, and nothing is left of it.
    fn looks_at(&mut self, program: &Program, what: Stumble) -> Result<Places, String> {
        let before = self.work();
        self.test().begin(None);
        let ran = self.ends(program.runs_in(&self.machine))?;
        ran.is_as_on_linux(program)?;
        self.leaves_nothing()?;
        let kinds = self.test().kinds(what);
        let mut kinds: Vec<_> = kinds.expect("the list has room for all").collect();
        kinds.sort_unstable_by_key(|turns| turns.first);
        Ok(Places {
            all: self.test().places(what),
            kinds,
            work: self.work() - before,
        })
    }
    fn leaves_nothing(&self) -> Result<(), String> {
        let each = HAS.iter().zip(self.has()).zip(self.had);
        let more = each.filter(|((_, has), had)| has != had);
        let more: Vec<_> = more
            .map(|(((what, ..), has), had)| format!("{has} {what} are out, and it was {had}"))
            .collect();
        more.is_empty().then_some(()).ok_or(more.join(", "))
    }
    /// It happens there. Says whether the program got there.
    fn stumble(
        &mut self,
        program: &Program,
        what: Stumble,
        place: Where,
        budget: &mut Budget,
    ) -> Result<bool, String> {
        let before = self.work();
        let ran = self.run(program, what, place)?;
        budget.spend(self.work() - before);
        self.leaves_nothing()?;
        let mut kinds = self.test().kinds(what).into_iter().flatten();
        let got_there = match place {
            Where::At(place) => self.test().places(what) > place,
            Where::First(kind) => kinds.any(|its| its.kind == kind),
            Where::Often { .. } => true,
        };
        drop(kinds);
        match what {
            Stumble::NoMemory if matches!(place, Where::Often { .. }) => ran.ends_nobody_else()?,
            Stumble::NoMemory => ran.is_allowed(program, got_there)?,
            // Nobody can tell that a wait took a while.
            Stumble::WaitOnce => ran.is_as_on_linux(program)?,
        }
        if matches!(place, Where::Often { one_in: 1, .. }) && ran.queued == 0 {
            return Err("nobody has queued for what was there".into());
        }
        let next = self.greets();
        next.map_err(|why| format!("the next program: {why}"))?;
        Ok(got_there)
    }
}
impl Ran {
    /// What may come of missing memory depends on who wanted it. A kernel that ended the program at every place wouldn't
    /// pass.
    fn is_allowed(&self, program: &Program, got_there: bool) -> Result<(), String> {
        let [no_page, ended, refused] = self.memory;
        let why = match &self.end {
            // Its launch says so itself. It never had a call that could.
            Err(StartError::NoMemory) if got_there && refused == 0 => return Ok(()),
            // It never got there. Or a call could do without, as `dup2` of a number to itself.
            _ if (no_page, ended, refused) == (0, 0, 0) => return self.is_as_on_linux(program),
            Err(_) => "it never ran",
            // A program can't go on without its own page. That is one process, and no other.
            Ok(_) if (no_page, ended, refused) == (1, 1, 0) => return Ok(()),
            // Everybody else hears of it, once, and goes on.
            Ok(output) if (no_page, ended, refused) == (0, 0, 1) => {
                if output.end.how != How::OutOfMemory {
                    return Ok(());
                }
                "it was ended, and the kernel doesn't know of that"
            }
            Ok(_) => {
                self.ends_nobody_else()?;
                "more than one thing came of it"
            }
        };
        Err(format!("{why}: {self}"))
    }
    /// Whoever is ended for want of memory needed a page.
    fn ends_nobody_else(&self) -> Result<(), String> {
        let [no_page, ended, _] = self.memory;
        if ended <= no_page {
            return Ok(());
        }
        Err(format!(
            "a process was ended, and no page of it was missing: {self}"
        ))
    }
    fn is_as_on_linux(&self, program: &Program) -> Result<(), String> {
        let output = self.end.as_ref();
        program.is_as_on_linux(output.map_err(|why| format!("it never ran: {why:?}, {self}"))?)
    }
}
impl fmt::Display for Ran {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [no_page, ended, refused] = self.memory;
        write!(
            f,
            "{no_page} pages were missing, {ended} processes were ended, {refused} calls said ENOMEM"
        )
    }
}

/// How much a program may do in one test, in calls and faults. That doesn't depend on how fast a machine is, so a slow one
/// tries the same places.
struct Budget(u64);
impl Budget {
    /// All programs together, in a pull request.
    const ALL: u64 = 6_000_000;
    /// A launch, and the `hello` behind it.
    const RUN: u64 = 500;
    /// Of so many programs, each has the same. `CARRICK_STUMBLES` is how many times as much that is: at night there is time
    /// for more.
    fn of_one_in(programs: usize) -> Budget {
        let times = env::var("CARRICK_STUMBLES").map_or(1, |n| n.parse().expect("a number"));
        Budget(Self::ALL * times / programs as u64)
    }
    fn has_room_for(&self, runs: u64, work: u64) -> bool {
        self.0 >= runs * (work + Self::RUN)
    }
    /// A run has done so much.
    fn spend(&mut self, work: u64) {
        self.0 = self.0.saturating_sub(work + Self::RUN)
    }
}
/// Another one each time. To try the same places again, set `CARRICK_SEED` to what the test has printed.
fn seed() -> u64 {
    match env::var("CARRICK_SEED") {
        Ok(seed) => seed.parse().expect("a number"),
        Err(_) => {
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            now.expect("it's after 1970").as_nanos() as u64
        }
    }
}
/// Knuth's, with a full period. Only its high bits are any good.
struct Chance(u64);
impl Chance {
    fn among(&mut self, all: Range<u64>) -> u64 {
        self.0 = (self.0.wrapping_mul(6_364_136_223_846_793_005))
            .wrapping_add(1_442_695_040_888_963_407);
        let len = u128::from(all.end - all.start);
        all.start + ((u128::from(self.0) * len) >> 64) as u64
    }
}
/// Where a program can stumble.
struct Places {
    /// The one after the last.
    all: Place,
    /// In the order in which the program gets there first.
    kinds: Vec<Turns>,
    /// How many calls and faults it has.
    work: u64,
}
/// Those that are tried.
struct Tried {
    must: Vec<Where>,
    /// In this order, for as long as the budget lasts.
    may: Vec<Where>,
}
impl Places {
    fn some(&self, what: Stumble, cpus: u32, budget: &Budget, chance: &mut Chance) -> Tried {
        let Place(all) = self.all;
        let each = |place| Where::At(Place(place));
        let often: &[u32] = match what {
            Stumble::NoMemory => &[512, 4_096],
            Stumble::WaitOnce => &[1, 8, 64, 512],
        };
        let often = often.iter().filter(|one_in| u64::from(**one_in) <= all);
        let mut must: Vec<_> = often
            .map(|&one_in| {
                let seed = chance.among(0..u64::MAX);
                Where::Often { one_in, seed }
            })
            .collect();
        let mut may = Vec::new();
        if cpus == 1 && budget.has_room_for(all + 1, self.work) {
            must.extend((0..=all).map(each));
            return Tried { must, may };
        }
        // Whatever comes first of all is the same in every program. So each begins somewhere else.
        let mut kinds = self.kinds.clone();
        for i in 1..kinds.len() {
            kinds.swap(i, chance.among(0..i as u64 + 1) as usize)
        }
        if cpus == 1 {
            must.extend([all - 1, all].map(each));
            may.extend(kinds.iter().map(|turns| Where::At(turns.first)));
            for turns in kinds {
                let any = each(chance.among(0..all));
                may.extend([Where::At(turns.last), any])
            }
        } else {
            may.extend(kinds.iter().map(|turns| Where::First(turns.kind)))
        }
        Tried { must, may }
    }
    /// For whoever reads what went wrong.
    fn name(&self, place: Where) -> String {
        let named = |kind: Kind| {
            let its = if let Doing::Call(number) = kind.doing {
                format!(": {:?}", call(number))
            } else {
                String::new()
            };
            format!("{kind}{its}")
        };
        match place {
            Where::Often { one_in, seed } => format!("one place of {one_in} (seed {seed})"),
            Where::First(kind) => format!("the first of {}", named(kind)),
            Where::At(place) => {
                let of = |turns: &&Turns| place == turns.first || place == turns.last;
                let kind = self.kinds.iter().find(of);
                let kind = kind.map_or(String::new(), |turns| format!(" ({})", named(turns.kind)));
                format!("{}{kind}", place.0)
            }
        }
    }
}
fn call(number: u32) -> Call {
    let numbers = match host() {
        TargetArch::X86_64 => x86_64::call,
        TargetArch::Aarch64 => aarch64::call,
    };
    numbers(number.into(), [(); 6]).0
}

/// Says what is wrong with this program, for each place.
fn stumbles(
    program: &Program,
    what: Stumble,
    cpus: u32,
    mut budget: Budget,
    chance: &mut Chance,
) -> Vec<String> {
    const TOO_MANY: usize = 40;
    let begin = Instant::now();
    let name = program.name;
    let mut test = Stumbles::new(cpus);
    let mut look = || match test.looks_at(program, what) {
        Ok(places) => places,
        Err(why) => panic!("{name} on {cpus} CPUs, and nothing happens to it: {why}"),
    };
    let its = look();
    let nowhere = match what {
        Stumble::NoMemory => "has no place where memory may run out",
        Stumble::WaitOnce => "has no place where a wait may take a while",
    };
    assert!(its.all > Place(0), "{name} {nowhere}");
    if cpus == 1 {
        let again = look();
        assert_eq!(again.all, its.all, "{name} has other places each time")
    }
    let Tried { must, may } = its.some(what, cpus, &budget, chance);
    let must = must.into_iter().map(|place| (place, true));
    let may = may.into_iter().map(|place| (place, false));
    let mut wrong = Vec::new();
    let (mut tried, mut missed) = (0, 0);
    for (place, must) in must.chain(may) {
        if wrong.len() == TOO_MANY || !(must || budget.has_room_for(1, 0)) {
            break;
        }
        tried += 1;
        let got_there = match test.stumble(program, what, place, &mut budget) {
            Ok(got_there) => got_there,
            Err(why) => {
                let place = its.name(place);
                wrong.push(format!("{name} on {cpus} CPUs at {place}: {why}"));
                // Whatever is left in there, the next one shouldn't pay for it.
                test = Stumbles::new(cpus);
                continue;
            }
        };
        missed += u32::from(!got_there);
        if cpus == 1 && got_there == (place == Where::At(its.all)) {
            let (all, place) = (its.all.0, its.name(place));
            wrong.push(format!("{name} has {all} places, and {place} is wrong"))
        }
    }
    println!(
        "{name} on {cpus} CPUs: {} places of {} kinds, {tried} tried, {missed} missed, {:?}",
        its.all.0,
        its.kinds.len(),
        begin.elapsed()
    );
    wrong
}
/// Each program stumbles on one CPU and on two.
fn everywhere(what: Stumble) {
    carrick_bare::alone(LIMIT, move || {
        let seed = seed();
        println!("CARRICK_SEED={seed}");
        let programs = Program::all(|name| !NOT_YET.contains(&name));
        let each = programs.iter();
        let all: Vec<_> = each
            .flat_map(|program| [(program, 1), (program, 2)])
            .collect();
        let next = AtomicUsize::new(0);
        let wrong = Mutex::new(Vec::new());
        let work = || {
            while let i = next.fetch_add(1, Relaxed)
                && let Some(&(program, cpus)) = all.get(i)
            {
                // So the seed says it all, whoever comes first.
                let mut chance = Chance(seed.wrapping_add(i as u64));
                let budget = Budget::of_one_in(all.len());
                let new = stumbles(program, what, cpus, budget, &mut chance);
                wrong.lock().expect("nobody panics with it").extend(new)
            }
        };
        thread::scope(|scope| {
            for _ in 0..side_by_side() {
                scope.spawn(work);
            }
        });
        let wrong = wrong.into_inner().expect("nobody panicked");
        assert!(wrong.is_empty(), "{} places: {wrong:#?}", wrong.len())
    })
}
/// So many machines. A Mac's process has one at a time.
fn side_by_side() -> usize {
    let cpus = thread::available_parallelism().map_or(1, usize::from);
    if cfg!(target_os = "macos") {
        1
    } else {
        cpus.div_ceil(2)
    }
}

/// Each time there is no memory for one thing that somebody wants, and for the next one there is some again. If a program needed a
/// page of its own, it ends, and no other does. If not, a call says ENOMEM, or the launch says that it has failed. Whatever it
/// was, the kernel goes on, nothing is left behind, and the next program does what it should.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn memory_may_run_out_anywhere() {
    everywhere(Stumble::NoMemory)
}
/// Each time a thread queues for what is there, and goes on only once others have run. No program can tell.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn every_wait_may_take_a_while() {
    everywhere(Stumble::WaitOnce)
}
/// Nobody has to think of these tests when a new program runs.
#[test]
fn whoever_runs_stumbles_too() {
    carrick_bare::alone(LIMIT, || {
        let runs = |program: &Program| {
            let ran = program
                .runs_in(&machine(2))
                .and_then(Running::wait_with_output);
            ran.is_ok_and(|output| program.is_as_on_linux(&output).is_ok())
        };
        let mut not_yet = Program::all(|name| NOT_YET.contains(&name));
        not_yet.retain(runs);
        let names: Vec<_> = not_yet.iter().map(|program| program.name).collect();
        assert!(
            names.is_empty(),
            "they run, so take them out of `NOT_YET`: {names:?}"
        )
    })
}
