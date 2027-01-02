//! What hardly ever happens to a program happens at one place after another: there is no memory, or a wait takes a while. A
//! machine runs the program again and again, and each time it stumbles somewhere else.
//!
//! The kernel itself says where that can be, so nobody has to think of the places: [`carrick_wire::Stumbling`]. It does so
//! only in a build with planted mistakes:
//! `RUSTFLAGS="--cfg carrick_planted -C force-unwind-tables=yes" CARGO_TARGET_DIR=target/planted cargo test -p carrick-ladder --test stumble`.
//!
//! **Which places are tried.** Each has a name: which thread comes there, what about, and how far that has come. The programs in
//! [`EVERYWHERE`] stumble at every one. `forks` has tens of thousands, because it does the same a thousand times. It and
//! all others stumble at the first place of each [`Kind`], again where something has grown and so takes more steps than before,
//! and then at any others, for as long as their [`Budget`] lasts. The test prints the seed for what it does by chance.
//!
//! **Threads have brought new places.** The facts of the programs for them say [`EachPlaceToo`](facts::Stumbles::EachPlaceToo). On one
//! CPU these stumble at every place, in two tests that do nothing else. No time slice ends there, so a program runs the same way each time,
//! and a run that misses its place is a mistake. What this can't see is a place that comes up only with two CPUs, or only in some orders:
//! it's on no list. There the tests with two CPUs find what chance finds.
//!
//! **A program that runs alone stumbles at every place of its list too.** A long one has too many for a list. It goes to the first place of
//! each kind, whatever its budget says. If its time is over before that, or it got to too few of them, it's red. Each case of a new program runs
//! alone in the pull request that brings it, or that changes its facts: [`carrick_ladder::named`]. The variable `CARRICK_CASE` says which one that is. By hand you set
//! `CARRICK_ALONE=1` too. If all of them would take longer than a test may, `CARRICK_ALONE=1/4` takes the first of four parts, and says
//! so in its last line. The night does that with all parts of each [`InParts`](facts::Stumbles::InParts). Together they aren't every place:
//! each part makes a list of its own, and a place that comes up only in some runs may be missed, or be on no part's list.
//!
//! **A planted mistake** may go wrong in several ways, and chance decided which one came first. So its list names a place, such as
//! `again at Clone`, and with it the test goes only there: [`carrick_ladder::named`]. Each line that says what is wrong begins like that.
//!
//! The threads may come in another order each time, because one CPU is faster than the other, or the host than the last time. So
//! it may be that a run never gets to its place. The kernel says whether it did. If it did, it has to stumble there. If not, it
//! has to do what it does on Linux, and only a few runs may miss their place: [`Together::ONE_IN`]. A program that runs alone may miss more,
//! and the test prints how many.
//!
//! **What may come of it** follows from the place, and the kernel says itself what it has done and to whom: [`Note`]. A
//! launch fails and says so. Whoever needs a page of its own is ended, and nobody else. If a signal has ended it just before, the
//! kernel says that too, and then the run is as on Linux. A call says ENOMEM, if it's one that may, and has done nothing. How the
//! program goes on after that is in [`AFTER`].
//!
//! **More than once in one run.** Each program also runs with memory that is missing for good, from one place on. And with
//! waits that take a while at every place, and at one of 8, of 64 or of 512. A long program has time for only one of these, by
//! chance. Nobody may notice such a wait. With memory that is missing so often, nobody can say what the program does. But
//! whoever is ended needed a page, and nothing is left.
//!
//! **What this doesn't try.** Some things run out and aren't memory: the numbers of threads, streams and requests, and the
//! addresses for kernel stacks. And if memory is really short, a program's buffer may get fewer pages than it wants, and not
//! none. A place that comes up only in some runs is tried if it's on the list, and one run makes that. Another test has another
//! list. And nobody looks here whether a refused `pipe2` has kept a number: `AReservedNumberIsLost` is planted for that, in
//! `carrick-guest-linux`.
//!
//! **Which programs.** All of the slice's that carrick can run. Those that it can't are in [`NOT_YET`], and
//! `whoever_runs_stumbles_too` fails as soon as one of them does. Of slice 3 there are a few, each in the image that its record comes
//! from: [`FROM_AN_IMAGE`] and [`SOMEBODY_ELSES`].
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Error, LaunchSpec, Machine, Output, Running, System};
use carrick_bare::{HangLimit, build_kernel};
#[cfg(carrick_planted)]
use carrick_ladder::mistakes;
use carrick_ladder::{
    cpus,
    early::{Image, RUN_ALREADY, SLICES},
    facts::{self, Came, OTHERS, WITH_A_LIBRARY},
    gets_on::{GetsOn, Limits, Work},
    named::{
        self, ALONE, CASE, LEFT_OUT, OF_ALL, Share, Spot, asked_part, asked_spot, has_time_for_all,
        only_a_part,
    },
    native::{Linux, NativeRecord, RunDigest, compare_run, early_record_of, record_of},
    packed::ForCarrick,
    part::Part,
    programs::{Case, Form, LINUX, ON_ONE, ProgramKind, TargetArch, slice_2, unfinished},
    run::{ANSWERS, last_words, launch, launch_case_once, status, until, watched, within},
};
use carrick_linux_abi::{Call, aarch64, x86_64};
use carrick_wire::{
    Count, Doing, End, How, Kind, Missing, Note, Noted, Place, Spots, StartError, Stumble,
    Stumbling, Turns, Whose, wrong,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fmt,
    io::{self, Write},
    num::NonZeroU32,
    ops::{ControlFlow, Range},
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        mpsc::{RecvTimeoutError, channel},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// It checks its own laws whenever every CPU is idle.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
fn alone(limit: HangLimit, test: impl FnOnce() + Send + 'static) {
    LazyLock::force(&KERNEL);
    carrick_bare::alone(limit, test)
}
/// Far longer than any test takes in a pull request.
const LIMIT: HangLimit = HangLimit::secs(240);
/// Far longer than a kernel needs to clean up after a program.
const CLEANS_UP: Duration = Duration::from_secs(10);
/// Far longer than a program does nothing that anybody could see, and than any run of one takes, also on a busy host.
const HANGS: Limits = Limits {
    silent: Duration::from_secs(30),
    at_all: Duration::from_secs(120),
};
/// Longer than most programs take. Once something is wrong, nobody waits longer than that for one.
const IN_VAIN: Duration = Duration::from_secs(1);

/// Each of these takes so long that one is enough.
const HANGS_ON: &str = "it still ran";
/// What a program needs that takes longer alone than a test may.
const MORE_TIME: &str = "Its facts have to say `InParts`, or `EachKind` if the number of its places differs from run to run, or `AtNight`";
/// What stands after it says how often a thread has [lost its CPU](LostItsCpu).
const NEVER_GOT_THERE: &str = "the run never got there";
/// So many bytes of its stack may a thread use here. The kernel stops at 12 KiB, and how deep a chain of calls goes changes with
/// everything that somebody adds to it. An interrupt at the deepest place takes some more, and that is luck. So this says it first.
const DEEP: u64 = 10 << 10;

const SIGSEGV: u32 = 11;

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
static NOT_HERE: LazyLock<Vec<(&str, &str)>> = LazyLock::new(|| {
    facts::each(|facts| match facts.stumbles {
        facts::Stumbles::Nowhere(why) => Some(why),
        facts::Stumbles::AsTimeAllows
        | facts::Stumbles::Everywhere(_)
        | facts::Stumbles::EachPlaceToo(_)
        | facts::Stumbles::AtNight(_)
        | facts::Stumbles::InParts(_)
        | facts::Stumbles::EachKind(_) => None,
    })
});
/// It goes on when a call says ENOMEM and when it loses a child, so it does what it always does. After a `fork` and a `write` that
/// were refused, it also looks whether they have done anything all the same.
const AGAIN: &str = "again";
/// They stumble at each of their places, however long the others take.
static EVERYWHERE: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|its| matches!(its.stumbles, facts::Stumbles::Everywhere(_))));
/// How many places these have differs too much from run to run. So nobody makes a list of them.
static HAVE_NO_LIST: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|its| matches!(its.stumbles, facts::Stumbles::EachKind(_))));
/// The programs that came with the places of threads.
static OF_THREADS: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|its| matches!(its.stumbles, facts::Stumbles::EachPlaceToo(_))));
/// Two of slice 3's programs. `paths` makes every mistake that a path can have.
const FROM_AN_IMAGE: [&str; 2] = ["first_file", "paths"];
/// Programs of Debian and Alpine. The last four are shells. Two start one program after another, with `vfork`, and two start three that write
/// to each other.
const SOMEBODY_ELSES: [&str; 6] = [
    "debian-true",
    "alpine-true",
    "debian-one_by_one",
    "alpine-one_by_one",
    "debian-demonstration",
    "alpine-demonstration",
];
/// One run of these takes seconds, so they stumble only if there is time for more than in a pull request: [`times`].
static AT_NIGHT: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|its| matches!(its.stumbles, facts::Stumbles::AtNight(_))));
/// Those that need two CPUs, because one of their processes computes for ever. Without time slices, which come in slice 4, it
/// would have the only CPU for itself.
static ON_TWO: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|its| matches!(its.cpus, facts::Cpus::Two(_))));
/// If these lose a child, or a call of a child has no memory, they may wait for ever, and on Linux too. So the test ends them then.
static NEVER_END: LazyLock<Vec<&str>> =
    LazyLock::new(|| facts::names(|facts| facts.may_never_end.is_some()));
/// Those that carrick can't run yet. Whoever builds what they lack takes that out of their facts.
static NOT_YET: LazyLock<Vec<&str>> = LazyLock::new(|| unfinished(host(), Form::First).collect());

/// A program, and all that each run of it needs.
struct Program {
    name: &'static str,
    has_a_library: bool,
    launch: LaunchSpec,
    linux: NativeRecord,
}
impl Program {
    fn new(case: &Case) -> Program {
        Program {
            name: case.name,
            has_a_library: matches!(case.spec().kind, ProgramKind::Std(_)),
            // Its image is an open file, and there are more programs than a Mac lets a process have files.
            launch: launch_case_once(case),
            linux: record(case),
        }
    }
    /// Cases of slice 3, each in the image that its record comes from.
    fn in_their_images(names: &[&str]) -> Vec<Who> {
        let mut all = Vec::new();
        for early in SLICES.iter().filter(|early| early.slice == 3) {
            let its = early
                .cases(host())
                .filter(|case| names.contains(&case.name));
            let its: Vec<_> = its.collect();
            if its.is_empty() {
                continue;
            }
            let image = ForCarrick::new(early, host()).expect("its image");
            let now = Linux::taken(host(), early.image).expect("the runner's files are committed");
            all.extend(its.into_iter().map(|case| {
                Who::InAnImage(Box::new(Program {
                    name: case.name,
                    has_a_library: false,
                    launch: image.launch(case),
                    linux: early_record_of(case, host(), &now).expect("its record"),
                }))
            }))
        }
        assert_eq!(all.len(), names.len(), "each of {names:?} is on a list");
        all
    }
    /// All of the slice's that may be on one of these lists or not, and what runs already of the later ones.
    fn all(may: impl Fn(&str) -> bool) -> Vec<Program> {
        cases(may).iter().map(Program::new).collect()
    }
    fn runs_in(&self, machine: &Machine) -> Result<Running, Error> {
        machine.run(LaunchSpec {
            payload: self.launch.payload.clone(),
            image: self.launch.image.clone(),
            stdin: self.launch.stdin.clone(),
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
/// What Linux says to it.
fn record(case: &Case) -> NativeRecord {
    let record = if RUN_ALREADY.contains(&case.name) {
        let now = Linux::taken(host(), Image::Small).expect("the runner's files are committed");
        early_record_of(case, host(), &now)
    } else {
        record_of(case, host())
    };
    record.expect("its record")
}
/// The same, before anybody has unpacked their files.
fn cases(may: impl Fn(&str) -> bool) -> Vec<Case> {
    let first = LINUX.iter().map(|spec| Case::plain(spec.name));
    // Whatever is in another image stumbles in a test of its own.
    let later = named::already_in(host(), |image| image == Image::Small);
    let later = later.into_iter().copied();
    let all = first.chain(slice_2(host()).copied()).chain(later);
    let here = all.filter(|case| !NOT_HERE.iter().any(|(name, _)| *name == case.name));
    here.filter(|case| may(case.name)).collect()
}
fn machine(cpus: u32) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    // `touches` has 100 MiB of its own. `exitfork` doesn't wait for its 2,000 children, so on one CPU none of them has a turn before
    // all are there. On KVM it needs between 152 and 156 MiB then.
    let memory = u64::from(cpus) * (256 << 20);
    let machine = Machine::builder(kernel).cpus(cpus).memory(memory);
    watched(machine.start(LIMIT.time() / 4).expect("a machine"))
}

/// How often a thread has lost its CPU to another one, not of its own will, in the last run of a program. With one CPU and no slices nobody
/// may, or that run may go another way than the one before it. And how often its CPU has refused something by an old entry, which is up to
/// the CPU: Intel's do so now and then. That should change no name, and whoever looks for the cause wants to know it all the same (#5482).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LostItsCpu {
    /// Bare: a count.
    slices: u64,
    /// To an interrupt that ended no slice, or by its own call that ended another thread. The kernel doesn't tell these apart.
    ///
    /// Bare: a count.
    otherwise: u64,
    /// Bare: a count.
    old_entries: u64,
}
impl LostItsCpu {
    /// Bare: all that a machine has counted.
    fn of(counts: &[u64; Count::ALL]) -> LostItsCpu {
        let [slices, otherwise] = if wrong!(TheLossesAreSwapped) {
            [Count::Preempted, Count::SliceEnd]
        } else {
            [Count::SliceEnd, Count::Preempted]
        }
        .map(|what| counts[what as usize]);
        LostItsCpu {
            slices,
            otherwise,
            old_entries: counts[Count::StaleRefusal as usize],
        }
    }
    fn on(machine: &Machine) -> LostItsCpu {
        LostItsCpu::of(&machine.counts())
    }
    fn since(self, before: LostItsCpu) -> LostItsCpu {
        if wrong!(ARunNotesNoLoss) {
            return LostItsCpu::default();
        }
        LostItsCpu {
            slices: self.slices - before.slices,
            otherwise: self.otherwise - before.otherwise,
            old_entries: self.old_entries - before.old_entries,
        }
    }
}
impl fmt::Display for LostItsCpu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let LostItsCpu {
            slices,
            otherwise,
            old_entries,
        } = self;
        write!(
            f,
            "a thread lost its CPU {slices} times as its slice ended, and {otherwise} times otherwise. A CPU refused something by an old entry {old_entries} times"
        )
    }
}
/// One machine, and what it had when nobody had run in it yet.
struct Stumbles {
    machine: Machine,
    launches: u32,
    had: [u64; HAS.len()],
    hello: Program,
    /// Somebody has found something wrong, perhaps on another machine.
    is_wrong: Arc<AtomicBool>,
    /// What the thread was about that has stumbled first in the last [`run`](Stumbles::run). `None` if none has.
    about: Option<Doing>,
    /// All places that the program came to in that run. `None` if it's too many.
    went: Option<Vec<Place>>,
    /// In that run, or the last one of [`kills_at`](Stumbles::kills_at).
    lost_its_cpu: LostItsCpu,
    /// Whoever has more places than this gets no list of them.
    ///
    /// Bare: a count of places.
    most: u64,
}
/// One run of a program, and what the kernel says about it.
struct Ran {
    end: Result<Output, StartError>,
    /// It might never have ended, so the test has told the machine to end it.
    was_killed: bool,
    /// A thread has come to the place where this run should stumble.
    got_there: bool,
    notes: Vec<Note>,
    /// How often a page was missing, and a process was ended for want of memory.
    no_page: u64,
    ended: u64,
    /// How often a thread queued for what was there.
    queued: u64,
    /// What had come for the page that was missing, if one was. The kernel says so.
    missing: Option<Missing>,
}
impl Stumbles {
    /// So many places have a list if a run takes all of them. With more, only the budget says how many it tries.
    ///
    /// Bare: a count of places.
    const SOME: u64 = 4_096;
    fn new(cpus: u32) -> Stumbles {
        let mut new = Stumbles {
            machine: machine(cpus),
            launches: 0,
            had: [0; HAS.len()],
            hello: Program::new(&Case::plain("hello")),
            is_wrong: Arc::default(),
            about: None,
            went: None,
            lost_its_cpu: LostItsCpu::default(),
            most: Self::SOME,
        };
        new.greets(Stumble::NoMemory)
            .expect("the first program runs");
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
    /// Whoever waits for this machine begins to do so now.
    fn gets_on(&self) -> GetsOn {
        GetsOn::new(HANGS, Instant::now(), Work(self.work()))
    }
    /// All that this kernel has ever taken: how many frames, pieces of the heap and stacks.
    fn taken(&self) -> u64 {
        let counts = self.machine.counts();
        HAS.map(|(_, out, _)| counts[out as usize]).iter().sum()
    }
    /// The next program does what it always does.
    fn greets(&mut self, what: Stumble) -> Result<(), String> {
        self.test().begin(what, Spots::Nowhere { seed: 0 });
        let ran = self.ends(self.hello.runs_in(&self.machine), false)?;
        ran.is_as_on_linux(&self.hello)
    }
    /// An error is the end of this machine.
    fn run(&mut self, program: &Program, what: Stumble, place: Spots) -> Result<Ran, String> {
        self.test().begin(what, place);
        let had_lost = LostItsCpu::on(&self.machine);
        let never_ends = NEVER_END.contains(&program.name);
        let ran = self.ends(program.runs_in(&self.machine), never_ends);
        // Also if it has never ended.
        let first = self.test().notes().next();
        self.about = first.map(|note| note.doing);
        self.went = self.test().list().map(Iterator::collect);
        self.lost_its_cpu = LostItsCpu::on(&self.machine).since(had_lost);
        ran
    }
    /// A process that isn't the first one has lost its life or a call. Or it has written less than it wanted, and somebody may
    /// wait for the rest. The first one can do that to a child only with a signal: that comes, and what it was to say is missing.
    /// A `connect` without memory counts for every process: nobody comes, and its own process may wait for that in `accept`.
    fn lost_a_child(&self) -> bool {
        let does_a_part = |doing| match doing {
            Doing::Call(number) => without_memory(call(number)).contains(&Came::Part),
            Doing::Begins | Doing::Command | Doing::Fault | Doing::Leaves => false,
        };
        let sends = |doing| match doing {
            Doing::Call(number) => matches!(call(number), Call::PidfdSendSignal),
            Doing::Begins | Doing::Command | Doing::Fault | Doing::Leaves => false,
        };
        let connects = |doing| match doing {
            Doing::Call(number) => matches!(call(number), Call::Connect),
            Doing::Begins | Doing::Command | Doing::Fault | Doing::Leaves => false,
        };
        let is_lost = |note: Note| match note.what {
            Noted::Ended | Noted::NoFrame => note.who > 1,
            Noted::Refused => note.who > 1 || connects(note.doing),
            Noted::Answered => does_a_part(note.doing) && (note.who > 1 || sends(note.doing)),
            Noted::Stumbled | Noted::NoPage | Noted::EndedBefore | Noted::Queued => false,
        };
        let mut notes = self.test().notes();
        notes.any(is_lost)
    }
    /// Kills it at that place, just before a thread would wait there. The thread goes on only once it has been killed.
    fn kills(&mut self, program: &Program, place: Place) -> Result<(), String> {
        let ran = self.killed_at(program, Stumble::WaitOnce, place)?;
        match ran.end {
            Ok(output) if output.end.how == How::Killed => self.leaves_nothing(),
            end => Err(format!("it was killed there, and its end is {end:?}")),
        }
    }
    /// Kills it once a thread has come to that place.
    fn killed_at(&mut self, program: &Program, what: Stumble, place: Place) -> Result<Ran, String> {
        self.test().begin(what, Spots::Late(place));
        let running = program.runs_in(&self.machine).map_err(last_words)?;
        let mut machine = self.gets_on();
        let is_stuck = || machine.looks(Instant::now(), Work(self.work()));
        until(&self.machine, is_stuck, || self.test().got_there())
            .map_err(|why| format!("it hasn't got there: {why}"))?;
        running.kill(ANSWERS.time()).map_err(last_words)?;
        self.ends(Ok(running), false)
    }
    /// Kills `program` once a thread reaches `place`, or verifies it finished cleanly as on Linux
    /// if a multi-process race ended before reaching `place`. Returns `Ok(true)` if killed there.
    fn kills_at(&mut self, program: &Program, place: Place) -> Result<bool, String> {
        self.test().begin(Stumble::WaitOnce, Spots::Late(place));
        let had_lost = LostItsCpu::on(&self.machine);
        let running = program.runs_in(&self.machine).map_err(last_words)?;
        let next = self.launches + 1;
        let mut machine = self.gets_on();
        let is_stuck = || machine.looks(Instant::now(), Work(self.work()));
        until(&self.machine, is_stuck, || {
            self.test().got_there() || self.test().is_quiet_after(next)
        })
        .map_err(|why| format!("it hasn't got there: {why}"))?;
        if self.test().got_there() {
            running.kill(ANSWERS.time()).map_err(last_words)?;
            let ran = self.ends(Ok(running), false)?;
            match ran.end {
                Ok(output) if output.end.how == How::Killed => {
                    self.leaves_nothing()?;
                    let deepest = self.test().deepest();
                    if deepest > DEEP {
                        return Err(format!(
                            "a thread used {deepest} bytes of its stack, and nobody should use more than {DEEP}"
                        ));
                    }
                    let next = self.greets(Stumble::WaitOnce);
                    next.map_err(|why| format!("the next program: {why}"))?;
                    Ok(true)
                }
                end => Err(format!("it was killed there, and its end is {end:?}")),
            }
        } else {
            let ran = self.ends(Ok(running), false)?;
            self.lost_its_cpu = LostItsCpu::on(&self.machine).since(had_lost);
            ran.is_as_on_linux(program)?;
            self.leaves_nothing()?;
            Ok(false)
        }
    }
    /// It's stuck, and that may be the kernel itself. Then it hears of no kill, and whoever asked for one would wait for ever. Nobody
    /// needs this machine any more. Everybody who waits for something in it hears so now.
    fn gives_up(&self) -> String {
        last_words(self.machine.give_up(ANSWERS.time()))
    }
    /// Its end, and whether we had to end it.
    fn waits_for(&self, running: Running, never_ends: bool) -> Result<(Output, bool), String> {
        let (tell, hear) = channel();
        let mut machine = self.gets_on();
        let was_killed = thread::scope(|scope| {
            let running = &running;
            scope.spawn(move || tell.send(running.wait().map(drop)));
            let now_and_then = Duration::from_millis(if never_ends { 1 } else { 1_000 });
            while let Err(RecvTimeoutError::Timeout) = hear.recv_timeout(now_and_then) {
                if self.is_wrong.load(Relaxed) {
                    machine.waits_in_vain(IN_VAIN)
                }
                let stuck = machine.looks(Instant::now(), Work(self.work()));
                if stuck.is_some() || never_ends && self.lost_a_child() {
                    let lost = if self.lost_a_child() {
                        ". A child of it is lost. If it waits for ever then on Linux too, `may_never_end` has to say so"
                    } else {
                        ""
                    };
                    if let Some(stuck) = stuck {
                        let why = self.gives_up();
                        return Err(format!("{HANGS_ON} {stuck}{lost}. {why}"));
                    }
                    running.kill(ANSWERS.time()).map_err(last_words)?;
                    return Ok(true);
                }
            }
            Ok(false)
        })?;
        Ok((running.wait_with_output().map_err(last_words)?, was_killed))
    }
    /// Returns once nothing of the program is left, and every CPU is idle again.
    fn ends(&mut self, running: Result<Running, Error>, never_ends: bool) -> Result<Ran, String> {
        self.launches += 1;
        let running = running.map_err(last_words)?;
        let (end, was_killed) = match running.loaded() {
            Err(Error::NotStarted(why)) => (Err(why), false),
            _ => {
                let (output, was_killed) = self.waits_for(running, never_ends)?;
                (Ok(output), was_killed)
            }
        };
        let test = self.test();
        // The kernel tells nobody that it has nothing to do.
        let cleans_up = until(&self.machine, within(CLEANS_UP), || {
            test.is_quiet_after(self.launches)
        });
        cleans_up.map_err(|why| {
            let has = self.has();
            format!("{why}; it hasn't cleaned up: {has:?} of {HAS:?} are out")
        })?;
        Ok(Ran {
            end,
            was_killed,
            got_there: test.got_there(),
            notes: test.notes().collect(),
            no_page: test.noted(Noted::NoPage),
            ended: test.noted(Noted::Ended),
            queued: test.noted(Noted::Queued),
            missing: test.missing(),
        })
    }
    /// The program does what it does on Linux, and nothing is left of it.
    fn looks_at(&mut self, program: &Program, what: Stumble, seed: u64) -> Result<Places, String> {
        let before = self.work();
        let ran = self.run(program, what, Spots::Nowhere { seed })?;
        ran.is_as_on_linux(program)?;
        self.leaves_nothing()?;
        let test = self.test();
        let mut kinds: Vec<_> = test.kinds().expect("the list has room for all").collect();
        kinds.sort_unstable_by_key(|turns| turns.first);
        let has_few = lists(program.name, test.places(), self.most);
        Ok(Places {
            all: test.places(),
            list: (test.list()).filter(|_| has_few).map(Iterator::collect),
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
    /// It happens there. Says what has come of it.
    fn stumble(
        &mut self,
        program: &Program,
        what: Stumble,
        place: Spots,
        budget: &mut Budget,
    ) -> Result<Came, String> {
        let before = self.work();
        let ran = self.run(program, what, place)?;
        budget.spend(self.work() - before);
        self.leaves_nothing()?;
        let deepest = self.test().deepest();
        if deepest == 0 {
            return Err("the kernel hasn't said how deep its threads went".into());
        }
        if deepest > DEEP {
            return Err(format!(
                "a thread used {deepest} bytes of its stack, and nobody should use more than {DEEP}"
            ));
        }
        let came = match (what, place) {
            (_, Spots::At(place) | Spots::Late(place) | Spots::From(place))
                if ran.notes.is_empty() =>
            {
                if ran.got_there {
                    return Err("it got there, and nothing has happened".into());
                }
                if place.is_of_a_launch() {
                    return Err("it never got there, and every launch does".into());
                }
                ran.is_as_on_linux(program)?;
                Came::Missed
            }
            (Stumble::NoMemory, Spots::At(_) | Spots::Late(_)) => ran.follows_from(program)?,
            (Stumble::NoMemory, _) => {
                ran.ends_nobody_else()?;
                Came::Often
            }
            // Nobody can tell that a wait took a while.
            (Stumble::WaitOnce, _) => {
                ran.is_as_on_linux(program)?;
                match place {
                    Spots::Often { one_in, .. } if one_in == EACH && ran.queued == 0 => {
                        return Err("nobody has queued for what was there".into());
                    }
                    Spots::Often { .. } | Spots::From(_) => Came::Often,
                    Spots::At(_) | Spots::Late(_) | Spots::Nowhere { .. } if ran.queued == 0 => {
                        Came::Anyway
                    }
                    Spots::At(_) | Spots::Late(_) | Spots::Nowhere { .. } => Came::Queued,
                }
            }
        };
        let next = self.greets(what);
        next.map_err(|why| format!("the next program: {why}"))?;
        Ok(came)
    }
}

/// Whether a run of this program that takes all of its places gets a list of them, if there are so many and a list has at most so many.
///
/// Bare: counts of places.
fn lists(name: &str, places: u64, most: u64) -> bool {
    let may = !HAVE_NO_LIST.contains(&name) || wrong!(LuckSaysWhatIsAMust);
    may && places <= most
}
/// What this call may do if there is no memory for one thing that it wants: [`facts::Works`].
fn without_memory(call: Call) -> &'static [Came] {
    let its = facts::calls().find(|works| works.call == call);
    its.map_or(&[], |works| works.without_memory)
}
/// How a program may end once it has lost a child or a call has said ENOMEM, as its source says. All others end as in
/// [`WITH_A_LIBRARY`] or [`OTHERS`]. For the memory calls, `strace` has refused one after another of them on real Linux, and the
/// ends were these.
static AFTER: LazyLock<Vec<(&str, &[End])>> =
    LazyLock::new(|| facts::each(|facts| facts.after.map(|after| after.ends)));
impl Ran {
    /// There was no memory for one thing. What may come of that follows from who asked for it and what about.
    fn follows_from(&self, program: &Program) -> Result<Came, String> {
        let came = self.came()?;
        let whose = self
            .notes
            .first()
            .map_or(Whose::TheProgram, |note| note.whose);
        self.ends_after(program, whose, came)
            .map_err(|why| format!("{why}: {self}"))?;
        Ok(came)
    }
    /// What has come of it, as the kernel says. Whatever that is, somebody has to have said that it may.
    fn came(&self) -> Result<Came, String> {
        let Some((first, came)) = self.notes.split_first() else {
            return Err("nothing has happened".into());
        };
        let Note { who, doing, .. } = *first;
        let same = |what| Note { what, ..*first };
        let is_ended = came == [same(Noted::NoPage), same(Noted::Ended)];
        // Without the last word, a program goes on without its page. A call that lacks something else never answers.
        let was_ended = came == [same(Noted::NoPage), same(Noted::EndedBefore)]
            || matches!(doing, Doing::Call(_)) && came == [same(Noted::EndedBefore)];
        // `execve` can also lack a page of the new program, and the old one goes on.
        let of_the_new_one =
            is_an_execve(doing) && came == [same(Noted::NoPage), same(Noted::Refused)];
        let says_so = came == [same(Noted::Refused)] || of_the_new_one;
        let lacks_a_frame =
            came == [same(Noted::NoFrame)] || came == [same(Noted::NoPage), same(Noted::NoFrame)];
        let came = match doing {
            // Whatever a program does, a handler may run behind it.
            Doing::Begins | Doing::Fault | Doing::Call(_) if lacks_a_frame => Came::NoFrame,
            Doing::Command if came.is_empty() => Came::NotStarted,
            // The loader writes to pages of the program too.
            Doing::Begins if who == 1 && (is_ended || came == [same(Noted::Ended)]) => {
                Came::NotStarted
            }
            // A child writes its own number before its program begins, and needs a copy of that page: `CLONE_CHILD_SETTID`.
            Doing::Begins | Doing::Fault | Doing::Call(_) if is_ended => Came::Ended,
            // Its last word needs a page of its own. A sibling may sleep there, so the process ends, and nothing else will do.
            Doing::Leaves if is_ended => Came::Ended,
            Doing::Begins | Doing::Fault | Doing::Call(_) if was_ended => Came::EndedBefore,
            Doing::Call(number) => {
                let answers = came == [same(Noted::Answered)];
                let mut may = without_memory(call(number)).iter().copied();
                let came = may.find(|may| match may {
                    Came::Refused => says_so,
                    Came::Nothing | Came::Part => answers,
                    Came::NotStarted
                    | Came::Ended
                    | Came::EndedBefore
                    | Came::NoFrame
                    | Came::Queued
                    | Came::Anyway
                    | Came::Missed
                    | Came::Often => false,
                });
                came.ok_or_else(|| format!("nobody has said that this may come of it: {self}"))?
            }
            Doing::Begins | Doing::Command | Doing::Fault | Doing::Leaves => {
                return Err(format!("nobody has said that this may come of it: {self}"));
            }
        };
        if self.notes.iter().any(|note| note.what == Noted::NoPage) {
            self.gave_back_what_had_come()?
        }
        Ok(came)
    }
    /// A page can need more than its own frame: up to three tables, a block of its set, and two pieces of the heap for these.
    /// What had come before the missing one has gone back. The kernel counts all of that, and the frames among it.
    ///
    /// Whatever the thread did before it needed this page isn't in it. A handler's frame may lie in two new pages, and the first one is
    /// there and in use when the second one is missing.
    fn gave_back_what_had_come(&self) -> Result<(), String> {
        let Some(Missing { came, unused }) = self.missing else {
            return Err(format!(
                "nobody says what had come for the missing page: {self}"
            ));
        };
        // The first page of 2 MiB of shared memory needs a block of the object's too. So of the first five things that come for
        // it, three are pieces of the heap: a place for either block, and one for the tables. Only the tables and the page itself
        // are behind these.
        let pieces = if came < 5 { 2 } else { 3 };
        if unused + pieces < came {
            return Err(format!(
                "{came} things had come for a page, and {unused} frames of them went back unused: {self}"
            ));
        }
        Ok(())
    }
    /// Is this how the program ends after that?
    fn ends_after(&self, program: &Program, whose: Whose, came: Came) -> Result<(), String> {
        let end = match &self.end {
            Err(StartError::NoMemory) if came == Came::NotStarted => return Ok(()),
            Err(why) => return Err(format!("it never ran: {why:?}")),
            Ok(output) => output.end,
        };
        let is_right = match came {
            Came::Ended if whose == Whose::TheProgram => end.how == How::OutOfMemory,
            Came::NoFrame if whose == Whose::TheProgram => end == facts::faults(SIGSEGV),
            Came::Nothing | Came::EndedBefore => return self.is_as_on_linux(program),
            _ if program.name == AGAIN => return self.is_as_on_linux(program),
            Came::Ended | Came::NoFrame | Came::Refused | Came::Part => {
                let its = AFTER.iter().find(|(name, _)| *name == program.name);
                let others = if program.has_a_library {
                    WITH_A_LIBRARY
                } else {
                    OTHERS
                };
                let ends = its.map_or(others, |(_, ends)| ends);
                // It may have come to its own end just before we ended it.
                let is_ours = self.was_killed && end.how == How::Killed;
                is_ours || ends.contains(&end)
            }
            Came::NotStarted | Came::Queued | Came::Anyway | Came::Missed | Came::Often => false,
        };
        is_right.then_some(()).ok_or(format!(
            "{came:?}, and then the program ends with {end:?}, which its facts don't have in `after`"
        ))
    }
    /// Whoever is ended for want of memory needed a page, or never ran.
    fn ends_nobody_else(&self) -> Result<(), String> {
        let launches = u64::from(self.end.is_err());
        if self.ended <= self.no_page + launches {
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
        let Ran { no_page, ended, .. } = self;
        write!(f, "{no_page} pages missing, {ended} processes ended:")?;
        let mut notes = self.notes.iter();
        notes.try_for_each(|note| {
            write!(
                f,
                " {:?} (thread {}, {})",
                note.what,
                note.who,
                named(note.doing)
            )
        })
    }
}
/// For whoever reads what went wrong.
fn named(doing: Doing) -> String {
    if let Doing::Call(number) = doing {
        format!("{:?}", call(number))
    } else {
        format!("{doing:?}")
    }
}

/// So many times as much as in a pull request: at night there is time for more.
fn times() -> u32 {
    env::var("CARRICK_STUMBLES").map_or(1, |n| n.parse().expect("a number"))
}
/// How much a program may do in one test, in calls and faults. That doesn't depend on how fast a machine is, so a slow one
/// tries the same places.
struct Budget(u64);
impl Budget {
    /// All programs together, in a pull request.
    const ALL: u64 = 4_000_000;
    /// A launch, and the `hello` behind it.
    const RUN: u64 = 500;
    /// Of so many programs, each has the same.
    fn of_one_in(programs: usize) -> Budget {
        Budget(Self::ALL * u64::from(times()) / programs as u64)
    }
    /// For one more run. Nobody knows how much that will do, so the last one may do more than what is left.
    fn has_room(&self) -> bool {
        self.0 >= Self::RUN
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
    /// For whoever has a chance of its own.
    fn seed(&mut self) -> u64 {
        self.among(0..u64::MAX)
    }
    fn shuffle<T>(&mut self, all: &mut [T]) {
        for i in 1..all.len() {
            all.swap(i, self.among(0..i as u64 + 1) as usize)
        }
    }
}
/// One place of one: every place.
const EACH: NonZeroU32 = NonZeroU32::MIN;
/// Where a program can stumble.
struct Places {
    /// How many there are.
    all: u64,
    /// All of them, in the order in which the program gets there, unless that's too many.
    list: Option<Vec<Place>>,
    kinds: Vec<Turns>,
    /// How many calls and faults the program has.
    work: u64,
}
impl Places {
    /// More than once in one run: first at every place, if nobody may notice that, and then the others by chance. A program
    /// with fewer places than that would hardly ever stumble at all.
    fn often(&self, what: Stumble, chance: &mut Chance) -> Vec<Spots> {
        let mut often = match what {
            Stumble::NoMemory => vec![512, 4_096],
            Stumble::WaitOnce => vec![8, 64, 512],
        };
        chance.shuffle(&mut often);
        let mut often: Vec<_> = often.into_iter().filter_map(NonZeroU32::new).collect();
        if what == Stumble::WaitOnce {
            often.insert(0, EACH)
        }
        often.retain(|one_in| u64::from(one_in.get()) <= self.all);
        let each = often.into_iter().map(|one_in| Spots::Often {
            one_in,
            seed: chance.seed(),
        });
        each.collect()
    }
    /// First what is most unlike the rest. If the kernel has a list of all places, they are all in here.
    fn in_turn(&self, chance: &mut Chance) -> Vec<Place> {
        // Whatever comes first of all is the same in every program. So each begins somewhere else.
        let mut kinds = self.kinds.clone();
        chance.shuffle(&mut kinds);
        let mut rest = self.list.clone().unwrap_or_default();
        chance.shuffle(&mut rest);
        let first = kinds.iter().map(|turns| turns.first);
        let any = kinds.iter().map(|turns| turns.any);
        let places = first.chain(self.after_it_grew()).chain(any);
        places.chain(rest).collect()
    }
    /// If a call or a fault has more steps than its like had before, something had to grow for it. That may be anywhere among
    /// them, so these are all of its steps.
    fn after_it_grew(&self) -> Vec<Place> {
        let mut grew = BTreeMap::new();
        for Turns { kind, first, .. } in &self.kinds {
            let its = |other: &&Turns| {
                let Kind { who, doing, step } = other.kind;
                (who, doing, step) == (kind.who, kind.doing, 0)
            };
            let before = self.kinds.iter().find(its).map(|other| other.first);
            if before.is_some_and(|before| (before.who, before.errand) != (first.who, first.errand))
            {
                let steps = grew.entry((first.who, first.errand)).or_insert(0);
                *steps = first.step.max(*steps)
            }
        }
        let steps = |((who, errand), last): ((u32, u32), u32)| {
            (0..=last).map(move |step| Place { who, errand, step })
        };
        grew.into_iter().flat_map(steps).collect()
    }
    /// The words of our lists for this place, once a run was there and was about that. `None` if it's no single place, or if nobody knows.
    fn spot(&self, case: &str, place: Spots, about: Option<Doing>) -> Option<Spot> {
        let (place, goes_on) = match place {
            Spots::At(place) => (place, false),
            Spots::From(place) => (place, true),
            Spots::Nowhere { .. } | Spots::Late(_) | Spots::Often { .. } => return None,
        };
        let first = || self.kinds.iter().find(|turns| turns.first == place);
        let doing = about.or_else(|| Some(first()?.kind.doing))?;
        Some(Spot {
            case: case.into(),
            doing: named(doing),
            goes_on,
        })
    }
    /// Wherever that may be, always in the same order: at the first place of each kind that is about it, and then at those of which the
    /// kernel doesn't say what they are about. Only a run says that.
    fn like(&self, spot: &Spot) -> Vec<Spots> {
        let way = if spot.goes_on { Spots::From } else { Spots::At };
        let errand = |place: Place| (place.who, place.errand);
        let is_known: BTreeSet<_> = (self.kinds.iter())
            .map(|turns| errand(turns.first))
            .collect();
        let known = (self.kinds.iter()).filter(|turns| named(turns.kind.doing) == spot.doing);
        let others = self.list.iter().flatten().copied();
        let others = others.filter(|place| !is_known.contains(&errand(*place)));
        known
            .map(|turns| turns.first)
            .chain(others)
            .map(way)
            .collect()
    }
    fn name(&self, place: Spots) -> String {
        let its = |place: Place| {
            let kind = self.kinds.iter().find(|turns| turns.first == place);
            let doing = kind.map_or(String::new(), |turns| {
                format!(" ({})", named(turns.kind.doing))
            });
            format!("{place}{doing}")
        };
        match place {
            Spots::Nowhere { .. } => "no place".into(),
            Spots::At(place) => its(place),
            Spots::Late(place) => format!("{}, just after somebody has ended it", its(place)),
            Spots::From(place) => format!("{}, and at all that come after it", its(place)),
            Spots::Often { one_in, seed } => format!("one place of {one_in} (seed {seed})"),
        }
    }
}
fn is_an_execve(doing: Doing) -> bool {
    matches!(doing, Doing::Call(number) if call(number) == Call::Execve)
}
fn call(number: u32) -> Call {
    let numbers = match host() {
        TargetArch::X86_64 => x86_64::call,
        TargetArch::Aarch64 => aarch64::call,
    };
    numbers(number.into(), [(); 6]).0
}

/// How many runs should have stumbled at one place of the program itself, and how many of them never got there.
#[derive(Clone, Copy, Default)]
struct Went {
    tried: u32,
    missed: u32,
}
/// Where the programs of a test stumble.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Goes {
    /// At a few places, and at as many more as there is time for.
    #[default]
    AsTimeAllows,
    /// At each place once, on one CPU, and no time slice ends. So the program runs the same way each time, and a run gets to its place. With
    /// two CPUs, half of the runs of `execve_threads` missed theirs.
    ToEachPlace,
}
/// What all programs of a test have in common.
#[derive(Default)]
struct Together {
    /// Only this case runs, and the test has time for all of its places.
    only: Option<String>,
    /// Where its programs go.
    goes: Goes,
    /// Which places this run takes.
    part: Part,
    /// Some program has gone wrong, and the others should stop.
    is_wrong: Arc<AtomicBool>,
    /// Some program has gone wrong, even when the others keep running.
    any_wrong: AtomicBool,
    /// Stop as soon as one program fails (used when a mistake is planted).
    stops_at_first: bool,
    /// Once this is over, nobody begins another run that is a must: [`Trial::goes_to_each_kind`].
    until: Option<Instant>,
    /// How many programs came to no single place, of how many.
    only_often: Mutex<(u32, u32)>,
    /// One for each number of CPUs. On one CPU hardly any run misses its place, and that would hide it if on two all of them did.
    went: Mutex<BTreeMap<u32, Went>>,
    /// How deep any thread went on its stack, and in the machine of which program.
    ///
    /// Bare: a count of bytes.
    deepest: Mutex<(u64, String)>,
}
impl Together {
    /// So many runs say something, but only if they are of all programs: [`says_of_all`](Together::says_of_all).
    const SOME: u32 = 100;
    /// One in so many may miss its place. If more do, the names of the places are no good, and this test tries nothing.
    ///
    /// On KVM it was about 1 in 250 in 100 runs of each of the two tests, and never more than 1 in 49 in any of them. With one CPU none
    /// did. Each run goes the same way there, unless a slice ends in it, because this test captures what a program writes: the host
    /// then answers inside the doorbell, on the CPU's own thread. On the fake CPU, with a host that takes up to 200 µs for an answer, it was 7 in 100 at
    /// most. With Alpine's shell and the three programs that it starts, it was 1 in 14 at most. And if all names are out of date,
    /// it's every one (#4759).
    const ONE_IN: u32 = 4;
    /// Is this place in the part of this run? That depends on the place alone. Each part makes a list of its own, and they differ if the
    /// threads come in another order. So nobody can count through them. A place may even have another name in each, if a thread came third
    /// here and fourth there. Then it may be in no part at all, and nobody counts it as left out.
    fn has(&self, Place { who, errand, step }: Place) -> bool {
        let at = [who, errand, step].map(|n| n as usize).iter().sum();
        // Every other one of its own is missing.
        let is_lost = wrong!(APartLeavesPlacesOut) && self.part != Part::All && at % 8 < 4;
        self.part.has(at) && !is_lost
    }
    fn runs(&self, name: &str) -> bool {
        self.only.as_ref().is_none_or(|only| only == name)
    }
    /// Whatever goes wrong on another machine, this one hears of it.
    fn machine(&self, cpus: u32) -> Stumbles {
        let mut new = Stumbles::new(cpus);
        if !wrong!(ItKeepsItToItself) {
            new.is_wrong = Arc::clone(&self.is_wrong)
        }
        if self.part != Part::All {
            // Its places have to be in a part, however many they are.
            new.most = u64::MAX
        }
        new
    }
    fn went(&self, deepest: u64, who: impl FnOnce() -> String) {
        let mut most = self.deepest.lock().expect("nobody panics with it");
        if deepest > most.0 {
            *most = (deepest, who())
        }
    }
    fn has_tried(&self, cpus: u32, came: Came) -> Result<(), String> {
        let mut went = self.went.lock().expect("nobody panics with it");
        let cpus = if wrong!(AllCpusAreOneCount) { 0 } else { cpus };
        let its = went.entry(cpus).or_default();
        its.tried += 1;
        its.missed += u32::from(came == Came::Missed);
        let its = *its;
        // Until all have run, these may be of the first program alone, and its names say nothing about the others'. A Mac has one
        // machine at a time, and there it was 27 of 106 (#5284).
        if its.missed == its.tried || wrong!(TheFirstSpeaksForAll) {
            self.is_right(its)
        } else {
            Ok(())
        }
    }
    /// Once all programs have run.
    fn says_of_all(&self) -> Result<(), String> {
        let went = self.went.lock().expect("nobody panics with it");
        went.values().try_for_each(|its| self.is_right(*its))
    }
    fn is_right(&self, Went { tried, missed }: Went) -> Result<(), String> {
        if tried < Self::SOME || !self.is_too_much(missed, tried) {
            return Ok(());
        }
        Err(format!("{missed} of {tried} {OF_ALL}"))
    }
    /// One program alone has a single list of names. If its threads came in a rare order when it was made, most other runs don't get to
    /// these places: with two CPUs, 26 of 100 runs of `no_new_privs` missed theirs, in 6 of 40 tests. So here it's too much only if none gets
    /// there. That is how it is if the names are no good.
    fn is_too_much(&self, missed: u32, tried: u32) -> bool {
        if self.only.is_some() && !wrong!(OneAloneIsLikeAll) {
            missed == tried
        } else {
            missed > tried / Self::ONE_IN
        }
    }
    /// A part has to get to one in so many of its places. With two CPUs and no memory, a part of `forkfpreclaim` missed up to 65 in 100, and no
    /// other case more than 45 (#5312).
    const PART_GETS_TO_ONE_IN: u64 = 4;
    /// Whether this run has tried enough of its part. A run of all places has only [`is_too_much`](Together::is_too_much).
    fn is_enough(&self, Left { out, of }: Left) -> Result<(), String> {
        let got_to = of.saturating_sub(out);
        let is_enough = got_to.saturating_mul(Self::PART_GETS_TO_ONE_IN) >= of;
        if self.part == Part::All || is_enough || wrong!(APartMayMissNearlyAll) {
            return Ok(());
        }
        Err(format!(
            "it got to {got_to} of the {of} places of this part, and it should be one in {} at least",
            Self::PART_GETS_TO_ONE_IN
        ))
    }
    /// Whether a run alone has got to enough kinds of places. A run may miss its place, so it's one in so many here too.
    fn knows_enough_kinds(&self, Left { out, of }: Left) -> Result<(), String> {
        let got_to = of.saturating_sub(out);
        if got_to.saturating_mul(Self::PART_GETS_TO_ONE_IN) >= of || wrong!(NobodyCountsTheKinds) {
            return Ok(());
        }
        Err(format!(
            "it got to {got_to} of the {of} kinds of places, and it should be one in {} at least",
            Self::PART_GETS_TO_ONE_IN
        ))
    }
    /// Whether a program has tried to come to any single place, or has only stumbled often.
    fn came_to_a_place(&self, did: bool) {
        let mut all = self.only_often.lock().expect("nobody panics with it");
        all.0 += u32::from(!did);
        all.1 += 1
    }
    /// Is there time for one more run that is a must?
    fn has_time(&self) -> bool {
        self.until.is_none_or(|until| Instant::now() < until) || wrong!(ARunAloneIgnoresItsTime)
    }
    /// Whether this test should stop starting more programs or places.
    fn stops(&self) -> bool {
        if self.is_wrong.load(Relaxed) {
            return true;
        }
        if self.any_wrong.load(Relaxed) {
            if wrong!(ItStopsAtTheFirst) {
                return true;
            }
            if self.only.is_none() && !self.has_time() {
                return true;
            }
        }
        false
    }
}
/// So many places nobody has tried, of so many.
#[derive(Clone, Copy)]
struct Left {
    out: u64,
    of: u64,
}
/// One program, which stumbles at one place after another.
struct Trial<'a> {
    program: &'a Program,
    what: Stumble,
    cpus: u32,
    /// Whether a thread that computes gives way to the others at some time. If not, no run may miss its place.
    slices_end: bool,
    /// Its machine is made when it's needed. After an error the old one goes first, because a Mac's process has one at a time.
    test: Option<Stumbles>,
    budget: Budget,
    chance: Chance,
    all: BTreeMap<Came, u32>,
    /// The places that some run got to, and those that some run missed.
    got_to: BTreeSet<Place>,
    missed: BTreeSet<Place>,
    wrong: Vec<String>,
    together: &'a Together,
}
impl<'a> Trial<'a> {
    fn new(
        program: &'a Program,
        what: Stumble,
        cpus: u32,
        budget: Budget,
        chance: Chance,
        together: &'a Together,
    ) -> Trial<'a> {
        Trial {
            program,
            what,
            cpus,
            slices_end: together.goes == Goes::AsTimeAllows,
            test: None,
            budget,
            chance,
            all: BTreeMap::new(),
            got_to: BTreeSet::new(),
            missed: BTreeSet::new(),
            wrong: Vec::new(),
            together,
        }
    }
    const TOO_MANY: usize = 10;

    /// To the place that the list of a mistake names, or wherever chance wants.
    fn goes(&mut self, its: &Places, spot: Option<&Spot>) -> ControlFlow<()> {
        match spot {
            Some(spot) if !wrong!(ChanceFindsThePlace) => self.goes_to(its, spot),
            _ => self.goes_through(its),
        }
    }
    /// To the places that are like this one. Breaks at the first one where something is wrong: there is a mistake, and it shows there.
    fn goes_to(&mut self, its: &Places, spot: &Spot) -> ControlFlow<()> {
        let mut was_there = false;
        for place in its.like(spot) {
            self.stumbles(its, place)?;
            if !self.wrong.is_empty() {
                return ControlFlow::Break(());
            }
            let about = self.test.as_ref().and_then(|test| test.about);
            was_there |= about.is_some_and(|doing| named(doing) == spot.doing)
        }
        if was_there {
            return ControlFlow::Continue(());
        }
        self.goes_wrong(&spot.to_string(), "it never comes there");
        ControlFlow::Break(())
    }
    /// At all of its places, or at as many as the budget has room for. Breaks if it would be of no use to go on.
    fn goes_through(&mut self, its: &Places) -> ControlFlow<()> {
        let often = its.often(self.what, &mut self.chance);
        for (n, place) in self.together.part.of(often).into_iter().enumerate() {
            // Two are a must. Each takes as long as the whole program, and for a few that's their share and more.
            if n < 2 || self.budget.has_room() {
                self.stumbles(its, place)?
            }
        }
        // Where memory can be missing once, it can be missing for good.
        let ways: &[fn(Place) -> Spots] = match self.what {
            Stumble::NoMemory => &[Spots::At, Spots::From],
            Stumble::WaitOnce => &[Spots::At],
        };
        let has_all = its.list.is_some();
        if self.together.part != Part::All && !has_all && !wrong!(APartNeedsNoList) {
            let why = format!(
                "it has {} places, and that is more than the kernel can list, so no part knows its own",
                its.all
            );
            self.goes_wrong(&self.who(), &why);
            return ControlFlow::Break(());
        }
        let alone = has_time_for_all(self.together.only.as_deref());
        let must = has_all && (alone || EVERYWHERE.contains(&self.program.name));
        let mut done = BTreeSet::new();
        if alone && !has_all && !wrong!(NoKindIsAMust) {
            done = self.goes_to_each_kind(its)?
        }
        let mut next = its.in_turn(&mut self.chance);
        loop {
            for place in next {
                if !self.together.has(place) || !done.insert(place) {
                    continue;
                }
                for way in ways {
                    if !must && !self.budget.has_room() {
                        return ControlFlow::Continue(());
                    }
                    if must && alone && !self.together.has_time() {
                        let why = format!(
                            "the test's time is over after {} of {} places. {MORE_TIME}",
                            done.len() - 1,
                            its.all
                        );
                        self.goes_wrong(&self.who(), &why);
                        return ControlFlow::Break(());
                    }
                    self.stumbles(its, way(place))?
                }
            }
            if has_all || !self.budget.has_room() {
                return ControlFlow::Continue(());
            }
            // There are too many for a list. So the kernel picks others.
            let others = self.looks()?;
            self.budget.spend(others.work);
            next = others.kinds.iter().map(|turns| turns.any).collect()
        }
    }
    /// There are too many places for a list, and nothing else runs. So it goes to the first place of each kind, whatever the budget says: at one place
    /// after the other memory is missing once, or a wait takes a while. Says where it was. Each part takes its share of them.
    ///
    /// Only the time of the test ends that, and then the case is wrong, and says how many kinds are left.
    fn goes_to_each_kind(&mut self, its: &Places) -> ControlFlow<(), BTreeSet<Place>> {
        let mut kinds: Vec<_> = its.kinds.iter().map(|turns| turns.first).collect();
        kinds.retain(|place| self.together.has(*place));
        self.chance.shuffle(&mut kinds);
        let mut done = BTreeSet::new();
        for (n, place) in kinds.iter().copied().enumerate() {
            if !self.together.has_time() {
                let why = format!(
                    "the test's time is over after {n} of {} kinds of places. {MORE_TIME}",
                    kinds.len()
                );
                self.goes_wrong(&self.who(), &why);
                return ControlFlow::Break(());
            }
            if done.insert(place) {
                self.stumbles(its, Spots::At(place))?
            }
        }
        ControlFlow::Continue(done)
    }
    /// To each of its places, whatever the budget says. No time slice ends, so it runs the same way each time, and each run has to get there.
    fn goes_to_each(&mut self, its: &Places) -> ControlFlow<()> {
        let Some(list) = &its.list else {
            let why = format!("its {} places are too many for a list", its.all);
            self.goes_wrong(&self.who(), &why);
            return ControlFlow::Break(());
        };
        for &place in list {
            if wrong!(APlaceIsLeftToChance) && !self.budget.has_room() {
                break;
            }
            self.stumbles(its, Spots::At(place))?;
            if self.missed.contains(&place) && !wrong!(AnyRunMayMiss) {
                let there = format!("{} at {}", self.program.name, its.name(Spots::At(place)));
                let lost = self.test.as_ref().map(|test| test.lost_its_cpu);
                let why = format!("{NEVER_GOT_THERE}: {}", lost.unwrap_or_default());
                self.goes_wrong(&there, &why);
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }
    /// The places that nobody has tried.
    fn leaves_out(&self, its: &Places) -> Left {
        let out = match its.list {
            Some(_) => self.missed.difference(&self.got_to).count() as u64,
            None => its.all.saturating_sub(self.got_to.len() as u64),
        };
        let of = match &its.list {
            Some(list) => list
                .iter()
                .filter(|place| self.together.has(**place))
                .count() as u64,
            None => its.all,
        };
        Left { out, of }
    }
    /// The same for the first place of each kind.
    fn leaves_out_kinds(&self, its: &Places) -> Left {
        let firsts = its.kinds.iter().map(|turns| turns.first);
        let ours: BTreeSet<_> = firsts.filter(|place| self.together.has(*place)).collect();
        Left {
            out: ours.difference(&self.got_to).count() as u64,
            of: ours.len() as u64,
        }
    }
    /// Where can it stumble? Until then, nothing happens to it.
    fn looks(&mut self) -> ControlFlow<(), Places> {
        let seed = self.chance.seed();
        let test = (self.test).get_or_insert_with(|| self.together.machine(self.cpus));
        if !self.slices_end {
            test.test().no_slice_ends()
        }
        match test.looks_at(self.program, self.what, seed) {
            Ok(places) => ControlFlow::Continue(places),
            Err(why) => {
                let there = format!("{}, and nothing happens to it", self.who());
                self.goes_wrong(&there, &why);
                ControlFlow::Break(())
            }
        }
    }
    fn stumbles(&mut self, its: &Places, place: Spots) -> ControlFlow<()> {
        // When a mistake is planted (or time is running out after a failure), the others needn't go on.
        if self.wrong.is_empty() && self.together.stops() {
            return ControlFlow::Break(());
        }
        let test = (self.test).get_or_insert_with(|| self.together.machine(self.cpus));
        if !self.slices_end {
            test.test().no_slice_ends()
        }
        let came = test.stumble(self.program, self.what, place, &mut self.budget);
        let (deepest, about) = (test.test().deepest(), test.about);
        self.together.went(deepest, || self.who());
        match came {
            Ok(came) => {
                *self.all.entry(came).or_insert(0) += 1;
                if let Spots::At(place) | Spots::From(place) = place {
                    let its = if came == Came::Missed {
                        &mut self.missed
                    } else {
                        &mut self.got_to
                    };
                    its.insert(place);
                    if !place.is_of_a_launch()
                        && let Err(why) = self.together.has_tried(self.cpus, came)
                    {
                        self.goes_wrong(&self.who(), &why);
                        return ControlFlow::Break(());
                    }
                }
            }
            Err(why) => {
                let name = self.program.name;
                let spot = its.spot(name, place, about).map(|spot| spot.to_string());
                let there = spot.unwrap_or_else(|| format!("{name} at {}", its.name(place)));
                let which = format!("this was {}, at {}", self.who(), its.name(place));
                self.goes_wrong(&there, &format!("{why}\n{which}"));
                if why.starts_with(HANGS_ON) || self.wrong.len() == Self::TOO_MANY {
                    return ControlFlow::Break(());
                }
                // Whatever is left in there, the next one shouldn't pay for it.
                self.test = None
            }
        }
        ControlFlow::Continue(())
    }
    fn who(&self) -> String {
        format!("{} on {} CPUs", self.program.name, self.cpus)
    }
    /// Each line says where that was. So other programs may speak at the same time, and a list may want any of the lines.
    fn goes_wrong(&mut self, there: &str, why: &str) {
        // `again` has a child that writes a 0 and no newline, and that is no part of the next line's words.
        let line = |line: &str| format!("{there}: {}", line.trim_start_matches('\0'));
        let what: Vec<_> = why.lines().map(line).collect();
        let what = what.join("\n");
        // At once, in case the rest takes too long.
        println!("{what}");
        self.wrong.push(what);
        self.together.any_wrong.store(true, Relaxed);
        if self.together.stops_at_first {
            self.together.is_wrong.store(true, Relaxed)
        }
    }
}
/// Says what is wrong with this program, for each place.
fn stumbles(
    program: &Program,
    what: Stumble,
    cpus: u32,
    budget: Budget,
    chance: Chance,
    together: &Together,
    spot: Option<&Spot>,
) -> Vec<String> {
    let begin = Instant::now();
    let name = program.name;
    let mut trial = Trial::new(program, what, cpus, budget, chance, together);
    if let ControlFlow::Continue(its) = trial.looks() {
        if its.all == 0 {
            let nowhere = match what {
                Stumble::NoMemory => "it has no place where memory may run out",
                Stumble::WaitOnce => "it has no place where a wait may take a while",
            };
            let there = spot.map_or(name.into(), Spot::to_string);
            trial.goes_wrong(&there, nowhere);
            return trial.wrong;
        }
        // Either way it has said what is wrong.
        // Whoever names a place wants to go there and nowhere else.
        let goes = spot.map_or(together.goes, |_| Goes::AsTimeAllows);
        let (ControlFlow::Continue(()) | ControlFlow::Break(())) = match goes {
            Goes::AsTimeAllows => trial.goes(&its, spot),
            Goes::ToEachPlace => trial.goes_to_each(&its),
        };
        println!(
            "{name} on {cpus} CPUs: {} places of {} kinds, {:?}, {:?}",
            its.all,
            its.kinds.len(),
            trial.all,
            begin.elapsed()
        );
        together.came_to_a_place(!trial.got_to.is_empty() || !trial.missed.is_empty());
        if goes == Goes::AsTimeAllows && has_time_for_all(together.only.as_deref()) {
            let left = trial.leaves_out(&its);
            let Left { out, of } = left;
            let way = match what {
                Stumble::NoMemory => "without memory",
                Stumble::WaitOnce => "with a wait that takes a while",
            };
            // Past what keeps the words of a test that passes: whoever asked for this case wants to know.
            let kinds = trial.leaves_out_kinds(&its);
            let of_kinds = format!("{} of {} kinds", kinds.out, kinds.of);
            writeln!(
                io::stderr(),
                "\n{LEFT_OUT}{out} of {of} places of {name}, and {of_kinds}, {way} on {cpus} CPUs"
            )
            .expect("our own stderr");
            // If something else is wrong, it has stopped there.
            if trial.wrong.is_empty()
                && !together.is_wrong.load(Relaxed)
                && let Err(why) = together
                    .is_enough(left)
                    .and_then(|()| match (&its.list, spot) {
                        (None, None) => together.knows_enough_kinds(kinds),
                        // All of its places are a must, or it went to a single one that a list names.
                        (Some(_), _) | (None, Some(_)) => Ok(()),
                    })
            {
                trial.goes_wrong(&trial.who(), &why)
            }
        }
    }
    trial.wrong
}
/// All that carrick can run of this share.
fn everywhere(what: Stumble, share: Share) {
    each_stumbles(what, Goes::AsTimeAllows, Some(share), || {
        let is_night = times() > 1;
        let mut cases =
            cases(|name| !NOT_YET.contains(&name) && (is_night || !AT_NIGHT.contains(&name)));
        // This one knows best what is wrong.
        cases.sort_by_key(|case| case.name != AGAIN);
        cases.into_iter().map(Who::Ours).collect()
    })
}
/// The programs that came with the places of threads, at each of these.
fn at_each_place_of_threads(what: Stumble) {
    each_stumbles(what, Goes::ToEachPlace, None, || {
        let its = cases(|name| {
            let has_lost_it =
                name == "execve_threads-fails-in-turns" && wrong!(AProgramLosesItsMark);
            OF_THREADS.contains(&name) && !NOT_YET.contains(&name) && !has_lost_it
        });
        // Or chance decides about all of its places, and nobody would notice. The last two stand for the cases without `turns`, which
        // compute for too long.
        for name in [
            "first_thread",
            "first_mutex-briefly",
            "lent",
            "execve_threads-takes-turns",
            "execve_threads-fails-in-turns",
        ] {
            let is_there = its.iter().any(|case| case.name == name);
            assert!(is_there, "{name} doesn't go to each place")
        }
        its.into_iter().map(Who::Ours).collect()
    })
}
/// Who stumbles.
enum Who {
    /// One of our own programs. It's read when its turn comes, and never if something has gone wrong before.
    Ours(Case),
    InAnImage(Box<Program>),
}
impl Who {
    fn name(&self) -> &'static str {
        match self {
            Who::Ours(case) => case.name,
            Who::InAnImage(program) => program.name,
        }
    }
    fn with<R>(&self, does: impl FnOnce(&Program) -> R) -> R {
        match self {
            Who::Ours(case) => does(&Program::new(case)),
            Who::InAnImage(program) => does(program),
        }
    }
}
/// Each program stumbles on one CPU and on two, or only on as many as it can run on.
///
/// If several tests share these programs, this one has only its `share`. Each program does as much as if one test had them all.
fn each_stumbles(
    what: Stumble,
    goes: Goes,
    share: Option<Share>,
    all: impl FnOnce() -> Vec<Who> + Send + 'static,
) {
    // All places of one program take as long as they take. If one of its runs hangs, `HANGS` ends that long before.
    let as_long_as = if env::var_os(ALONE).is_some() { 4 } else { 1 };
    alone(LIMIT * times() * as_long_as, move || {
        let seed = seed();
        println!("CARRICK_SEED={seed}");
        // What a CPU does by itself differs from one model to the next (#5482).
        println!("on {}", cpus::name().expect("its name"));
        let all = all();
        let each = all.iter();
        let mut all: Vec<_> = each
            .flat_map(|who| [(who, 1), (who, 2)])
            .filter(|(who, cpus)| {
                let not_on = if *cpus == 1 { &ON_TWO } else { &ON_ONE };
                !not_on.contains(&who.name()) && (*cpus == 1 || goes == Goes::AsTimeAllows)
            })
            .collect();
        let programs = all.len();
        all.retain(|(who, _)| share.is_none_or(|share| Share::with(who.name()) == share));
        let (only, spot) = asked_spot();
        // What is left is for the last run, and for what the test says in the end.
        let limit = (LIMIT * times() * as_long_as).time();
        let together = Together {
            only,
            goes,
            part: asked_part(),
            stops_at_first: named::plants_one(),
            until: Some(Instant::now() + limit * 3 / 4),
            ..Together::default()
        };
        if let Some(only) = &together.only {
            println!("{CASE} is {only:?}, so no other case runs")
        }
        assert!(
            all.iter().any(|(who, _)| together.runs(who.name())),
            "{CASE} is {:?}, and this test has no such case",
            together.only
        );
        let wrong = side_by_side(&all, |i, &(who, cpus)| {
            if !together.runs(who.name()) {
                return (who.name(), false, false, Vec::new());
            }
            if together.stops() {
                return (who.name(), false, true, Vec::new());
            }
            // So the seed says it all, whoever comes first.
            let chance = Chance(seed.wrapping_add(i as u64));
            let budget = Budget::of_one_in(programs);
            let its = who.with(|program| {
                stumbles(
                    program,
                    what,
                    cpus,
                    budget,
                    chance,
                    &together,
                    spot.as_ref(),
                )
            });
            (who.name(), true, false, its)
        });
        for (cpus, Went { tried, missed }) in &*together.went.lock().expect("nobody panics with it")
        {
            println!("on {cpus} CPUs {missed} of {tried} runs never got to their place")
        }
        let (often, of) = *together.only_often.lock().expect("nobody panics with it");
        if goes == Goes::AsTimeAllows && together.only.is_none() {
            // Nobody has to mend that. But whoever reads it knows what a green run says, and what it doesn't.
            writeln!(
                io::stderr(),
                "\n{often} of {of} programs, each on one CPU or two, came to no single place. They only stumbled often"
            )
            .expect("our own stderr")
        }
        let (deepest, who) = &*together.deepest.lock().expect("nobody panics with it");
        println!("the deepest stack: {deepest} bytes, in {who}");
        if together.stops_at_first {
            let mut wrong: Vec<_> = wrong.into_iter().flat_map(|(_, _, _, its)| its).collect();
            // If somebody has gone wrong, the others have stopped, and then these aren't all.
            if wrong.is_empty() {
                wrong.extend(together.says_of_all().err())
            }
            assert!(wrong.is_empty(), "{} places: {wrong:#?}", wrong.len());
        } else {
            let mut ran = BTreeSet::new();
            let mut skipped = BTreeSet::new();
            let mut failed = Vec::new();
            for (name, did_run, was_skipped, its) in wrong {
                if did_run {
                    ran.insert(name);
                } else if was_skipped {
                    skipped.insert(name);
                }
                for why in its {
                    failed.push((name, why));
                }
            }
            let untried = skipped.difference(&ran).count();
            if let Some(summary) = named::wrong_cases(&failed, untried) {
                panic!("{summary}");
            }
            if let Err(why) = together.says_of_all() {
                panic!("{why}");
            }
        }
        let part = together.only.as_deref();
        if let Some(words) = part.and_then(|case| only_a_part(together.part, case)) {
            writeln!(io::stderr(), "\n{words}").expect("our own stderr")
        }
    })
}
/// Does this for each, on as many machines at once as the host has CPUs for. A Mac's process has one machine at a time.
fn side_by_side<T: Sync, R: Send>(all: &[T], each: impl Fn(usize, &T) -> R + Sync) -> Vec<R> {
    let cpus = thread::available_parallelism().map_or(1, usize::from);
    let machines = if cfg!(target_os = "macos") {
        1
    } else {
        cpus.div_ceil(2)
    };
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::new());
    let work = || {
        while let i = next.fetch_add(1, Relaxed)
            && let Some(one) = all.get(i)
        {
            let did = each(i, one);
            done.lock().expect("nobody panics with it").push(did)
        }
    };
    thread::scope(|scope| {
        for _ in 0..machines {
            scope.spawn(work);
        }
    });
    done.into_inner().expect("nobody panicked")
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
    everywhere(Stumble::NoMemory, Share::First)
}
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn memory_may_run_out_anywhere_in_slice_4() {
    everywhere(Stumble::NoMemory, Share::Slice4)
}
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn memory_may_run_out_anywhere_since_slice_5() {
    everywhere(Stumble::NoMemory, Share::Since5)
}
/// The same at each place of the programs that came with the places of threads.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn each_place_of_threads_may_lack_memory() {
    at_each_place_of_threads(Stumble::NoMemory)
}
/// The same for a wait that takes a while: [`every_wait_may_take_a_while`].
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn each_wait_of_threads_may_take_a_while() {
    at_each_place_of_threads(Stumble::WaitOnce)
}
/// A path wants a place, and so does each link, an open file, its number, and every part of a program that comes from a file.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_program_from_an_image_stumbles() {
    for what in [Stumble::NoMemory, Stumble::WaitOnce] {
        each_stumbles(what, Goes::AsTimeAllows, None, || {
            Program::in_their_images(&FROM_AN_IMAGE)
        })
    }
}
/// It needs a build with planted mistakes too.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn a_program_of_an_official_image_stumbles() {
    for what in [Stumble::NoMemory, Stumble::WaitOnce] {
        each_stumbles(what, Goes::AsTimeAllows, None, || {
            Program::in_their_images(&SOMEBODY_ELSES)
        })
    }
}
/// The test above only runs if somebody asks for it. So this one says if a demonstration is missing there.
#[test]
fn whichever_demonstration_runs_stumbles_too() {
    let of = |all: &[&'static str]| -> Vec<_> {
        let all = all.iter().copied();
        all.filter(|name| name.ends_with("-demonstration"))
            .collect()
    };
    assert_eq!(
        of(&SOMEBODY_ELSES),
        of(&RUN_ALREADY),
        "`SOMEBODY_ELSES`, and what runs already"
    )
}
/// Chance has no say in where a planted mistake shows: its list does, with a program and what that is about there (#5101).
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_named_place_is_the_only_one() {
    alone(LIMIT, || {
        let again = cases(|name| name == AGAIN);
        let program = Program::new(again.first().expect("there is one"));
        let goes = |words: &str, seed| {
            let together = Together::default();
            let mut trial = Trial {
                program: &program,
                what: Stumble::NoMemory,
                cpus: 1,
                slices_end: true,
                test: None,
                budget: Budget::of_one_in(1),
                chance: Chance(seed),
                all: BTreeMap::new(),
                got_to: BTreeSet::new(),
                missed: BTreeSet::new(),
                wrong: Vec::new(),
                together: &together,
            };
            let ControlFlow::Continue(its) = trial.looks() else {
                panic!("nothing happens to it: {:?}", trial.wrong)
            };
            let spot = Spot::of(words).expect("a place");
            let is_on = trial.goes(&its, Some(&spot)).is_continue();
            assert_eq!(is_on, trial.wrong.is_empty());
            println!("{words}: {:?}", trial.all);
            (trial.all, trial.wrong)
        };
        // Everywhere it would also be one place of so many, and in the launch, which has a name of its own.
        let (once, wrong) = goes("again at Clone", 0);
        assert_eq!(wrong, [""; 0]);
        let is_elsewhere = [Came::Often, Came::NotStarted].map(|came| once.contains_key(&came));
        assert_eq!(is_elsewhere, [false; 2], "it went elsewhere: {once:?}");
        assert!(once.contains_key(&Came::Refused), "{once:?}");
        // The same places with another seed, and if what comes after each of them has no memory either.
        let runs = |came: BTreeMap<Came, u32>| came.into_values().sum::<u32>();
        let these = runs(once);
        for (words, seed) in [("again at Clone", 1), ("again from Clone on", 0)] {
            let (came, wrong) = goes(words, seed);
            assert_eq!(wrong, [""; 0]);
            assert_eq!(runs(came), these, "chance has a say in it: {words}")
        }
        // It never waits for a signal.
        let (_, wrong) = goes("again at RtSigsuspend", 0);
        assert_eq!(wrong, ["again at RtSigsuspend: it never comes there"])
    })
}
/// If a run misses its place, whoever looks for the cause reads these three numbers first.
#[test]
fn a_miss_says_how_a_cpu_was_lost() {
    let mut counts = [0; Count::ALL];
    let mut lost = |slices, otherwise, old_entries| {
        counts[Count::SliceEnd as usize] = slices;
        counts[Count::Preempted as usize] = otherwise;
        counts[Count::StaleRefusal as usize] = old_entries;
        LostItsCpu::of(&counts)
    };
    let before = lost(1, 2, 3);
    let says = lost(4, 7, 11).since(before).to_string();
    assert_eq!(
        says,
        "a thread lost its CPU 3 times as its slice ended, and 5 times otherwise. A CPU refused something by an old entry 8 times"
    )
}
/// Four threads of `execve_crowd` compute without a call. So with one CPU the others only get on because slices end, and a run of it always
/// has some to note. The next program is alone, and has none.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_run_notes_how_it_lost_its_cpu() {
    alone(LIMIT, || {
        let mut test = Stumbles::new(1);
        let mut lost_in = |name: &str| {
            let one = cases(|its| its == name);
            let program = Program::new(one.first().expect("there is one"));
            let ran = test.run(&program, Stumble::NoMemory, Spots::Nowhere { seed: 0 });
            ran.unwrap_or_else(|why| panic!("{name}: {why}"));
            test.lost_its_cpu.slices
        };
        let [busy, alone] = ["execve_crowd", "hello"].map(&mut lost_in);
        assert!(busy > 0, "a run has lost its CPU and doesn't note it");
        assert_eq!(alone, 0, "slices that ended in the run before count again")
    })
}
/// Each place is gone to, also if the program's budget is gone. And if a run never gets to its place, that is wrong.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn whoever_misses_a_place_of_threads_is_wrong() {
    alone(LIMIT, || {
        let one = cases(|name| name == "lent-wakes");
        let program = Program::new(one.first().expect("there is one"));
        for what in [Stumble::NoMemory, Stumble::WaitOnce] {
            let together = Together {
                goes: Goes::ToEachPlace,
                ..Together::default()
            };
            let nothing = || Budget(0);
            let mut trial = Trial::new(&program, what, 1, nothing(), Chance(0), &together);
            let ControlFlow::Continue(mut its) = trial.looks() else {
                panic!("nothing happens to it: {:?}", trial.wrong)
            };
            let went = trial.goes_to_each(&its);
            assert!(went.is_continue(), "{:?}", trial.wrong);
            let list = its.list.as_ref().expect("it has few places");
            let left: Vec<_> = (list.iter())
                .filter(|place| !trial.got_to.contains(place))
                .collect();
            assert!(left.is_empty(), "chance decides about {left:?}");
            // The program has far fewer threads.
            its.list = Some(vec![Place {
                who: 1_000,
                errand: 1,
                step: 0,
            }]);
            // Its machine goes with it. A process on a Mac has only one.
            drop(trial);
            let mut trial = Trial::new(&program, what, 1, nothing(), Chance(0), &together);
            let went = trial.goes_to_each(&its);
            assert!(went.is_break(), "nobody minds that no run got there");
            assert_eq!(trial.wrong.len(), 1, "{:?}", trial.wrong);
            let why = format!("{NEVER_GOT_THERE}: {}", LostItsCpu::default());
            assert!(trial.wrong[0].ends_with(&why), "{:?}", trial.wrong)
        }
    })
}
/// Once a program has gone wrong, nobody waits long for the others. A mistake can let one run for ever, and then this test would
/// take minutes to say what it knows after a second.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn nobody_waits_beside_a_mistake() {
    alone(LIMIT, || {
        let all = Program::all(|name| name == AGAIN);
        let [program] = &all[..] else {
            panic!("there is one `{AGAIN}`")
        };
        let together = Together::default();
        let mut test = together.machine(1);
        let its = test.looks_at(program, Stumble::NoMemory, 0);
        let its = its.unwrap_or_else(|why| panic!("nothing happens to it: {why}"));
        let mut faults = (its.kinds.iter()).filter(|turns| turns.kind.doing == Doing::Fault);
        let first = faults.next().expect("it touches a page").first;
        together.is_wrong.store(true, Relaxed);
        // It lacks a page and waits for somebody who ends it, and nobody will.
        let place = Spots::Late(first);
        let ran = test.stumble(program, Stumble::NoMemory, place, &mut Budget::of_one_in(1));
        let why = ran.expect_err("it can't end").to_string();
        assert!(why.contains("nobody waited for its end"), "{why}")
    })
}
/// There is no memory for a page of a child, and before the child can end for that, a signal has ended it. Its parent can't tell.
/// In `carries` that happens by chance too (#4908).
///
/// In `kills`, "a child that waits" forks, and its own child tells process 1 that all is ready. Only then does the signal come. If
/// the first child lacks a page right after its fork, it waits there for the signal, so no time decides about that. Only if it's
/// slower on its way there than its child, process 1 and the signal together, the run says nothing, and there's another one.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_signal_may_come_before_the_end() {
    const TRIES: u32 = 40;
    /// The first thing that this thread wants after its fork. No page takes as many steps as a fork.
    fn after_its_fork(who: u32, list: &[Place]) -> Option<Place> {
        let its = || list.iter().filter(|place| place.who == who);
        let fork = its().max_by_key(|place| place.step)?.errand;
        its().find(|place| place.errand > fork).copied()
    }
    alone(LIMIT, || {
        let all = Program::all(|name| name == "kills");
        let [program] = &all[..] else {
            panic!("there is one `kills`")
        };
        let mut test = Stumbles::new(2);
        // Process 1 makes six children for each signal, one after another, and the third one makes one of its own.
        for (signal, who) in [("SIGTERM", 4), ("SIGKILL", 11)] {
            let mut in_vain = Vec::new();
            let came_first = (0..TRIES).any(|_| {
                let its = test.looks_at(program, Stumble::NoMemory, 0);
                let its = its.unwrap_or_else(|why| panic!("nothing happens to it: {why}"));
                let place = after_its_fork(who, &its.list.expect("it has few places"));
                let came = place.map_or(Ok(Came::Missed), |place| {
                    let budget = &mut Budget::of_one_in(1);
                    test.stumble(program, Stumble::NoMemory, Spots::Late(place), budget)
                });
                let came = came.unwrap_or_else(|why| panic!("{signal}: {why}"));
                // If its parent copies a page first, the child has a fault less before its fork. So the fork itself may have the
                // name of this place, and it's refused.
                assert!(
                    matches!(came, Came::EndedBefore | Came::Missed | Came::Refused),
                    "{signal} should have come first, and it was {came:?}"
                );
                if came != Came::EndedBefore {
                    in_vain.push(came)
                }
                came == Came::EndedBefore
            });
            assert!(came_first, "{signal} never came first: {in_vain:?}");
            println!("{signal} came first, and before that {in_vain:?}")
        }
    })
}
/// A handler's frame lies in two new pages, and there is no memory for something that the first one needs, or the second. Then nothing
/// is left of either. When the second one is missing, the first one is in use, and what it took doesn't go back unused.
///
/// The edge between the pages is one of 2 MiB, so both need the same things. On arm64 the frame has a third page between them: it is longer
/// than a page, and only 256 bytes of it are behind the edge. The rule for all programs allows a few pieces of the heap,
/// which nobody counts as they go back. Here each number is known, so a note of the kernel's that is too kind shows too.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_handlers_frame_may_lack_either_page() {
    alone(LIMIT, || {
        let all = Program::all(|name| name == "frame_over_pages");
        let [program] = &all[..] else {
            panic!("there is one `frame_over_pages`")
        };
        let mut test = Stumbles::new(1);
        let its = test.looks_at(program, Stumble::NoMemory, 0);
        let its = its.unwrap_or_else(|why| panic!("nothing happens to it: {why}"));
        let list = its.list.as_ref().expect("it has few places");
        let (mut pages, mut wrong) = (BTreeMap::<u32, Vec<Missing>>::new(), Vec::new());
        for &place in list.iter().filter(|place| !place.is_of_a_launch()) {
            let ran = test.run(program, Stumble::NoMemory, Spots::At(place));
            let ran = ran.unwrap_or_else(|why| panic!("{}: {why}", its.name(Spots::At(place))));
            if ran
                .notes
                .last()
                .is_none_or(|note| note.what != Noted::NoFrame)
            {
                continue;
            }
            let nothing_is_left = test.leaves_nothing();
            if let Err(why) = nothing_is_left.and_then(|()| ran.follows_from(program)) {
                wrong.push(format!("{}: {why}", its.name(Spots::At(place))));
                break;
            }
            // If it's `None`, that is the room in which the kernel writes a frame first.
            if let Some(missing) = ran.missing {
                let begins = place.step - missing.came;
                pages.entry(begins).or_default().push(missing)
            }
        }
        assert_eq!(wrong, [""; 0], "a handler's frame");
        // The two pieces and two frames that a page needs beside its own frame. The second and the fourth to come are frames.
        let each = [(0, 0), (1, 0), (2, 1), (3, 1), (4, 2)];
        let each = each.map(|(came, unused)| Missing { came, unused });
        // The one between them is in the same 2 MiB as the first, so its tables are there, and it needs only its own frame.
        let between = &each[..1];
        let want = if cfg!(target_arch = "aarch64") {
            vec![&each[..], between, &each]
        } else {
            vec![&each[..], &each]
        };
        let pages: Vec<_> = pages.into_values().collect();
        assert_eq!(
            pages, want,
            "what had come for each page, one after the other, and what of it went back"
        )
    })
}
/// Nobody needs a frame that came for the first page, and it goes back, but that says nothing about the second. A program does this only if
/// another CPU makes the same table meanwhile, so the kernel's notes are made here without a program.
#[test]
#[cfg(carrick_planted)]
fn an_unused_frame_counts_for_its_own_page() {
    use carrick_wire::{Errand, ForAPage, stumble_by};
    carrick_bare::alone(LIMIT, || {
        // SAFETY: it has only atomic numbers, and each may be 0.
        let here: &'static Stumbling = Box::leak(Box::new(unsafe { std::mem::zeroed() }));
        stumble_by(here);
        let lacks = Place {
            who: 1,
            errand: 1,
            step: 3,
        };
        here.begin(Stumble::NoMemory, Spots::At(lacks));
        let errand = Errand::new();
        errand.is(Doing::Fault);
        let page = |lacks: [bool; 2]| {
            errand.for_a_page(ForAPage::Begins);
            assert_eq!([(); 2].map(|()| errand.stumbles(Stumble::NoMemory)), lacks);
            errand.for_a_page(ForAPage::AFrameIsUnused);
            errand.for_a_page(ForAPage::Ends)
        };
        page([false, false]);
        assert_eq!(here.missing(), None, "the first page lacks nothing");
        page([false, true]);
        let missing = Missing { came: 1, unused: 1 };
        assert_eq!(here.missing(), Some(missing), "the second page alone");
    })
}
/// There is no memory for a part of a fork, and before the fork can say so, somebody else ends its process: a kill, or the `execve` of
/// another thread. So the call never answers. That happens by chance too, and then the kernel has to say that this may come of it.
///
/// The fork stays at the place where it lacks something until the kill has come, so no time decides about that. Where it makes its own
/// things, before and after it copies the memory, it doesn't stay, and says ENOMEM as always.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_fork_without_memory_may_die_before_its_answer() {
    /// No page takes as many steps, and every fork takes more.
    const A_PAGE: u32 = 12;
    alone(LIMIT, || {
        let all = Program::all(|name| name == AGAIN);
        let [program] = &all[..] else {
            panic!("there is one `{AGAIN}`")
        };
        let mut test = Stumbles::new(1);
        let its = test.looks_at(program, Stumble::NoMemory, 0);
        let its = its.unwrap_or_else(|why| panic!("nothing happens to it: {why}"));
        let list = its.list.as_ref().expect("it has few places");
        let fork = list
            .iter()
            .find(|place| !place.is_of_a_launch() && place.step > A_PAGE);
        let fork = *fork.expect("it forks");
        let its_places =
            (list.iter()).filter(|place| (place.who, place.errand) == (fork.who, fork.errand));
        let mut all = BTreeMap::new();
        for &place in its_places {
            let ran = test.killed_at(program, Stumble::NoMemory, place);
            let came = ran.and_then(|ran| {
                test.leaves_nothing()?;
                ran.came()
            });
            let came = came.unwrap_or_else(|why| panic!("{}: {why}", its.name(Spots::Late(place))));
            *all.entry(came).or_insert(0) += 1
        }
        println!("what came of it: {all:?}");
        assert!(
            all.contains_key(&Came::EndedBefore),
            "no fork has died before its answer: {all:?}"
        )
    })
}
/// `clone` writes the child's number into its caller's memory once it has a child (`CLONE_PARENT_SETTID`), and there may be no memory for
/// that page. Then the caller is ended without answering the call (#5105).
///
/// Chance seldom finds such a place. It comes last in its `clone`, so this goes to the last place of each `clone` of glibc's.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_clone_may_end_its_caller() {
    /// No page takes as many steps, and every `clone` takes more.
    const A_PAGE: u32 = 12;
    alone(LIMIT, || {
        let all = Program::all(|name| name == "forks_like_glibc");
        let [program] = &all[..] else {
            panic!("there is one `forks_like_glibc`")
        };
        let mut test = Stumbles::new(1);
        let its = test.looks_at(program, Stumble::NoMemory, 0);
        let its = its.unwrap_or_else(|why| panic!("nothing happens to it: {why}"));
        let list = its.list.as_ref().expect("it has few places");
        let errands = list.iter().map(|&place| ((place.who, place.errand), place));
        let mut last = BTreeMap::new();
        for (errand, place) in errands.filter(|(_, place)| place.step > A_PAGE) {
            last.insert(errand, place);
        }
        let mut all = BTreeMap::new();
        for place in last.into_values().map(Spots::At) {
            let budget = &mut Budget::of_one_in(1);
            let came = test.stumble(program, Stumble::NoMemory, place, budget);
            let came = came.unwrap_or_else(|why| panic!("{}: {why}", its.name(place)));
            *all.entry(came).or_insert(0) += 1
        }
        println!("what came of it: {all:?}");
        assert!(
            all.contains_key(&Came::Ended),
            "no `clone` has ended its caller"
        )
    })
}
/// Whatever the kernel takes, it has asked for at some place. Otherwise the test above would never try what happens without it.
///
/// A launch has buffers of several pages, and each of them is one place. So this compares twice as many rounds with so many, and
/// what every launch takes isn't in it.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn whatever_is_taken_has_a_place() {
    alone(LIMIT, || {
        let mut test = Stumbles::new(1);
        let costs = slice_2(host()).filter(|case| case.program == "costs");
        for case in costs {
            let [what, rounds, pages @ ..] = case.args else {
                panic!("`costs` wants to know what, and how often")
            };
            let rounds: u64 = rounds.parse().expect("a number");
            let [some, twice] = [rounds, 2 * rounds].map(|rounds| {
                let rounds = rounds.to_string();
                let args: Vec<_> = [*what, &rounds]
                    .into_iter()
                    .chain(pages.iter().copied())
                    .collect();
                let program = Program {
                    launch: launch(case.spec(), &args),
                    ..Program::new(case)
                };
                let before = test.taken();
                let its = test.looks_at(&program, Stumble::NoMemory, 0);
                [its.expect("it is as on Linux").all, test.taken() - before]
            });
            let [places, taken] = [0, 1].map(|n| twice[n] - some[n]);
            println!("{rounds} rounds more of {what}: {places} places, and {taken} things");
            assert_eq!(
                places, taken,
                "{what}: something was taken, and nobody had asked"
            );
        }
    })
}
/// Chance may choose the places of a program among all the others. Of one that runs alone, all of them count.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_program_alone_stumbles_at_every_place() {
    alone(LIMIT, || {
        let hello = Program::new(&Case::plain("hello"));
        let [all, some] = [Some("hello".to_owned()), None].map(|only| {
            let together = Together {
                only,
                ..Together::default()
            };
            // It has no time for more than what it must do.
            let (budget, chance) = (Budget(0), Chance(0));
            let mut trial = Trial::new(&hello, Stumble::WaitOnce, 1, budget, chance, &together);
            let ControlFlow::Continue(its) = trial.looks() else {
                panic!("nothing happens to it: {:?}", trial.wrong)
            };
            let its_end = trial.goes_through(&its);
            assert!(its_end.is_continue(), "{:?}", trial.wrong);
            let often = trial.all.get(&Came::Often).copied().unwrap_or(0);
            let runs = trial.all.values().sum::<u32>() - often;
            println!("{runs} runs for {} places, {:?}", its.all, trial.all);
            u64::from(runs) == its.all
        });
        assert!(all, "it has left some out");
        assert!(!some, "without time, it should have");
    })
}
/// A program may have more places than the kernel can list. Then chance chose all of them, and a run alone could end without a single one. Now it
/// goes to the first place of each kind, whether there is time or not.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_program_alone_stumbles_at_each_kind_of_place() {
    alone(LIMIT, || {
        let hello = Program::new(&Case::plain("hello"));
        for (only, want) in [(Some("hello".to_owned()), true), (None, false)] {
            let together = Together {
                only,
                ..Together::default()
            };
            let (budget, chance) = (Budget(0), Chance(0));
            let mut trial = Trial::new(&hello, Stumble::WaitOnce, 1, budget, chance, &together);
            let ControlFlow::Continue(its) = trial.looks() else {
                panic!("nothing happens to it: {:?}", trial.wrong)
            };
            let its = Places { list: None, ..its };
            let its_end = trial.goes_through(&its);
            assert!(its_end.is_continue(), "{:?}", trial.wrong);
            let has_all = (its.kinds.iter()).all(|turns| trial.got_to.contains(&turns.first));
            assert_eq!(has_all, want, "it has tried the first place of each kind")
        }
    })
}
/// If a run alone has no time for what is a must, it says so, and isn't green: each kind, or each place if there is a list.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_run_alone_says_that_its_time_is_over() {
    alone(LIMIT, || {
        let hello = Program::new(&Case::plain("hello"));
        for has_list in [false, true] {
            let together = Together {
                only: Some("hello".to_owned()),
                until: Some(Instant::now()),
                ..Together::default()
            };
            let (budget, chance) = (Budget(0), Chance(0));
            let mut trial = Trial::new(&hello, Stumble::WaitOnce, 1, budget, chance, &together);
            let ControlFlow::Continue(mut its) = trial.looks() else {
                panic!("nothing happens to it: {:?}", trial.wrong)
            };
            its.list = its.list.filter(|_| has_list);
            let its_end = trial.goes_through(&its);
            assert!(its_end.is_break(), "it goes on past its time");
            let says = trial.wrong.concat();
            assert!(says.contains("time is over after 0 of"), "{says}")
        }
    })
}
/// `carries` has 4,000 places in one run and 300,000 in the next. If it had a list whenever there are few enough, luck would say whether a run
/// alone goes to the first place of each of 184 kinds, or to 4,000 places in half an hour.
#[test]
fn luck_does_not_say_what_is_a_must() {
    const MOST: u64 = Stumbles::SOME;
    for (name, few) in [("hello", true), ("carries", false)] {
        let has_list = [MOST, MOST + 1].map(|places| lists(name, places, MOST));
        assert_eq!(
            has_list,
            [few, false],
            "{name}: with a few places less it would have to go to all of them"
        )
    }
}
/// A run alone that got to none of its kinds of places says nothing about the program, so it isn't green.
#[test]
fn a_run_alone_gets_to_some_kinds() {
    let together = Together::default();
    let is_enough = |out| {
        let left = Left { out, of: 40 };
        together.knows_enough_kinds(left).is_ok()
    };
    assert!(is_enough(0) && is_enough(30));
    assert!(
        !is_enough(31) && !is_enough(40),
        "a run passes that got to no kind of place"
    )
}
/// Most runs of a part may miss their place if the threads come in another order each time. But nearly all of them say nothing any more.
#[test]
fn a_part_gets_to_some_of_its_places() {
    let of = |part| Together {
        part,
        ..Together::default()
    };
    let is_enough = |part, out| of(part).is_enough(Left { out, of: 400 }).is_ok();
    let part = Part::OneOf { this: 1, of: 12 };
    assert!(is_enough(part, 0) && is_enough(part, 300));
    assert!(
        !is_enough(part, 301) && !is_enough(part, 400),
        "a part passes that has missed nearly all"
    );
    assert!(is_enough(Part::All, 301), "it isn't about parts")
}
/// Each part of a run alone tries its share, and together they try each place once. A place that is in none would never be tried again.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn the_parts_of_a_case_are_all_its_places() {
    const PARTS: usize = 4;
    alone(LIMIT, || {
        let hello = Program::new(&Case::plain("hello"));
        let tries = |part| {
            let together = Together {
                only: Some("hello".to_owned()),
                part,
                ..Together::default()
            };
            let (budget, chance) = (Budget(0), Chance(0));
            let mut trial = Trial::new(&hello, Stumble::WaitOnce, 1, budget, chance, &together);
            let ControlFlow::Continue(its) = trial.looks() else {
                panic!("nothing happens to it: {:?}", trial.wrong)
            };
            let its_end = trial.goes_through(&its);
            assert!(its_end.is_continue(), "{:?}", trial.wrong);
            let all = its.list.expect("it has few places");
            let has: BTreeSet<_> = trial.got_to.union(&trial.missed).copied().collect();
            (
                all.into_iter().collect::<BTreeSet<_>>(),
                has,
                trial.all.get(&Came::Often).copied(),
            )
        };
        let (all, whole, often) = tries(Part::All);
        assert_eq!(all, whole);
        let mut left = all.clone();
        let mut often_in_parts = 0;
        for this in 1..=PARTS {
            // With one CPU and one thread, each run comes to the same places.
            let (its_all, has, often) = tries(Part::OneOf { this, of: PARTS });
            assert_eq!(its_all, all, "it has the same places each time");
            assert!(!has.is_empty() && has.len() < all.len(), "it's no part");
            for place in &has {
                assert!(left.remove(place), "two parts try {place}")
            }
            often_in_parts += often.unwrap_or(0)
        }
        assert!(left.is_empty(), "nobody has tried these: {left:?}");
        assert_eq!(Some(often_in_parts), often, "runs that stumble often")
    })
}
/// A part promises to try each place of its list. If the kernel has no list of them, chance would find a few, and each part would pass.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_part_without_a_list_is_wrong() {
    alone(LIMIT, || {
        let hello = Program::new(&Case::plain("hello"));
        let together = Together {
            only: Some("hello".to_owned()),
            part: Part::OneOf { this: 1, of: 4 },
            ..Together::default()
        };
        let mut trial = Trial::new(
            &hello,
            Stumble::NoMemory,
            1,
            Budget(0),
            Chance(0),
            &together,
        );
        let ControlFlow::Continue(its) = trial.looks() else {
            panic!("nothing happens to it: {:?}", trial.wrong)
        };
        let without = Places { list: None, ..its };
        let its_end = trial.goes_through(&without);
        assert!(its_end.is_break(), "a part passes without its places");
        assert!(
            trial
                .wrong
                .concat()
                .contains("more than the kernel can list")
        )
    })
}
/// Where a program misses its place depends on which of its threads was faster. That may say something about the names of all programs, and
/// nothing about those of one.
#[test]
fn a_program_alone_may_miss_many_places() {
    let says = |only: Option<&str>, missed| {
        let together = Together {
            only: only.map(str::to_owned),
            ..Together::default()
        };
        // On one CPU everybody gets there, before and after this.
        let gets_there =
            || (0..Together::SOME).try_for_each(|_| together.has_tried(1, Came::Queued));
        gets_there()?;
        let mut runs = (0..Together::SOME).map(|run| match run < missed {
            true => Came::Missed,
            false => Came::Queued,
        });
        runs.try_for_each(|came| together.has_tried(2, came))?;
        gets_there()?;
        together.says_of_all()
    };
    const ALL: u32 = Together::SOME;
    let most = ALL / Together::ONE_IN;
    let alone = Some("no_new_privs");
    assert_eq!(
        says(alone, most + 1),
        Ok(()),
        "its threads came in a rare order"
    );
    let none = says(alone, ALL);
    none.expect_err("on two CPUs nobody gets to any place, and one CPU hides it");
    assert_eq!(says(None, most), Ok(()));
    says(None, most + 1).expect_err("the names are no good");
}
/// Whoever comes first may have names from a rare run. That says nothing about all.
#[test]
fn the_first_program_does_not_speak_for_all() {
    const FIRST: u32 = Together::SOME;
    let says = |missed_by_the_first, missed_by_others| {
        let together = Together::default();
        for (runs, missed) in [(FIRST, missed_by_the_first), (3 * FIRST, missed_by_others)] {
            for run in 0..runs {
                let came = if run < missed {
                    Came::Missed
                } else {
                    Came::Queued
                };
                together.has_tried(2, came)?
            }
        }
        together.says_of_all()
    };
    let most = 4 * FIRST / Together::ONE_IN;
    assert_eq!(says(FIRST - 1, 0), Ok(()), "only the first one missed any");
    assert_eq!(says(FIRST - 1, most + 1 - FIRST), Ok(()));
    says(FIRST - 1, most + 2 - FIRST).expect_err("the names are no good");
    says(FIRST, 0).expect_err("nobody has got to any place by now");
}
/// Without a planted mistake, one failing program doesn't stop the rest of the test from running,
/// so two failing programs are both named; unless the test's time budget is already over (so a
/// hanging kernel doesn't blow the limit).
#[test]
fn a_failing_program_does_not_stop_the_others() {
    let together = Together {
        stops_at_first: false,
        until: Some(Instant::now() + Duration::from_secs(60)),
        ..Together::default()
    };
    let mut wrong = Vec::new();
    for (name, why) in [
        ("first", "first failure\ndetail"),
        ("second", "second failure"),
    ] {
        if together.stops() {
            break;
        }
        wrong.push((name, why));
        together.any_wrong.store(true, Relaxed);
    }
    let summary = named::wrong_cases(&wrong, 0).expect("both failures are reported");
    assert!(
        summary.contains("first") && summary.contains("second"),
        "after one program fails, the others still run: {summary}"
    );

    // With a planted mistake, `is_wrong` is set and the test stops immediately.
    let planted = Together {
        stops_at_first: true,
        until: Some(Instant::now() + Duration::from_secs(60)),
        ..Together::default()
    };
    planted.any_wrong.store(true, Relaxed);
    planted.is_wrong.store(true, Relaxed);
    assert!(planted.stops(), "a planted run stops at the first failure");

    // Once time is over after a failure, no more programs start.
    let past = Instant::now().checked_sub(Duration::from_secs(1));
    let late = Together {
        stops_at_first: false,
        until: past,
        ..Together::default()
    };
    assert!(
        !late.stops(),
        "a green run never skips programs just because time is tight"
    );
    late.any_wrong.store(true, Relaxed);
    assert!(
        late.stops(),
        "after a failure, an expired budget stops starting more programs"
    );
}
/// Each time a thread queues for what is there, and goes on only once others have run. No program can tell.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn every_wait_may_take_a_while() {
    everywhere(Stumble::WaitOnce, Share::First)
}
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn every_wait_may_take_a_while_in_slice_4() {
    everywhere(Stumble::WaitOnce, Share::Slice4)
}
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn every_wait_may_take_a_while_since_slice_5() {
    everywhere(Stumble::WaitOnce, Share::Since5)
}
/// A program is killed in the middle of an `execve` that would work, once at each place where that could wait. One of them is right
/// before `narrow`, when the new program is complete and nothing has changed yet. Of that one nothing stays either.
///
/// Its thread stays there until the kill has come, so no time decides about that. `a_kill_ends_an_exec_anywhere` tries what lies
/// between these places, by chance.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_kill_ends_an_exec_at_each_wait() {
    alone(LIMIT, || {
        let all = Program::all(|name| name == "becomes");
        let [program] = &all[..] else {
            panic!("there is one `becomes`")
        };
        let mut test = Stumbles::new(2);
        let its = test.looks_at(program, Stumble::WaitOnce, 0);
        let its = its.unwrap_or_else(|why| panic!("nothing happens to it: {why}"));
        // Two that find no file come before the one that works, and that one has the most places.
        let execs = its
            .kinds
            .iter()
            .filter(|turns| is_an_execve(turns.kind.doing));
        let last = execs.max_by_key(|turns| turns.first.step);
        let Place { who, errand, .. } = last.expect("it has an `execve`").first;
        let list = its.list.as_ref().expect("it has few places");
        let places = list
            .iter()
            .filter(|place| (place.who, place.errand) == (who, errand));
        let mut kills = 0;
        for &place in places {
            let done = test.kills(program, place);
            done.unwrap_or_else(|why| panic!("{}: {why}", its.name(Spots::At(place))));
            kills += 1
        }
        println!("it was killed at {kills} places");
        assert!(kills > 1, "an `execve` waits for more than its `narrow`")
    })
}
/// A thread calls `execve`, and each wait in there lets another thread go on, which kills the process or ends it. So either the old program
/// ends in the middle of its `execve`, or the new one is there and the other thread is gone. The program can't tell which, and says the same.
/// The kernel's list of places does: the new program comes to some of its own.
///
/// With one CPU and no slices, only a wait lets the other thread go on. So no time decides about that.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn another_thread_ends_an_exec_at_its_waits() {
    /// The first thread of the program's child calls `execve`.
    const WHO: u32 = 2;
    alone(LIMIT, || {
        for name in ["execve_threads-pair-kills", "execve_threads-pair-ends-all"] {
            let all = Program::all(|one| one == name);
            let [program] = &all[..] else {
                panic!("there is one `{name}`")
            };
            let mut test = Stumbles::new(1);
            test.test().no_slice_ends();
            let its = test.looks_at(program, Stumble::WaitOnce, 0);
            let its = its.unwrap_or_else(|why| panic!("nothing happens to it: {why}"));
            let mut kinds = its.kinds.iter();
            let exec = kinds.find(|turns| turns.first.who == WHO && is_an_execve(turns.kind.doing));
            let exec = exec
                .unwrap_or_else(|| panic!("{name}: no `execve` begins"))
                .first
                .errand;
            let list = its.list.as_ref().expect("it has few places");
            // What it's about after its `execve`, and it leaves once, however it ends.
            let new_ones = |list: &[Place]| {
                let after = list.iter().filter(|it| it.who == WHO && it.errand > exec);
                after.map(|it| it.errand).collect::<BTreeSet<_>>().len()
            };
            assert!(new_ones(list) > 1, "{name}: there is no new program");
            let mut late = Vec::new();
            for &place in list
                .iter()
                .filter(|place| (place.who, place.errand) == (WHO, exec))
            {
                let budget = &mut Budget::of_one_in(1);
                let came = test.stumble(program, Stumble::WaitOnce, Spots::At(place), budget);
                let came = came.unwrap_or_else(|why| panic!("{name}, {place}: {why}"));
                assert_ne!(came, Came::Missed, "{name}, {place}");
                let went = test.went.as_ref().expect("it has few places");
                late.push(new_ones(went) > 1)
            }
            println!("{name}: {} waits of its `execve`", late.len());
            // At the last one the new program is complete. At each other one the old program ends in the middle.
            let first_late = late.iter().position(|is_late| *is_late);
            assert_eq!(
                first_late.map(|n| n + 1),
                Some(late.len()),
                "{name}: the first wait that is too late, and how many there are"
            );
            assert!(late.len() > 1, "{name}: an `execve` waits more than once")
        }
    })
}
/// Kills each program once at the first wait of every non-launch wait kind (`Spots::Late`),
/// checking that each kill ends the container, leaves nothing behind, stays under `DEEP`, and
/// lets the next program run cleanly.
///
/// With one CPU no time slice ends here. So each run of a program goes the same way, and none may miss its place.
fn kill_at_each_wait(programs: &[Program]) {
    let only = env::var("CARRICK_ONLY").ok();
    let wrong = side_by_side(programs, |_, program| {
        if only.as_ref().is_some_and(|only| only != program.name) {
            return Vec::new();
        }
        let cpus = if ON_TWO.contains(&program.name) { 2 } else { 1 };
        let mut test = Stumbles::new(cpus);
        if cpus == 1 {
            test.test().no_slice_ends()
        }
        let slices = |test: &Stumbles| test.machine.counts()[Count::SliceEnd as usize];
        let before = slices(&test);
        let its = match test.looks_at(program, Stumble::WaitOnce, 0) {
            Ok(its) => its,
            Err(why) => return vec![format!("{}: nothing happens to it: {why}", program.name)],
        };
        let places: Vec<_> = its
            .kinds
            .iter()
            .map(|turns| turns.first)
            .filter(|place| !place.is_of_a_launch())
            .collect();
        if places.is_empty() {
            return vec![format!("{}: has no non-launch wait places", program.name)];
        }
        if program.name == "folder_numbers"
            && !its.kinds.iter().any(|t| {
                matches!(
                    t.kind.doing,
                    Doing::Call(n) if matches!(call(n), Call::Openat | Call::Fstat)
                )
            })
        {
            return vec!["folder_numbers has no file waits".into()];
        }
        if program.name == "one_position"
            && !its
                .kinds
                .iter()
                .any(|t| t.kind.doing == Doing::Fault && t.first.step >= 2)
        {
            return vec!["one_position has no object-page waits".into()];
        }
        let (mut killed, mut missed, mut wrong) = (0u32, 0u32, Vec::new());
        for &place in &places {
            match test.kills_at(program, place) {
                Ok(true) => killed += 1,
                Ok(false) => {
                    missed += 1;
                    let name = its.name(Spots::Late(place));
                    println!(
                        "{} at {name}: {NEVER_GOT_THERE}: {}",
                        program.name, test.lost_its_cpu
                    )
                }
                Err(why) => {
                    wrong.push(format!(
                        "{} at {}: {why}",
                        program.name,
                        its.name(Spots::Late(place))
                    ));
                    break;
                }
            }
        }
        if wrong.is_empty() && killed == 0 {
            wrong.push(format!("{}: never reached any wait to kill", program.name));
        }
        let max_missed = if cpus == 1 {
            0
        } else {
            places.len() as u32 / Together::ONE_IN
        };
        if wrong.is_empty() && missed > max_missed {
            wrong.push(format!(
                "{}: missed {missed} of {} waits (allowed at most {max_missed})",
                program.name,
                places.len()
            ));
        }
        let ended = slices(&test) - before;
        if cpus == 1 && ended > 0 {
            wrong.push(format!(
                "{}: {ended} time slices ended, and none should",
                program.name
            ))
        }
        println!(
            "{} on {cpus} CPUs: killed at {killed}/{} wait kinds (missed {missed})",
            program.name,
            places.len()
        );
        wrong
    });
    let wrong = wrong.concat();
    assert!(wrong.is_empty(), "{} places: {wrong:#?}", wrong.len());
}
/// Slice 3's file operations and object-page faults — including `first_file` and `paths` from our
/// image — can each be killed while waiting, leaving nothing behind (3.12).
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_kill_ends_file_and_page_waits() {
    const SLICE_3_KILLS: [&str; 6] = [
        "behind_the_end",
        "folder_numbers",
        "one_position",
        "one_position-together",
        "working_folder",
        "rosharedbus",
    ];
    alone(LIMIT, || {
        let mut programs = Program::all(|name| SLICE_3_KILLS.contains(&name));
        let image: Vec<_> = Program::in_their_images(&FROM_AN_IMAGE)
            .into_iter()
            .filter_map(|who| match who {
                Who::InAnImage(program) => Some(*program),
                Who::Ours(_) => None,
            })
            .collect();
        assert_eq!(
            programs.len(),
            SLICE_3_KILLS.len(),
            "all slice 3 kill programs are present"
        );
        assert_eq!(
            image.len(),
            FROM_AN_IMAGE.len(),
            "all slice 3 image kill programs are present"
        );
        programs.extend(image);
        kill_at_each_wait(&programs);
    })
}
/// The same for the official Debian and Alpine programs (`debian-true`, `alpine-true`, shells,
/// and demonstrations): a kill at any file or object-page wait ends them cleanly. Needs a planted
/// build.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn a_kill_ends_official_image_waits() {
    alone(LIMIT, || {
        let programs: Vec<_> = Program::in_their_images(&SOMEBODY_ELSES)
            .into_iter()
            .filter_map(|who| match who {
                Who::InAnImage(program) => Some(*program),
                Who::Ours(_) => None,
            })
            .collect();
        assert_eq!(
            programs.len(),
            SOMEBODY_ELSES.len(),
            "all official image kill programs are present"
        );
        kill_at_each_wait(&programs);
    })
}
/// Nobody has to think of these tests when a new program runs.
///
/// Some of these wait for ever for what carrick can't do yet, so each has [`CLEANS_UP`] and no more.
#[test]
fn whoever_runs_stumbles_too() {
    alone(LIMIT, || {
        let programs = Program::all(|name| NOT_YET.contains(&name) || ON_TWO.contains(&name));
        let runs = side_by_side(&programs, |_, program| {
            let one = ON_TWO.contains(&program.name) || ON_ONE.contains(&program.name);
            let cpus = if one { 1 } else { 2 };
            let machine = machine(cpus);
            let running = program.runs_in(&machine).ok()?;
            machine.shutdown(CLEANS_UP, ANSWERS.time()).ok()?;
            let output = running.wait_with_output().ok()?;
            program.is_as_on_linux(&output).ok()?;
            Some(program.name)
        });
        let runs: Vec<_> = runs.into_iter().flatten().collect();
        assert!(
            runs.is_empty(),
            "they run, so take them out of `NOT_YET` or `ON_TWO`: {runs:?}"
        )
    })
}
