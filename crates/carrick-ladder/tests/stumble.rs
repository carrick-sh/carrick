//! What hardly ever happens to a program happens at one place after another: there is no memory, or a wait takes a while. A
//! machine runs the program again and again, and each time it stumbles somewhere else.
//!
//! The kernel itself says where that can be, so nobody has to think of the places: [`carrick_wire::Stumbling`]. It does so
//! only in a build with planted mistakes:
//! `RUSTFLAGS="--cfg carrick_planted" CARGO_TARGET_DIR=target/planted cargo test -p carrick-ladder --test stumble`.
//!
//! **Which places are tried.** Each has a name: which thread comes there, what about, and how far that has come. The programs in
//! [`EVERYWHERE`] stumble at every one. `forks` has tens of thousands, because it does the same a thousand times. It and
//! all others stumble at the first place of each [`Kind`], again where something has grown and so takes more steps than before,
//! and then at any others, for as long as their [`Budget`] lasts. The test prints the seed for what it does by chance.
//!
//! The threads may come in another order each time, because one CPU is faster than the other, or the host than the last time. So
//! it may be that a run never gets to its place. The kernel says whether it did. If it did, it has to stumble there. If not, it
//! has to do what it does on Linux, and only a few runs may miss their place: [`Together::ONE_IN`].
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
use carrick_ladder::{
    early::{RUN_ALREADY, SLICES},
    native::{Linux, NativeRecord, RunDigest, compare_run, early_record_of, record_of},
    packed::ForCarrick,
    programs::{Case, LINUX, ON_ONE, ProgramKind, TargetArch, slice_2},
    run::{launch, launch_case, status, watched},
};
use carrick_linux_abi::{Call, aarch64, x86_64};
use carrick_wire::{
    Count, Doing, End, How, Kind, Note, Noted, Place, Spots, StartError, Stumble, Stumbling, Turns,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fmt,
    num::NonZeroU32,
    ops::{ControlFlow, Range},
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::Relaxed},
        mpsc::{RecvTimeoutError, channel},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// It checks its own laws whenever every CPU is idle.
static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
/// Far longer than any test takes in a pull request.
const LIMIT: HangLimit = HangLimit::secs(240);
/// Far longer than a kernel needs to clean up after a program.
const CLEANS_UP: Duration = Duration::from_secs(10);
/// Far longer than any run of a program takes.
const HANGS: Duration = Duration::from_secs(30);

/// Each of these takes so long that one is enough.
const HANGS_ON: &str = "it still ran after";
/// So many bytes of its stack may a thread use here. The kernel stops at 12 KiB, and how deep a chain of calls goes changes with
/// everything that somebody adds to it. An interrupt at the deepest place takes some more, and that is luck. So this says it first.
const DEEP: u64 = 10 << 10;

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
/// It goes on when a call says ENOMEM and when it loses a child, so it does what it always does. After a `fork` and a `write` that
/// were refused, it also looks whether they have done anything all the same.
const AGAIN: &str = "again";
/// They stumble at each of their places, however long the others take. The second one is there for `execve`: whatever that wants
/// for a small program, it wants here. What it wants besides for a larger one, `fresh` tries in part, and all of it at night.
///
/// Of slice 3's, one opens a file and reads it, and the other is a whole start of a program with somebody else's loader.
const EVERYWHERE: [&str; 4] = [AGAIN, "becomes", "first_file", "debian-true"];
/// Two of slice 3's programs. `paths` makes every mistake that a path can have.
const FROM_AN_IMAGE: [&str; 2] = ["first_file", "paths"];
/// Programs of Debian and Alpine. The last one is a shell that starts three others, and they write to each other.
const SOMEBODY_ELSES: [&str; 3] = ["debian-true", "alpine-true", "alpine-demonstration"];
/// One run of these takes seconds, so they stumble only if there is time for more than in a pull request: [`times`]. `getrandom`
/// fills 32 MiB, and that was a quarter of the time of all programs.
const AT_NIGHT: &[&str] = &["getrandom"];
/// Those that need two CPUs, because one of their processes computes for ever. Without time slices, which come in slice 4, it
/// would have the only CPU for itself.
const ON_TWO: &[&str] = &["init", "kills", "packs", "strikes", "targets"];
/// If these lose a child, or a call of a child has no memory, they may wait for ever, and on Linux too. So the test ends them
/// then. `init` and `thousand` wait for a word from each child, `costs-pipe` waits for a byte from its child, and `pingpong`
/// writes to its child until the pipe is full. Each has the pipe's other end itself, so it never hears that nobody else has it.
/// `orphans` and its crowd want a word from each child too, and so does `another`. `regroup` waits until its child has one of its own. In `packs` and
/// `targets` process 1 waits until everybody is there, and the last one says so. In `sleepers` process 1 reads what two writers
/// write, and holds the writing end itself.
#[rustfmt::skip]
const NEVER_END: &[&str] = &[
    "another", "costs-pipe", "init", "orphans", "orphans-crowd", "packs", "pingpong", "regroup", "regroup-ignored",
    "sleepers", "targets", "thousand",
];
/// Those that carrick can't run yet, by what they wait for. Whoever builds that takes them out.
#[rustfmt::skip]
const NOT_YET: &[&str] = &[
    // Threads, and a wait with a signal to its caller.
    "clones", "waits",
];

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
            launch: launch_case(case),
            linux: record_of(case, host()).expect("its record"),
        }
    }
    /// Cases of slice 3, each in the image that its record comes from.
    fn in_their_images(names: &[&str]) -> Vec<Program> {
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
            all.extend(its.into_iter().map(|case| Program {
                name: case.name,
                has_a_library: false,
                launch: image.launch(case),
                linux: early_record_of(case, host(), &now).expect("its record"),
            }))
        }
        assert_eq!(all.len(), names.len(), "each of {names:?} is on a list");
        all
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
fn machine(cpus: u32) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    // `touches` has 100 MiB of its own. `exitfork` doesn't wait for its 2,000 children, so on one CPU none of them has a turn before
    // all are there. On KVM it needs between 152 and 156 MiB then.
    let memory = u64::from(cpus) * (256 << 20);
    let machine = Machine::builder(kernel).cpus(cpus).memory(memory);
    watched(machine.start(LIMIT.time() / 4).expect("a machine"))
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
    /// How many frames were taken for a page that a program needed, and went back unused.
    unused: u64,
}
impl Stumbles {
    fn new(cpus: u32) -> Stumbles {
        let mut new = Stumbles {
            machine: machine(cpus),
            launches: 0,
            had: [0; HAS.len()],
            hello: Program::new(&Case::plain("hello")),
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
    /// All that this kernel has ever taken: how many frames, pieces of the heap and stacks.
    fn taken(&self) -> u64 {
        let counts = self.machine.counts();
        HAS.map(|(_, out, _)| counts[out as usize]).iter().sum()
    }
    fn unused(&self) -> u64 {
        self.machine.counts()[Count::FrameUnused as usize]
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
        let before = self.unused();
        let never_ends = NEVER_END.contains(&program.name);
        let ran = self.ends(program.runs_in(&self.machine), never_ends)?;
        Ok(Ran {
            unused: self.unused() - before,
            ..ran
        })
    }
    /// A process that isn't the first one has lost its life or a call. Or it has written less than it wanted, and somebody may
    /// wait for the rest.
    fn lost_a_child(&self) -> bool {
        let does_a_part = |doing| match doing {
            Doing::Call(number) => without_memory(call(number)).contains(&Came::Part),
            Doing::Begins | Doing::Command | Doing::Fault | Doing::Leaves => false,
        };
        let is_lost = |note: Note| match note.what {
            Noted::Ended | Noted::Refused => true,
            Noted::Answered => does_a_part(note.doing),
            Noted::Stumbled | Noted::NoPage | Noted::EndedBefore | Noted::Queued => false,
        };
        let mut notes = self.test().notes();
        notes.any(|note| note.who > 1 && is_lost(note))
    }
    /// Kills it at that place, just before a thread would wait there. The thread goes on only once it has been killed.
    fn kills(&mut self, program: &Program, place: Place) -> Result<(), String> {
        self.test().begin(Stumble::WaitOnce, Spots::Late(place));
        let running = program.runs_in(&self.machine).map_err(broken)?;
        let since = Instant::now();
        while !self.test().got_there() {
            if since.elapsed() > HANGS {
                return Err(format!("it hasn't got there after {HANGS:?}"));
            }
            thread::yield_now()
        }
        running.kill().map_err(broken)?;
        let ran = self.ends(Ok(running), false)?;
        match ran.end {
            Ok(output) if output.end.how == How::Killed => self.leaves_nothing(),
            end => Err(format!("it was killed there, and its end is {end:?}")),
        }
    }
    /// Its end, and whether we had to end it.
    fn waits_for(&self, running: Running, never_ends: bool) -> Result<(Output, bool), String> {
        let (tell, hear) = channel();
        let since = Instant::now();
        let was_killed = thread::scope(|scope| {
            let running = &running;
            scope.spawn(move || tell.send(running.wait().map(drop)));
            let patience = if never_ends {
                Duration::from_millis(1)
            } else {
                HANGS
            };
            while let Err(RecvTimeoutError::Timeout) = hear.recv_timeout(patience) {
                let hangs = since.elapsed() > HANGS;
                if hangs || self.lost_a_child() {
                    let lost = if self.lost_a_child() {
                        ". A child of it is lost. If it waits for ever then on Linux too, `NEVER_END` has to say so"
                    } else {
                        ""
                    };
                    running.kill().map_err(broken)?;
                    return if hangs {
                        Err(format!("{HANGS_ON} {HANGS:?}{lost}"))
                    } else {
                        Ok(true)
                    };
                }
            }
            Ok(false)
        })?;
        Ok((running.wait_with_output().map_err(broken)?, was_killed))
    }
    /// Returns once nothing of the program is left, and every CPU is idle again.
    fn ends(&mut self, running: Result<Running, Error>, never_ends: bool) -> Result<Ran, String> {
        self.launches += 1;
        let running = running.map_err(broken)?;
        let (end, was_killed) = match running.loaded() {
            Err(Error::NotStarted(why)) => (Err(why), false),
            _ => {
                let (output, was_killed) = self.waits_for(running, never_ends)?;
                (Ok(output), was_killed)
            }
        };
        let since = Instant::now();
        // The kernel tells nobody that it has nothing to do. So this looks, until it hasn't.
        while !self.test().is_quiet_after(self.launches) {
            if since.elapsed() > CLEANS_UP {
                let has = self.has();
                // If the kernel has stopped the machine, this has its own words. If not, nobody needs this machine any more.
                let why = broken(self.machine.give_up());
                return Err(format!(
                    "{why}; after {CLEANS_UP:?} it hasn't cleaned up: {has:?} of {HAS:?} are out"
                ));
            }
            thread::yield_now()
        }
        let test = self.test();
        Ok(Ran {
            end,
            was_killed,
            got_there: test.got_there(),
            notes: test.notes().collect(),
            no_page: test.noted(Noted::NoPage),
            ended: test.noted(Noted::Ended),
            queued: test.noted(Noted::Queued),
            unused: 0,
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
        Ok(Places {
            all: test.places(),
            list: test.list().map(Iterator::collect),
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
            (Stumble::NoMemory, Spots::At(place) | Spots::Late(place)) => {
                ran.follows_from(program, place)?
            }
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
/// The machine is no good any more.
fn broken(why: Error) -> String {
    if let Error::Kernel(wreck) = why {
        if wreck.crashes.is_empty() {
            return format!("no CPU has stopped: {}", wreck.why);
        }
        let why = wreck.crashes.iter().map(|crash| crash.why.as_str());
        format!("the kernel gives up: {}", why.collect::<String>())
    } else {
        format!("the machine is no good any more: {why:?}")
    }
}

/// What has come of one stumble.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Came {
    /// The launch has failed, and said so.
    NotStarted,
    /// A program needed the page, so it was ended.
    Ended,
    /// A program needed the page, and somebody else had just ended it. So that's an end which it has on Linux too.
    EndedBefore,
    /// A call has said ENOMEM.
    Refused,
    /// The call answers what it always does. It had asked for memory in case it needs some.
    Nothing,
    /// The call did a part of it and said how much that is.
    Part,
    /// A thread has queued, and gone on.
    Queued,
    /// The thread had to wait there anyway, for something that wasn't there yet.
    Anyway,
    /// The run never got to that place.
    Missed,
    /// It was more than one stumble.
    Often,
}
/// What this call may do if there is no memory for one thing that it wants. If a page of its program is missing, the program
/// ends, whichever call that is.
fn without_memory(call: Call) -> &'static [Came] {
    match call {
        // ENOMEM is in the manuals: clone(2), poll(2).
        Call::Clone | Call::Fork | Call::Execve | Call::Poll | Call::Ppoll => &[Came::Refused],
        // dup(2) has it too. For `fcntl` and `pipe2` the manuals don't, but a new number takes the same memory there. All of
        // them get that first, and then the program's own mistakes come before a lack of it. So a call that
        // fails anyway, or that copies a number over itself, says what it always says.
        Call::Dup | Call::Dup2 | Call::Dup3 | Call::Fcntl | Call::Pipe | Call::Pipe2 => {
            &[Came::Refused, Came::Nothing]
        }
        // ENOMEM is in their manuals: open(2), chdir(2), getcwd(3), readlink(2), stat(2), statx(2), access(2). They want a place for the path first, and for
        // each link. `open` then wants one for its number and for the file.
        Call::Open
        | Call::Openat
        | Call::Chdir
        | Call::Getcwd
        | Call::Readlink
        | Call::Readlinkat
        | Call::Stat
        | Call::Lstat
        | Call::Newfstatat
        | Call::Statx
        | Call::Access
        | Call::Faccessat
        | Call::Faccessat2 => &[Came::Refused, Came::Nothing],
        // write(2) leaves it open what else can go wrong. A pipe has no page for the bytes, or `writev` no room for its list. If
        // some bytes are in the pipe already, the answer is how many.
        Call::Write | Call::Writev => &[Came::Refused, Came::Part],
        // read(2) leaves that open as well. `readv` needs room for its list before it reads anything, so it has read nothing.
        Call::Readv => &[Came::Refused],
        // mmap(2), munmap(2) and mprotect(2) have it, for a mapping more than there may be.
        Call::Mmap | Call::Munmap | Call::Mprotect => &[Came::Refused],
        // brk(2): Linux always answers where the heap ends. Without memory that's where it ended before.
        Call::Brk => &[Came::Part],
        // These want none, or aren't written yet.
        Call::Wait4
        | Call::Waitid
        | Call::Exit
        | Call::ExitGroup
        | Call::Getpid
        | Call::Getppid
        | Call::Setpgid
        | Call::Getpgid
        | Call::Getpgrp
        | Call::Setsid
        | Call::Getsid
        | Call::Gettid
        | Call::SchedYield
        | Call::Read
        | Call::Pread64
        | Call::Lseek
        | Call::Fchdir
        | Call::Close
        | Call::CloseRange
        | Call::Fstat
        | Call::Getdents64
        | Call::Ioctl
        | Call::Fadvise64
        | Call::Umask
        | Call::Kill
        | Call::Tkill
        | Call::Tgkill
        | Call::RtSigaction
        | Call::RtSigprocmask
        | Call::RtSigpending
        | Call::Sigaltstack
        | Call::ArchPrctl
        | Call::Prctl
        | Call::SetTidAddress
        | Call::SetRobustList
        | Call::GetRobustList
        | Call::Futex
        | Call::Rseq
        | Call::Prlimit64
        | Call::Getrandom
        | Call::Uname
        | Call::Mremap
        | Call::Madvise
        | Call::Getuid
        | Call::Geteuid
        | Call::Getgid
        | Call::Getegid
        | Call::Setuid
        | Call::Setgid
        | Call::ClockGettime
        | Call::ClockGetres
        | Call::Gettimeofday
        | Call::Time
        | Call::SchedGetaffinity
        | Call::Sysinfo
        | Call::Unknown(_) => &[],
    }
}
const fn exits(code: u32) -> End {
    End {
        how: How::Exited,
        code,
    }
}
/// How a program may end once it has lost a child or a call has said ENOMEM, as its source says. All others end as in
/// [`WITH_A_LIBRARY`] or [`OTHERS`]. For the memory calls, `strace` has refused one after another of them on real Linux, and the
/// ends were these.
const AFTER: [(&str, &[End]); 73] = [
    // They say what each call has answered, and go on.
    ("descriptors", &[exits(0), exits(1)]),
    ("execs", &[exits(0), exits(1)]),
    ("groups", &[exits(0), exits(1)]),
    ("manyfiles", &[exits(0), exits(1)]),
    ("null", &[exits(0)]),
    ("pingpong", &[exits(0), exits(1)]),
    // Its children say how each of their steps has gone, and 2 is for one that should have gone well.
    ("another", &[exits(0), exits(1), exits(2)]),
    // These want a word from each child. If one is lost after that, they go on to their end.
    ("init", &[exits(1), exits(5)]),
    ("thousand", &[exits(0), exits(1)]),
    // Before they have any children, these two try a pipe, and 92 says that it had no room for a byte.
    ("orphans", &[exits(1), exits(92)]),
    ("orphans-crowd", &[exits(1), exits(5), exits(92)]),
    ("deepstack", &[exits(0), exits(1)]),
    ("exitfork", &[exits(0), exits(1)]),
    ("maps", &[exits(0), exits(1)]),
    ("orders", &[exits(0), exits(1)]),
    ("pages", &[exits(0), exits(1)]),
    // They also write to what `brk` should have given them.
    ("mappings", &[exits(0), exits(1), faults(11)]),
    ("mappings-child", &[exits(0), exits(1), faults(11)]),
    ("brkheapgrow", &[exits(0), exits(1), faults(11)]),
    // They have a code of their own for `mmap` and `munmap`.
    ("mmapanonreuse", &[exits(0), exits(43), ABORTS]),
    ("mmapreuse", &[exits(0), exits(43), ABORTS]),
    // They want `munmap` to work, and else they panic.
    ("forksnapshot", &[exits(0), exits(101), ABORTS]),
    ("mmaprecl", &[exits(0), exits(101), ABORTS]),
    ("mmapzerofill", &[exits(0), exits(101), ABORTS]),
    // They ask what `dup`, a child or a call for memory does, and that is one of the answers.
    ("prlimit64", &[exits(0), exits(1)]),
    ("prlimit64-memory", &[exits(0), exits(1)]),
    // Nobody asks how each of its many children has ended.
    ("after_echild", &[exits(0), exits(1)]),
    ("wait4", &[exits(0), exits(1)]),
    ("wait4-clones", &[exits(0), exits(1)]),
    ("wait4-clones-usr1", &[exits(0), exits(1)]),
    ("wait4-groups", &[exits(0), exits(1)]),
    ("wait4-ignored", &[exits(0), exits(1)]),
    ("wait4-after-exec", &[exits(0), exits(1)]),
    ("wait4-last-signals", &[exits(0), exits(1)]),
    ("wait4-options", &[exits(0), exits(1)]),
    // It counts those that have ended as they should.
    ("ends-exit", &[exits(0), exits(1)]),
    ("ends-orphan", &[exits(0), exits(1)]),
    ("ends-exec", &[exits(0), exits(1)]),
    ("ends-kill", &[exits(0), exits(1)]),
    // It wants to be refused, and tries half as much then. How its children have ended, it doesn't ask.
    ("refusedforks", &[exits(0), exits(1)]),
    // Whoever has lost a child or a call here may be a child itself, and then process 1 only counts or says so.
    ("first_program", &[exits(0), exits(1)]),
    ("inherits", &[exits(0), exits(1)]),
    ("regroup", &[exits(0), exits(1)]),
    ("regroup-ignored", &[exits(0), exits(1)]),
    ("storm", &[exits(0), exits(1)]),
    ("storm-exit-orphan", &[exits(0), exits(1)]),
    ("subshell", &[exits(0), exits(1)]),
    // They say how each child has ended, or what a call has answered, and go on.
    ("forks_like_glibc", &[exits(0), exits(1)]),
    ("clocks", &[exits(0), exits(1)]),
    ("kill", &[exits(0), exits(1)]),
    ("futex_wake", &[exits(0), exits(1)]),
    ("mprotect", &[exits(0), exits(1)]),
    ("openat", &[exits(0), exits(1)]),
    ("reads_input", &[exits(0), exits(1)]),
    ("below_the_stack", &[exits(0), exits(1)]),
    // They say how each child has ended, and go on. With an argument the last thing is always 5.
    ("kills", &[exits(0), exits(1)]),
    ("dumpable", &[exits(0), exits(1)]),
    ("carries", &[exits(0), exits(1)]),
    ("packs", &[exits(0), exits(1)]),
    ("pipes", &[exits(0), exits(1)]),
    ("signals", &[exits(0), exits(1)]),
    ("sleepers", &[exits(0), exits(1)]),
    ("strikes", &[exits(0), exits(1)]),
    ("targets", &[exits(0), exits(1)]),
    ("kills-sigpipe", &[exits(1), exits(5)]),
    ("kills-abort", &[exits(1), exits(5)]),
    // It says how its child has ended, and then does the same.
    ("kills-fault", &[exits(1), faults(11)]),
    // It goes on without a number for a file. Behind its `execve` is an instruction that no CPU has: signal 4 on x86-64, and 5 on
    // arm64.
    ("fresh", &[exits(0), exits(1), faults(4), faults(5)]),
    // It says what each call has answered, and goes on.
    ("paths", &[exits(0), exits(1)]),
    // Programs from the images of Debian and Alpine. `strace` has refused one call after another of these too, in their own images on
    // real Linux. A loader looks for a library elsewhere, or gives up with 127. The shell says 2 if it can't fork or has no pipe, 126 if
    // it can't start `head`, 137 if `head` got no page and was ended, and otherwise what `head` said.
    ("debian-true", &[exits(0), exits(127)]),
    ("alpine-true", &[exits(0), exits(127)]),
    (
        "alpine-demonstration",
        &[
            exits(0),
            exits(1),
            exits(2),
            exits(126),
            exits(127),
            exits(137),
        ],
    ),
    // A code for each thing that can go wrong: no number for a file, and no new program.
    ("often", &[exits(3), exits(4)]),
];
const OTHERS: &[End] = &[exits(1)];
/// Those that come with a C library and Rust's. Either one gives up if it gets no memory at its start, and so do these programs if
/// there is no child. Otherwise they say what a call has answered, and go on.
const WITH_A_LIBRARY: &[End] = &[exits(0), ABORTS];
/// abort(3). Here each program is process 1, and SIGABRT from inside its container doesn't end that one. So it goes on to what
/// comes next in musl's `abort`, and no program may do that. Real Linux ends it with SIGSEGV too, and with SIGABRT only if it
/// isn't process 1.
const ABORTS: End = faults(11);
const fn faults(signal: u32) -> End {
    End {
        how: How::Faulted,
        code: signal,
    }
}
impl Ran {
    /// There was no memory for one thing. What may come of that follows from who asked for it and what about.
    fn follows_from(&self, program: &Program, place: Place) -> Result<Came, String> {
        let Some((first, came)) = self.notes.split_first() else {
            return Err("nothing has happened".into());
        };
        let Note { who, doing, .. } = *first;
        let same = |what| Note { what, ..*first };
        let is_ended = came == [same(Noted::NoPage), same(Noted::Ended)];
        // Without the last word, a program goes on without its page.
        let was_ended = came == [same(Noted::NoPage), same(Noted::EndedBefore)];
        // `execve` can also lack a page of the new program, and the old one goes on.
        let of_the_new_one =
            is_an_execve(doing) && came == [same(Noted::NoPage), same(Noted::Refused)];
        let says_so = came == [same(Noted::Refused)] || of_the_new_one;
        let came = match doing {
            Doing::Command if came.is_empty() => Came::NotStarted,
            // The loader writes to pages of the program too.
            Doing::Begins if who == 1 && (is_ended || came == [same(Noted::Ended)]) => {
                Came::NotStarted
            }
            // A child writes its own number before its program begins, and needs a copy of that page: `CLONE_CHILD_SETTID`.
            Doing::Begins | Doing::Fault | Doing::Call(_) if is_ended => Came::Ended,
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
        // A page can need more than its own frame: up to three tables, a block of its set, and two pieces of the heap for these.
        // What had come before the missing one has gone back. The kernel counts the frames among that.
        if doing == Doing::Fault && self.unused + 2 < place.step.into() {
            let (step, unused) = (place.step, self.unused);
            return Err(format!(
                "{step} things had come for a page, and {unused} frames went back unused: {self}"
            ));
        }
        self.ends_after(program, who, came)
            .map_err(|why| format!("{why}: {self}"))?;
        Ok(came)
    }
    /// Is this how the program ends after that?
    fn ends_after(&self, program: &Program, who: u32, came: Came) -> Result<(), String> {
        let end = match &self.end {
            Err(StartError::NoMemory) if came == Came::NotStarted => return Ok(()),
            Err(why) => return Err(format!("it never ran: {why:?}")),
            Ok(output) => output.end,
        };
        let is_right = match came {
            Came::Ended if who == 1 => end.how == How::OutOfMemory,
            Came::Nothing | Came::EndedBefore => return self.is_as_on_linux(program),
            _ if program.name == AGAIN => return self.is_as_on_linux(program),
            Came::Ended | Came::Refused | Came::Part => {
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
            "{came:?}, and then the program ends with {end:?}, which `AFTER` doesn't have"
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
/// Another one each time. To try the same places again, set `CARRICK_SEED` to what the test has printed. `CARRICK_ONLY` is the
/// name of a program, and then the others don't run.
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

/// What all programs of a test have in common.
#[derive(Default)]
struct Together {
    /// Some program has gone wrong.
    enough: AtomicBool,
    /// How many runs should have stumbled at one place of the program itself, and how many of them never got there.
    tried: AtomicU32,
    missed: AtomicU32,
    /// How deep any thread went on its stack, and in the machine of which program.
    ///
    /// Bare: a count of bytes.
    deepest: Mutex<(u64, String)>,
}
impl Together {
    /// So many runs say something.
    const SOME: u32 = 100;
    /// One in so many may miss its place. If more do, the names of the places are no good, and this test tries nothing.
    ///
    /// On KVM it was about 1 in 250 in 100 runs of each of the two tests, and never more than 1 in 49 in any of them. With one CPU none
    /// did. Each run goes the same way there, because this test captures what a program writes: the host then answers inside the
    /// doorbell, on the CPU's own thread. On the fake CPU, with a host that takes up to 200 µs for an answer, it was 7 in 100 at
    /// most. With Alpine's shell and the three programs that it starts, it was 1 in 14 at most. And if all names are out of date,
    /// it's every one (#4759).
    const ONE_IN: u32 = 4;
    fn went(&self, deepest: u64, who: impl FnOnce() -> String) {
        let mut most = self.deepest.lock().expect("nobody panics with it");
        if deepest > most.0 {
            *most = (deepest, who())
        }
    }
    fn has_tried(&self, came: Came) -> Result<(), String> {
        let missed = u32::from(came == Came::Missed);
        let missed = self.missed.fetch_add(missed, Relaxed) + missed;
        let tried = self.tried.fetch_add(1, Relaxed) + 1;
        if tried < Self::SOME || missed <= tried / Self::ONE_IN {
            return Ok(());
        }
        Err(format!(
            ", and {missed} of {tried} runs of all programs never got to their place"
        ))
    }
}
/// One program, which stumbles at one place after another.
struct Trial<'a> {
    program: &'a Program,
    what: Stumble,
    cpus: u32,
    /// Its machine is made when it's needed. After an error the old one goes first, because a Mac's process has one at a time.
    test: Option<Stumbles>,
    budget: Budget,
    chance: Chance,
    all: BTreeMap<Came, u32>,
    wrong: Vec<String>,
    together: &'a Together,
}
impl Trial<'_> {
    const TOO_MANY: usize = 10;

    /// At all of its places, or at as many as the budget has room for. Breaks if it would be of no use to go on.
    fn goes_through(&mut self, its: &Places) -> ControlFlow<()> {
        let often = its.often(self.what, &mut self.chance);
        for (n, place) in often.into_iter().enumerate() {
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
        let must = has_all && EVERYWHERE.contains(&self.program.name);
        let mut done = BTreeSet::new();
        let mut next = its.in_turn(&mut self.chance);
        loop {
            for place in next {
                if !done.insert(place) {
                    continue;
                }
                for way in ways {
                    if !must && !self.budget.has_room() {
                        return ControlFlow::Continue(());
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
    /// Where can it stumble? Until then, nothing happens to it.
    fn looks(&mut self) -> ControlFlow<(), Places> {
        let seed = self.chance.seed();
        let test = (self.test).get_or_insert_with(|| Stumbles::new(self.cpus));
        match test.looks_at(self.program, self.what, seed) {
            Ok(places) => ControlFlow::Continue(places),
            Err(why) => {
                self.goes_wrong(format!(", and nothing happens to it: {why}"));
                ControlFlow::Break(())
            }
        }
    }
    fn stumbles(&mut self, its: &Places, place: Spots) -> ControlFlow<()> {
        // Once one program has gone wrong, the others needn't go on.
        if self.wrong.is_empty() && self.together.enough.load(Relaxed) {
            return ControlFlow::Break(());
        }
        let test = (self.test).get_or_insert_with(|| Stumbles::new(self.cpus));
        let came = test.stumble(self.program, self.what, place, &mut self.budget);
        let who = || format!("{} on {} CPUs", self.program.name, self.cpus);
        self.together.went(test.test().deepest(), who);
        match came {
            Ok(came) => {
                *self.all.entry(came).or_insert(0) += 1;
                if let Spots::At(place) | Spots::From(place) = place
                    && !place.is_of_a_launch()
                    && let Err(why) = self.together.has_tried(came)
                {
                    self.goes_wrong(why);
                    return ControlFlow::Break(());
                }
            }
            Err(why) => {
                self.goes_wrong(format!(" at {}: {why}", its.name(place)));
                if why.starts_with(HANGS_ON) || self.wrong.len() == Self::TOO_MANY {
                    return ControlFlow::Break(());
                }
                // Whatever is left in there, the next one shouldn't pay for it.
                self.test = None
            }
        }
        ControlFlow::Continue(())
    }
    fn goes_wrong(&mut self, why: String) {
        let what = format!("{} on {} CPUs{why}", self.program.name, self.cpus);
        // At once, in case the rest takes too long.
        println!("{what}");
        self.wrong.push(what);
        self.together.enough.store(true, Relaxed)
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
) -> Vec<String> {
    let begin = Instant::now();
    let name = program.name;
    let mut trial = Trial {
        program,
        what,
        cpus,
        test: None,
        budget,
        chance,
        all: BTreeMap::new(),
        wrong: Vec::new(),
        together,
    };
    if let ControlFlow::Continue(its) = trial.looks() {
        let nowhere = match what {
            Stumble::NoMemory => "has no place where memory may run out",
            Stumble::WaitOnce => "has no place where a wait may take a while",
        };
        assert!(its.all > 0, "{name} {nowhere}");
        // Either way it has said what is wrong.
        let (ControlFlow::Continue(()) | ControlFlow::Break(())) = trial.goes_through(&its);
        println!(
            "{name} on {cpus} CPUs: {} places of {} kinds, {:?}, {:?}",
            its.all,
            its.kinds.len(),
            trial.all,
            begin.elapsed()
        )
    }
    trial.wrong
}
/// All that slice 2 has and carrick can run.
fn everywhere(what: Stumble) {
    each_stumbles(what, || {
        let is_night = times() > 1;
        let mut programs = Program::all(|name| {
            !NOT_YET.contains(&name) && (is_night || !AT_NIGHT.contains(&name))
        });
        // This one knows best what is wrong.
        programs.sort_by_key(|program| program.name != AGAIN);
        programs
    })
}
/// Each program stumbles on one CPU and on two, or only on as many as it can run on.
fn each_stumbles(what: Stumble, programs: impl FnOnce() -> Vec<Program> + Send + 'static) {
    carrick_bare::alone(LIMIT * times(), move || {
        let seed = seed();
        println!("CARRICK_SEED={seed}");
        let programs = programs();
        let each = programs.iter();
        let all: Vec<_> = each
            .flat_map(|program| [(program, 1), (program, 2)])
            .filter(|(program, cpus)| {
                let not_on = if *cpus == 1 { ON_TWO } else { ON_ONE };
                !not_on.contains(&program.name)
            })
            .collect();
        let together = Together::default();
        let only = env::var("CARRICK_ONLY").ok();
        let wrong = side_by_side(&all, |i, &(program, cpus)| {
            if only.as_ref().is_some_and(|only| only != program.name) {
                return Vec::new();
            }
            // So the seed says it all, whoever comes first.
            let chance = Chance(seed.wrapping_add(i as u64));
            let budget = Budget::of_one_in(all.len());
            stumbles(program, what, cpus, budget, chance, &together)
        });
        let [missed, tried] = [&together.missed, &together.tried].map(|n| n.load(Relaxed));
        println!("{missed} of {tried} runs never got to their place");
        let (deepest, who) = &*together.deepest.lock().expect("nobody panics with it");
        println!("the deepest stack: {deepest} bytes, in {who}");
        let wrong = wrong.concat();
        assert!(wrong.is_empty(), "{} places: {wrong:#?}", wrong.len())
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
    everywhere(Stumble::NoMemory)
}
/// A path wants a place, and so does each link, an open file, its number, and every part of a program that comes from a file.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn a_program_from_an_image_stumbles() {
    for what in [Stumble::NoMemory, Stumble::WaitOnce] {
        each_stumbles(what, || Program::in_their_images(&FROM_AN_IMAGE))
    }
}
/// It needs a build with planted mistakes too.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn a_program_of_an_official_image_stumbles() {
    for what in [Stumble::NoMemory, Stumble::WaitOnce] {
        each_stumbles(what, || Program::in_their_images(&SOMEBODY_ELSES))
    }
}
/// The shell of Debian can't start anything yet, for want of glibc's `fork` (3.11). As soon as it can, its demonstration runs, and
/// then it has to stumble like Alpine's.
#[test]
fn whichever_demonstration_runs_stumbles_too() {
    let of = |all: &[&'static str]| -> Vec<_> {
        let all = all.iter().copied();
        all.filter(|name| name.ends_with("-demonstration"))
            .collect()
    };
    assert_eq!(
        of(&SOMEBODY_ELSES),
        of(RUN_ALREADY),
        "`SOMEBODY_ELSES`, and what runs already"
    )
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
    carrick_bare::alone(LIMIT, || {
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
    carrick_bare::alone(LIMIT, || {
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
/// Each time a thread queues for what is there, and goes on only once others have run. No program can tell.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn every_wait_may_take_a_while() {
    everywhere(Stumble::WaitOnce)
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
    carrick_bare::alone(LIMIT, || {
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
/// Nobody has to think of these tests when a new program runs.
///
/// Some of these wait for ever for what carrick can't do yet, so each has [`CLEANS_UP`] and no more.
#[test]
fn whoever_runs_stumbles_too() {
    carrick_bare::alone(LIMIT, || {
        let programs = Program::all(|name| NOT_YET.contains(&name) || ON_TWO.contains(&name));
        let runs = side_by_side(&programs, |_, program| {
            let one = [ON_TWO, ON_ONE].concat().contains(&program.name);
            let cpus = if one { 1 } else { 2 };
            let machine = machine(cpus);
            let running = program.runs_in(&machine).ok()?;
            machine.shutdown(CLEANS_UP).ok()?;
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
