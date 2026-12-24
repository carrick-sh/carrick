//! What hardly ever happens to a program happens at every place where it can, one after the other. A machine runs the
//! program again and again, and each time it stumbles one place further, until a run never gets to its place.
//!
//! The kernel itself says where that can be, so nobody has to think of the places: [`carrick_wire::stumbles`]. It does so
//! only in a build with planted mistakes. `scripts/mistakes.sh` runs this file, and so does
//! `RUSTFLAGS="--cfg carrick_planted" CARGO_TARGET_DIR=target/planted cargo test -p carrick-ladder --test stumble`.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Error, Machine, Output, System};
use carrick_bare::build_kernel;
use carrick_ladder::{
    native::{RunDigest, compare_run, record_of},
    programs::{Case, TargetArch},
    run::{launch, status},
};
use carrick_wire::{Count, How, Noted, Place, StartError, Stumble};
use std::{
    env, fmt,
    ops::Range,
    sync::LazyLock,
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

/// One machine, and what it had when nobody had run in it yet.
struct Stumbles {
    machine: Machine,
    cpus: u32,
    launches: u32,
    had: [u64; HAS.len()],
}
/// One run of a program, and what the kernel says about it.
struct Ran {
    end: Result<Output, StartError>,
    places: Place,
    /// How often a page was missing, a process was ended for want of memory, and a call said that there is none.
    noted: [u64; Noted::ALL],
}
impl Stumbles {
    fn new(cpus: u32) -> Stumbles {
        let kernel = System::from_kernel_file(KERNEL.clone());
        let machine = Machine::builder(kernel).cpus(cpus).memory(64 << 20);
        let machine = machine.start(LIMIT / 4).expect("a machine");
        let mut new = Stumbles {
            machine,
            cpus,
            launches: 0,
            had: [0; HAS.len()],
        };
        let hello = Case::plain("hello");
        new.run(&hello, None).expect("the first program runs");
        new.had = new.has();
        new
    }
    fn has(&self) -> [u64; HAS.len()] {
        let counts = self.machine.counts();
        HAS.map(|(_, out, back)| counts[out as usize] - counts[back as usize])
    }
    /// Returns once nothing of the program is left, and every CPU is idle again. An error is the end of this machine.
    fn run(&mut self, case: &Case, what: Option<(Stumble, Place)>) -> Result<Ran, String> {
        let machine = &self.machine;
        let test = machine.stumbling().expect("the loader made room for it");
        test.begin(what);
        let running = machine.run(launch(case.spec(), case.args));
        let end = match running.and_then(|running| running.wait_with_output()) {
            Ok(output) => Ok(output),
            Err(Error::NotStarted(why)) => Err(why),
            Err(Error::Kernel(wreck)) => {
                let why = wreck.crashes.iter().map(|crash| crash.why.as_str());
                return Err(format!("the kernel gives up: {}", why.collect::<String>()));
            }
            Err(why) => return Err(format!("the machine is no good any more: {why:?}")),
        };
        self.launches += 1;
        let since = Instant::now();
        // The kernel tells nobody that it has nothing to do. So this looks, until it hasn't.
        while !test.is_quiet_after(self.launches) {
            if since.elapsed() > CLEANS_UP {
                let has = self.has();
                return Err(format!(
                    "after {CLEANS_UP:?} it hasn't cleaned up: {has:?} of {HAS:?} are out"
                ));
            }
            thread::yield_now()
        }
        Ok(Ran {
            end,
            places: test.places(Stumble::NoMemory),
            noted: [Noted::NoPage, Noted::Ended, Noted::Refused].map(|what| test.noted(what)),
        })
    }
    /// It does what it does on Linux, and nothing is left of it. Says how many places it had.
    fn as_on_linux(&mut self, case: &Case) -> Result<Place, String> {
        let ran = self.run(case, None)?;
        let output = ran.end.map_err(|why| format!("it never ran: {why:?}"))?;
        is_as_on_linux(case, &output)?;
        self.leaves_nothing()?;
        Ok(ran.places)
    }
    fn leaves_nothing(&self) -> Result<(), String> {
        let each = HAS.iter().zip(self.has()).zip(self.had);
        let more = each.filter(|((_, has), had)| has != had);
        let more: Vec<_> = more
            .map(|(((what, ..), has), had)| format!("{has} {what} are out, and it was {had}"))
            .collect();
        more.is_empty().then_some(()).ok_or(more.join(", "))
    }
    /// There is no memory at this place. Says whether the program got there.
    fn without_memory(&mut self, case: &Case, place: Place) -> Result<bool, String> {
        let ran = self.run(case, Some((Stumble::NoMemory, place)))?;
        self.leaves_nothing()?;
        let got_there = ran.places > place;
        ran.is_allowed(case, got_there)?;
        let next = self.as_on_linux(&Case::plain("hello"));
        next.map_err(|why| format!("the next program: {why}"))?;
        Ok(got_there)
    }
}
impl Ran {
    /// What may come of it depends on who wanted the memory. A kernel that ended the program at every place wouldn't pass.
    fn is_allowed(&self, case: &Case, got_there: bool) -> Result<(), String> {
        let [no_page, ended, refused] = self.noted;
        let why = match &self.end {
            // Its launch says so itself. It never had a call that could.
            Err(StartError::NoMemory) if got_there && refused == 0 => return Ok(()),
            Err(why) => return Err(format!("it never ran: {why:?}, {self}")),
            Ok(output) if (no_page, ended, refused) == (0, 0, 0) => {
                // It never got there. Or a call could do without, as `dup2` of a number to itself.
                return is_as_on_linux(case, output);
            }
            // A program can't go on without its own page. That is one process, and no other.
            Ok(_) if (no_page, ended, refused) == (1, 1, 0) => return Ok(()),
            // Everybody else hears of it, once, and goes on.
            Ok(output) if (no_page, ended, refused) == (0, 0, 1) => {
                if output.end.how != How::OutOfMemory {
                    return Ok(());
                }
                "it was ended, and the kernel doesn't know of that"
            }
            Ok(_) if ended > no_page => "a process was ended, and no page of it was missing",
            Ok(_) => "more than one thing came of it",
        };
        Err(format!("{why}: {self}"))
    }
}
impl fmt::Display for Ran {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [no_page, ended, refused] = self.noted;
        write!(
            f,
            "{no_page} pages were missing, {ended} processes were ended, {refused} calls said ENOMEM"
        )
    }
}
fn is_as_on_linux(case: &Case, output: &Output) -> Result<(), String> {
    let linux = record_of(case, host()).expect("its record");
    let (out, err) = (&output.stdout.bytes, &output.stderr.bytes);
    let here = RunDigest::of(status(output.end), out, err);
    compare_run(&linux, &linux.kernel, &here)
        .map_err(|why| format!("not as on Linux: {why:?}\n{}", String::from_utf8_lossy(out)))
}

/// The places of a program that are tried.
struct Tried {
    /// Every one of the first so many.
    early: Range<u64>,
    /// And so many of the others, by chance.
    by_chance: u64,
}
/// Long programs do the same again and again. So all of the first ones are tried, which is dozens of rounds, and some of the
/// others.
const TRIED: Tried = Tried {
    early: 0..1_500,
    by_chance: 6,
};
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
impl Tried {
    /// Of a program that has so many. The last one is among them, and the first that it hasn't got.
    fn of(&self, all: u64, chance: &mut Chance) -> Vec<Place> {
        let Range { start, end } = self.early;
        if all <= end {
            return (start..=all).map(Place).collect();
        }
        let mut late: Vec<_> = (0..self.by_chance)
            .map(|_| chance.among(end..all - 1))
            .collect();
        late.sort_unstable();
        (start..end)
            .chain(late)
            .chain([all - 1, all])
            .map(Place)
            .collect()
    }
}

/// Says what is wrong with this program, for each place.
fn stumbles_everywhere(case: &Case, cpus: u32, chance: &mut Chance) -> Vec<String> {
    const TOO_MANY: usize = 40;
    let begin = Instant::now();
    let mut test = Stumbles::new(cpus);
    let mut places = || test.as_on_linux(case).expect("nothing is missing");
    let all = places();
    assert!(
        all > Place(0),
        "{} has no place where memory may run out",
        case.name
    );
    assert_eq!(places(), all, "{} has other places each time", case.name);
    let mut wrong = Vec::new();
    let tried = TRIED.of(all.0, chance);
    for &place in &tried {
        let got_there = match test.without_memory(case, place) {
            Ok(got_there) => got_there == (place < all),
            Err(why) => {
                wrong.push(format!("{} at {}: {why}", case.name, place.0));
                // Whatever is left in there, the next one shouldn't pay for it.
                test = Stumbles::new(test.cpus);
                true
            }
        };
        if !got_there {
            wrong.push(format!(
                "{} has {} places, and {} is another matter",
                case.name, all.0, place.0
            ))
        }
        if wrong.len() == TOO_MANY {
            break;
        }
    }
    println!(
        "{}: {} places where memory may run out on {cpus} CPU, {} tried in {:?}",
        case.name,
        all.0,
        tried.len(),
        begin.elapsed()
    );
    wrong
}

/// Each time there is no memory for one thing that somebody wants, and for the next one there is some again. If a program needed a
/// page of its own, it ends, and no other does. If not, a call says ENOMEM, or the launch says that it has failed. Whatever it
/// was, the kernel goes on, nothing is left behind, and the next program does what it should.
///
/// With one CPU, so that a program always has the same places.
#[test]
#[cfg_attr(
    not(carrick_planted),
    ignore = "only a build with planted mistakes has these places"
)]
fn memory_may_run_out_anywhere() {
    carrick_bare::alone(LIMIT, || {
        let seed = seed();
        println!("CARRICK_SEED={seed}");
        let wrong = stumbles_everywhere(&Case::plain("forks"), 1, &mut Chance(seed));
        assert!(wrong.is_empty(), "{} places: {wrong:#?}", wrong.len())
    })
}
