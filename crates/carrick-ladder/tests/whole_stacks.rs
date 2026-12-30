//! What the host's own looks at a kernel say (#5429): where its threads sleep, what a place in it is called, and who waits for the kernel's one lock.
//!
//! The kernel here is the one with the toy in it, and its file has all names in it.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Inside, LaunchSpec, Machine, System};
use carrick_bare::{GUEST_PROFILE, HangLimit, alone, build_kernel_as, build_kernel_with_names};
use carrick_elf::Elf;
use carrick_inspect::{
    Call, Gpa, KernelImage, KernelVa, Line, Named, Names, StackEnd, Threads, Waits,
};
use carrick_ladder::{
    run::{until, watched, within},
    toy::TOY,
};
use carrick_look::{Look, Looker, Running, State};
use std::{
    collections::BTreeSet,
    sync::{Arc, LazyLock},
};

const OURS: carrick_elf::Machine = if cfg!(target_arch = "x86_64") {
    carrick_elf::Machine::X86_64
} else {
    carrick_elf::Machine::AARCH64
};
/// Far longer than any test takes.
const LIMIT: HangLimit = HangLimit::secs(30);
static KERNEL: LazyLock<Vec<u8>> =
    LazyLock::new(|| build_kernel_with_names(GUEST_PROFILE, "carrick-ladder", "kernel-test"));

fn machine() -> Machine {
    let kernel = System::from_kernel_file(KERNEL.as_slice());
    let machine = Machine::builder(kernel).cpus(2).memory(64 << 20);
    watched(machine.start(LIMIT.time() / 2).expect("a machine"))
}
/// Its functions, from the innermost one out.
fn functions(names: &Names, look: &Look) -> Vec<Named> {
    let calls = look.stack.calls.iter();
    calls.flat_map(|call| names.at(*call)).collect()
}
fn short(functions: &[Named]) -> Vec<&str> {
    functions.iter().map(Named::short).collect()
}
/// A machine, its kernel's names, and whoever looks at it.
struct Watched {
    machine: Machine,
    inside: Inside,
    looker: Arc<Looker>,
    names: Names,
}
impl Watched {
    fn new() -> Watched {
        let machine = machine();
        let inside = machine.inside().expect("it has started");
        let image = KernelImage::parse(&KERNEL).expect("our kernel");
        let looker = Looker::new(&image, inside.ram().clone(), *inside.record());
        Watched {
            machine,
            looker: Arc::new(looker.expect("the same kernel")),
            inside,
            names: Names::of(&image).expect("its names"),
        }
    }
    fn until(&self, what: impl FnMut() -> bool) {
        until(&self.machine, within(LIMIT.time() / 4), what).expect("it comes")
    }
}

/// A program that never begins sleeps in its load. One look finds that thread, and its stack has each call from the first one that any thread makes to
/// the place where it left its CPU.
#[test]
fn a_sleeping_thread_has_exactly_its_calls() {
    LazyLock::force(&KERNEL);
    alone(LIMIT, || {
        let all = Watched::new();
        let program = all.machine.run(LaunchSpec::new(TOY, Vec::new()));
        let program = program.expect("a launch");
        let mut found = None;
        all.until(|| {
            all.looker.at_threads(all.inside.now().expect("it runs"));
            let mut looks = all.looker.taken().seen.into_iter();
            found = looks.find(|look| {
                let functions = functions(&all.names, look);
                let loads = |named: &Named| named.is_in("carrick-toy/src/lib.rs");
                look.state == State::Sleeps && functions.iter().any(loads)
            });
            found.is_some()
        });
        let look = found.expect("just now");
        let functions = functions(&all.names, &look);
        let says: Vec<_> = functions.iter().map(Named::to_string).collect();
        let short = short(&functions);
        let ends = [short.first(), short.last()];
        assert_eq!(
            ends,
            [Some(&"switched"), Some(&"begin")],
            "exactly its calls: {says:#?}"
        );
        assert_eq!(look.stack.end, StackEnd::Whole, "{says:#?}");
        // The compiler decides what else is in between, such as a way to the next thread.
        let mut left = short.iter();
        for wanted in ["wait", "load", "live"] {
            assert!(left.any(|is| *is == wanted), "no {wanted}: {says:#?}");
        }
        drop(program);
    })
}
/// Whoever reads a thread's stack from outside asks before and after how many turns on a CPU it has had. The kernel's first thread sleeps until
/// somebody launches a program, and sleeps again after that. In between it had a turn. Its second one, the picker, sleeps all the time.
#[test]
fn a_turn_on_a_cpu_leaves_a_trace() {
    LazyLock::force(&KERNEL);
    alone(LIMIT, || {
        let all = Watched::new();
        let image = KernelImage::parse(&KERNEL).expect("our kernel");
        let threads = Threads::of(&image).expect("it says where they are");
        let free = Gpa(all.inside.record().free_base);
        // The turns of the first thread, once there are so many threads and that one sleeps.
        let turns = |many: usize| {
            let mut turns = None;
            all.until(|| {
                let looks = threads.look(&Running(all.inside.ram()), free).threads;
                let first = looks.off.first().filter(|_| looks.off.len() == many);
                let first = first.filter(|first| first.waits == Waits::ForAWake);
                turns = first.map(|first| first.turns);
                turns.is_some()
            });
            turns.expect("just now")
        };
        let before = turns(2);
        let program = all.machine.run(LaunchSpec::new(TOY, Vec::new()));
        let after = turns(3);
        assert!(
            after > before,
            "a turn that nobody can see: {before}, {after}"
        );
        drop(program);
    })
}
/// The compiler mixes code of several functions, and a line may be another file's than the function that it stands in. All functions here are of one
/// module, by the linker's names for them, so all of them stand in its file.
#[test]
fn each_function_has_one_file() {
    /// As the linker writes `carrick_guest_linux::args::`.
    const MODULE: &[u8] = b"_ZN19carrick_guest_linux4args";
    const FILE: &str = "carrick-guest-linux/src/args.rs";
    let kernel = "carrick-kernel-linux";
    let kernel = build_kernel_with_names("release", kernel, kernel);
    let elf = Elf::parse(&kernel, OURS).expect("a kernel");
    let names = KernelImage::parse(&kernel).and_then(|image| Names::of(&image));
    let names = names.expect("its names");
    let (mut others, mut mixed) = (BTreeSet::new(), 0);
    for (symbol, _) in elf.symbols().filter(|(_, name)| name.starts_with(MODULE)) {
        for at in symbol.at.0..symbol.at.0 + symbol.len {
            let mut functions = names.at(Call::At(KernelVa(at)));
            // The others have been put into this one.
            let Some(own) = functions.pop() else { continue };
            let elsewhere =
                |line: &Line| own.declared.as_ref().is_some_and(|d| d.file != line.file);
            mixed += usize::from(own.line.as_ref().is_some_and(elsewhere));
            if !own.is_in(FILE) {
                others.insert(own.to_string());
            }
        }
    }
    assert_eq!(others, BTreeSet::new(), "in which files one function is");
    assert!(
        mixed > 0,
        "no line is another file's, so this test sees nothing"
    );
}
/// A shipped kernel has no names in its file. The one with names is built apart, and it has to be the same kernel, or each address would mean
/// something else.
#[test]
fn a_file_with_names_is_the_same_kernel() {
    let kernel = "carrick-kernel-linux";
    let ships = build_kernel_as("release", kernel, kernel);
    let named = build_kernel_with_names("release", kernel, kernel);
    let [ships, named] = [&ships, &named].map(|file| {
        let image = KernelImage::parse(file).expect("a kernel");
        image.id()
    });
    assert_eq!(ships, named, "a machine loads other bytes");
}
/// How to follow a stack is only for tools on the host. So the file that ships doesn't carry it, though its code is compiled with it.
#[test]
fn only_a_file_with_names_has_the_tables() {
    let kernel = "carrick-kernel-linux";
    let has_tables = |file: &[u8]| {
        let elf = Elf::parse(file, OURS).expect("a kernel");
        elf.section(".eh_frame").is_some_and(|all| !all.is_empty())
    };
    let named = build_kernel_with_names("release", kernel, kernel);
    assert!(has_tables(&named), "nobody could follow a stack");
    let ships = build_kernel_as("release", kernel, kernel);
    assert!(!has_tables(&ships), "the file that ships has the tables");
}

mod at_the_cpus {
    use super::*;
    use carrick_d::{
        Answer, KernelNames, Known, Limits, LockWaits, Seen, ThreadRounds, Value, parse, run,
    };
    use carrick_ladder::programs::{TOY as PROGRAMS, TargetArch, committed_bytes};
    use carrick_look::{Caller, Lock, LockLevel, Looks, RoundsASecond, Watch, waiters};
    use carrick_machine::Sees;
    use carrick_sync::{FamilyL, Level, is_apart};
    use std::num::{NonZeroU32, NonZeroUsize};
    #[cfg(target_os = "linux")]
    use {
        carrick_ladder::{native::record_of, programs::Case},
        std::{path::Path, process::Command},
    };

    fn jams() -> LaunchSpec {
        let host = TargetArch::host().expect("one of our two CPUs");
        let spec = PROGRAMS.iter().find(|spec| spec.name == "toy_jams");
        let code = committed_bytes(spec.expect("it is on the list"), host);
        LaunchSpec::new(TOY, code.expect("its code"))
    }
    /// Each one's short name, or where the unknown ones are.
    fn named(callers: &[Caller]) -> Vec<String> {
        let name = |caller: &Caller| match caller {
            Caller::Named(named) => named.short().to_owned(),
            Caller::Unknown(_) => caller.to_string(),
        };
        callers.iter().map(name).collect()
    }
    impl Watched {
        /// One question to each CPU, and all of the answers.
        fn at_cpus(&self) -> Looks {
            let to: Arc<dyn Sees> = self.looker.clone();
            self.inside.ask_cpus(&to).expect("this machine can say it");
            let mut all = self.looker.taken();
            self.until(|| {
                let mut more = self.looker.taken();
                all.seen.append(&mut more.seen);
                all.lost.append(&mut more.lost);
                all.seen.len() + all.lost.len() == 2
            });
            assert_eq!(all.lost, [], "each CPU says where it is");
            all
        }
    }

    /// Two programs that want the kernel's lock at once: from now on, one has it for good, and the other waits.
    fn one_waits(all: &Watched) -> [impl Sized; 2] {
        let programs = [(); 2].map(|()| all.machine.run(jams()).expect("a launch"));
        // The second one goes to `wants_the_lock` only when the first one has the lock. Whoever is there and doesn't wait yet isn't enough. Whether
        // `waiters` gives it the right name is for the test to say. If that were asked here, a wrong name would only look like a long wait.
        all.until(|| {
            let looks = all.at_cpus();
            let is_there = looks.seen.iter().any(|look| {
                let functions = functions(&all.names, look);
                short(&functions).contains(&"wants_the_lock")
            });
            is_there && waiters(&looks, &all.names, 1).waited == 1
        });
        programs
    }

    /// One program has the kernel's lock and never gives it back. Another one wants it, on the machine's other CPU, and so it waits there for good. The
    /// looks say who wanted it: neither the lock's own functions nor whoever takes one for somebody else.
    #[test]
    #[cfg_attr(
        all(target_os = "linux", target_arch = "aarch64"),
        ignore = "the soft CPU can't say where it is yet"
    )]
    fn whoever_waits_for_the_lock_has_a_name() {
        LazyLock::force(&KERNEL);
        alone(LIMIT, || {
            let all = Watched::new();
            let programs = one_waits(&all);
            for _ in 0..10 {
                let looks = all.at_cpus();
                let found = waiters(&looks, &all.names, 2);
                assert_eq!((found.looks, found.waited), (2, 1), "{found:?}");
                let by: Vec<_> = found.by.keys().map(|by| named(&by.callers)).collect();
                let wanted = ["wants_the_lock", "jam"].map(str::to_owned);
                assert_eq!(by, [wanted], "who waits for it");
                let locks: Vec<_> = found.by.keys().map(|by| by.lock.clone()).collect();
                let one = Lock {
                    level: LockLevel(FamilyL::RANK),
                    of: "Family".into(),
                };
                assert_eq!(locks, [Some(one)], "which lock it is");
                assert!(!is_apart::<FamilyL>(), "the kernel's one lock");
                assert!(found.cut.is_empty(), "each stack is whole: {found:?}");
            }
            drop(programs);
        })
    }

    /// Scripts of `carrick-d` on looks at a machine that runs. Both CPUs are in the kernel for good, one with its lock and the other one waiting for it.
    /// So whoever counts them by other means has to come to the same numbers.
    #[test]
    #[cfg_attr(
        all(target_os = "linux", target_arch = "aarch64"),
        ignore = "the soft CPU can't say where it is yet"
    )]
    fn scripts_say_who_waits_on_a_running_machine() {
        const ROUNDS: usize = 20;
        // One round comes right after the other. No machine answers as often as this, so it's no lie that somebody wanted more.
        const A_SECOND: RoundsASecond = RoundsASecond(NonZeroU32::new(1_000_000).expect("not 0"));
        LazyLock::force(&KERNEL);
        alone(LIMIT, || {
            let all = Watched::new();
            let programs = one_waits(&all);
            let now = || all.inside.now().expect("it runs");
            let began = now();
            let mut looks = None::<Looks>;
            for _ in 0..ROUNDS {
                all.looker.at_threads(now());
                let threads = all.looker.taken();
                let looks =
                    looks.get_or_insert_with(|| Looks::new(threads.kernel, threads.counter_hz));
                looks.seen.extend(threads.seen);
                looks.lost.extend(threads.lost);
                looks.seen.extend(all.at_cpus().seen);
            }
            let mut looks = looks.expect("twenty rounds");
            looks.watch = Some(Watch {
                wanted: A_SECOND,
                began,
                ended: now(),
            });
            drop(programs);

            let image = KernelImage::parse(&KERNEL).expect("our kernel");
            let names = KernelNames::of(&image).expect("its names");
            let threads = ThreadRounds::Some {
                wanted: Known::Is(A_SECOND),
                rounds: NonZeroUsize::new(ROUNDS).expect("not 0"),
            };
            let asks = |script: &str| -> Answer {
                let seen = Seen {
                    looks: &looks,
                    threads,
                    names: Some(&names),
                };
                let script = parse(script).expect(script);
                run(&script, seen, &Limits::default()).expect("these looks can say it")
            };
            let rows = |answer: &Answer| -> Vec<(Vec<Value>, u64)> {
                answer.tables[0].rows.clone().into_iter().collect()
            };
            let rounds = u64::try_from(ROUNDS).expect("a few");

            let cpus = asks("profile-1000000 { @[cpu] = count(); }");
            let each = [0, 1].map(|cpu| (vec![Value::Int(cpu)], rounds));
            assert_eq!(rows(&cpus), each, "each CPU in each round");
            let idle = asks("profile-1000000 /idle/ { @ = count(); }");
            assert_eq!(rows(&idle), [], "none of them is idle");

            // Counted by other code, from the same looks.
            let found = waiters(&looks, &all.names, 2);
            assert_eq!(
                found.waited, ROUNDS,
                "one CPU waits all the time: {found:?}"
            );
            let waits = asks("lock:::waits { @[cpu] = count(); }");
            let (waited, not_known) = (found.waited, 0);
            let counted = Known::Is(LockWaits { waited, not_known });
            assert_eq!(waits.run.lock_waits(), counted, "a script and `waiters`");
            let by_cpu = rows(&waits);
            assert_eq!(by_cpu.len(), 1, "always the same CPU: {by_cpu:?}");
            assert_eq!(by_cpu[0].1, rounds, "a script and `waiters`");

            // The kernel's own thread sleeps, and more may.
            let sleeps = |look: &&Look| look.state == State::Sleeps;
            let sleep = looks.seen.iter().filter(sleeps).count();
            let sleep = u64::try_from(sleep).expect("a few");
            assert!(sleep >= rounds, "somebody sleeps in each round: {sleep}");
            let threads = asks("threads:::waits-1000000 { @ = count(); }");
            assert_eq!(rows(&threads), [(vec![], sleep)], "threads that sleep");
        })
    }

    /// The one command: a program's name and a script, and the answer stands on a machine that it started itself. Without a script it says who waits for
    /// a lock. On a Mac nobody has signed that program, so it gets no machine there.
    #[test]
    #[cfg(target_os = "linux")]
    #[cfg_attr(
        target_arch = "aarch64",
        ignore = "the soft CPU can't say where it is yet"
    )]
    fn one_command_says_where_the_kernel_waits() {
        let ours = "carrick-kernel-linux";
        let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join("where-it-waits.kernel");
        let kernel = build_kernel_with_names("release", ours, ours);
        std::fs::write(&file, kernel).expect("the kernel's file");
        let scripts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../carrick-d/scripts");
        let asks = |words: &[&str]| {
            let mut asks = Command::new(env!("CARGO_BIN_EXE_where-it-waits"));
            asks.arg("--cpus=2")
                .arg(format!("--kernel={}", file.display()))
                .args(words);
            let said = asks.output().expect("it runs");
            let text = [said.stdout, said.stderr].map(|text| String::from_utf8(text).unwrap());
            assert!(said.status.success(), "{words:?}: {text:?}");
            text[0].clone()
        };
        let number = |text: &str, before: &str| {
            let (_, rest) = text
                .split_once(before)
                .unwrap_or_else(|| panic!("{before:?}: {text}"));
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            digits.parse::<u64>().expect("a number")
        };
        let by = |name: &str| format!("--script={}", scripts.join(name).display());
        let threads = asks(&["pairs-1", &by("thread-waits.d")]);
        // Two threads wake each other all the time, and the first one waits for both.
        let sleeping = number(&threads, "\nbasis: thread samples: sleeping=");
        assert!(sleeping > 0, "nobody was seen asleep: {threads}");
        let (_, rows) = threads
            .split_once("\n@sleeps\n")
            .expect("a table with rows");
        let row = rows.lines().next().expect("a row");
        let count = row.split_whitespace().last().expect("its count");
        assert!(count.parse::<u64>().is_ok_and(|n| n > 0), "{threads}");
        let slept = number(&threads, "a thread slept or ended ");
        assert!(slept > 3, "the kernel counts them itself: {threads}");
        let locks = asks(&["pairs-1", &by("lock-waiters.d")]);
        for wanted in [
            "\n@waiters",
            "\nbasis: lock_waits=",
            "\nbasis: thread samples: nobody looked",
        ] {
            assert!(locks.contains(wanted), "{wanted:?}: {locks}");
        }
        let without = asks(&["pairs-1", "--runs=1"]);
        assert!(without.contains("by who wanted it:"), "{without}");

        // Any program will do, and one that would go on for hours is ended.
        let programs = Path::new(env!("CARGO_MANIFEST_DIR")).join("programs");
        let file = |name| format!("--program={}", programs.join(name).display());
        let long = asks(&[
            &file("bytes_alone.x86_64"),
            "--limit=1",
            "--runs=1",
            "--",
            "90000000000 1",
        ]);
        for wanted in [
            "bytes_alone.x86_64 took ",
            "it still ran after 1 s and was ended then",
            "by who wanted it:",
        ] {
            assert!(long.contains(wanted), "{wanted:?}: {long}");
        }
        // It writes far more than the command keeps. All of it is read, and it ends as it does on real Linux.
        let linux = record_of(&Case::plain("signals"), TargetArch::X86_64).expect("its record");
        let wrote = linux.stdout_bytes + linux.stderr_bytes;
        assert!(wrote > 40_000, "ten times what is kept: {wrote}");
        let much = asks(&[&file("signals.x86_64"), "--runs=1"]);
        let read = format!("it wrote {wrote} bytes, and all of them were read");
        assert!(much.contains(&read), "{read:?}: {much}");
    }

    /// What can't be is refused with the option's name, before anybody reads the kernel's file: there is none.
    #[test]
    #[cfg(target_os = "linux")]
    fn the_command_refuses_what_cant_be() {
        let scripts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../carrick-d/scripts");
        let by = format!("--script={}", scripts.join("thread-waits.d").display());
        for (words, wanted) in [
            (
                &["--cpus=0"][..],
                "--cpus=0: it wants a number from 1 to 64",
            ),
            (&["--cpus=65"], "--cpus=65: it wants a number from 1 to 64"),
            (&["--cpus=x"], "--cpus=x: it wants"),
            (&["--cpus"], "--cpus=: it wants"),
            (&["--runs=0"], "--runs=0: it wants a number from 1 on"),
            (&["--runs=-1"], "--runs=-1: it wants"),
            (&["--callers=0"], "--callers=0: it wants a number from 1 on"),
            (&["--limit=0"], "--limit=0: it wants whole seconds"),
            (&["--limit=abc"], "--limit=abc: it wants whole seconds"),
            (&["--limit=1.5"], "--limit=1.5: it wants whole seconds"),
            (&["--limt=5"], "--limt=5 is no option"),
            (
                &["--a-second=20000"],
                "--a-second=20000: it wants a number up to 10000",
            ),
            (&["--a-second=x"], "--a-second=x: it wants"),
            (&["--callers=2", "--a-second=0"], "--callers is only for"),
            (&["--callers=2", &by], "--callers is only for"),
            (&["--a-second=0", &by], "nobody asks the CPUs"),
            (&["--a-second=499", &by], "the script wants 99 a second"),
            (&["--script=no-such"], "--script=no-such: "),
            (&["--program=no-such"], "takes one program"),
            (&["pairs-4"], "takes one program"),
            (&["--", "5"], "takes one program"),
            // Nothing is wrong with these, so only now somebody looks for the kernel.
            (&[], "--kernel=no-such-kernel: "),
            (
                &["--cpus=64", "--callers=1", "--limit=1"],
                "--kernel=no-such-kernel: ",
            ),
        ] {
            let mut asks = Command::new(env!("CARGO_BIN_EXE_where-it-waits"));
            asks.args(["pairs-1", "--kernel=no-such-kernel"])
                .args(words);
            let said = asks.output().expect("it runs");
            let err = String::from_utf8(said.stderr).expect("text");
            assert!(
                !said.status.success() && err.contains(wanted),
                "{words:?}: {err}"
            );
            assert_eq!(said.stdout, b"", "{words:?}: nothing has begun");
        }
    }
}
