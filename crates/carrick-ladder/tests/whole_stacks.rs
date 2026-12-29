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
                let loads = |named: &Named| named.is_in("carrick-ladder/src/toy.rs");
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
    use carrick_ladder::programs::{TOY as PROGRAMS, TargetArch, committed_bytes};
    use carrick_look::{Caller, Lock, LockLevel, Looks, waiters};
    use carrick_machine::Sees;
    use carrick_sync::{FamilyL, Level, is_apart};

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
            let programs = [(); 2].map(|()| all.machine.run(jams()).expect("a launch"));
            // Before both are there, nobody waits for longer than a moment.
            all.until(|| {
                all.at_cpus().seen.iter().any(|look| {
                    let functions = functions(&all.names, look);
                    short(&functions).contains(&"wants_the_lock")
                })
            });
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
}
