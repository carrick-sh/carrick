//! Who waits for a spinlock, in kernels that were really built (#5429).
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick_bare::{GUEST_PROFILE, build_kernel_as, build_kernel_with_names};
use carrick_d::{
    Answer, KernelNames, Known, Limits, LockWaits, Seen, ThreadRounds, Value, parse, run,
};
use carrick_elf::Elf;
use carrick_inspect::{Call, Cut, KernelId, KernelImage, Names, Stack, StackEnd};
use carrick_look::{Look, Looks, RoundsASecond, State, Watch, waiters};
use carrick_machine::{CpuId, KernelVa, Ticks};
use std::{
    collections::BTreeSet,
    num::{NonZeroU32, NonZeroU64},
    path::Path,
    sync::LazyLock,
};

/// The ladder's kernel, with lines.
static WITH_LINES: LazyLock<Vec<u8>> =
    LazyLock::new(|| build_kernel_with_names(GUEST_PROFILE, "carrick-ladder", "kernel-test"));

/// Each place is one look, a millisecond after the one before it.
fn looks(kernel: KernelId, places: &[(u32, State, Stack)]) -> Looks {
    let mut looks = Looks::new(kernel, NonZeroU64::new(1000).unwrap());
    let ended = u64::try_from(places.len()).unwrap();
    looks.watch = Some(Watch {
        wanted: RoundsASecond(NonZeroU32::new(1000).unwrap()),
        began: Ticks(0),
        ended: Ticks(ended),
    });
    for ((cpu, state, stack), ms) in places.iter().zip(1..) {
        let mut look = Look::new(Ticks(ms), *state, stack.clone());
        look.cpu = Some(CpuId(*cpu));
        looks.seen.push(look);
    }
    looks
}
fn stack(calls: &[Call], end: StackEnd) -> Stack {
    let calls = calls.to_vec();
    Stack { calls, end }
}
/// The script that is kept for this question.
fn who_waits(looks: &Looks, names: Option<&KernelNames>) -> Result<Answer, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../carrick-d/scripts/lock-waiters.d");
    asks(&std::fs::read_to_string(path).unwrap(), looks, names)
}
fn asks(script: &str, looks: &Looks, names: Option<&KernelNames>) -> Result<Answer, String> {
    let threads = ThreadRounds::None;
    let seen = Seen {
        looks,
        threads,
        names,
    };
    let script = parse(script).unwrap();
    run(&script, seen, &Limits::default()).map_err(|why| why.message)
}
/// Where each function begins, and how many bytes it has. The linker puts equal ones into one place, and that counts once.
fn functions(file: &[u8]) -> Vec<(u64, u64)> {
    let image = KernelImage::parse(file).unwrap();
    let elf = Elf::parse(file, image.machine()).unwrap();
    let symbols = elf.symbols();
    let functions =
        symbols.filter(|(symbol, name)| symbol.is_function() && symbol.len > 0 && !name.is_empty());
    let functions: BTreeSet<_> = functions
        .map(|(symbol, _)| (symbol.at.0, symbol.len))
        .collect();
    functions.into_iter().collect()
}

/// Wherever in the lock's `wait` a CPU is, it counts, also in what the compiler has put into it. Other files have a `wait` too, and there it doesn't.
#[test]
fn each_instruction_of_the_locks_wait_counts_and_no_other_wait() {
    let image = KernelImage::parse(&WITH_LINES).unwrap();
    let plain = Names::of(&image).unwrap();
    let is_wait = |at: u64, of_the_lock: bool| {
        let all = plain.at(Call::At(KernelVa(at)));
        let mut waits = all.iter().filter(|function| function.short() == "wait");
        waits.any(|function| function.is_in("carrick-sync/src/lock.rs") == of_the_lock)
    };
    let functions = functions(&WITH_LINES);
    let caller = functions
        .iter()
        .find(|(at, _)| !is_wait(*at, true) && !is_wait(*at, false));
    let caller = Call::BackTo(KernelVa(caller.unwrap().0 + 1));
    let whole = |at: u64| stack(&[Call::At(KernelVa(at)), caller], StackEnd::Whole);
    let locks: Vec<_> = functions
        .iter()
        .filter(|(at, _)| is_wait(*at, true))
        .collect();
    assert!(!locks.is_empty(), "the lock's wait has a place of its own");
    let inside = locks.iter().flat_map(|(at, len)| *at..at + len);
    let inside: Vec<u64> = inside.filter(|at| is_wait(*at, true)).collect();
    // The compiler may put each of them into whoever calls it, and then no function begins with one. So all instructions are looked at. On
    // arm64 each has four bytes. On x86-64 a place inside one belongs to the same function as its first byte.
    let others: Vec<u64> = (functions.iter())
        .flat_map(|(at, len)| (*at..at + len).step_by(4))
        .filter(|at| is_wait(*at, false) && !is_wait(*at, true))
        .take(100)
        .collect();
    assert!(!others.is_empty(), "other files have a wait too");

    use State::*;
    let mut places: Vec<_> = inside
        .iter()
        .map(|at| (0, InTheKernel, whole(*at)))
        .collect();
    places.extend(others.iter().map(|at| (1, InTheKernel, whole(*at))));
    // Nobody can say who had called this one. It's no waiter, and no other either.
    let cut = stack(
        &[Call::At(KernelVa(others[0]))],
        StackEnd::Cut(Cut::NoTable),
    );
    places.push((2, InTheKernel, cut));
    places.push((3, Idle, Stack::NONE));
    let looks = looks(image.id(), &places);
    let names = KernelNames::of(&image).unwrap();
    let answer = who_waits(&looks, Some(&names)).unwrap();
    let wanted = LockWaits {
        waited: inside.len(),
        not_known: 1,
    };
    assert_eq!(
        answer.run.lock_waits(),
        Known::Is(wanted),
        "CPUs that wait for a spinlock"
    );
    assert_eq!(waiters(&looks, &plain, 32).waited, inside.len());
    let rows: Vec<_> = answer.tables[0].rows.iter().collect();
    let count = u64::try_from(inside.len()).unwrap();
    assert_eq!(rows, [(&vec![Value::Int(0)], &count)]);
    let text = answer.to_text();
    let all = places.len() - 1;
    for line in [
        "not known: whether 1 CPU samples in the kernel waited for a spinlock\n".to_owned(),
        format!("lock_waits={count} of {all} CPU samples in the kernel\n"),
    ] {
        assert!(text.contains(&line), "{line}: {text}");
    }
}

/// Ten looks, all in the lock's `wait`. Whoever waited until the script was over is said, also at the very look where it ended.
#[test]
fn whoever_waits_counts_also_when_the_script_ends_there() {
    let image = KernelImage::parse(&WITH_LINES).unwrap();
    let plain = Names::of(&image).unwrap();
    let is_the_locks = |at: &u64| {
        let all = plain.at(Call::At(KernelVa(*at)));
        let is =
            |f: &carrick_inspect::Named| f.is_in("carrick-sync/src/lock.rs") && f.short() == "wait";
        all.iter().any(is)
    };
    let mut places = functions(&WITH_LINES).into_iter().map(|(at, _)| at);
    let at = Call::At(KernelVa(places.find(is_the_locks).unwrap()));
    let waits = (0, State::InTheKernel, stack(&[at], StackEnd::Whole));
    let nobody_knows = (
        0,
        State::InTheKernel,
        stack(&[], StackEnd::Cut(Cut::NoTable)),
    );
    let ten = looks(image.id(), &vec![waits.clone(); 10]);
    let last_is_cut = looks(image.id(), &[waits, nobody_knows]);
    let names = KernelNames::of(&image).unwrap();
    for (script, looks, waited, not_known) in [
        ("lock:::waits { @ = count(); }", &ten, 10, 0),
        (
            "profile-* { exit(0); } lock:::waits { @ = count(); }",
            &ten,
            1,
            0,
        ),
        (
            "profile-*, lock:::waits { printf(\"%s\", probename); exit(0); }",
            &ten,
            1,
            0,
        ),
        (
            "tick-5ms { exit(0); } lock:::waits { @ = count(); }",
            &ten,
            4,
            0,
        ),
        (
            "BEGIN { exit(0); } lock:::waits { @ = count(); }",
            &ten,
            0,
            0,
        ),
        (
            "lock:::waits { @ = count(); } END { exit(0); }",
            &ten,
            10,
            0,
        ),
        (
            "profile-* /timestamp > 1000000/ { exit(0); } lock:::waits { @ = count(); }",
            &last_is_cut,
            1,
            1,
        ),
    ] {
        let answer = asks(script, looks, Some(&names)).unwrap();
        let is = answer.run.lock_waits();
        let wanted = Known::Is(LockWaits { waited, not_known });
        assert_eq!(is, wanted, "who waited until then: {script}");
        let Known::Is(cpus) = answer.run.cpus() else {
            panic!("somebody looked at a CPU: {script}")
        };
        assert_eq!(cpus.in_the_kernel, waited + not_known, "{script}");
    }
    // One sample has two places of this clause, and the script is over before both.
    let script = "profile-* { exit(0); }\nprofile-*, lock:::waits { @ = count(); }";
    let says = asks(script, &ten, Some(&names)).unwrap().to_text();
    let wanted =
        "@ is empty: line 2: its place came 2 times, 2 times the script was over before its turn\n";
    assert!(says.contains(wanted), "both of its turns: {says}");
    // The table has nothing, and says that its turn would have come.
    let script = "profile-* { exit(0); }\nlock:::waits { @ = count(); }";
    let says = asks(script, &ten, Some(&names)).unwrap().to_text();
    let wanted =
        "@ is empty: line 2: its place came once, once the script was over before its turn\n";
    assert!(says.contains(wanted), "{says}");
}

/// The kernel that ships has names and no files. There the lock's `wait` looks like any other, and 0 would be no answer.
#[test]
fn a_kernel_without_lines_cant_say_who_waits() {
    let ships = build_kernel_as("release", "carrick-kernel-linux", "carrick-kernel-linux");
    let image = KernelImage::parse(&ships).unwrap();
    let names = KernelNames::of(&image).unwrap();
    let at = functions(&ships)[0].0;
    let there = stack(&[Call::At(KernelVa(at))], StackEnd::Whole);
    let looks = looks(image.id(), &[(0, State::InTheKernel, there)]);
    let says = who_waits(&looks, Some(&names)).map(|answer| answer.to_text());
    let says = says.expect_err("a file without lines");
    assert!(says.contains("build_kernel_with_names"), "{says}");
    assert!(says.ends_with("Nothing was run."), "{says}");
}

/// An address means something else in every kernel.
#[test]
fn names_of_another_kernel_are_refused() {
    let image = KernelImage::parse(&WITH_LINES).unwrap();
    let names = KernelNames::of(&image).unwrap();
    let KernelId(mut other) = image.id();
    other[0] ^= 1;
    let at = functions(&WITH_LINES)[0].0;
    let there = [(
        0,
        State::InTheKernel,
        stack(&[Call::At(KernelVa(at))], StackEnd::Whole),
    )];
    let says = who_waits(&looks(KernelId(other), &there), Some(&names));
    let says = says
        .map(|answer| answer.to_text())
        .expect_err("another kernel's names");
    assert!(says.contains("the names of another kernel"), "{says}");
    who_waits(&looks(image.id(), &there), Some(&names)).unwrap();
}
