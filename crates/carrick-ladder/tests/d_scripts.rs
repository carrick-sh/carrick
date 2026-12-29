//! Who waits for a spinlock, in kernels that were really built (#5429).
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick_bare::{GUEST_PROFILE, build_kernel_as, build_kernel_with_names};
use carrick_d::{KernelNames, Known, Limits, LockWaits, Seen, ThreadRounds, Value, parse, run};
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
fn who_waits(looks: &Looks, names: Option<&KernelNames>) -> Result<carrick_d::Answer, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../carrick-d/scripts/lock-waiters.d");
    let script = parse(&std::fs::read_to_string(path).unwrap()).unwrap();
    let threads = ThreadRounds::None;
    let seen = Seen {
        looks,
        threads,
        names,
    };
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
    let others: Vec<u64> = functions
        .iter()
        .map(|(at, _)| *at)
        .filter(|at| is_wait(*at, false) && !is_wait(*at, true))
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
        answer.lock_waits,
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
