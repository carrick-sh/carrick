//! Checks kept D scripts against a kernel that was really built (#5429).
//!
//! `lock-waiters.d` must match the real symbol name of `SpinLock::wait` in a built kernel image,
//! and any function name literal that is not in the kernel must be reported.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick_bare::{GUEST_PROFILE, build_kernel_with_names};
use carrick_d::{RunConfig, func_name_literals, missing_func_names, parse, run};
use carrick_elf::Elf;
use carrick_inspect::{Call, KernelImage, Names, Stack, StackEnd};
use carrick_look::{Look, Looks, State};
use carrick_machine::{CpuId, KernelVa, Ticks};
use std::collections::BTreeSet;
use std::num::NonZeroU64;
use std::path::Path;

#[test]
fn lock_waiters_matches_real_built_kernel_and_missing_names_are_reported() {
    let kernel_bytes = build_kernel_with_names(GUEST_PROFILE, "carrick-ladder", "kernel-test");
    let image = KernelImage::parse(&kernel_bytes).expect("parse built kernel");
    let names = Names::of(&image).expect("read kernel names");

    // Find every function address in the built kernel and collect what `Names::at` resolves it to.
    let elf = Elf::parse(&kernel_bytes, image.machine()).expect("parse kernel ELF");
    let mut known_names = BTreeSet::new();
    let mut lock_wait_va: Option<KernelVa> = None;
    for (sym, raw_name) in elf.symbols() {
        if raw_name.is_empty() || !sym.is_function() {
            continue;
        }
        let va = KernelVa(sym.at.0);
        let resolved = names.at(Call::At(va));
        for named in &resolved {
            known_names.insert(named.short().to_owned());
            if named.is_in("carrick-sync/src/lock.rs") && named.short() == "wait" {
                lock_wait_va = Some(va);
            }
        }
    }

    let wait_va =
        lock_wait_va.expect("built kernel must contain SpinLock::wait in carrick-sync/src/lock.rs");
    let actual_first = names
        .at(Call::At(wait_va))
        .into_iter()
        .next()
        .expect("resolved name for SpinLock::wait");

    // Load the kept lock-waiters.d script and check its func() literal against the real kernel.
    let script_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../carrick-d/scripts/lock-waiters.d");
    let script_src = std::fs::read_to_string(&script_path).expect("read lock-waiters.d");
    let script = parse(&script_src).expect("parse lock-waiters.d");

    let missing = missing_func_names(&script, &known_names);
    assert!(
        missing.is_empty(),
        "lock-waiters.d names {:?} not found in real built kernel (SpinLock::wait resolved to '{}')",
        missing,
        actual_first.short()
    );
    assert!(
        func_name_literals(&script).contains(actual_first.short()),
        "lock-waiters.d must match real SpinLock::wait name '{}'",
        actual_first.short()
    );

    // Run lock-waiters.d on a Look at the real SpinLock::wait address in the built kernel.
    let mut looks = Looks::new(image.id(), NonZeroU64::new(1_000_000_000).unwrap());
    let mut look = Look::new(
        Ticks(1_000_000),
        State::InTheKernel,
        Stack {
            calls: vec![Call::At(wait_va)],
            end: StackEnd::Whole,
        },
    );
    look.cpu = Some(CpuId(0));
    looks.seen.push(look);

    let out =
        run(&script, &looks, Some(&names), &RunConfig::default()).expect("run lock-waiters.d");
    assert_eq!(
        out.tables.len(),
        1,
        "lock-waiters.d must match real SpinLock::wait sample (resolved to '{}')",
        actual_first.short()
    );
    assert_eq!(out.tables[0].rows.len(), 1);

    // A script naming a function not in the built kernel is reported cleanly.
    let bogus = parse("profile-99 /func(arg0) == \"no_such_kernel_fn\"/ { @a = count(); }")
        .expect("parse bogus");
    assert_eq!(
        missing_func_names(&bogus, &known_names),
        vec!["no_such_kernel_fn".to_owned()]
    );
}
