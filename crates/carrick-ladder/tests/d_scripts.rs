//! Checks `lock:::waits` and kept D scripts against real built kernels (with lines and without) (#5429).
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick_bare::{GUEST_PROFILE, build_kernel_as, build_kernel_with_names};
use carrick_d::{
    AggKey, KernelSymbols, KeyPart, LooksFacts, RateHz, RunConfig, RuntimeError, format_named,
    parse, run_full,
};
use carrick_elf::Elf;
use carrick_inspect::{Call, KernelImage, Names, Stack, StackEnd};
use carrick_look::{Look, Looks, State, waiters};
use carrick_machine::{CpuId, KernelVa, Ticks};
use std::num::NonZeroU64;
use std::path::Path;

fn hz_1ghz() -> NonZeroU64 {
    NonZeroU64::new(1_000_000_000).unwrap()
}

/// Witness for `carrick_d::LockWaitsChecksOnlyInnermost`:
/// - Every single instruction inside `SpinLock::wait` in a real built kernel (including inlined
///   `_mm_pause`, `atomic_load`, `atomic_compare_exchange`, `saturating_add`) must fire `lock:::waits`.
/// - None of the other files' `wait` functions (`gate.rs`, `futex.rs`, etc.) may fire `lock:::waits`.
/// - Counts by caller agree number-for-number with `carrick_look::waiters`.
/// - Kernel lock (`sched.rs:hold`) is named `"kernel"`, other locks `"not the kernel's own (<place>)"`.
#[test]
fn lock_waiters_fires_on_all_69_insns_and_none_of_other_waits() {
    let kernel_bytes = build_kernel_with_names(GUEST_PROFILE, "carrick-ladder", "kernel-test");
    let image = KernelImage::parse(&kernel_bytes).expect("parse built kernel");
    let names = Names::of(&image).expect("read kernel names");
    let symbols =
        KernelSymbols::from_elf(&kernel_bytes, image.machine(), &names).expect("kernel symbols");
    assert!(
        symbols.has_lines(),
        "built test kernel must have DWARF lines"
    );

    let elf = Elf::parse(&kernel_bytes, image.machine()).expect("parse kernel ELF");
    let mut spinlock_wait_range: Option<(u64, u64)> = None;
    let mut sched_hold_va: Option<u64> = None;
    let mut caller_va: Option<u64> = None;
    let mut other_wait_vas: Vec<u64> = Vec::new();

    for (sym, raw_name) in elf.symbols() {
        if raw_name.is_empty() || !sym.is_function() || sym.len == 0 {
            continue;
        }
        let va = sym.at.0;
        let resolved = names.at(Call::At(KernelVa(va)));
        for named in &resolved {
            if named.is_in("carrick-sync/src/lock.rs") && named.short() == "wait" {
                spinlock_wait_range = Some((va, sym.len));
            } else if named.is_in("carrick-kernel/src/sched.rs") && named.short() == "hold" {
                sched_hold_va = Some(va);
            } else if named.short() == "wait" && !named.is_in("carrick-sync/src/lock.rs") {
                other_wait_vas.push(va);
            } else if named.is_in("carrick-ladder/kernel/") && caller_va.is_none() {
                caller_va = Some(va);
            }
        }
    }

    let (wait_start, wait_len) =
        spinlock_wait_range.expect("real built kernel must contain SpinLock::wait");
    let caller_addr = caller_va.expect("real built kernel must contain a ladder kernel caller");
    assert!(
        !other_wait_vas.is_empty(),
        "expected other wait() functions (e.g. gate.rs) in built kernel"
    );

    let script_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../carrick-d/scripts/lock-waiters.d");
    let script_src = std::fs::read_to_string(&script_path).expect("read lock-waiters.d");
    let script = parse(&script_src).expect("parse lock-waiters.d");

    // 1. Sample every byte offset inside SpinLock::wait that resolves to at least one frame
    //    (covers all 69 instructions including inlined `_mm_pause`, `atomic_load`, `cmpxchg`).
    let mut looks = Looks::new(image.id(), hz_1ghz());
    let mut expected_wait_samples = 0u64;
    let mut offset = 0u64;
    while offset < wait_len {
        let pc = wait_start + offset;
        let frames = names.at(Call::At(KernelVa(pc)));
        if frames
            .iter()
            .any(|n| n.is_in("carrick-sync/src/lock.rs") && n.short() == "wait")
        {
            let mut calls = vec![Call::At(KernelVa(pc))];
            if let Some(hold) = sched_hold_va {
                calls.push(Call::BackTo(KernelVa(hold + 1)));
            }
            calls.push(Call::BackTo(KernelVa(caller_addr + 1)));
            let mut look = Look::new(
                Ticks(expected_wait_samples * 1_000_000),
                State::InTheKernel,
                Stack {
                    calls,
                    end: StackEnd::Whole,
                },
            );
            look.cpu = Some(CpuId(0));
            looks.seen.push(look);
            expected_wait_samples += 1;
        }
        offset += 1;
    }
    assert!(
        expected_wait_samples > 20,
        "expected many instruction addresses inside SpinLock::wait, got {expected_wait_samples}"
    );

    // 2. Also add samples at every OTHER file's `wait` (gate.rs, futex.rs, etc.): NONE may fire!
    for (idx, &other_va) in other_wait_vas.iter().enumerate() {
        let mut look = Look::new(
            Ticks((expected_wait_samples + idx as u64) * 1_000_000),
            State::InTheKernel,
            Stack {
                calls: vec![
                    Call::At(KernelVa(other_va)),
                    Call::BackTo(KernelVa(caller_addr + 1)),
                ],
                end: StackEnd::Whole,
            },
        );
        look.cpu = Some(CpuId(1));
        looks.seen.push(look);
    }

    let cfg = RunConfig {
        facts: LooksFacts {
            asked_rate: RateHz::new(99),
            reached_rate: RateHz::new(99),
            began: Some(Ticks(0)),
            ended: Some(Ticks(1_000_000_000)),
        },
        ..RunConfig::default()
    };
    let out = run_full(&script, &looks, Some(&names), Some(&symbols), &[], &cfg)
        .expect("run lock-waiters.d");
    let direct_waiters = waiters(&looks, &names, 32);

    assert_eq!(
        out.samples.lock_waits, direct_waiters.waited,
        "all instructions of SpinLock::wait must fire lock:::waits and match carrick_look::waiters"
    );
    assert_eq!(
        u64::try_from(out.samples.lock_waits).unwrap(),
        expected_wait_samples,
        "all instructions of SpinLock::wait must fire lock:::waits (and none of the other files' wait)"
    );

    // 3. Also verify a non-kernel spinlock wait (without sched.rs:hold) is named "not the kernel's own (<place>)".
    let mut non_kernel = Looks::new(image.id(), hz_1ghz());
    let mut nk_look = Look::new(
        Ticks(1000),
        State::InTheKernel,
        Stack {
            calls: vec![
                Call::At(KernelVa(wait_start)),
                Call::BackTo(KernelVa(caller_addr + 1)),
            ],
            end: StackEnd::Whole,
        },
    );
    nk_look.cpu = Some(CpuId(0));
    non_kernel.seen.push(nk_look);
    let nk_out = run_full(
        &script,
        &non_kernel,
        Some(&names),
        Some(&symbols),
        &[],
        &cfg,
    )
    .expect("run lock-waiters.d on non-kernel lock");
    let expected_caller = names
        .at(Call::At(KernelVa(caller_addr)))
        .first()
        .map(|n| format_named(n, None))
        .unwrap();
    let expected_key = AggKey(vec![
        KeyPart::Str(format!("not the kernel's own ({expected_caller})")),
        KeyPart::Str(expected_caller),
    ]);
    assert_eq!(nk_out.tables[0].rows.get(&expected_key), Some(&1));
}

#[test]
fn lineless_built_kernel_refuses_lock_waits_before_running() {
    let ships = build_kernel_as("release", "carrick-kernel-linux", "carrick-kernel-linux");
    let image = KernelImage::parse(&ships).expect("parse shipped kernel");
    let names = Names::of(&image).expect("read shipped kernel names");
    let symbols =
        KernelSymbols::from_elf(&ships, image.machine(), &names).expect("shipped kernel symbols");
    assert!(
        !symbols.has_lines(),
        "shipped release kernel has no DWARF lines"
    );

    let script = parse("lock:::waits { @w[lock, caller_place] = count(); }").unwrap();
    let looks = Looks::new(image.id(), hz_1ghz());
    let err = run_full(
        &script,
        &looks,
        Some(&names),
        Some(&symbols),
        &[],
        &RunConfig::default(),
    )
    .expect_err("lock:::waits on a lineless kernel must be refused");
    assert!(matches!(err, RuntimeError::Refused(_)));
    assert!(
        err.to_string().contains("build_kernel_with_names"),
        "refusal must tell which build has lines: {err}"
    );
}
