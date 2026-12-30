//! How a kernel starts on this machine's real CPUs, and what it says when it can't go on.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
#[expect(dead_code, reason = "none of these comes to an end by itself")]
mod machine;
#[path = "plant/stub.rs"]
mod stub;

use carrick_bare::TestKernel;
use carrick_ladder::kernels::ROWS;
use carrick_wire::{BootRecord, KERNEL_NEEDS, MAX_CPUS, REACH};
use std::{sync::LazyLock, time::Duration};

static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| machine::kernel("rows", ROWS));

/// The runner of the planted mistakes has to know that, or it would start these machines side by side.
/// On arm64 Linux they have our own CPU, which is a program like any other, so none is linked there.
#[test]
fn this_binary_links_a_hypervisor() {
    let exe = std::env::current_exe().expect("this program");
    let limit = Duration::from_secs(60);
    let built = stub::built("kernel-has-a-machine", &exe, None, (limit, limit), None);
    let (twice, sums) = built.expect("a list of these tests");
    let known = twice.iter().map(|program| program.uses_vm);
    let real = cfg!(not(all(target_os = "linux", target_arch = "aarch64")));
    assert_eq!(known.collect::<Vec<_>>(), [real; 2], "{}", exe.display());
    assert_eq!(sums.vm_binaries, if real { 2 } else { 0 });
}
/// The machine's first thread has number 1, and the one that picks who ends without memory has 2. The first one launches this program after the two that show that every CPU
/// runs one.
#[test]
fn a_panic_is_recorded() {
    let crash = machine::stops(&KERNEL, "a_panic_is_recorded", 2);
    assert!(
        crash.why.contains("a program's thread gives up"),
        "{crash:?}"
    );
    assert_eq!(crash.thread, 5, "{crash:?}");
}
/// The panic handler needs nothing but the boot record.
#[test]
fn a_panic_before_the_kernel_exists_is_recorded() {
    let name = "a_panic_before_the_kernel_exists_is_recorded";
    let crash = machine::stops(&KERNEL, name, 2);
    assert!(crash.why.contains("nothing is here yet"), "{crash:?}");
    assert_eq!((crash.cpu.0, crash.thread), (0, 0), "{crash:?}");
}
/// What each CPU says that stops at such a boot record. It never gets as far as a test.
fn last_words(cpus: u32, change: fn(&mut BootRecord)) -> Vec<String> {
    let crashes = machine::stops_with(&KERNEL, ROWS[0].name, cpus, change);
    assert!(!crashes.is_empty(), "nobody says why");
    crashes.into_iter().map(|crash| crash.why).collect()
}
/// The CPU layer looks at the boot record first of all. The kernel file has no words for what it finds there,
/// because its panic handler doesn't know yet where they go. So the layer has to say it itself, on any CPU.
#[test]
fn a_law_that_breaks_before_the_kernel() {
    type Change = fn(&mut BootRecord);
    let ram: Change = |record| record.ram_len = REACH;
    let images: Change = |record| record.images_base = REACH - record.images_len + 1;
    let cpus: Change = |record| record.cpus = MAX_CPUS as u32 + 1;
    #[cfg_attr(target_arch = "x86_64", expect(unused_mut, reason = "arm64 has more"))]
    let mut laws = vec![
        (ram, "guest RAM outside the 512 GiB direct window"),
        (images, "guest image area outside the 512 GiB direct window"),
        (cpus, "more CPUs than static slots"),
    ];
    #[cfg(target_arch = "aarch64")]
    laws.push((
        // Nobody uses the last of these numbers. Here it looks like the last redistributor, and like that of a CPU
        // that we don't have. The boot record is on the page before the crash records.
        |record| {
            record.platform[3] = u64::MAX;
            let platform = record.crash - 4096 + std::mem::offset_of!(BootRecord, platform) as u64;
            record.platform[carrick_wire::arm64::REDISTRIBUTORS] = platform + 3 * 8 - 8;
        },
        "this CPU has no redistributor",
    ));
    for (change, why) in laws {
        for cpus in [1, 2] {
            let said = last_words(cpus, change);
            assert!(said.iter().all(|said| said == why), "{cpus} CPUs: {said:?}");
        }
    }
}
/// Every CPU looks at the first free byte, and only CPU 0 lays out the rest. So each has to know by itself that
/// it's RAM.
///
/// The loader leaves more than most kernels need. So one that doesn't look may well begin with a page too little, but never
/// with only a page.
#[test]
fn a_kernel_without_room() {
    fn has<const FREE: u64>(record: &mut BootRecord) {
        record.ram_len = record.free_base - record.ram_base + FREE;
    }
    let short = [has::<4096>, has::<{ KERNEL_NEEDS - 4096 }>];
    for (cpus, short) in [1, 4]
        .into_iter()
        .flat_map(|n| short.map(|short| (n, short)))
    {
        let said = last_words(cpus, short);
        let right = |said: &String| said.contains("too little memory for the kernel");
        assert!(
            said.iter().all(right),
            "too little memory, and {cpus} CPUs say {said:?}"
        );
    }
}
