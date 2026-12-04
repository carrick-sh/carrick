//! Signed EL1 regular file delegation verification.
//!
//! Run ONLY through `just test-embed` (scripts/test-signed.sh).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::atomic::Ordering;

use carrick_embed::{ContainerBuilder, read_el1_counters, reset_el1_counters};
use carrick_image::PullPolicy;

/// Contract test: 10,000 write+lseek pairs served at EL1 on a delegated regular file.
#[test]
fn el1_files_contract() {
    let _guard = common::guest_lock();
    reset_el1_counters();
    carrick_kernel::el1_delegation::reset_delegation_counts();

    let result = common::run_or_fail(
        ContainerBuilder::from_image(common::SMOKE_IMAGE)
            .pull_policy(PullPolicy::Missing)
            .command([
                "/usr/bin/perl",
                "-e",
                r#"
open(my $fh, "+>", "/tmp/contract_10k.txt") or die "open: $!";
syswrite($fh, "x") or die "warmup write: $!";
sysseek($fh, 0, 0) or die "warmup seek: $!";
for (my $i = 0; $i < 10000; $i++) {
    syswrite($fh, "x") or die "write: $!";
    sysseek($fh, 0, 0) or die "seek: $!";
}
close($fh);
print "contract_ok\n";
"#,
            ])
            .run_blocking(),
    );

    assert!(result.success(), "exit_code={}", result.exit_code);
    assert_eq!(result.stdout_utf8().trim(), "contract_ok");

    let counters = read_el1_counters().expect("EL1 counters should be populated");
    let served_writes = counters.served[64].load(Ordering::Relaxed);
    let forwarded_writes = counters.forwarded[64].load(Ordering::Relaxed);
    let served_seeks = counters.served[62].load(Ordering::Relaxed);
    let _forwarded_seeks = counters.forwarded[62].load(Ordering::Relaxed);
    // The file enters the zone at open and nothing in the loop takes it out,
    // so forwards are a fixed startup population (contention with the entry
    // at open); they must not grow with the loop.
    const STARTUP_FORWARD_BOUND: u64 = 64;
    let population = carrick_kernel::el1_delegation::delegation_counts();
    assert!(
        forwarded_writes + _forwarded_seeks <= STARTUP_FORWARD_BOUND,
        "lseek+write forwards {} exceed the fixed startup bound {STARTUP_FORWARD_BOUND}; served writes {served_writes}, seeks {served_seeks}; delegation population: {population:?}",
        forwarded_writes + _forwarded_seeks
    );
    assert!(
        served_writes >= 10_000 - STARTUP_FORWARD_BOUND
            && served_seeks >= 10_000 - STARTUP_FORWARD_BOUND,
        "expected the loop served at EL1: writes {served_writes} (forwarded {forwarded_writes}), seeks {served_seeks} (forwarded {_forwarded_seeks}); delegation population: {population:?}"
    );
}

/// Contract `kernel.el1.files.shared-inode`: two open descriptions of one
/// inode stay in the zone. Each keeps its own offset (open(2): a new open file
/// description); both see the same bytes (one inode). The script checks those
/// Linux semantics itself and dies on any violation; the counters prove the
/// interleaved loop is served in-guest.
#[test]
fn el1_files_shared_inode_contract() {
    const ITERATIONS: u64 = 2000;
    const MIN_SERVED_PERMILLE: u64 = 900;
    let _guard = common::guest_lock();
    reset_el1_counters();
    carrick_kernel::el1_delegation::reset_delegation_counts();

    let result = common::run_or_fail(
        ContainerBuilder::from_image(common::SMOKE_IMAGE)
            .pull_policy(PullPolicy::Missing)
            .command([
                "/usr/bin/perl",
                "-e",
                r#"
open(my $a, "+>", "/tmp/shared_inode.txt") or die "open a: $!";
open(my $b, "+<", "/tmp/shared_inode.txt") or die "open b: $!";
my $buf;
for (my $i = 0; $i < 2000; $i++) {
    my $c = chr(65 + $i % 26);
    sysseek($a, 0, 0) // die "seek a: $!";
    syswrite($a, $c) == 1 or die "write a: $!";
    sysseek($b, 0, 0) // die "seek b: $!";
    sysread($b, $buf, 1) == 1 or die "read b at $i: $!";
    $buf eq $c or die "b saw '$buf' for '$c' at $i";
}
# Independent offsets: both are at 1; a write through a at 1 is read by b at 1.
sysseek($a, 0, 1) == 1 or die "a offset";
sysseek($b, 0, 1) == 1 or die "b offset";
syswrite($a, "xyz") == 3 or die "write xyz";
sysread($b, $buf, 3) == 3 or die "read xyz: $!";
$buf eq "xyz" or die "b read '$buf'";
my @st = stat($b);
$st[7] == 4 or die "size $st[7]";
print "shared_inode_ok
";
"#,
            ])
            .run_blocking(),
    );

    assert!(
        result.success(),
        "exit_code={}: {}",
        result.exit_code,
        result.stderr_utf8()
    );
    assert_eq!(result.stdout_utf8().trim(), "shared_inode_ok");
    let counters = read_el1_counters().expect("EL1 counters should be populated");
    let population = carrick_kernel::el1_delegation::delegation_counts();
    let mut failures = Vec::new();
    for (nr, count) in [
        (62usize, 2 * ITERATIONS),
        (63, ITERATIONS),
        (64, ITERATIONS),
    ] {
        let served = counters.served[nr].load(Ordering::Relaxed);
        if served * 1000 < count * MIN_SERVED_PERMILLE {
            failures.push(format!("syscall {nr}: served {served} of {count}"));
        }
    }
    assert!(
        failures.is_empty(),
        "shared-inode loop not served in-guest: {failures:?}; population {population:?}"
    );
}

/// Contract `kernel.el1.files.path-mutation`: an in-zone file mutated
/// through another path (`O_TRUNC` by a second open, `truncate(2)` by path,
/// `ftruncate(2)` through another description) shows exactly the Linux
/// result through every description. The fixture checks sizes and bytes
/// itself; the counters prove the writes before each mutation were served
/// in-guest, so the zone's copy is what the mutation must not lose.
#[test]
fn el1_files_path_mutation_contract() {
    let _guard = common::guest_lock();
    reset_el1_counters();
    carrick_kernel::el1_delegation::reset_delegation_counts();

    let result = common::run_or_fail(
        ContainerBuilder::from_image(common::SMOKE_IMAGE)
            .pull_policy(PullPolicy::Missing)
            .command([
                "/usr/bin/perl",
                "-e",
                r#"
my $buf;
# O_TRUNC by a second open empties the file for every description.
open(my $a, "+>", "/tmp/pm_otrunc.txt") or die "open a: $!";
syswrite($a, "hello") == 5 or die for 1..64;
open(my $b, ">", "/tmp/pm_otrunc.txt") or die "open b: $!";
close($b);
my @st = stat("/tmp/pm_otrunc.txt");
$st[7] == 0 or die "O_TRUNC: size $st[7], want 0";
sysseek($a, 0, 0) // die; sysread($a, $buf, 10) == 0 or die "O_TRUNC: a read old bytes";
# truncate(2) by path shortens the file for the open description.
open(my $c, "+>", "/tmp/pm_truncate.txt") or die "open c: $!";
syswrite($c, "hello") == 5 or die for 1..64;
truncate("/tmp/pm_truncate.txt", 2) or die "truncate: $!";
@st = stat($c); $st[7] == 2 or die "truncate: size $st[7], want 2";
sysseek($c, 0, 0) // die; sysread($c, $buf, 10) == 2 or die "truncate: read";
$buf eq "he" or die "truncate: read '$buf'";
# ftruncate(2) through another description of the same inode.
open(my $d, "+>", "/tmp/pm_ftruncate.txt") or die "open d: $!";
syswrite($d, "hello") == 5 or die for 1..64;
open(my $e, "+<", "/tmp/pm_ftruncate.txt") or die "open e: $!";
truncate($e, 3) or die "ftruncate: $!";
sysseek($d, 0, 0) // die; sysread($d, $buf, 10) == 3 or die "ftruncate: read";
$buf eq "hel" or die "ftruncate: read '$buf'";
print "path_mutation_ok\n";
"#,
            ])
            .run_blocking(),
    );

    assert!(
        result.success(),
        "exit_code={}: {}",
        result.exit_code,
        result.stderr_utf8()
    );
    assert_eq!(result.stdout_utf8().trim(), "path_mutation_ok");
    let counters = read_el1_counters().expect("EL1 counters should be populated");
    let served_writes = counters.served[64].load(Ordering::Relaxed);
    assert!(
        served_writes >= 3 * 60,
        "the pre-mutation writes must be served in-guest for this contract to exercise the zone, got {served_writes}"
    );
}

/// Contract `kernel.el1.zone-entry-at-open`: a file enters the zone at
/// open and only there. A demotion (a shared mmap of the file) is final for
/// that open description: its later seeks, writes and reads are host-served
/// and correct however many follow, and a watch added afterwards does not
/// pull it back in. A fresh open of the same file enters the zone again.
///
/// Each phase uses its own syscalls so the carrier-wide EL1 counters
/// attribute them: pwrite64 (68) in the zone from open; lseek/write/read
/// (62/64/63) on the demoted description; pread64 (67) after the fresh
/// open. The script checks the Linux results itself and loads no module.
/// The only other in-zone work is perl's startup: the files it opens (the
/// shared libraries, each demoted by its mmap; the population shows ~15
/// mapping recalls per run) may have a seek or read served first. That is a
/// fixed population independent of N (measured: 2 seeks and 1 read, no
/// writes), so it is bounded rather than required to be zero.
#[test]
fn el1_zone_entry_at_open_contract() {
    const N: u64 = 500;
    /// Operations of an in-zone phase that may be forwarded (contention,
    /// the first access racing the entry at open).
    const FORWARD_BOUND: u64 = 16;
    /// Seeks and reads the dynamic loader may have served on shared
    /// libraries before mapping them; independent of N.
    const STARTUP_SERVED_BOUND: u64 = 16;
    let _guard = common::guest_lock();
    reset_el1_counters();
    carrick_kernel::el1_delegation::reset_delegation_counts();

    let result = common::run_or_fail(
        ContainerBuilder::from_image(common::SMOKE_IMAGE)
            .pull_policy(PullPolicy::Missing)
            .command([
                "/usr/bin/perl",
                "-e",
                r#"
my $N = 500;
my $path = "/tmp/zone_entry.txt";
my $buf;
open(my $a, "+>", $path) or die "open: $!";
# In the zone from open: pwrite64 only.
for (my $i = 0; $i < $N; $i++) {
    syscall(68, fileno($a), chr(65 + $i % 26), 1, $i % 64) == 1 or die "pwrite $i: $!";
}
# Demote: a shared mapping of the file takes the inode out of the zone.
my $addr = syscall(222, 0, 4096, 1, 1, fileno($a), 0);
$addr != -1 or die "mmap: $!";
syscall(215, $addr, 4096) == 0 or die "munmap: $!";
# The demoted description stays on the host path for its whole life. Half
# way through, a watch on the demoted file is added: a host watch, which must
# not pull it back in either.
my $q;
my $wd;
for (my $i = 0; $i < 2 * $N; $i++) {
    if ($i == $N) {
        $q = syscall(26, 0x800);
        $q >= 0 or die "inotify_init1: $!";
        $wd = syscall(27, $q, "$path\0", 2);
        $wd >= 0 or die "add_watch: $!";
    }
    my $c = chr(97 + $i % 26);
    my $at = $i % 64;
    defined(sysseek($a, $at, 0)) or die "seek $i: $!";
    syswrite($a, $c) == 1 or die "write $i: $!";
    defined(sysseek($a, $at, 0)) or die "seek back $i: $!";
    sysread($a, $buf, 1) == 1 or die "read $i: $!";
    $buf eq $c or die "demoted read '$buf' for '$c' at $i";
}
# The host-served writes reached the watching instance.
my $pending = pack("i", 0);
syscall(29, $q, 0x541B, $pending) == 0 or die "FIONREAD: $!";
unpack("i", $pending) > 0 or die "no IN_MODIFY queued for the host-served writes";
syscall(28, $q, $wd) == 0 or die "rm_watch: $!";
syscall(57, $q) == 0 or die "close inotify: $!";
my $expect = "";
for (my $k = 0; $k < 64; $k++) {
    my $last = $k;
    $last += 64 while $last + 64 < 2 * $N;
    $expect .= chr(97 + $last % 26);
}
close($a) or die "close: $!";
# A fresh open enters the zone again: pread64 only.
open(my $c, "+<", $path) or die "reopen: $!";
for (my $i = 0; $i < $N; $i++) {
    my $b = "\0";
    syscall(67, fileno($c), $b, 1, $i % 64) == 1 or die "pread $i: $!";
    $b eq substr($expect, $i % 64, 1) or die "reopened pread '$b' at $i";
}
close($c) or die "close reopened: $!";
print "zone_entry_ok\n";
"#,
            ])
            .run_blocking(),
    );

    assert!(
        result.success(),
        "exit_code={}: {}",
        result.exit_code,
        result.stderr_utf8()
    );
    assert_eq!(result.stdout_utf8().trim(), "zone_entry_ok");
    let counters = read_el1_counters().expect("EL1 counters should be populated");
    let served = |nr: usize| counters.served[nr].load(Ordering::Relaxed);
    let forwarded = |nr: usize| counters.forwarded[nr].load(Ordering::Relaxed);
    let population = carrick_kernel::el1_delegation::delegation_counts();
    let report = format!(
        "served pwrite64={} lseek={} write={} read={} pread64={}; forwarded lseek={} write={} read={}; population {population:?}",
        served(68),
        served(62),
        served(64),
        served(63),
        served(67),
        forwarded(62),
        forwarded(64),
        forwarded(63),
    );
    eprintln!("el1_zone_entry_at_open_contract: {report}");
    let mut failures = Vec::new();
    // Entry at open: the first phase is served in the zone.
    if served(68) + FORWARD_BOUND < N {
        failures.push("the file did not enter the zone at open (pwrite64 not served)");
    }
    // Demotion is final for the description: none of its later operations
    // is served in-guest, and all of them ran on the host.
    if served(64) != 0 || served(62) > STARTUP_SERVED_BOUND || served(63) > STARTUP_SERVED_BOUND {
        failures.push("the demoted description re-entered the zone (lseek/write/read served)");
    }
    if forwarded(64) < 2 * N || forwarded(62) < 4 * N || forwarded(63) < 2 * N {
        failures.push("the demoted phase did not run on the host");
    }
    // A fresh open enters again.
    if served(67) + FORWARD_BOUND < N {
        failures.push("a fresh open did not enter the zone (pread64 not served)");
    }
    assert!(
        failures.is_empty(),
        "zone entry at open: {failures:?}; {report}"
    );
}

/// Contract `kernel.el1.files.cross-process-readers`: several live guest
/// processes, each with more threads than the carrier has vCPUs, read files
/// in the zone and verify every byte (the fixture's records name their file
/// and offset). EL1 must resolve a thread's fds only through that thread's own
/// file table. A vCPU whose current-task record named another thread's table
/// served one process's reads with another process's files: `go build` read
/// wrong GOROOT sources and cache archives, and this fixture saw wrong bytes,
/// early EOFs and EBADF writes in 12 of 13 runs. The served-read floor proves
/// the reads were served in-guest, so a pass is not a host-path pass.
#[test]
fn el1_files_cross_process_readers_contract() {
    // 4 rounds x 4 processes x 8 threads x 40 iterations; 8 in 10 read a
    // file of 0.5-120 KiB to EOF in 4 or 8 KiB steps (about 60,000 reads, of
    // which EL1 serves those whose buffer is already mapped).
    const SHAPE: [&str; 4] = ["4", "4", "8", "40"];
    const MIN_SERVED_READS: u64 = 4_000;
    let _guard = common::guest_lock();
    reset_el1_counters();
    carrick_kernel::el1_delegation::reset_delegation_counts();
    let watchdog = common::Watchdog::start(std::time::Duration::from_secs(120));
    let result = common::run_or_fail(
        ContainerBuilder::from_image(common::SMOKE_IMAGE)
            .pull_policy(PullPolicy::Missing)
            .command(std::iter::once("/opt/carrick/zone-readers").chain(SHAPE))
            .vfs_mount("/opt/carrick", Box::new(common::zone_readers_vfs()))
            .run_blocking(),
    );
    watchdog.disarm();
    let counters = read_el1_counters().expect("EL1 counters should be populated");
    let served_reads =
        counters.served[63].load(Ordering::Relaxed) + counters.served[67].load(Ordering::Relaxed);
    let forwarded_reads = counters.forwarded[63].load(Ordering::Relaxed)
        + counters.forwarded[67].load(Ordering::Relaxed);
    let population = carrick_kernel::el1_delegation::delegation_counts();
    assert!(
        result.success() && result.stdout_utf8().trim() == "zone_readers_ok",
        "exit_code={} stdout={:?} stderr={}; served reads {served_reads}, forwarded {forwarded_reads}; population {population:?}",
        result.exit_code,
        result.stdout_utf8(),
        result.stderr_utf8()
    );
    assert!(
        served_reads >= MIN_SERVED_READS,
        "only {served_reads} reads served in-guest (forwarded {forwarded_reads}); the zone was not exercised; population {population:?}"
    );
}

/// Read-after-write from second process after first process exits (proving recall on teardown).
#[test]
fn el1_files_recall_on_teardown() {
    let _guard = common::guest_lock();
    reset_el1_counters();

    let result = common::run_or_fail(
        ContainerBuilder::from_image(common::SMOKE_IMAGE)
            .pull_policy(PullPolicy::Missing)
            .command([
                "/bin/sh",
                "-c",
                r#"
/usr/bin/perl -e '
open(my $fh, ">", "/tmp/recall_test.txt") or die "open: $!";
syswrite($fh, "teardown_recall_payload_12345\n") or die "write: $!";
close($fh);
exit(0);
' && /usr/bin/perl -e '
open(my $fh, "<", "/tmp/recall_test.txt") or die "open: $!";
my $buf;
sysread($fh, $buf, 30) or die "read: $!";
close($fh);
print "got: $buf";
'
"#,
            ])
            .run_blocking(),
    );

    assert!(result.success(), "exit_code={}", result.exit_code);
    assert_eq!(
        result.stdout_utf8().trim(),
        "got: teardown_recall_payload_12345"
    );
}

/// Exit-group stress test: multi-threaded guest where threads hammer write/lseek on a
/// delegated regular file while the main thread calls exit_group; run 20 times.
#[test]
fn el1_files_exit_group_stress() {
    let _guard = common::guest_lock();

    for iteration in 1..=20 {
        let watchdog = common::Watchdog::start(std::time::Duration::from_secs(30));
        let builder = common::interceptor_probe_builder("exit-group-stress");
        let result = common::run_or_fail(builder.run_blocking());
        watchdog.disarm();
        assert!(
            result.success(),
            "iteration {iteration} failed with exit_code={}",
            result.exit_code
        );
    }
}

/// Build a test-only ELF with no libc, compiler or optional image packages.
/// These AArch64 instructions create exactly one sibling and two pipes. A
/// successful clone and pipe handoff order exit_group against a live sibling;
/// neither task exits or writes a reply before the leader closes the group.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn native_terminal_guest() -> tempfile::TempDir {
    let code: &[u32] = &[
        0xd10083ff, // sub sp, sp, #32
        0x910003f3, // mov x19, sp
        0xaa1303e0, // mov x0, x19
        0xd2800001, // mov x1, #0
        0xd2800768, // mov x8, #59
        0xd4000001, // svc #0
        0xb5000480, // cbnz x0, fail
        0x91002260, // add x0, x19, #8
        0xd2800768, // mov x8, #59
        0xd4000001, // svc #0
        0xb5000400, // cbnz x0, fail
        0xd281e000, // mov x0, #0x0f00
        0xf2a00020, // movk x0, #1, lsl #16
        0xd14007e1, // sub x1, sp, #1, lsl #12
        0xd2800002, // mov x2, #0
        0xd2800003, // mov x3, #0
        0xd2800004, // mov x4, #0
        0xd2801b88, // mov x8, #220
        0xd4000001, // svc #0
        0xb40001a0, // cbz x0, sibling
        0xb7f802c0, // tbnz x0, #63, fail
        0xb9400260, // ldr w0, [x19]
        0x91004261, // add x1, x19, #16
        0xd2800022, // mov x2, #1
        0xd28007e8, // mov x8, #63
        0xd4000001, // svc #0
        0xf100041f, // cmp x0, #1
        0x540001e1, // b.ne fail
        0xd28002e0, // mov x0, #23
        0xd2800bc8, // mov x8, #94
        0xd4000001, // svc #0
        0x1400000b, // b fail
        0xb9400660, // ldr w0, [x19, #4]
        0x91004261, // add x1, x19, #16
        0xd2800022, // mov x2, #1
        0xd2800808, // mov x8, #64
        0xd4000001, // svc #0
        0xf100041f, // cmp x0, #1
        0x54000081, // b.ne fail
        0xb9400a60, // ldr w0, [x19, #8]
        0xd28007e8, // mov x8, #63
        0xd4000001, // svc #0
        0xd2800c60, // mov x0, #99
        0xd2800bc8, // mov x8, #94
        0xd4000001, // svc #0
        0xd4200000, // brk #0
    ];
    let mut elf = vec![0u8; 120];
    elf[..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x0040_0078u64.to_le_bytes()); // entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
    elf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    elf[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    elf[88..96].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    let size = 120 + std::mem::size_of_val(code) as u64;
    elf[96..104].copy_from_slice(&size.to_le_bytes());
    elf[104..112].copy_from_slice(&size.to_le_bytes());
    elf[112..120].copy_from_slice(&4096u64.to_le_bytes());
    for word in code {
        elf.extend_from_slice(&word.to_le_bytes());
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("native-terminal");
    carrick_test_support::executable::write_executable(&path, elf);
    dir
}

/// Observe the real native leave_space and the same task's production reload.
/// No test engine, supplied register image, register writes or timed ordering.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn native_sibling_exit_group_reloads_process_roots() {
    let _guard = common::guest_lock();
    let fixture = native_terminal_guest();
    let probe = carrick_runtime::vcpu_loop::executor::native_terminal_test_control::arm();
    let watchdog = common::Watchdog::start(std::time::Duration::from_secs(30));
    let result = common::run_or_fail(
        ContainerBuilder::from_image(common::SMOKE_IMAGE)
            .pull_policy(PullPolicy::Missing)
            .mount_readonly(fixture.path().to_string_lossy(), "/witness")
            .command(["/witness/native-terminal"])
            .run_blocking(),
    );
    watchdog.disarm();
    let observed = probe.observation();
    println!("native-terminal {observed:?}");
    assert_eq!(result.exit_code, 23, "{}", result.stderr_utf8());
    assert!(
        observed.thread.is_some(),
        "native_save_observed=false: {observed:?}"
    );
    assert!(
        observed.hardware_roots.is_some(),
        "native_save_roots=false: {observed:?}"
    );
    assert!(observed.process_root.is_some_and(|root| root >> 48 != 0));
    assert_eq!(
        observed.reloaded_roots,
        observed.process_root.map(|root| [root; 2]),
        "native_reload_process_roots=false: {observed:?}"
    );
}

/// Observe native cancellation of live file-operation siblings through HVF.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn native_exit_group_save_diagnostic() {
    let _guard = common::guest_lock();
    let probe = carrick_runtime::vcpu_loop::executor::native_terminal_test_control::arm();
    let watchdog = common::Watchdog::start(std::time::Duration::from_secs(30));
    let result = common::interceptor_probe_builder("exit-group-stress").run_blocking();
    watchdog.disarm();
    println!("native-save-diagnostic {:?}", probe.observation());
    let result = common::run_or_fail(result);
    assert!(result.success(), "exit_code={}", result.exit_code);
}

/// Exercise the hardware cleanup in HvpatchPersistentExecutor::save, rather
/// than the save selector or a source-text ordering assertion.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn terminal_save_vacates_both_roots_before_publication() {
    let _guard = common::guest_lock();
    let probe = carrick_runtime::vcpu_loop::executor::terminal_save_test_control::arm(false);
    let watchdog = common::Watchdog::start(std::time::Duration::from_secs(30));
    let result =
        common::run_or_fail(common::interceptor_probe_builder("exit-group-stress").run_blocking());
    watchdog.disarm();
    assert!(result.success(), "exit_code={}", result.exit_code);
    let observed = probe.observation();
    assert_ne!(observed.process_root, observed.maintenance_root);
    assert_ne!(observed.process_root, 0, "production save was not reached");
    assert_eq!(
        observed.roots_before_publication,
        Some([observed.maintenance_root; 2]),
        "{observed:?}"
    );
    assert!(observed.backend_unpublished, "{observed:?}");
    assert!(!observed.cleanup_failed, "{observed:?}");
    assert!(
        observed.backend_retained && observed.worker_retained,
        "{observed:?}"
    );
}

/// A partial hardware write must return the original error with the detached
/// MM back in the binding and the exact vCPU back in the failing executor.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn terminal_save_second_root_write_failure_retains_ownership() {
    let _guard = common::guest_lock();
    let probe = carrick_runtime::vcpu_loop::executor::terminal_save_test_control::arm(true);
    let watchdog = common::Watchdog::start(std::time::Duration::from_secs(30));
    let result = common::interceptor_probe_builder("exit-group-stress").run_blocking();
    watchdog.disarm();
    let error = result.expect_err("injected save failure must remain visible");
    assert!(
        error
            .to_string()
            .contains("injected terminal TTBR1 write failure"),
        "{error}"
    );
    let observed = probe.observation();
    assert_ne!(observed.process_root, observed.maintenance_root);
    assert_ne!(observed.process_root, 0, "production save was not reached");
    assert_eq!(
        observed.roots_before_publication,
        Some([observed.maintenance_root, observed.process_root]),
        "{observed:?}"
    );
    assert!(observed.backend_unpublished, "{observed:?}");
    assert!(observed.cleanup_failed, "{observed:?}");
    assert!(
        observed.backend_retained && observed.worker_retained,
        "{observed:?}"
    );
}

/// Signal stress test: a thread in a tight EL1-served write/lseek loop receives
/// SIGUSR1 from another thread and its handler runs within 1 s; run 20 times.
#[test]
fn el1_files_signal_stress() {
    let _guard = common::guest_lock();

    for iteration in 1..=20 {
        let watchdog = common::Watchdog::start(std::time::Duration::from_secs(30));
        let builder = common::interceptor_probe_builder("signal-stress");
        let result = common::run_or_fail(builder.run_blocking());
        watchdog.disarm();
        assert!(
            result.success(),
            "iteration {iteration} failed with exit_code={}",
            result.exit_code
        );
    }
}

/// B1 test: serving thread blocks (nanosleep 10 ms) between batches and
/// served[64] keeps growing afterwards (would fail if generation was tied to task scheduling generation).
#[test]
fn el1_files_blocking_survives_task_reschedule() {
    let _guard = common::guest_lock();
    reset_el1_counters();

    for iteration in 1..=20 {
        let watchdog = common::Watchdog::start(std::time::Duration::from_secs(30));
        let result = common::run_or_fail(
            ContainerBuilder::from_image(common::SMOKE_IMAGE)
                .pull_policy(PullPolicy::Missing)
                .command([
                    "/usr/bin/perl",
                    "-e",
                    r#"
open(my $fh, "+>", "/tmp/blocking_test.txt") or die "open: $!";
syswrite($fh, "x") or die "warmup write: $!";
sysseek($fh, 0, 0) or die "warmup seek: $!";

# Batch 1
for (my $i = 0; $i < 500; $i++) {
    syswrite($fh, "x") or die "write 1: $!";
    sysseek($fh, 0, 0) or die "seek 1: $!";
}

# Block / sleep to force task switch-out and bump task scheduling generation
select(undef, undef, undef, 0.01); # 10 ms sleep

# Batch 2
for (my $i = 0; $i < 500; $i++) {
    syswrite($fh, "x") or die "write 2: $!";
    sysseek($fh, 0, 0) or die "seek 2: $!";
}

close($fh);
print "blocking_ok\n";
"#,
                ])
                .run_blocking(),
        );
        watchdog.disarm();

        assert!(
            result.success(),
            "iteration {iteration} failed with exit_code={}, stderr: {}",
            result.exit_code,
            result.stderr_utf8()
        );
        assert_eq!(result.stdout_utf8().trim(), "blocking_ok");

        let counters = read_el1_counters().expect("EL1 counters should be populated");
        let served_writes = counters.served[64].load(Ordering::Relaxed);
        assert!(
            served_writes >= 950,
            "iteration {iteration}: expected at least 950 writes served at EL1 across sleep boundary, got {served_writes}"
        );
    }
}

/// Two processes on the same file: writer delegated at EL1, reader opens and reads while writer is still alive.
/// Inode-level exclusivity (B3) ensures writer is recalled and reader sees current bytes.
#[test]
fn el1_files_inode_exclusivity_two_processes() {
    let _guard = common::guest_lock();
    reset_el1_counters();

    let result = common::run_or_fail(
        ContainerBuilder::from_image(common::SMOKE_IMAGE)
            .pull_policy(PullPolicy::Missing)
            .command([
                "/usr/bin/perl",
                "-e",
                r#"
open(my $wfh, "+>", "/tmp/shared_excl.txt") or die "open writer: $!";
# Warm up and delegate:
for (my $i = 0; $i < 50; $i++) {
    syswrite($wfh, "x") or die "write: $!";
    sysseek($wfh, 0, 0) or die "seek: $!";
}
syswrite($wfh, "writer_payload_abcde\n") or die "write: $!";

my $pid = fork();
if (!defined $pid) { die "fork: $!"; }
if ($pid == 0) {
    # Child opens the same file while parent still has it open:
    open(my $rfh, "<", "/tmp/shared_excl.txt") or die "child open: $!";
    my $buf;
    sysread($rfh, $buf, 100) or die "child read: $!";
    close($rfh);
    print "child_got: $buf";
    exit(0);
} else {
    waitpid($pid, 0);
    close($wfh);
}
"#,
            ])
            .run_blocking(),
    );

    assert!(result.success(), "exit_code={}", result.exit_code);
    assert_eq!(
        result.stdout_utf8().trim(),
        "child_got: writer_payload_abcde"
    );
}

/// Memfd sealing recall test: guest creates an unsealed memfd (with MFD_ALLOW_SEALING),
/// performs repeated write+lseek operations (served at EL1), then seals it with
/// F_ADD_SEALS (F_SEAL_WRITE). Subsequent write must be rejected with EPERM,
/// proving EL1 delegation was recalled and subsequent operations trap to Carrick host.
#[test]
fn el1_files_memfd_never_delegated_and_seals_hold() {
    let _guard = common::guest_lock();
    reset_el1_counters();

    let result = common::run_or_fail(
        ContainerBuilder::from_image(common::SMOKE_IMAGE)
            .pull_policy(PullPolicy::Missing)
            .command([
                "/usr/bin/perl",
                "-e",
                r#"
my $name = "test_memfd\0";
my $fd = syscall(279, $name, 2); # memfd_create("test_memfd", MFD_ALLOW_SEALING=2)
if ($fd < 0) { die "memfd_create failed: $!"; }

open(my $fh, "+<&=", $fd) or die "open fd: $!";

# Writes and seeks that would delegate a host regular file:
syswrite($fh, "x") or die "warmup write: $!";
sysseek($fh, 0, 0) or die "warmup seek: $!";
for (my $i = 0; $i < 50; $i++) {
    syswrite($fh, "x") or die "write $i: $!";
    sysseek($fh, 0, 0) or die "seek $i: $!";
}

# Seal the memfd against writes: fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE)
# On aarch64 Linux, fcntl syscall is 25:
my $ret = syscall(25, $fd, 1033, 8);
if ($ret < 0) { die "fcntl F_ADD_SEALS failed: $!"; }

# Attempt write after sealing: must fail with EPERM (errno 1)
my $w = syswrite($fh, "y");
if (defined $w) {
    die "write succeeded after F_SEAL_WRITE!";
}
if ($! != 1) {
    die "expected EPERM (1), got errno: " . int($!);
}

close($fh);
print "memfd_seal_ok\n";
"#,
            ])
            .run_blocking(),
    );

    assert!(
        result.success(),
        "exit_code={}, stderr={}",
        result.exit_code,
        result.stderr_utf8()
    );
    assert_eq!(result.stdout_utf8().trim(), "memfd_seal_ok");

    // memfds are in-memory descriptions: they keep their single host path and
    // are never delegated, so the seal is enforced by the host write path.
    let counters = read_el1_counters().expect("EL1 counters should be populated");
    let served_writes = counters.served[64].load(Ordering::Relaxed);
    assert_eq!(
        served_writes, 0,
        "memfd writes must never be served at EL1, got {served_writes}"
    );
}

/// Multi-threaded kick delivery: Thread 1 opens a file, does one EL1-served write/seek,
/// then enters an EL0 spin loop (`while(1){}`). Thread 2 sleeps briefly (50 ms) then calls
/// `exit_group(0)`. Watchdog bounds at 2 s. Assert exit succeeds; run 20 iterations.
#[test]
fn el1_files_kick_delivery_spin_loop() {
    let _guard = common::guest_lock();

    for iteration in 1..=20 {
        let watchdog = common::Watchdog::start(std::time::Duration::from_secs(2));
        let builder = common::interceptor_probe_builder("spin-loop-exit");
        let result = common::run_or_fail(builder.run_blocking());
        watchdog.disarm();
        assert!(
            result.success(),
            "iteration {iteration} failed with exit_code={}, stderr: {}",
            result.exit_code,
            result.stderr_utf8()
        );
    }
}

/// Multi-threaded kick delivery via signal: Thread 1 opens a file, does one EL1-served write/seek,
/// then enters an EL0 spin loop. Sibling thread sends SIGUSR1 via tgkill.
/// Watchdog bounds at 2 s. Assert handler runs within 1 s and process exits 0; run 20 iterations.
#[test]
fn el1_files_kick_delivery_spin_loop_signal() {
    let _guard = common::guest_lock();

    for iteration in 1..=20 {
        let watchdog = common::Watchdog::start(std::time::Duration::from_secs(2));
        let builder = common::interceptor_probe_builder("spin-loop-signal");
        let result = common::run_or_fail(builder.run_blocking());
        watchdog.disarm();
        assert!(
            result.success(),
            "iteration {iteration} failed with exit_code={}, stderr: {}",
            result.exit_code,
            result.stderr_utf8()
        );
    }
}

/// Signed macOS HVF-placement witness for #3590: renaming lower-backed image
/// files (same-directory, cross-directory, and over another lower file) under
/// the default layered host root (`CARRICK_FS_CACHED_LOWER`) succeeds, keeps
/// content and `st_ino`, leaves the old name `ENOENT`, and recreating a
/// whited-out lower file gets a fresh `st_ino` (`whiteout_recreate_new_ino`).
#[test]
fn el1_lower_file_rename_three_cases() {
    let _guard = common::guest_lock();

    let result = common::run_or_fail(
        ContainerBuilder::from_image(common::SMOKE_IMAGE)
            .pull_policy(PullPolicy::Missing)
            .command([
                "/usr/bin/perl",
                "-e",
                r#"
use strict;
use warnings;
use POSIX qw(ENOENT);
use Fcntl qw(O_CREAT O_WRONLY O_TRUNC);

sub slurp {
    my ($p) = @_;
    open(my $fh, '<', $p) or die "open $p: $!";
    local $/;
    my $d = <$fh>;
    close($fh);
    return $d;
}

# Case 1: same-directory rename of a lower file.
my @st1 = lstat('/etc/debian_version') or die "lstat /etc/debian_version: $!";
my $ino1 = $st1[1];
my $body1 = slurp('/etc/debian_version');
rename('/etc/debian_version', '/etc/debian_version.renamed')
    or die "case 1 rename failed (errno=" . int($!) . "): $!";
die "case 1 old name still exists" if lstat('/etc/debian_version');
die "case 1 expected ENOENT, got " . int($!) if int($!) != ENOENT;
my @st1_after = lstat('/etc/debian_version.renamed') or die "lstat renamed: $!";
die "case 1 ino changed: $st1_after[1] != $ino1" if $st1_after[1] != $ino1;
die "case 1 body changed" if slurp('/etc/debian_version.renamed') ne $body1;

# Case 2: cross-directory rename of a lower file.
my @st2 = lstat('/etc/nsswitch.conf') or die "lstat /etc/nsswitch.conf: $!";
my $ino2 = $st2[1];
my $body2 = slurp('/etc/nsswitch.conf');
rename('/etc/nsswitch.conf', '/tmp/nsswitch.conf.moved')
    or die "case 2 rename failed (errno=" . int($!) . "): $!";
die "case 2 old name still exists" if lstat('/etc/nsswitch.conf');
die "case 2 expected ENOENT, got " . int($!) if int($!) != ENOENT;
my @st2_after = lstat('/tmp/nsswitch.conf.moved') or die "lstat moved: $!";
die "case 2 ino changed: $st2_after[1] != $ino2" if $st2_after[1] != $ino2;
die "case 2 body changed" if slurp('/tmp/nsswitch.conf.moved') ne $body2;

# Case 3: rename of a lower file over another lower file.
my @st3 = lstat('/etc/host.conf') or die "lstat /etc/host.conf: $!";
my $ino3 = $st3[1];
my $body3 = slurp('/etc/host.conf');
my @st3_dst = lstat('/etc/login.defs') or die "lstat /etc/login.defs: $!";
die "case 3 distinct sources needed" if $st3_dst[1] == $ino3;
rename('/etc/host.conf', '/etc/login.defs')
    or die "case 3 rename failed (errno=" . int($!) . "): $!";
die "case 3 old name still exists" if lstat('/etc/host.conf');
die "case 3 expected ENOENT, got " . int($!) if int($!) != ENOENT;
my @st3_after = lstat('/etc/login.defs') or die "lstat overwritten: $!";
die "case 3 ino changed: $st3_after[1] != $ino3" if $st3_after[1] != $ino3;
die "case 3 body changed" if slurp('/etc/login.defs') ne $body3;

# Case 4: held fd keeps st_ino across unlink, and recreate over whiteout gets a
# fresh st_ino (`whiteout_recreate_new_ino`).
open(my $held_unlink, '<', '/etc/debian_version.renamed') or die "open held_unlink: $!";
my @st1_fd_before = stat($held_unlink) or die "fstat before unlink: $!";
die "case 4 fstat before unlink changed: $st1_fd_before[1] != $ino1"
    if $st1_fd_before[1] != $ino1;
unlink('/etc/debian_version.renamed') or die "unlink renamed: $!";
my @st1_fd_after = stat($held_unlink) or die "fstat after unlink: $!";
die "case 4 fstat after unlink changed: $st1_fd_after[1] != $ino1"
    if $st1_fd_after[1] != $ino1;
close($held_unlink);
sysopen(my $newfh, '/etc/debian_version', O_CREAT | O_WRONLY | O_TRUNC, 0644)
    or die "recreate /etc/debian_version: $!";
close($newfh);
my @st_new = lstat('/etc/debian_version') or die "lstat recreated: $!";
die "recreated size non-zero: $st_new[7]" if $st_new[7] != 0;
die "recreated ino collided with deleted lower: $st_new[1] == $ino1"
    if $st_new[1] == $ino1;

# Case 5: held fd keeps st_ino across rename-over.
open(my $held_over, '<', '/tmp/nsswitch.conf.moved') or die "open held_over: $!";
my @st2_fd_before = stat($held_over) or die "fstat before rename-over: $!";
die "case 5 fstat before rename-over changed: $st2_fd_before[1] != $ino2"
    if $st2_fd_before[1] != $ino2;
sysopen(my $winfh, '/tmp/winner', O_CREAT | O_WRONLY | O_TRUNC, 0644)
    or die "create /tmp/winner: $!";
close($winfh);
rename('/tmp/winner', '/tmp/nsswitch.conf.moved') or die "rename-over: $!";
my @st2_fd_after = stat($held_over) or die "fstat after rename-over: $!";
die "case 5 fstat after rename-over changed: $st2_fd_after[1] != $ino2"
    if $st2_fd_after[1] != $ino2;
close($held_over);

print "lower_rename_hvf_ok\n";
"#,
            ])
            .run_blocking(),
    );

    assert!(
        result.success(),
        "exit_code={}, stdout={}, stderr={}",
        result.exit_code,
        result.stdout_utf8(),
        result.stderr_utf8()
    );
    assert_eq!(result.stdout_utf8().trim(), "lower_rename_hvf_ok");
}
