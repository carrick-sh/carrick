//! Production CLI witnesses for the soft AArch64 CPU on a Linux arm64 host
//! (#3711): the `carrick` binary's `debug soft-run` runs one static AArch64
//! process through the production EL1 image and the production kernel
//! dispatcher, and exits with the guest's status.
//!
//! Lane `soft-a64`: `just test-soft-a64-runtime` on a Linux arm64 host
//! (GitHub's hosted runner through `soft-a64-dispatch.yml`, `suite: runtime`).
//! The recipe builds the production EL1 image and exports `CARRICK_A64_ELF`;
//! a run without it fails rather than skips.
#![cfg(all(
    target_os = "linux",
    target_arch = "aarch64",
    feature = "platform-linux"
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use assert_cmd::Command;

fn el1_elf() -> PathBuf {
    let path = std::env::var_os("CARRICK_A64_ELF")
        .map(PathBuf::from)
        .expect(
            "CARRICK_A64_ELF must name the production EL1 ELF (run `just test-soft-a64-runtime`)",
        );
    assert!(
        path.is_file(),
        "CARRICK_A64_ELF {} is not a file",
        path.display()
    );
    path
}

/// A rootfs holding the static `a64_hello.S` fixture at `/hello`.
fn hello_rootfs() -> tempfile::TempDir {
    let rootfs = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/a64_hello.S");
    let elf = rootfs.path().join("hello");
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(30))
        .args(["-nostdlib", "-static", "-no-pie", "-o"])
        .arg(&elf)
        .arg(&source)
        .output()
        .expect("run cc");
    assert!(
        compile.status.success(),
        "compile a64_hello.S: {}; stderr: {}",
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
    rootfs
}

fn soft_run(rootfs: &Path, command: &str) -> std::process::Output {
    Command::cargo_bin("carrick")
        .unwrap()
        .timeout(Duration::from_secs(120))
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs)
        .arg("--el1-elf")
        .arg(el1_elf())
        .args(["--", command])
        .output()
        .expect("run carrick debug soft-run")
}

#[test]
fn soft_run_hello_exits_with_the_guest_status_and_stdout() {
    let rootfs = hello_rootfs();
    let out = soft_run(rootfs.path(), "/hello");
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(42), b"soft a64 hello\n".as_slice()),
        "carrick debug soft-run /hello; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The refusal side: a command the rootfs lacks never reaches the soft CPU,
/// and exits as a shell's lookup would (127), with no guest output.
#[test]
fn soft_run_refuses_a_missing_command_with_127() {
    let rootfs = hello_rootfs();
    let out = soft_run(rootfs.path(), "/absent");
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(127), b"".as_slice()),
        "carrick debug soft-run /absent; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The soft CPU work counters of one `--summary-out` record.
#[derive(Debug, Clone, Copy)]
struct SoftCpuWork {
    retired_instructions: u64,
    dispatches: u64,
    executed_blocks: u64,
    decoded_blocks: u64,
    emitted_blocks: u64,
    stage1_walks: u64,
    code_flushes: u64,
    tlb_invalidations: u64,
}

/// Run the static `a64_first_touch.S` fixture with `mode` (`bss`, `anon`,
/// `half` or `none`) and return its soft CPU work and wall time.
fn first_touch_work(rootfs: &Path, mode: &str) -> (SoftCpuWork, Duration) {
    let started = std::time::Instant::now();
    let summary = rootfs.join(format!("summary-{mode}.json"));
    let out = Command::cargo_bin("carrick")
        .unwrap()
        .timeout(Duration::from_secs(120))
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs)
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .args(["--", "/touch", mode])
        .output()
        .expect("run carrick debug soft-run");
    let elapsed = started.elapsed();
    assert_eq!(
        out.status.code(),
        Some(0),
        "carrick debug soft-run /touch {mode}; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&summary).unwrap()).unwrap();
    let work = &record["soft_cpu"];
    let field = |name: &str| {
        work[name]
            .as_u64()
            .unwrap_or_else(|| panic!("summary soft_cpu.{name} in {record}"))
    };
    let work = SoftCpuWork {
        retired_instructions: field("retired_instructions"),
        dispatches: field("dispatches"),
        executed_blocks: field("executed_blocks"),
        decoded_blocks: field("decoded_blocks"),
        emitted_blocks: field("emitted_blocks"),
        stage1_walks: field("stage1_walks"),
        code_flushes: field("code_flushes"),
        tlb_invalidations: field("tlb_invalidations"),
    };
    (work, elapsed)
}

/// A rootfs holding the static `a64_first_touch.S` fixture at `/touch`.
fn first_touch_rootfs() -> tempfile::TempDir {
    let rootfs = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/a64_first_touch.S");
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(30))
        .args(["-nostdlib", "-static", "-no-pie", "-o"])
        .arg(rootfs.path().join("touch"))
        .arg(&source)
        .output()
        .expect("run cc");
    assert!(
        compile.status.success(),
        "compile a64_first_touch.S: {}; stderr: {}",
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
    rootfs
}

/// Pages `a64_first_touch.S` touches in `anon` mode; `half` touches half.
const FIRST_TOUCH_PAGES: u64 = 64;

/// The soft CPU work one EL0 first touch of a fresh anonymous page may cost
/// (#3787), counted, never timed: `anon` minus `half` is the work of
/// `FIRST_TOUCH_PAGES / 2` first touches alone, with boot, the mmap and every
/// one-time translation cancelled out.
///
/// A first touch is a stage-1 translation fault served by the EL1 image's
/// frame-grant path: it must translate no code (the fault path is resident
/// after the first one), discard no resident code and take no TLB-wide
/// invalidation, and its EL1 work stays inside the per-fault dispatch budget.
/// BSS pages are populated at exec, so `bss` shows the same stores with no
/// fault at all.
#[test]
fn soft_run_anonymous_first_touch_costs_a_bounded_count_per_fault() {
    let rootfs = first_touch_rootfs();
    let runs: Vec<(&str, SoftCpuWork, Duration)> = ["none", "bss", "half", "anon"]
        .into_iter()
        .map(|mode| {
            let (work, elapsed) = first_touch_work(rootfs.path(), mode);
            (mode, work, elapsed)
        })
        .collect();
    for (mode, work, elapsed) in &runs {
        println!("first-touch {mode}: {elapsed:?} {work:?}");
    }
    let work = |mode: &str| runs.iter().find(|(m, ..)| *m == mode).unwrap().1;
    let (half, anon) = (work("half"), work("anon"));
    let faults = FIRST_TOUCH_PAGES / 2;
    let per_fault =
        |f: fn(&SoftCpuWork) -> u64| (f(&anon).saturating_sub(f(&half))) as f64 / faults as f64;
    println!(
        "first-touch per fault: retired={:.1} dispatches={:.1} executed={:.1} decoded={:.2} \
         emitted={:.2} walks={:.1} code_flushes={:.2} tlbi={:.2}",
        per_fault(|w| w.retired_instructions),
        per_fault(|w| w.dispatches),
        per_fault(|w| w.executed_blocks),
        per_fault(|w| w.decoded_blocks),
        per_fault(|w| w.emitted_blocks),
        per_fault(|w| w.stage1_walks),
        per_fault(|w| w.code_flushes),
        per_fault(|w| w.tlb_invalidations),
    );
    // The budget below compares differences: a counter left at zero, or an
    // `anon` run that took no fault, would pass it vacuously.
    assert!(
        half.dispatches > 0 && half.retired_instructions > 0,
        "the summary carries the root vCPU's work: half {half:?}"
    );
    assert!(
        anon.retired_instructions > half.retired_instructions && anon.dispatches > half.dispatches,
        "the anonymous first touches ran EL1 fault work: half {half:?}, anon {anon:?}"
    );
    assert_eq!(
        (anon.code_flushes, anon.tlb_invalidations),
        (half.code_flushes, half.tlb_invalidations),
        "a first touch discarded resident code or invalidated the whole TLB: half {half:?}, anon {anon:?}"
    );
    assert!(
        anon.emitted_blocks.saturating_sub(half.emitted_blocks)
            <= FIRST_TOUCH_PAGES_TRANSLATION_SLACK,
        "first touches translated code per fault: half {half:?}, anon {anon:?}"
    );
    assert!(
        per_fault(|w| w.dispatches) <= FIRST_TOUCH_DISPATCH_BUDGET as f64,
        "a first touch dispatched more than {FIRST_TOUCH_DISPATCH_BUDGET} blocks: half {half:?}, anon {anon:?}"
    );
}

/// Blocks `anon` may translate beyond `half`: its last touches and read-back
/// iterations reach no new code, so only a block split at a different loop
/// exit may differ.
const FIRST_TOUCH_PAGES_TRANSLATION_SLACK: u64 = 8;

/// Host launches one first touch may take. The EL1 frame-grant path retires
/// ~14.5k instructions per fault; with register pairs exiting to their
/// handler it took 4358 launches, with them inline 3249 (#3787).
const FIRST_TOUCH_DISPATCH_BUDGET: u64 = 3500;

/// #3275, the AArch64 row of the x86 `pread64` ratio contract: a host-file
/// `pread64` into a fresh anonymous map dispatches a small constant number
/// of times per host-file chunk call, never once per destination page. The
/// EL1 census counts every dispatch of the syscall (its forwards, host
/// services and continuation redispatches).
#[test]
fn soft_run_host_file_pread_into_a_fresh_map_dispatches_a_bounded_number_of_times() {
    // Per host read (one `HOST_FILE_CHUNK_BYTES` call): the read itself and
    // a "not now" rerun at most; one per destination page is 16 per call.
    const DISPATCHES_PER_CALL: u64 = 4;
    // `a64_pread_fresh_map.c`'s ITERATIONS.
    const FRESH_MAP_READS: u64 = 8;
    let rootfs = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/a64_pread_fresh_map.c");
    let elf = rootfs.path().join("pread");
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(30))
        .args([
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-o",
        ])
        .arg(&elf)
        .arg(&source)
        .output()
        .expect("run cc");
    assert!(
        compile.status.success(),
        "compile a64_pread_fresh_map.c: {}; stderr: {}",
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
    let census_dir = tempfile::tempdir().unwrap();
    let out = Command::cargo_bin("carrick")
        .unwrap()
        .timeout(Duration::from_secs(120))
        .env("CARRICK_EL1_CENSUS", census_dir.path())
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs.path())
        .arg("--el1-elf")
        .arg(el1_elf())
        .args(["--", "/pread"])
        .output()
        .expect("run carrick debug soft-run");
    assert_eq!(
        out.status.code(),
        Some(7),
        "92 an unreadable image, 93 a wrong read answer, 90 wrong bytes, 99 a failed mmap \
         or munmap. Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let preads: u64 = std::str::from_utf8(&out.stdout)
        .unwrap()
        .trim()
        .strip_prefix("preads=")
        .and_then(|count| count.parse().ok())
        .expect("preads=<count>");
    let census_files: Vec<_> = std::fs::read_dir(census_dir.path())
        .expect("census directory")
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(census_files.len(), 1, "{census_files:?}");
    let census: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&census_files[0]).unwrap()).expect("census json");
    assert_eq!(census["el1_counters"], true, "EL1 counters unreadable");
    let row = census["rows"]
        .as_array()
        .expect("census rows")
        .iter()
        .find(|row| row["name"] == "pread64")
        .unwrap_or_else(|| panic!("a pread64 census row: {census}"));
    let count = |field: &str| row[field].as_u64().unwrap_or(0);
    let dispatches = count("el1_forwarded") + count("host_services") + count("redispatches");
    println!("pread64 into fresh maps: {preads} calls, {dispatches} dispatches: {row}");
    // One call per chunk plus the EOF read, per image read; the bound is per
    // image read (the rounds plus the warm read), so shorter answers cannot
    // hide a per-page cost.
    let image_len = std::fs::metadata(&elf).unwrap().len();
    let chunk = carrick_core_abi::host_file::HOST_FILE_CHUNK_BYTES as u64;
    let calls_per_image_read = image_len.div_ceil(chunk) + 1;
    assert!(
        preads <= calls_per_image_read * FRESH_MAP_READS,
        "{preads} pread64 calls for {FRESH_MAP_READS} image reads of {image_len} bytes: \
         answers shorter than a {chunk}-byte chunk"
    );
    let bound = DISPATCHES_PER_CALL * calls_per_image_read * (FRESH_MAP_READS + 1);
    assert!(
        dispatches <= bound,
        "host-file pread64s into fresh maps dispatched {dispatches} times ({preads} calls), \
         over {DISPATCHES_PER_CALL} per {chunk}-byte call ({bound}; #3275): {row}"
    );
}
