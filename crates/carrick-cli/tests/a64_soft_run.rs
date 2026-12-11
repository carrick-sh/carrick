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
    fixture_rootfs("a64_hello.S", "hello")
}

/// A rootfs holding the static fixture `source` compiled to `/name`.
fn fixture_rootfs(source: &str, name: &str) -> tempfile::TempDir {
    let rootfs = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(source);
    let elf = rootfs.path().join(name);
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(30))
        .args(["-nostdlib", "-static", "-no-pie", "-o"])
        .arg(&elf)
        .arg(&source)
        .output()
        .expect("run cc");
    assert!(
        compile.status.success(),
        "compile {}: {}; stderr: {}",
        source.display(),
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
    rootfs
}

/// Run `command` with a `--summary-out` record: its output, the record and
/// the run's wall time.
fn soft_run_recorded(
    rootfs: &Path,
    command: &str,
) -> (std::process::Output, serde_json::Value, Duration) {
    let dir = tempfile::tempdir().unwrap();
    let summary = dir.path().join("summary.json");
    let started = std::time::Instant::now();
    let out = Command::cargo_bin("carrick")
        .unwrap()
        .timeout(Duration::from_secs(120))
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs)
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .args(["--", command])
        .output()
        .expect("run carrick debug soft-run");
    let elapsed = started.elapsed();
    let record = std::fs::read(&summary)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(serde_json::Value::Null);
    (out, record, elapsed)
}

/// The guest entries the run's shared executor lanes made, from its record.
fn executor_entries(record: &serde_json::Value) -> u64 {
    record["executor_entries"].as_u64().unwrap_or(0)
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

/// #3631 L2b-2: the guest's `exit_group` status is the run's, settled by
/// the shared executor pool: the root ran through `CarrierExecutor` lanes,
/// not a backend loop. On main the root runs in `drive_single_process_syscalls`
/// and the record names no executor entry.
#[test]
fn soft_run_exit_group_status_settles_through_the_executor_pool() {
    let rootfs = hello_rootfs();
    let (out, record, _) = soft_run_recorded(rootfs.path(), "/hello");
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(42), b"soft a64 hello\n".as_slice()),
        "carrick debug soft-run /hello; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        executor_entries(&record) > 0,
        "the soft root did not run in the shared executor pool: {record}"
    );
}

/// #3631 L2b-2: a `clock_nanosleep` parks the soft root on its owned
/// continuation through the shared executor and resumes it twice, with an
/// idle-peer entry between each load: exit 42 after at least 40 ms. On main the
/// single-process loop has no wait, so the run is a carrier error (125,
/// `unsupported single-process DispatchOutcome WaitOnSleep`).
#[test]
fn soft_run_clock_nanosleep_parks_and_resumes_in_the_executor_pool() {
    let rootfs = fixture_rootfs("a64_sleep.S", "sleep");
    let (out, record, elapsed) = soft_run_recorded(rootfs.path(), "/sleep");
    assert_eq!(
        out.status.code(),
        Some(42),
        "the soft root's sleep did not park and resume to its exit: {record}; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed >= Duration::from_millis(40),
        "the soft root exited after {elapsed:?}, before its two 20 ms sleeps: both parks did not complete"
    );
    assert!(
        executor_entries(&record) > 0,
        "the soft root did not run in the shared executor pool: {record}"
    );
}

/// #3631 L2b-2: one task waits on its own empty pipe (`ppoll`, 20 ms) and
/// the wait completes, then a blocking-mode read of the byte it writes
/// completes: stdout `p`, exit 42. A pipe read that truly blocks needs a
/// second live writer (a thread or a fork, #3631 L4) or a caught timer
/// signal, which the soft carrier's profile refuses. On main the wait is a
/// carrier error.
#[test]
fn soft_run_pipe_wait_completes_in_one_task_in_the_executor_pool() {
    let rootfs = fixture_rootfs("a64_pipe_wait.S", "pipe_wait");
    let (out, record, elapsed) = soft_run_recorded(rootfs.path(), "/pipe_wait");
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(42), b"p".as_slice()),
        "the soft root's pipe wait did not complete (91..95 name the failed step): {record}; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed >= Duration::from_millis(20),
        "the soft root's 20 ms pipe wait returned after {elapsed:?}"
    );
    assert!(
        executor_entries(&record) > 0,
        "the soft root did not run in the shared executor pool: {record}"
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
/// handler it took 4358 launches, with them inline 3249 (#3787). The
/// pending-refusal summary removed the scan of every peer frame-grant
/// mailbox from each served fault: hosted arm64 measured 2745.9 (#3797, run
/// 48074956583). The bound is that measurement plus 2%.
const FIRST_TOUCH_DISPATCH_BUDGET: u64 = 2800;

/// Run `/frames` (with `args`) and return its memory exits.
fn frames_memory_exits(rootfs: &Path, args: &[&str]) -> u64 {
    let dir = tempfile::tempdir().unwrap();
    let summary = dir.path().join("summary.json");
    let out = Command::cargo_bin("carrick")
        .unwrap()
        .timeout(Duration::from_secs(120))
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs)
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .args(["--", "/frames"])
        .args(args)
        .output()
        .expect("run carrick debug soft-run");
    let record: serde_json::Value = std::fs::read(&summary)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(serde_json::Value::Null);
    assert_eq!(
        out.status.code(),
        Some(0),
        "/frames {args:?}: a Go-shaped frame access returned the wrong value: {record}; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    record["soft_cpu"]["memory_exits"]
        .as_u64()
        .unwrap_or_else(|| panic!("summary soft_cpu.memory_exits in {record}"))
}

/// #3897: Go-shaped frames run inline on the soft CPU. `a64_go_frames.S`
/// makes 10000 calls (20000 with an argument) whose prologue (`str x30,
/// [sp, #-48]!`, `stur x29, [sp, #-8]`), body (register-offset LSL and
/// negative SXTW indexes, sign-extending loads) and epilogue (`ldur`, `ldr
/// x30, [sp], #48`) all stay on the frame's one page, checking every loaded
/// value. The 10000 extra calls' memory exits are the per-call cost: on
/// main each call's nine scalar accesses left the block for the memory
/// handler (an empty Go main made 2.2 M such exits, run 48701211112);
/// inline, only a page change exits.
#[test]
fn soft_run_go_shaped_frames_run_inline_without_memory_exits() {
    let rootfs = fixture_rootfs("a64_go_frames.S", "frames");
    let short = frames_memory_exits(rootfs.path(), &[]);
    let long = frames_memory_exits(rootfs.path(), &["twice"]);
    let per_thousand_calls = long.saturating_sub(short) / 10;
    assert!(
        per_thousand_calls < 100,
        "10000 more Go-shaped calls made {} more memory exits ({short} -> {long}): their \
         frame accesses left the block for the handler",
        long.saturating_sub(short)
    );
}

/// #3897 diagnostic: find a Go toolchain on the arm64 host (PATH, the
/// hosted runner's tool cache, or a fetched release) to build the minimal
/// static Go rows.
fn go_tool() -> PathBuf {
    if let Ok(out) = std::process::Command::new("go").arg("version").output()
        && out.status.success()
    {
        return PathBuf::from("go");
    }
    for (key, value) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GOROOT_") {
            let go = PathBuf::from(value).join("bin/go");
            if go.is_file() {
                return go;
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir("/opt/hostedtoolcache/go") {
        for entry in entries.flatten() {
            let go = entry.path().join("arm64/bin/go");
            if go.is_file() {
                return go;
            }
        }
    }
    let dir = std::env::temp_dir().join("carrick-3897-go");
    let go = dir.join("go/bin/go");
    if !go.is_file() {
        std::fs::create_dir_all(&dir).unwrap();
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg("curl -sSfL https://go.dev/dl/go1.24.13.linux-arm64.tar.gz | tar -xz -C \"$1\"")
            .arg("sh")
            .arg(&dir)
            .status()
            .unwrap();
        assert!(status.success(), "fetch a Go toolchain");
    }
    go
}

/// Build `source` as a static arm64 Go binary at `rootfs/name`.
fn go_fixture(rootfs: &Path, name: &str, source: &str) {
    let work = tempfile::tempdir().unwrap();
    std::fs::write(work.path().join("main.go"), source).unwrap();
    std::fs::write(work.path().join("go.mod"), "module diag\ngo 1.21\n").unwrap();
    let out = std::process::Command::new(go_tool())
        .current_dir(work.path())
        .env("CGO_ENABLED", "0")
        .env("GOOS", "linux")
        .env("GOARCH", "arm64")
        .env("GOFLAGS", "-mod=mod")
        .env("GOCACHE", std::env::temp_dir().join("carrick-3897-gocache"))
        .args(["build", "-o"])
        .arg(rootfs.join(name))
        .arg(".")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "go build {name}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Dump the host threads of a hung `pid`: state, wchan and a gdb backtrace.
fn hung_dump(pid: u32) -> String {
    let mut dump = String::new();
    if let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) {
        for task in tasks.flatten() {
            let path = task.path();
            let read = |leaf: &str| {
                std::fs::read_to_string(path.join(leaf))
                    .unwrap_or_default()
                    .trim()
                    .to_owned()
            };
            let stat = read("stat");
            let state = stat
                .rsplit(") ")
                .next()
                .unwrap_or("")
                .split(' ')
                .next()
                .unwrap_or("");
            dump.push_str(&format!(
                "task {} comm={} state={} wchan={} syscall={}\n",
                task.file_name().to_string_lossy(),
                read("comm"),
                state,
                read("wchan"),
                read("syscall")
            ));
        }
    }
    dump
}

/// Run `/name` on soft A64 with `env`, bounded by `limit`: the outcome line.
fn go_row(rootfs: &Path, name: &str, env: &[&str], limit: Duration) -> String {
    go_row_with(rootfs, name, env, &[], &[], limit)
}

/// [`go_row`] with host environment `host_env` and extra soft-run flags.
fn go_row_with(
    rootfs: &Path,
    name: &str,
    env: &[&str],
    host_env: &[(&str, &str)],
    flags: &[&str],
    limit: Duration,
) -> String {
    let summary = rootfs.join(format!("{name}-summary.json"));
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_carrick"));
    command
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs)
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .args(flags)
        .envs(host_env.iter().copied());
    for entry in env {
        command.args(["--env", entry]);
    }
    let mut child = command
        .args(["--", &format!("/{name}")])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let started = std::time::Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let out = child.wait_with_output().unwrap();
            return format!(
                "{name} {env:?} {host_env:?} {flags:?}: {status} after {:?}\nstdout: {}\nstderr: {}\nsummary: {}\n",
                started.elapsed(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
                std::fs::read_to_string(&summary).unwrap_or_default()
            );
        }
        if started.elapsed() > limit {
            let dump = hung_dump(child.id());
            let _ = child.kill();
            let out = child.wait_with_output().unwrap();
            return format!(
                "{name} {env:?} {host_env:?} {flags:?}: HUNG after {limit:?}\n{dump}\nstderr: {}\n",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// #3897 diagnostic: the minimal static Go rows on soft A64.
#[test]
fn soft_run_go_minimal_rows_diagnostic() {
    let rootfs = tempfile::tempdir().unwrap();
    go_fixture(rootfs.path(), "empty", "package main\nfunc main() {}\n");
    go_fixture(
        rootfs.path(),
        "hello",
        "package main\nfunc main() { println(\"go hello\") }\n",
    );
    go_fixture(
        rootfs.path(),
        "chan",
        "package main\nimport \"time\"\nfunc main() {\n c := make(chan int)\n go func() { time.Sleep(10 * time.Millisecond); c <- 7 }()\n println(<-c)\n}\n",
    );
    let limit = Duration::from_secs(420);
    let mut report = String::new();
    report.push_str(&go_row(rootfs.path(), "empty", &[], limit));
    // A suite-shaped row: a stdlib package's test binary.
    let out = std::process::Command::new(go_tool())
        .env("CGO_ENABLED", "0")
        .env("GOARCH", "arm64")
        .env("GOCACHE", std::env::temp_dir().join("carrick-3897-gocache"))
        .args(["test", "-c", "-o"])
        .arg(rootfs.path().join("unicode_utf8.test"))
        .arg("unicode/utf8")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "go test -c: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    report.push_str(&go_row_with(
        rootfs.path(),
        "unicode_utf8.test",
        &[],
        &[],
        &[],
        limit,
    ));
    panic!("#3897 diagnostic report:\n{report}");
}
