//! Production CLI binding for a native x86_64 guest on Linux/KVM.
//! The native execution below is the Linux oracle for the exact same ELF.
#![cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    feature = "platform-linux"
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use assert_cmd::Command;
use wait_timeout::ChildExt;

#[path = "fixtures/overhead_budget.rs"]
mod overhead_budget;
#[path = "fixtures/x86_process_entry.rs"]
mod x86_process_entry;

use overhead_budget::{
    Checks, InstructionCounter, Moment, OverheadBudget, PaceProbe, Phase, RunTiming,
};

/// Mark every descriptor >= 3 `FD_CLOEXEC` in the forked child so `execve`
/// leaves only standard descriptors (0, 1, 2) open.
///
/// Using `CLOSE_RANGE_CLOEXEC` (rather than closing immediately) preserves
/// Rust's internal `O_CLOEXEC` exec-error reporting pipe until `execve`, at
/// which point the kernel atomically closes every descriptor >= 3.
fn mark_fds_above_stdio_cloexec() -> std::io::Result<()> {
    #[cfg(target_env = "gnu")]
    {
        // SAFETY: `close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC)` is an
        // async-signal-safe syscall wrapper valid between `fork` and `execve`.
        let ret = unsafe {
            libc::close_range(
                3 as libc::c_uint,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC as libc::c_int,
            )
        };
        if ret == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOSYS) && err.raw_os_error() != Some(libc::EINVAL) {
            return Err(err);
        }
    }
    // Fallback for kernels older than Linux 5.11 (`CLOSE_RANGE_CLOEXEC`) or
    // non-glibc targets without a `close_range` libc wrapper.
    // SAFETY: `getrlimit` and `fcntl` are async-signal-safe.
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let max_fd = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
        limit.rlim_cur.min(65536) as libc::c_int
    } else {
        1024
    };
    for fd in 3..max_fd {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0
            && (flags & libc::FD_CLOEXEC) == 0
            && unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Configure a child command so only stdio (0, 1, 2) survives `execve`,
/// preventing leaked launcher descriptors from skewing oracle comparisons.
fn clean_child_fds(command: &mut std::process::Command) {
    // SAFETY: `mark_fds_above_stdio_cloexec` invokes only async-signal-safe
    // syscalls and does not allocate or touch shared Rust state.
    unsafe {
        command.pre_exec(mark_fds_above_stdio_cloexec);
    }
}

/// Build a `std::process::Command` whose child starts with only stdio (0..=2).
fn clean_std_command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    clean_child_fds(&mut command);
    command
}

/// Build an `assert_cmd::Command` whose child starts with only stdio (0..=2).
fn clean_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    Command::from_std(clean_std_command(program))
}

/// Whether `set` includes every logical CPU in `0..count`.
fn affinity_mask_allows_contiguous_cpus(set: &libc::cpu_set_t, count: usize) -> bool {
    if count == 0 || count > libc::CPU_SETSIZE as usize {
        return false;
    }
    // SAFETY: `cpu < count <= CPU_SETSIZE`, so `CPU_ISSET` stays within `set`.
    (0..count).all(|cpu| unsafe { libc::CPU_ISSET(cpu, set) })
}

/// Whether the current thread's Linux affinity mask includes every logical CPU
/// in `0..count`.
///
/// Linux `sched_setaffinity(2)` (and `taskset -c 0-<count-1>`) intersects the
/// requested mask with the host's online/cpuset-allowed CPUs and exits 0
/// whenever the intersection is non-empty, so `taskset`'s exit status cannot
/// decide whether a host can run a native oracle requiring all `count` CPUs.
fn host_affinity_allows_contiguous_cpus(count: usize) -> bool {
    if count == 0 || count > libc::CPU_SETSIZE as usize {
        return false;
    }
    // SAFETY: `cpu_set_t` is a plain bitset initialized by `sched_getaffinity`.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let rc =
        unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) };
    rc == 0 && affinity_mask_allows_contiguous_cpus(&set, count)
}

/// Whether `apic_ids` maps every logical CPU `cpu` to initial APIC ID `cpu`.
fn apic_ids_are_identity(apic_ids: &[usize]) -> bool {
    apic_ids
        .iter()
        .enumerate()
        .all(|(cpu, &apic_id)| apic_id == cpu)
}

/// Query `CPUID.(EAX=1):EBX[31:24]` (initial APIC ID) on each host logical
/// CPU `0..count` in a short-lived probe thread so the caller's affinity mask
/// is untouched. Returns `None` if `0..count` are not all in the caller's
/// affinity mask or pinning the probe thread to any CPU fails.
fn probe_host_initial_apic_ids(count: usize) -> Option<Vec<usize>> {
    if !host_affinity_allows_contiguous_cpus(count) {
        return None;
    }
    std::thread::spawn(move || {
        let mut apic_ids = Vec::with_capacity(count);
        for cpu in 0..count {
            // SAFETY: `cpu < count <= CPU_SETSIZE`; `sched_setaffinity(0, ...)`
            // migrates this probe thread onto `cpu` before returning on Linux.
            let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            unsafe {
                libc::CPU_ZERO(&mut set);
                libc::CPU_SET(cpu, &mut set);
            }
            if unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) }
                != 0
            {
                return None;
            }
            let apic_id = (std::arch::x86_64::__cpuid(1).ebx >> 24) as usize;
            apic_ids.push(apic_id);
        }
        Some(apic_ids)
    })
    .join()
    .ok()
    .flatten()
}

/// Whether the host exposes contiguous logical CPUs `0..count` in the current
/// affinity mask AND each logical CPU `cpu` has `CPUID.(EAX=1):EBX[31:24] == cpu`.
///
/// `x86_root_host_wait_pinned_park.c` reads `CPUID.(EAX=1):EBX[31:24]` as a
/// zero-syscall CPU index (it cannot use `getcpu(2)` because Carrick's `getcpu`
/// filters by task affinity, and `-DMOVE` cannot probe the idle third CPU
/// beforehand). Carrick vCPUs always expose `apic_id == cpu`, whereas native
/// Linux hosts (such as 4-vCPU Hyper-V/Azure hosted runners where logical CPU 1
/// has initial APIC ID 2) do not guarantee identity APIC IDs. When this
/// precondition does not hold on the host, the native oracle cannot run the
/// `apic_id()` fixture on that host while Carrick is still checked against the
/// expected Linux answer.
fn host_cpus_have_identity_apic_ids(count: usize) -> bool {
    probe_host_initial_apic_ids(count).is_some_and(|ids| apic_ids_are_identity(&ids))
}

fn append_tar(builder: &mut tar::Builder<&mut Vec<u8>>, name: &str, bytes: &[u8]) {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, name, bytes).unwrap();
}

fn empty_image_archive() -> Vec<u8> {
    image_archive_with_executable(None)
}

fn image_archive_with_executable(executable: Option<&std::path::Path>) -> Vec<u8> {
    let mut layer = Vec::new();
    {
        let mut tar = tar::Builder::new(&mut layer);
        append_tar(&mut tar, ".keep", b"");
        if let Some(executable) = executable {
            tar.append_path_with_name(executable, "successor").unwrap();
        }
        tar.finish().unwrap();
    }
    let config = br#"{"architecture":"amd64","os":"linux","config":{"Cmd":["/hello"]}}"#;
    let manifest =
        br#"[{"Config":"config.json","RepoTags":["x86-kvm-hello:latest"],"Layers":["layer.tar"]}]"#;
    let mut archive = Vec::new();
    {
        let mut tar = tar::Builder::new(&mut archive);
        append_tar(&mut tar, "manifest.json", manifest);
        append_tar(&mut tar, "config.json", config);
        append_tar(&mut tar, "layer.tar", &layer);
        tar.finish().unwrap();
    }
    archive
}

fn compile_dynamic_assembly(
    fixture: &str,
    elf: &std::path::Path,
    interp_and_dep: Option<(&str, &std::path::Path)>,
) {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let mut cmd = Command::new("cc");
    cmd.timeout(Duration::from_secs(15));
    if let Some((interp, dep)) = interp_and_dep {
        cmd.args([
            "-nostdlib",
            "-no-pie",
            &format!("-Wl,--dynamic-linker={interp}"),
            "-Wl,--no-as-needed",
            "-Wl,--build-id=none",
            "-o",
        ])
        .arg(elf)
        .arg(&source)
        .arg(dep);
    } else {
        cmd.args([
            "-nostdlib",
            "-shared",
            "-Wl,-e,_start",
            "-Wl,--build-id=none",
            "-o",
        ])
        .arg(elf)
        .arg(&source);
    }
    let compile = cmd.output().expect("compile dynamic x86 assembly fixture");
    assert!(
        compile.status.success(),
        "compile dynamic x86 assembly fixture {}: cc status: {}; stdout: {}; stderr: {}",
        source.display(),
        compile.status,
        String::from_utf8_lossy(&compile.stdout),
        String::from_utf8_lossy(&compile.stderr)
    );
    if let Some((interp, _)) = interp_and_dep {
        let bytes = std::fs::read(elf).unwrap();
        assert!(
            bytes.windows(interp.len()).any(|w| w == interp.as_bytes()),
            "linked ELF must carry PT_INTERP {interp}"
        );
    }
}

// This exercises image config, PATH lookup, shebang argv rewriting, PT_INTERP
// loading, and Docker 126/127 entrypoint error classification through the
// production CLI boundary, without depending on a registry or libc startup.
#[test]
fn image_path_and_shebang_entrypoints_use_the_shared_resolver() {
    if !using_soft_vcpu() {
        assert!(std::path::Path::new("/dev/kvm").exists(), "requires KVM");
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("hello");
    compile_assembly("x86_entrypoint_argv.S", &elf);
    let ld_test = dir.path().join("ld-test.so");
    compile_dynamic_assembly("x86_entrypoint_argv.S", &ld_test, None);
    let interp_ok = dir.path().join("interp-ok");
    compile_dynamic_assembly(
        "x86_entrypoint_argv.S",
        &interp_ok,
        Some(("/opt/image/lib/ld-link.so", &ld_test)),
    );
    let missing_interp = dir.path().join("missing-interp");
    compile_dynamic_assembly(
        "x86_entrypoint_argv.S",
        &missing_interp,
        Some(("/opt/image/lib/missing-ld-linux.so.2", &ld_test)),
    );
    let bad_interp = dir.path().join("bad-interp");
    compile_dynamic_assembly(
        "x86_entrypoint_argv.S",
        &bad_interp,
        Some(("/opt/image/bin/not-elf", &ld_test)),
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .args([
            "script-option",
            "/opt/image/bin/docker-entrypoint.sh",
            "argument",
        ])
        .output()
        .unwrap();
    assert_eq!(
        native.stdout,
        b"script-option\n/opt/image/bin/docker-entrypoint.sh\nargument\n"
    );
    assert_eq!(native.status.code(), Some(7));
    let bytes = std::fs::read(&elf).unwrap();
    let mut invalid_entry_bytes = bytes.clone();
    invalid_entry_bytes[24..32].copy_from_slice(&0u64.to_le_bytes());
    let ld_test_bytes = std::fs::read(&ld_test).unwrap();
    let interp_ok_bytes = std::fs::read(&interp_ok).unwrap();
    let missing_interp_bytes = std::fs::read(&missing_interp).unwrap();
    let bad_interp_bytes = std::fs::read(&bad_interp).unwrap();
    let mut layer = Vec::new();
    {
        let mut tar = tar::Builder::new(&mut layer);
        for (name, contents) in [
            ("opt/image/bin/python3", bytes.as_slice()),
            ("opt/image/bin/go", bytes.as_slice()),
            (
                "opt/image/bin/invalid-entry",
                invalid_entry_bytes.as_slice(),
            ),
            (
                "opt/image/bin/docker-entrypoint.sh",
                b"#!/opt/image/bin/python3 script-option\n".as_slice(),
            ),
            (
                "opt/image/bin/not-elf",
                b"plain text without shebang\n".as_slice(),
            ),
            ("opt/image/bin/interp-ok", interp_ok_bytes.as_slice()),
            (
                "opt/image/bin/missing-interp",
                missing_interp_bytes.as_slice(),
            ),
            ("opt/image/bin/bad-interp", bad_interp_bytes.as_slice()),
            ("opt/image/lib/ld-test.so", ld_test_bytes.as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tar.append_data(&mut header, name, contents).unwrap();
        }
        let mut link_header = tar::Header::new_gnu();
        link_header.set_entry_type(tar::EntryType::Symlink);
        link_header.set_size(0);
        link_header.set_mode(0o777);
        link_header
            .set_link_name("/opt/image/lib/ld-test.so")
            .unwrap();
        link_header.set_cksum();
        tar.append_data(
            &mut link_header,
            "opt/image/lib/ld-link.so",
            std::io::empty(),
        )
        .unwrap();
        tar.finish().unwrap();
    }
    let config = br#"{"architecture":"amd64","os":"linux","config":{"Env":["PATH=/missing:/opt/image/bin"],"Entrypoint":["docker-entrypoint.sh"],"Cmd":["argument"]}}"#;
    let manifest =
        br#"[{"Config":"config.json","RepoTags":["x86-path:latest"],"Layers":["layer.tar"]}]"#;
    let mut archive = Vec::new();
    {
        let mut tar = tar::Builder::new(&mut archive);
        append_tar(&mut tar, "manifest.json", manifest);
        append_tar(&mut tar, "config.json", config);
        append_tar(&mut tar, "layer.tar", &layer);
        tar.finish().unwrap();
    }
    let archive_path = dir.path().join("image.tar");
    std::fs::write(&archive_path, archive).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.path().join("home");
    let load = clean_command(&cli)
        .timeout(Duration::from_secs(10))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(load.status.success(), "load: {:?}", load);
    for command in [None, Some("python3"), Some("go"), Some("interp-ok")] {
        let mut run = clean_command(&cli);
        run.timeout(Duration::from_secs(10))
            .env("CARRICK_HOME", &home)
            .env("CARRICK_RUN_ID", "issue-1713-image-path")
            .args(["run", "--platform", "linux/amd64", "--pull", "never"]);
        if let Some(command) = command {
            run.args(["--entrypoint", command]);
        }
        let output = run.arg("x86-path:latest").output().unwrap();
        let expected: &[u8] = if command.is_none() {
            b"script-option\n/opt/image/bin/docker-entrypoint.sh\nargument\n"
        } else {
            b"argument\n"
        };
        assert_eq!(output.stdout, expected, "{command:?}: {output:?}");
        assert_eq!(output.status.code(), Some(7), "{command:?}: {output:?}");
    }
    // Names containing `/` (`./python3` from cwd `/` when only
    // `/opt/image/bin/python3` exists) must NOT search PATH and exit 127;
    // missing bare commands and missing PT_INTERP loaders exit 127; existing
    // non-executables (directory, non-ELF, bad PT_INTERP) exit 126 — never 125
    // `RuntimeError::Unsupported`.
    let mut failures = Vec::new();
    for (entrypoint, expected_exit) in [
        ("./python3", 127),
        ("missing-command", 127),
        ("missing-interp", 127),
        ("/opt/image/bin", 126),
        ("not-elf", 126),
        ("bad-interp", 126),
        ("invalid-entry", 126),
    ] {
        let output = clean_command(&cli)
            .timeout(Duration::from_secs(10))
            .env("CARRICK_HOME", &home)
            .env("CARRICK_RUN_ID", "issue-1713-image-path-err")
            .args([
                "run",
                "--platform",
                "linux/amd64",
                "--pull",
                "never",
                "--entrypoint",
                entrypoint,
                "x86-path:latest",
            ])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.code() != Some(expected_exit)
            || stderr.contains("unsupported in this backend")
            || !output.stdout.is_empty()
        {
            failures.push(format!(
                "{entrypoint}: expected exit {expected_exit}, got {:?}; stdout={:?}; stderr={}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                stderr.trim()
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "entrypoint error classification mismatches:\n{}",
        failures.join("\n")
    );
}

#[test]
fn mounted_static_x86_elf_writes_hello_and_exits_seven_through_shared_kernel() {
    if !using_soft_vcpu() {
        carrick_test_support::require_kvm!();
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("hello");
    // The completed compiler owns all writable ELF descriptors. A writer
    // in this process could be inherited by a concurrent fork and make the
    // native oracle fail ETXTBSY even after the parent closes its own fd.
    compile_assembly("x86_hello.S", &elf);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("run native x86 Linux oracle");
    assert_eq!(native.stdout, b"hello\n");
    assert!(native.stderr.is_empty());
    assert_eq!(native.status.code(), Some(7));

    let archive = dir.path().join("image.tar");
    std::fs::write(&archive, empty_image_archive()).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.path().join("home");
    let load = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .expect("load local image");
    assert!(
        load.status.success(),
        "load stderr: {}",
        String::from_utf8_lossy(&load.stderr)
    );

    let run = clean_command(&cli)
        .current_dir(dir.path())
        .env_remove("CARRICK_EL1_CENSUS")
        .env("CARRICK_EXPOSED_CPUS", "1")
        .timeout(Duration::from_secs(5))
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "x86-kvm-hello-test")
        .args([
            "run",
            "--platform",
            "linux/amd64",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", elf.display()),
            "x86-kvm-hello:latest",
        ])
        .output()
        .expect("run mounted x86 ELF through carrick");
    assert_eq!(
        run.stdout,
        b"hello\n",
        "status: {:?}; stderr: {}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        run.status.code(),
        Some(7),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        run.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    assert!(
        !dir.path().join("target/carrick-census").exists(),
        "carrick run without CARRICK_EL1_CENSUS must not emit a census"
    );

    // The JSON run exposes a guest-entry receipt. Exact CPL0 lane identity
    // plus two shared-kernel entries and the write's host forward distinguish
    // this from the retired carrick-x86 bringup_fns trap path.
    let observed = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .env("CARRICK_EXPOSED_CPUS", "1")
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "x86-kvm-hello-receipt-test")
        .env("CARRICK_EL1_CENSUS", dir.path().join("census"))
        .args([
            "run",
            "--json",
            "--platform",
            "linux/amd64",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", elf.display()),
            "x86-kvm-hello:latest",
        ])
        .output()
        .expect("observe shared CPL0 run receipt");
    assert_eq!(
        observed.status.code(),
        Some(7),
        "stdout: {}; stderr: {}",
        String::from_utf8_lossy(&observed.stdout),
        String::from_utf8_lossy(&observed.stderr),
    );
    let envelope = observed
        .stdout
        .strip_prefix(b"hello\n")
        .expect("guest stdout before JSON receipt");
    let json: serde_json::Value = serde_json::from_slice(envelope).expect("run JSON receipt");
    assert_eq!(
        json["report"]["execution_witness"]["backend"],
        expected_backend_label()
    );
    assert!(
        json["report"]["execution_witness"]["guest_entries"]
            .as_u64()
            .is_some_and(|n| n >= 2)
    );
    assert_eq!(
        json["report"]["execution_witness"]["host_forwards"], 1,
        "only write crosses host dispatch; exit uses the owned root receipt"
    );
    let census_files: Vec<_> = std::fs::read_dir(dir.path().join("census"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(census_files.len(), 1);
    assert_eq!(census_files[0].extension().unwrap(), "json");
    let census: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&census_files[0]).unwrap()).unwrap();
    assert_eq!(census["refusal_evidence"]["complete"], true);
    assert_eq!(census["refusal_evidence"]["isa"], "x86_64");
    // #3231: the CPL0 kernel's allocator publishes its heap gauge into the
    // counters page this census reads: the 9 MiB bootstrap extent is
    // admitted and in use, and the high-water mark bounds what is live.
    let heap = &census["capacity"]["kernel_heap"];
    assert_eq!(heap["capacity_bytes"], 9 << 20, "{heap}");
    let live = heap["live_bytes"].as_u64().unwrap();
    let high_water = heap["high_water_bytes"].as_u64().unwrap();
    assert!(live > 0 && high_water >= live, "{heap}");
    // A run whose one process never forks answers no fork errno, and no
    // attempt was refused (#3231): the fork rows read zero, not absent.
    let capacity = &census["capacity"];
    for row in [
        "fork_attempts",
        "fork_finals",
        "fork_untyped",
        "fork_refusals",
    ] {
        assert!(
            capacity[row]
                .as_object()
                .is_some_and(serde_json::Map::is_empty),
            "{row}: {capacity}"
        );
    }
}

/// The static musl `hello` fixture runs to its oracle through the production
/// carrier: `carrick run` → `Cpl0Carrier` → `CarrierExecutor` →
/// `Cpl0ExitService::service_stop`. `carrick-vmm-kvm`'s M2 run-elf loop
/// (`X86EngineCore<KvmVmm>` behind `run_elf_kvm_x86`) ran this fixture as
/// `live_vcpu_x86::test_m2_musl_static_hello`; #4077 retires that second loop,
/// and this is the same fixture and oracle on the one carrier, checked against
/// the native run and against the guest-entry receipt that only the shared
/// kernel issues.
#[test]
fn mounted_static_musl_hello_matches_its_oracle_through_shared_kernel() {
    if !using_soft_vcpu() {
        carrick_test_support::require_kvm!();
    }
    let fixture_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../carrick-vmm-bhyve/fixtures/hello-x86_64");
    let fixture = fixture_dir.join("target/x86_64-unknown-linux-musl/release/carrick-hello-x86_64");
    assert!(
        fixture.exists() || !carrick_test_support::kvm_host::kvm_required(),
        "CARRICK_REQUIRE_KVM=1 but the musl hello fixture is not built (run `just test-kvm`): {}",
        fixture.display()
    );
    if !fixture.exists() {
        eprintln!(
            "SKIP: musl hello fixture not built; `just test-kvm` builds it: {}",
            fixture.display()
        );
        return;
    }
    // Read at run time, like the fixture itself: the oracle belongs to the
    // fixture's crate, not to this test's compile.
    let oracle = std::fs::read(fixture_dir.join("oracle.expected")).expect("musl hello oracle");

    let native = clean_command(&fixture)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("run the native musl hello");
    assert_eq!(native.stdout, oracle, "native run differs from the oracle");
    assert_eq!(native.status.code(), Some(0));

    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("image.tar");
    std::fs::write(&archive, empty_image_archive()).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.path().join("home");
    let load = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .expect("load local image");
    assert!(
        load.status.success(),
        "load stderr: {}",
        String::from_utf8_lossy(&load.stderr)
    );

    let run = clean_command(&cli)
        .current_dir(dir.path())
        .env_remove("CARRICK_EL1_CENSUS")
        .env("CARRICK_EXPOSED_CPUS", "1")
        .timeout(Duration::from_secs(10))
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "x86-kvm-musl-hello-test")
        .args([
            "run",
            "--json",
            "--platform",
            "linux/amd64",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", fixture.display()),
            "x86-kvm-hello:latest",
        ])
        .output()
        .expect("run the musl hello through carrick");
    assert_eq!(
        run.status.code(),
        Some(0),
        "stdout: {}; stderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
    assert!(
        run.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let envelope = run
        .stdout
        .strip_prefix(oracle.as_slice())
        .unwrap_or_else(|| {
            panic!(
                "guest stdout must be the oracle before the JSON receipt; got {:?}",
                String::from_utf8_lossy(&run.stdout)
            )
        });
    let json: serde_json::Value = serde_json::from_slice(envelope).expect("run JSON receipt");
    // The whole stdout byte stream, as the deleted M2 test compared it: the
    // oracle, then exactly the receipt `carrick run --json` prints
    // (`println!("{}", serde_json::to_string_pretty(..))`). `from_slice`
    // alone skips leading whitespace, so a stray guest byte such as an extra
    // newline between the oracle and the receipt would otherwise pass.
    let receipt = format!(
        "{}\n",
        serde_json::to_string_pretty(&json).expect("re-encode the run receipt")
    );
    let expected = [oracle.as_slice(), receipt.as_bytes()].concat();
    assert_eq!(
        run.stdout,
        expected,
        "stdout must be exactly the oracle followed by the receipt; got {:?}",
        String::from_utf8_lossy(&run.stdout)
    );
    let witness = &json["report"]["execution_witness"];
    assert_eq!(witness["backend"], expected_backend_label(), "{witness}");
    assert!(
        witness["guest_entries"].as_u64().is_some_and(|n| n >= 2),
        "the shared kernel enters the guest more than once: {witness}"
    );
    assert!(
        witness["host_forwards"].as_u64().is_some_and(|n| n >= 1),
        "the write crosses host dispatch through the stop service: {witness}"
    );
}

#[test]
fn production_kvm_guest_affinity_matches_carrier_topology() {
    carrick_test_support::require_kvm!();
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("affinity-topology.c");
    let elf = dir.path().join("affinity-topology");
    std::fs::write(
        &source,
        r#"#define _GNU_SOURCE
#include <errno.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(void) {
    unsigned long initial = 0;
    if (syscall(SYS_sched_getaffinity, 0, sizeof initial, &initial) < 0) return 84;
    unsigned long cpu0 = 1;
    if (syscall(SYS_sched_setaffinity, 0, sizeof cpu0, &cpu0) != 0) return 83;
    unsigned long cpu1 = 2;
    long result = syscall(SYS_sched_setaffinity, 0, sizeof cpu1, &cpu1);
    char count;
    if (result == 0) count = '2';
    else if (errno == EINVAL) count = '1';
    else return 80 + errno;
    if ((count == '1' && initial != 1) || (count == '2' && initial != 3)) return 85;
    unsigned long cpu2 = 4;
    if (syscall(SYS_sched_setaffinity, 0, sizeof cpu2, &cpu2) != -1 || errno != EINVAL) return 86;
    if (write(1, &count, 1) != 1) return 81;
    if (write(1, "\n", 1) != 1) return 82;
    return 0;
}
"#,
    )
    .unwrap();
    x86_process_entry::compile_static_fixture(&source, &elf, &[]);
    for (exposure, expected) in [(None, 2), (Some("1"), 1), (Some("2"), 2)] {
        let run_dir = tempfile::tempdir().unwrap();
        let (mut command, _) = mounted_run_command(
            &elf,
            "affinity-topology",
            false,
            &empty_image_archive(),
            None,
            &[],
            run_dir.path(),
        );
        match exposure {
            Some(count) => {
                command.env("CARRICK_EXPOSED_CPUS", count);
            }
            None => {
                command.env_remove("CARRICK_EXPOSED_CPUS");
            }
        }
        let output = Command::from_std(command)
            .timeout(Duration::from_secs(5))
            .output()
            .expect("run production KVM topology guest");
        assert_eq!(
            output.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let expected = format!("{expected}\n");
        assert_eq!(output.stdout, expected.as_bytes(), "exposure {exposure:?}");
    }
}

#[test]
fn mounted_static_x86_elf_matches_native_anonymous_memory() {
    compare_mounted_assembly_with_native("x86_memory_only.S", b"M\n");
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("memory-private");
    compile_assembly("x86_memory_only.S", &elf);
    let observed = run_mounted_binary(&elf, "x86-memory-private", true);
    assert_eq!(
        observed.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&observed.stderr)
    );
    let envelope = observed
        .stdout
        .strip_prefix(b"M\n")
        .expect("guest anonymous memory output");
    let report: serde_json::Value = serde_json::from_slice(envelope).unwrap();
    let witness = &report["report"]["execution_witness"];
    assert_eq!(witness["anonymous_private_pages"], 1);
    assert_eq!(
        witness["physical_crossing_families"],
        serde_json::json!([
            { "family": "owner_grant", "count": 2 },
            { "family": "root_exit", "count": 1 }
        ])
    );
    assert_eq!(
        witness["host_forwards"], 1,
        "only write crosses host dispatch"
    );
    assert!(
        witness["guest_refusal_families"]
            .as_array()
            .is_none_or(|rows| rows.is_empty())
    );
}

#[test]
fn mounted_static_x86_adjacent_anonymous_memory_keeps_existing_leaf() {
    compare_mounted_assembly_with_native("x86_adjacent_memory.S", b"A\n");
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("adjacent-counted");
    compile_assembly("x86_adjacent_memory.S", &elf);
    let observed = run_mounted_binary(&elf, "x86-adjacent-counted", true);
    assert_eq!(observed.status.code(), Some(7));
    let report: serde_json::Value = serde_json::from_slice(
        observed
            .stdout
            .strip_prefix(b"A\n")
            .expect("adjacent output"),
    )
    .unwrap();
    let witness = &report["report"]["execution_witness"];
    assert_eq!(witness["anonymous_private_pages"], 2);
    assert_eq!(
        witness["physical_crossing_families"],
        serde_json::json!([
            { "family": "owner_grant", "count": 4 },
            { "family": "root_exit", "count": 1 }
        ])
    );
    assert_eq!(witness["host_forwards"], 1);
    assert_eq!(witness["portal_exits"], 6);
}

#[test]
fn mounted_static_x86_bad_write_returns_efault_and_continues() {
    compare_mounted_assembly_with_native("x86_bad_write.S", b"E\n");
}

/// Both live MMs independently map and first-touch the same fresh range.
/// The receipt checks ownership across both lanes. A grant can settle
/// while the peer handles its own fault outside KVM_RUN (#3982).
#[test]
fn mounted_static_x86_two_live_mms_have_private_anonymous_leaves() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("two-mm-private");
    compile_assembly("x86_two_mm_private.S", &elf);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("native two-MM oracle");
    assert_eq!(native.status.code(), Some(7));
    assert_eq!(native.stdout, b"Q\n");
    let observed = run_mounted_binary(&elf, "x86-two-mm-private", true);
    assert_eq!(
        observed.status.code(),
        Some(7),
        "91 = fork refusal; 93 = mmap refusal; 94 = cross-MM/zero leaf; 95 = wait or child failure; stderr: {}; report: {}",
        String::from_utf8_lossy(&observed.stderr),
        String::from_utf8_lossy(&observed.stdout)
    );
    let report: serde_json::Value =
        serde_json::from_slice(observed.stdout.strip_prefix(b"Q\n").expect("two-MM stdout"))
            .unwrap();
    let witness = &report["report"]["execution_witness"];
    assert_eq!(witness["anonymous_private_pages"], 32);
    let owners = witness["anonymous_private_mms"]
        .as_array()
        .expect("live-authenticated per-MM PRIVATE witnesses");
    assert_eq!(owners.len(), 2);
    assert!(owners.iter().any(|owner| owner["cpu_mask"] == 1));
    assert!(owners.iter().any(|owner| owner["cpu_mask"] == 2));
    assert_ne!(owners[0]["mm"], owners[1]["mm"]);
    assert_ne!(owners[0]["root"], owners[1]["root"]);
    for owner in owners {
        assert_eq!(owner["private_pages"], 16);
        assert!(owner["incarnation"].as_u64().is_some_and(|n| n > 0));
        assert!(owner["generation"].as_u64().is_some_and(|n| n > 0));
    }
    assert_eq!(witness["cross_mm_private_aliases"], 0);
}

/// Two live processes each take the first write to a page that was prepared
/// but untouched when the parent forked: the child on the idle peer, the
/// parent on its loaded lane. Before #2226 the fork-armed leaf refused its
/// write publication and the idle peer's fault doorbell killed the carrier.
#[test]
fn mounted_static_x86_fork_first_write_to_prepared_page_stays_private() {
    compare_mounted_assembly_with_native("x86_fork_prepared_cow_write.S", b"C\nP\n");
}

/// Sequential fork/exit rounds beyond the eight x86 fork lifecycle records:
/// each round past eight needs a retired child's stock reclaimed (its CR3
/// registration, inventory rows and private memslots released) and its
/// record reissued clean. Matches native output and exit.
#[test]
fn mounted_static_x86_fork_rounds_beyond_lifecycle_stock_reuse_retired_children() {
    fork_rounds_beyond_stock(&[]);
}

#[test]
fn mounted_static_x86_nocldwait_fork_rounds_beyond_lifecycle_stock() {
    fork_rounds_beyond_stock(&["-DAUTOREAP"]);
}

#[test]
fn mounted_static_x86_sigign_fork_rounds_beyond_lifecycle_stock() {
    fork_rounds_beyond_stock(&["-DAUTOREAP", "-DIGNORE_SIGCHLD"]);
}

/// #4386: a process exits while a relative forks, one case of
/// `exit_beside_fork.c`. Before the fix the exit found that relative
/// reserved by its fork and ended the whole run.
fn exit_beside_fork(run_id: &str, flags: &[&str]) {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("exit-beside-fork");
    let flags = [&["-O2", "-fno-stack-protector"], flags].concat();
    compile_assembly_with_flags("exit_beside_fork.c", &elf, &flags);
    compare_mounted_binary_with_native(&elf, b"ok\n", 0, run_id);
}

#[test]
fn mounted_static_x86_exit_beside_its_autoreaping_parents_fork() {
    exit_beside_fork(
        "x86-exit-beside-autoreaping-parent",
        &["-DAUTOREAP", "-DMIB=4", "-DROUNDS=120"],
    );
}

#[test]
fn mounted_static_x86_exit_beside_its_childs_fork() {
    exit_beside_fork("x86-exit-beside-child", &["-DSUBSHELL", "-DROUNDS=60"]);
}

#[test]
fn mounted_static_x86_sigkill_beside_its_childs_fork() {
    exit_beside_fork("x86-sigkill-beside-child", &["-DKILLED", "-DROUNDS=40"]);
}

/// The container's first process ends the run, so its one exit is the only
/// chance to meet a fork: four forking children make that likely, not
/// certain. The unit witness `exit_waits_for_a_sibling_then_for_a_birth_x86`
/// drives the same exit deterministically.
#[test]
fn mounted_static_x86_first_process_exits_beside_its_childrens_forks() {
    exit_beside_fork("x86-first-exit", &["-DFIRST_EXITS", "-DCHILDREN=4"]);
}

/// The carrier's memslot counts for one run (#3099).
#[derive(Debug)]
struct Memslots {
    /// The most memslots held at once.
    peak: u64,
    /// The memslots still held when the run ended.
    live: u64,
}

/// Run `x86_fork_cow_pages.S` with `pages` COW faults in the fork child
/// (and the fixture's `extra` defines) and return the run's memslot
/// counts. The output and exit status must match native: the child's
/// stores stay private and none is lost.
fn fork_child_cow_pages_with(
    pages: u64,
    extra: &[&str],
    run_id: &str,
    deadline: Duration,
) -> Option<Memslots> {
    if skip_without_kvm() {
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("fork-cow-pages");
    let pages_flag = format!("-DPAGES={pages}");
    let flags: Vec<&str> = core::iter::once(pages_flag.as_str())
        .chain(extra.iter().copied())
        .collect();
    compile_assembly_with_flags("x86_fork_cow_pages.S", &elf, &flags);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(60))
        .output()
        .expect("native fork COW oracle");
    assert_eq!(
        (native.status.code(), native.stdout.as_slice()),
        (Some(7), &b"A\n"[..])
    );
    let (observed, _) = run_mounted_binary_within(
        &elf,
        run_id,
        true,
        &empty_image_archive(),
        None,
        deadline,
        &[],
    );
    assert_eq!(
        observed.status.code(),
        Some(7),
        "{pages} COW pages: 97 = parent saw a child store; 98 = lost child store; 99 = syscall failure; stderr: {}",
        String::from_utf8_lossy(&observed.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(
        observed
            .stdout
            .strip_prefix(b"A\n")
            .expect("fork COW pages stdout"),
    )
    .unwrap();
    // A missing count is a failure, never a pass: the rows must observe
    // the carrier's real counts.
    let witness = &report["report"]["execution_witness"];
    Some(Memslots {
        peak: witness["peak_memslots"]
            .as_u64()
            .expect("execution witness reports peak_memslots"),
        live: witness["live_memslots"]
            .as_u64()
            .expect("execution witness reports live_memslots"),
    })
}

fn fork_child_cow_pages(pages: u64, run_id: &str, deadline: Duration) -> Option<Memslots> {
    fork_child_cow_pages_with(pages, &[], run_id, deadline)
}

/// #3099: a COW replacement is carved from its MM's arena, so a fork child
/// taking 4096 COW faults costs 4096 / 128 = 32 chunk memslots, never one
/// memslot per page. Against a 128-page run (one chunk), the 4096-page
/// run may peak at most 31 chunk slots higher, plus the parent's own extra
/// anonymous slots for its larger mapping, which both runs still hold at
/// the end (the `live` difference).
#[test]
fn mounted_static_x86_fork_child_cow_pages_share_arena_memslots() {
    let Some(one) = fork_child_cow_pages(128, "x86-fork-cow-arena-1", Duration::from_secs(30))
    else {
        return;
    };
    let many =
        fork_child_cow_pages(4096, "x86-fork-cow-arena-32", Duration::from_secs(30)).expect("kvm");
    let extra = many.peak.saturating_sub(one.peak);
    let parent = many.live.saturating_sub(one.live);
    eprintln!("#3099 memslots: 128 pages {one:?}, 4096 pages {many:?}");
    assert!(
        extra <= 31 + parent,
        "4096 COW pages peaked {extra} memslots above a 128-page run ({one:?} vs {many:?}): \
         more than one per 2 MiB chunk"
    );
}

/// #3099: a chunk retires with the last MM that maps it. The child that
/// owns the replacements forks a grandchild, which inherits all of them,
/// and exits first; the grandchild exits after it. By the end of the run
/// the carrier must hold no more memslots than the same run without a
/// grandchild: an orphaned chunk (its owner retired, its inheritor too)
/// must not stay registered.
#[test]
fn mounted_static_x86_fork_cow_arena_chunks_retire_with_their_last_inheritor() {
    let Some(plain) = fork_child_cow_pages(4096, "x86-fork-cow-plain", Duration::from_secs(30))
    else {
        return;
    };
    let inherited = fork_child_cow_pages_with(
        4096,
        &["-DGRANDCHILD"],
        "x86-fork-cow-grandchild",
        Duration::from_secs(30),
    )
    .expect("kvm");
    eprintln!("#3099 memslots: plain {plain:?}, grandchild {inherited:?}");
    assert!(
        inherited.live <= plain.live,
        "the grandchild run ended holding {} memslots against {} without it: \
         chunks outlived both the MM that owned them and the MM that inherited them",
        inherited.live,
        plain.live
    );
}

/// #3127: the same, when the grandchild first replaces every inherited
/// page (its own COW, which repoints it off the child's chunks) and then
/// unmaps the range. Its last hold on the chunks is then the drain debt of
/// those unlinks rather than an alias, and the chunks must still retire
/// with it: by the end of the run the carrier holds no more memslots than
/// without a grandchild.
#[test]
fn mounted_static_x86_fork_cow_arena_chunks_retire_after_their_last_inheritor_unmaps() {
    let Some(plain) = fork_child_cow_pages(4096, "x86-fork-cow-plain-u", Duration::from_secs(30))
    else {
        return;
    };
    let unmapped = fork_child_cow_pages_with(
        4096,
        &["-DGRANDCHILD", "-DUNMAP"],
        "x86-fork-cow-grandchild-unmap",
        Duration::from_secs(30),
    )
    .expect("kvm");
    eprintln!("#3127 memslots: plain {plain:?}, grandchild unmapped {unmapped:?}");
    assert!(
        unmapped.live <= plain.live,
        "the unmapping grandchild run ended holding {} memslots against {} without it: \
         chunks whose last holder was an unmap's drain debt stayed registered",
        unmapped.live,
        plain.live
    );
}

/// Run `x86_private_map_cycles.c` for `rounds` map, touch and unmap rounds
/// of a fresh 1 MiB private anonymous map, and return the run's memslot
/// counts. Every fresh map must read zero (exit 98 otherwise).
fn private_map_cycles(rounds: u64, run_id: &str) -> Option<Memslots> {
    private_map_rounds("x86_private_map_cycles.c", rounds, run_id)
}

/// Run `fixture` for `rounds` rounds of fresh 1 MiB private anonymous maps;
/// it must print `A` and exit 7, as natively. Returns the run's memslots.
fn private_map_rounds(fixture: &str, rounds: u64, run_id: &str) -> Option<Memslots> {
    if skip_without_kvm() {
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("private-map-cycles");
    let rounds_flag = format!("-DROUNDS={rounds}");
    compile_assembly_with_flags(
        fixture,
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
            rounds_flag.as_str(),
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(60))
        .output()
        .expect("native private map cycles oracle");
    assert_eq!(
        (native.status.code(), native.stdout.as_slice()),
        (Some(7), &b"A\n"[..])
    );
    let (observed, _) = run_mounted_binary_within(
        &elf,
        run_id,
        true,
        &empty_image_archive(),
        None,
        Duration::from_secs(60),
        &[],
    );
    assert_eq!(
        observed.status.code(),
        Some(7),
        "{fixture}, {rounds} rounds: 98 = a fresh map read nonzero; 99 = a failed \
         mmap or munmap (the fixture names its other codes); stderr: {}",
        String::from_utf8_lossy(&observed.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(
        observed
            .stdout
            .strip_prefix(b"A\n")
            .expect("private map cycles stdout"),
    )
    .unwrap();
    let witness = &report["report"]["execution_witness"];
    Some(Memslots {
        peak: witness["peak_memslots"]
            .as_u64()
            .expect("execution witness reports peak_memslots"),
        live: witness["live_memslots"]
            .as_u64()
            .expect("execution witness reports live_memslots"),
    })
}

/// #3623, two live threads: a sibling on another CPU reads every page of
/// each 1 MiB map before the mapping thread unmaps it, and after the last
/// unmap the mapping thread maps a fresh map elsewhere and the sibling reads
/// the last page of the unmapped range. Linux answers SIGSEGV (the fixture's handler
/// exits 7); a read that returns saw memory the process no longer maps (95:
/// the old bytes; 96: the fresh map's marker through a reused slot). Sixteen
/// rounds hold no more memslots than two rounds plus one slot: slots are reused
/// while a second thread of the MM runs. This does not identify which slot
/// the final map used. On main every round took a new slot.
#[test]
fn mounted_static_x86_sibling_faults_after_unmap_with_bounded_slots() {
    let fixture = "x86_private_map_sibling_fault.c";
    let Some(two) = private_map_rounds(fixture, 2, "x86-private-map-sibling-2") else {
        return;
    };
    let many = private_map_rounds(fixture, 16, "x86-private-map-sibling-16").expect("kvm");
    eprintln!("#3623 sibling memslots: 2 rounds {two:?}, 16 rounds {many:?}");
    assert!(
        many.peak <= two.peak + 1 && many.live <= two.live + 1,
        "16 sibling-read rounds held {many:?} memslots against {two:?} for two: \
         an unmapped private map's slot was not reused while a sibling ran"
    );
}

/// #3623: a private anonymous map the MM unmapped returns its backing slot
/// to the MM, and the MM's next fresh map of the same size reuses it, at
/// any CPU count. 64 map, touch and unmap rounds of a 1 MiB map hold no
/// more memslots, at peak or at the end, than one round plus one slot (the
/// round in flight while the previous one's return is still owed), never
/// one memslot per map. Every fresh map still reads zero.
#[test]
fn mounted_static_x86_unmapped_private_maps_reuse_their_memslots() {
    let Some(one) = private_map_cycles(1, "x86-private-map-cycles-1") else {
        return;
    };
    let many = private_map_cycles(64, "x86-private-map-cycles-64").expect("kvm");
    eprintln!("#3623 memslots: 1 round {one:?}, 64 rounds {many:?}");
    assert!(
        many.peak <= one.peak + 1 && many.live <= one.live + 1,
        "64 map cycles held {many:?} memslots against {one:?} for one: \
         an unmapped private map's slot was not reused by the next map"
    );
}

/// #3099: past KVM's memslot limit (32764 here). One memslot per COW page
/// ended the carrier ("carrier memslot capacity") partway through the
/// child's stores; from the arena the run matches native.
#[test]
fn mounted_static_x86_fork_child_cow_past_the_memslot_limit_matches_native() {
    fork_child_cow_pages(34_000, "x86-fork-cow-past-limit", Duration::from_secs(120));
}

fn fork_rounds_beyond_stock(flags: &[&str]) {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("fork-reuse");
    compile_assembly_with_flags("x86_fork_reuse.S", &elf, flags);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("native fork reuse oracle");
    assert_eq!(native.status.code(), Some(7));
    let expected_stdout: &[u8] = b"R\n";
    assert_eq!(native.stdout, expected_stdout);
    let run_id = if flags.is_empty() {
        "x86-fork-reuse"
    } else if flags.contains(&"-DIGNORE_SIGCHLD") {
        "x86-fork-reuse-sigign"
    } else {
        "x86-fork-reuse-nocldwait"
    };
    let observed = run_mounted_binary(&elf, run_id, true);
    assert_eq!(
        observed.status.code(),
        Some(7),
        "91 = fork refusal; 93 = mmap refusal; 94 = stale or lost leaf; 95 = wait failure; 96 = child status; stderr: {}; report: {}",
        String::from_utf8_lossy(&observed.stderr),
        String::from_utf8_lossy(&observed.stdout)
    );
    let report: serde_json::Value = serde_json::from_slice(
        observed
            .stdout
            .strip_prefix(expected_stdout)
            .expect("fork reuse stdout"),
    )
    .unwrap();
    let families = report["report"]["execution_witness"]["fork_stock_families"]
        .as_array()
        .expect("fork stock families")
        .iter()
        .map(|row| {
            (
                row["family"].as_str().unwrap().to_owned(),
                row["count"].as_u64().unwrap(),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(families.get("loan"), Some(&12), "{families:?}");
    assert_eq!(families.get("quarantined_child"), Some(&12), "{families:?}");
    // Rounds nine to twelve each needed a reclaimed child.
    assert!(
        families.get("returned_child").is_some_and(|n| *n >= 4),
        "{families:?}"
    );
    for refused in [
        "retire_refusal",
        "capacity_refusal",
        "inventory_refusal",
        "withdrawn_lifecycle",
        "reclaim_deferral",
    ] {
        assert!(!families.contains_key(refused), "{refused}: {families:?}");
    }
}

/// #3543: a process that left its group by setsid(2) or setpgid(2) forks
/// and reaps a grandchild. Its new group and session must be in the shared
/// registry: a birth admission refused `IdentityMissing` was rerun as
/// "not now" forever, so main never finished this run.
#[test]
fn mounted_static_x86_fork_after_setsid_and_setpgid_matches_native() {
    compare_mounted_assembly_with_native("x86_setsid_fork.S", b"S\n");
}

#[test]
fn mounted_static_x86_getpid_matches_guest_gettid() {
    compare_mounted_assembly_with_native("x86_dispatch_getpid.S", b"D\n");
}

/// #3339: the run root is PID 1 of its namespace and leads its session and
/// process group, as Docker's entrypoint and the init of
/// `unshare --pid --fork setsid` do. The fixture writes, one
/// byte each, the root's getpid, getppid, gettid, getpgid, getsid,
/// `kill(1, 0)`, `tgkill(1, 1, 0)` and `set_tid_address`; a
/// `CLONE_CHILD_SETTID` child's getpid, getppid, gettid, settid word,
/// getpgid and getsid; the child's SIGCHLD `si_pid` from `rt_sigtimedwait`,
/// `waitid`'s `si_pid` and wait4's return. The known answer is the same
/// binary as that init; where the host refuses user namespaces the man
/// pages' answer stands alone.
#[test]
fn mounted_static_x86_root_is_pid_1_of_its_namespace_matches_unshare_init() {
    if skip_without_kvm() {
        return;
    }
    const INIT_VIEW: &[u8] = &[
        1, 0, 1, 1, 1, 0, 0, 1, 0, // root
        2, 1, 2, 2, 1, 1, // child
        17, 2, 0, 2, 2, // root's view of the child's exit
    ];
    const ORACLE: [&str; 6] = [
        "--user",
        "--map-root-user",
        "--pid",
        "--fork",
        "--mount-proc",
        "setsid",
    ];
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("pid-view");
    compile_assembly("x86_pid_namespace_view.S", &elf);
    let oracle_ns = clean_std_command("unshare")
        .args(ORACLE)
        .arg("true")
        .status()
        .is_ok_and(|status| status.success());
    eprintln!("pid-namespace oracle available: {oracle_ns}");
    if oracle_ns {
        let mut native = clean_std_command("unshare");
        native.args(ORACLE).arg(&elf);
        let native = output_with_null_stdin(native, Duration::from_secs(10), "unshare init");
        assert_eq!(
            (native.status.code(), native.stdout.as_slice()),
            (Some(0), INIT_VIEW),
            "known answer: the pid-namespace oracle's init view"
        );
    }
    let run = run_mounted_binary(&elf, "x86_pid_namespace_view.S", false);
    assert_eq!(
        (run.status.code(), run.stdout.as_slice()),
        (Some(0), INIT_VIEW),
        "the run root's [root ids | child ids | child exit] \
         differs from a PID namespace's init; stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn mounted_static_x86_startup_sequence_matches_native() {
    compare_mounted_assembly_with_native("x86_startup_sequence.S", b"S\n");
}

#[test]
fn mounted_static_x86_set_tid_address_returns_native_positive_tid() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("clear-tid-dependency");
    compile_assembly("x86_clear_tid_dependency.S", &elf);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("run native set_tid_address oracle");
    assert_eq!(native.status.code(), Some(7));
    assert_eq!(native.stdout, b"T\n");
    assert!(native.stderr.is_empty());
    let run = run_mounted_binary(&elf, "clear-tid-dependency", false);
    assert_eq!(
        run.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        run.stdout, b"T\n",
        "CPL0 must serve set_tid_address despite the exit custody gap"
    );
    assert!(run.stderr.is_empty());
}

#[test]
#[ignore = "cpl0 exit custody: production thread exit must clear and futex-wake"]
fn mounted_static_x86_thread_exit_clears_and_wakes_clear_tid() {
    compare_mounted_assembly_with_native("x86_clear_tid_exit.S", b"J\n");
}

#[test]
fn mounted_static_x86_raise_uses_set_tid_address_returned_tid() {
    compare_mounted_assembly_with_native("x86_clear_tid_raise.S", b"S\n");
}

/// #3951 (#3948 L1) witness 1, served by #3958: the root's raw `exit(5)`
/// beside a live sibling retires only the root thread, in ring, as a zombie
/// that keeps the group's identity. The kernel's clear-tid store gates the
/// sibling's `S\n` and `exit_group(7)`. The native oracle observes both the
/// output and the sibling's group status.
#[test]
fn mounted_static_x86_root_raw_exit_leaves_sibling_running() {
    compare_mounted_assembly_with_native("x86_root_raw_exit_sibling.S", b"S\n");
}

/// #3958 witnesses 3 and 4: the root's raw `exit(3)` leaves a zombie that
/// keeps the thread group's pid; the sibling, released by the kernel's
/// clear-tid store, sees the same `getpid`, writes `W`, then leaves last by
/// raw `exit(5)`. With no group exit, the run's status is the last thread's
/// own raw code (native oracle `W\n`, status 5), never the leader's 3.
#[test]
fn mounted_static_x86_root_raw_exit_then_worker_raw_exit_reports_the_last_code() {
    if skip_without_kvm() {
        return;
    }
    let fixture = "x86_root_raw_exit_worker_last.S";
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("assembly-guest");
    compile_assembly(fixture, &elf);
    compare_mounted_binary_with_native(&elf, b"W\n", 5, fixture);
}

/// #3958: the root registers an unmapped clear-tid word (0x1000) and raw
/// `exit(5)`s beside a sibling. The kernel skips the faulting clear-tid
/// store and still retires only the root thread; the sibling, after a
/// 300 ms margin, writes `S` and calls `exit_group(7)` (native oracle
/// `S\n`, status 7).
#[test]
fn mounted_static_x86_root_raw_exit_with_faulting_tid_word_keeps_sibling_running() {
    if skip_without_kvm() {
        return;
    }
    let fixture = "x86_root_raw_exit_tid_fault.S";
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("assembly-guest");
    compile_assembly(fixture, &elf);
    compare_mounted_binary_with_native(&elf, b"S\n", 7, fixture);
}

/// #3958: after the root's raw `exit(3)`, the surviving worker clones and
/// joins a short-lived thread (so a freed task record can be reused), then
/// forks. The child sees `getppid` equal to the zombie leader's pid and the
/// original pgid and sid; the worker reaps it with status 0 (native oracle
/// `C\nW\n`, status 7).
#[test]
fn mounted_static_x86_survivor_fork_after_root_raw_exit_matches_native_identity() {
    if skip_without_kvm() {
        return;
    }
    let fixture = "x86_root_raw_exit_survivor_fork.S";
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("assembly-guest");
    compile_assembly(fixture, &elf);
    compare_mounted_binary_with_native(&elf, b"C\nW\n", 7, fixture);
}

/// #3958: in a forked child, the leader raw `exit(3)`s beside a thread that
/// then raw `exit(5)`s as the last thread. The root's `wait4` sees the
/// child exit normally with the last thread's code 5, never the leader's 3
/// (native oracle `F\n`, status 7).
#[test]
fn mounted_static_x86_fork_child_leader_raw_exit_reports_last_thread_code() {
    if skip_without_kvm() {
        return;
    }
    let fixture = "x86_fork_child_leader_raw_exit.S";
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("assembly-guest");
    compile_assembly(fixture, &elf);
    compare_mounted_binary_with_native(&elf, b"F\n", 7, fixture);
}

/// #3958 / #3981: a ring-owned leader that raw-exits with a blocked,
/// thread-directed SIGUSR1 still pending discards its private signal and
/// retires in ring without disturbing its sibling (native oracle: `S\n`,
/// status 7).
#[test]
fn mounted_static_x86_root_raw_exit_with_pending_signal_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let fixture = "x86_root_raw_exit_pending_signal.S";
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("assembly-guest");
    compile_assembly(fixture, &elf);
    compare_mounted_binary_with_native(&elf, b"S\n", 7, fixture);
}

/// #3981 / #4258 L7b.3a: a non-last ring thread raw-exits with both a private
/// blocked SIGUSR1 (`tgkill`) and a process-directed blocked SIGUSR2 (`kill`)
/// inside a forked non-init child. The private SIGUSR1 must be discarded,
/// while the process-directed SIGUSR2 stays pending for the child group and
/// terminates it by signal 12 when unblocked (native oracle: `P\n`, exit 140).
#[test]
fn mounted_static_x86_member_raw_exit_with_pending_signals_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let fixture = "x86_member_raw_exit_pending.S";
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("assembly-guest");
    compile_assembly(fixture, &elf);
    compare_mounted_binary_with_native(&elf, b"P\n", 140, fixture);
}

/// #3981 acceptance (x86 KVM): a non-last thread-group leader raw-exits with a
/// process-directed SIGUSR1 pending; the surviving worker's SIGUSR1 handler
/// runs and finishes the group (native oracle: `H\n`, exit 7).
#[test]
fn mounted_static_x86_leader_raw_exit_runs_workers_sigusr1_handler_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let fixture = "x86_leader_raw_exit_sigusr1_handler.c";
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("leader-raw-exit-sigusr1-handler");
    compile_assembly_with_flags(
        fixture,
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    compare_mounted_binary_with_native(&elf, b"H\n", 7, fixture);
}

/// #3981 / PR #4273 review P0 (x86 KVM): a leaver thread unblocks SIGALRM,
/// arms `setitimer(ITIMER_REAL)`, and raw-exits while a sibling sleeps
/// interruptibly in `futex_wait` with SIGALRM unblocked. The sibling wakes
/// with `-EINTR`, runs its handler, and carries the group on (native oracle:
/// `A\n`, exit 0).
#[test]
fn mounted_static_x86_itimer_leaver_raw_exit_wakes_sibling_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let fixture = "x86_itimer_leaver_raw_exit.c";
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("itimer-leaver-raw-exit");
    compile_assembly_with_flags(
        fixture,
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    compare_mounted_binary_with_native(&elf, b"A\n", 0, fixture);
}

/// With #2142 serving the x86 run root's execve, mounted static self-exec
/// replaces the image and matches the native Linux oracle (`"E\n"`, exit 7).
/// Function name retained until `.github/retired-tests.toml` retires the old name.
#[test]
fn mounted_static_x86_native_executable_link_follows_fork_and_exec() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("exe-link");
    let successor = dir.path().join("successor");
    let fixture = "x86_native_executable_link.S";
    compile_assembly(fixture, &elf);
    compile_assembly_with_flags(fixture, &successor, &["-DSUCCESSOR"]);
    let archive = image_archive_with_executable(Some(&successor));
    let (guest, _) = run_mounted_binary_in_archive(&elf, "native-exe-link", true, &archive);
    assert_eq!(
        guest.status.code(),
        Some(7),
        concat!(
            "executable link: exit 218 is child ENOSYS, 219 is root ENOSYS, ",
            "220 is successor ENOSYS, 93 is exec failure, 94 is length/content, ",
            "95 is truncation. Stderr: {}"
        ),
        String::from_utf8_lossy(&guest.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&guest.stdout).unwrap();
    assert_eq!(
        report["report"]["execution_witness"]["backend"],
        expected_backend_label()
    );
    assert_eq!(
        report["report"]["execution_witness"]["host_forwards"], 6,
        "only the root's three pairs of readlinks cross host dispatch"
    );
}

/// #2731: the first syscall an exec'd image makes arrives with host work
/// owed. A call declined for that work must run once the work has settled; it
/// was answered ENOSYS, which kills a static glibc image before `main`.
/// Sixteen fork children each exec the fixture to make one call first, then
/// the root execs itself: no row may be refused only because it was first.
#[test]
fn mounted_static_x86_first_call_after_exec_is_not_refused_for_owed_work() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("first-call");
    compile_assembly_with_flags(
        "x86_first_call_after_exec.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let rows = |stdout: &[u8], label: &str| -> Vec<(String, String)> {
        std::str::from_utf8(stdout)
            .unwrap_or_else(|e| panic!("{label} utf8: {e}"))
            .lines()
            .map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                assert_eq!(parts.len(), 4, "{label} malformed row: {line:?}");
                (parts[0].to_owned(), parts[3].to_owned())
            })
            .collect()
    };
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native first-call oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    let native_rows = rows(&native.stdout, "native");
    assert!(
        native_rows.len() > 2 && native_rows.iter().all(|(_, verdict)| verdict == "same"),
        "native Linux refuses no first call: {native_rows:?}"
    );

    let guest = run_mounted_binary(&elf, "first-call-after-exec", false);
    let stdout = String::from_utf8_lossy(&guest.stdout);
    assert_eq!(
        guest.status.code(),
        Some(7),
        "93 is exec failure, 95 a child that did not exit 0. Stdout: {stdout} Stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(
        rows(&guest.stdout, "guest"),
        native_rows,
        "a first call was refused for owed work:\n{stdout}"
    );
}

/// #3811: V8 reserves its wasm code space at a random high hint
/// (`PROT_NONE`, `MAP_NORESERVE`), makes it RWX, then `MADV_DONTFORK`s it and
/// discards pages with `MADV_DONTNEED`. Linux answers every call 0 and the
/// discarded page reads back zero. Carrick placed the mapping at the hint but
/// answered each `madvise` ENOSYS, and V8 aborted (`node-v8-smoke`). The root
/// and a fork child run the sequence through the real carrier.
#[test]
fn mounted_static_x86_madvise_over_an_external_hint_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("madvise-external-hint");
    compile_assembly_with_flags(
        "x86_madvise_external_hint.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native madvise oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");

    let guest = run_mounted_binary(&elf, "madvise-external-hint", false);
    assert_eq!(
        guest.status.code(),
        Some(7),
        concat!(
            "80 mmap not at the hint, 81 mprotect, 82 DONTFORK, 83 DOFORK, ",
            "85 DONTNEED, 86 discarded byte survived, 87 munmap, 78/79 the ",
            "DONTFORK mapping; a fork child's row is +10, and 77 means it ",
            "inherited the DONTFORK mapping. Stderr: {}"
        ),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// `getcwd`, `uname`, `getrlimit`, `prlimit64`, `getrusage` and `sysinfo`
/// into a mapped page the guest never touched succeed on Linux: the copy
/// fills the page in. So do `clock_gettime`, `rt_sigprocmask`, `pipe2` and
/// `epoll_wait`. The root and a forked child (with a copy-on-write page
/// too) must report the native rows, never EFAULT and never a hang.
#[test]
fn mounted_static_x86_sysinfo_output_to_an_untouched_page_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("sysinfo-output");
    compile_assembly_with_flags(
        "x86_sysinfo_unsupplied_output.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native sysinfo-output oracle");
    let native_rows = String::from_utf8_lossy(&native.stdout).into_owned();
    assert_eq!(
        native.status.code(),
        Some(7),
        "native oracle: {native_rows}"
    );
    assert!(
        native_rows.lines().count() == 32 && !native_rows.contains("MISSING"),
        "native Linux fills every buffer: {native_rows}"
    );

    let guest = run_mounted_binary(&elf, "sysinfo-unsupplied-output", false);
    let guest_rows = String::from_utf8_lossy(&guest.stdout);
    assert_eq!(
        guest_rows,
        native_rows,
        "exit {:?} (95/96: a child did not exit 0). Stderr: {}",
        guest.status.code(),
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(guest.status.code(), Some(7));
}

/// #2832: an exec'd fork child's thread asks the host for a file. The exec
/// gave the process leader a new execution generation; a thread born after
/// it carries its own. The host compared the two and ended the run
/// (`GenerationMismatch { stopped: 1, registered: 2 }`).
#[test]
fn mounted_static_x86_exec_child_member_reads_a_host_file() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("exec-child-member");
    compile_assembly_with_flags(
        "x86_exec_child_member_host_file.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native exec-child-member oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"ok=4\n", "native oracle");

    let guest = run_mounted_binary(&elf, "exec-child-member-host-file", false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "93 is exec failure, 95 a child that did not exit 0. Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// Rows of the shared file write oracle that belong to another mechanism,
/// each with its own ignored witness: `MAP_SHARED` of `/dev/zero` (#2958),
/// `msync` of a window (#1338 A3, with the shrink revoke) and the window's
/// `/proc/self/maps` line (the open itself is ENOSYS on x86, #2808).
const SHARED_FILE_WRITE_GAPS: [&str; 3] = [" dev_zero_", "_msync ", "_maps_rw_s "];

/// The shared file write oracle's rows, native and guest.
struct SharedFileWriteRows {
    native: String,
    guest: String,
    guest_status: Option<i32>,
    guest_stderr: String,
}

impl SharedFileWriteRows {
    /// The rows of `rows` that `gap` names, or with `None` the rows no gap
    /// names.
    fn select(rows: &str, gap: Option<&str>) -> String {
        rows.lines()
            .filter(|line| match gap {
                Some(gap) => line.contains(gap),
                None => !SHARED_FILE_WRITE_GAPS.iter().any(|gap| line.contains(gap)),
            })
            .map(|line| format!("{line}\n"))
            .collect()
    }
    fn assert_matches(&self, gap: Option<&str>) {
        assert_eq!(
            Self::select(&self.guest, gap),
            Self::select(&self.native, gap),
            "exit {:?} (95: the child failed). Stderr: {}",
            self.guest_status,
            self.guest_stderr
        );
    }
}

fn shared_file_write_rows() -> Option<SharedFileWriteRows> {
    if skip_without_kvm() {
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("shared-file-write");
    compile_assembly_with_flags(
        "x86_shared_file_write.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let work = tempfile::tempdir().unwrap();
    let native = clean_command(&elf)
        .current_dir(work.path())
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native shared-file-write oracle");
    let native_rows = String::from_utf8_lossy(&native.stdout).into_owned();
    assert_eq!(
        native.status.code(),
        Some(7),
        "native oracle: {native_rows}"
    );
    assert!(
        native_rows.lines().count() == 62 && !native_rows.contains("BAD"),
        "native Linux keeps every written byte: {native_rows}"
    );
    let guest = run_mounted_binary(&elf, "shared-file-write", false);
    Some(SharedFileWriteRows {
        native: native_rows,
        guest: String::from_utf8_lossy(&guest.stdout).into_owned(),
        guest_status: guest.status.code(),
        guest_stderr: String::from_utf8_lossy(&guest.stderr).into_owned(),
    })
}

/// #1338 step 2: the Go linker maps its output file `PROT_READ|PROT_WRITE`
/// `MAP_SHARED`, writes it in place, unmaps it with no `msync`, grows it and
/// maps it again; another description then reads the file. A parent and a
/// forked child also share one writable file mapping while both live. The
/// root and a forked child must report the native rows: every byte written
/// through a mapping is in the file and in the other process's mapping.
/// The rows [`SHARED_FILE_WRITE_GAPS`] names have their own witnesses.
#[test]
fn mounted_static_x86_writable_shared_file_mapping_matches_native() {
    let Some(rows) = shared_file_write_rows() else {
        return;
    };
    rows.assert_matches(None);
    assert_eq!(rows.guest_status, Some(7));
}

/// #2958: a `MAP_SHARED` mapping of `/dev/zero` is shared anonymous memory
/// a forked child writes and its parent reads. A known gap, outside the
/// shared file window (#1338).
#[test]
#[ignore = "MAP_SHARED of /dev/zero is unserved on x86, see #2958"]
fn mounted_static_x86_shared_dev_zero_mapping_matches_native() {
    if let Some(rows) = shared_file_write_rows() {
        rows.assert_matches(Some(SHARED_FILE_WRITE_GAPS[0]));
    }
}

/// Rows of the shared anonymous oracle that belong to another mechanism:
/// `mremap` growth of a shared window is still unrouted (#3841).
const SHARED_ANONYMOUS_GAPS: [&str; 1] = [" anon_mremap_"];

/// The shared anonymous oracle's rows (#3176): `(native, guest, guest status,
/// guest stderr)`, with the run's census in `census_dir`.
fn shared_anonymous_rows(
    census_dir: &std::path::Path,
) -> Option<(String, String, Option<i32>, String)> {
    if skip_without_kvm() {
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("shared-anonymous");
    compile_assembly_with_flags(
        "x86_shared_anonymous.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native shared-anonymous oracle");
    let native_rows = String::from_utf8_lossy(&native.stdout).into_owned();
    assert_eq!(
        native.status.code(),
        Some(7),
        "native oracle: {native_rows}"
    );
    assert!(
        native_rows.lines().count() == 20 && !native_rows.contains("BAD"),
        "native Linux shares every store: {native_rows}"
    );
    let (guest, _) = run_mounted_binary_in_archive_with_census(
        &elf,
        "shared-anonymous",
        false,
        &empty_image_archive(),
        Some(census_dir),
    );
    Some((
        native_rows,
        String::from_utf8_lossy(&guest.stdout).into_owned(),
        guest.status.code(),
        String::from_utf8_lossy(&guest.stderr).into_owned(),
    ))
}

/// The rows of `rows` that `gap` names, or with `None` the rows no
/// [`SHARED_ANONYMOUS_GAPS`] entry names.
fn shared_anonymous_select(rows: &str, gap: Option<&str>) -> String {
    rows.lines()
        .filter(|line| match gap {
            Some(gap) => line.contains(gap),
            None => !SHARED_ANONYMOUS_GAPS.iter().any(|gap| line.contains(gap)),
        })
        .map(|line| format!("{line}\n"))
        .collect()
}

/// #3176: `mmap(MAP_SHARED|MAP_ANONYMOUS)` in the root and in a forked
/// child, each with grandchildren. A child's stores reach its parent and the
/// parent's reach the child while both live; a child's `munmap` leaves the
/// parent's page shared with a second child; a 3 MiB mapping spans two
/// window chunks. Every row must match the native run, and the census must
/// show every `mmap` served in ring with none refused. On main the call is
/// a counted ENOSYS (`root anon_mmap ret=ffffffffffffffda BAD`).
#[test]
fn mounted_static_x86_shared_anonymous_mapping_matches_native() {
    let dir = tempfile::tempdir().unwrap();
    let census_dir = dir.path().join("census");
    let Some((native, guest, status, stderr)) = shared_anonymous_rows(&census_dir) else {
        return;
    };
    assert_eq!(
        (status, shared_anonymous_select(&guest, None)),
        (Some(7), shared_anonymous_select(&native, None)),
        "rows after `child` are a forked child's; ret=ffffffffffffffda is a \
         counted ENOSYS. stderr: {stderr}"
    );
    let row = census_row(&census_dir, "mmap");
    assert!(
        row["el1_forwarded"] == 0 && row["refused"] == 0 && row["venue_refused"] == 0,
        "every shared anonymous mmap is served in ring: {row}"
    );
}

/// What a window cycles fixture leaves in the carrier.
#[derive(Debug)]
struct SharedAnonymousCycles {
    memslots: Memslots,
    /// Shared window slots (one mapped host object chunk and its inode
    /// lease each) still held when the run ended.
    live_windows: u64,
    /// Shared window slots reclaimed during the run.
    reclaimed_windows: u64,
}

/// Run the window cycles `fixture` with its `defines`, against the native
/// oracle (run in a scratch directory, since a fixture may create files),
/// expecting `banner` on stdout and exit 7 from both, and return the
/// carrier's memslot and window slot counts.
fn window_cycles(
    fixture: &str,
    defines: &[String],
    banner: &[u8],
    run_id: &str,
) -> Option<SharedAnonymousCycles> {
    if skip_without_kvm() {
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("window-cycles");
    let mut flags = vec![
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-O1",
    ];
    flags.extend(defines.iter().map(String::as_str));
    compile_assembly_with_flags(fixture, &elf, &flags);
    let scratch = tempfile::tempdir().unwrap();
    let native = clean_command(&elf)
        .current_dir(scratch.path())
        .timeout(Duration::from_secs(60))
        .output()
        .expect("native window cycles oracle");
    assert_eq!(
        (native.status.code(), native.stdout.as_slice()),
        (Some(7), banner),
        "native {fixture} {defines:?}"
    );
    drop(scratch);
    let (observed, _) = run_mounted_binary_within(
        &elf,
        run_id,
        true,
        &empty_image_archive(),
        None,
        Duration::from_secs(120),
        &[],
    );
    assert_eq!(
        observed.status.code(),
        Some(7),
        "{fixture} {defines:?}: 98 = a fresh map read nonzero; 97 = a store \
         was lost; 99 = a failed syscall (ENOSYS once the window slots ran \
         out); 96 = a file mmap answered ENOSYS; stderr: {}",
        String::from_utf8_lossy(&observed.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(
        observed
            .stdout
            .strip_prefix(banner)
            .expect("window cycles stdout"),
    )
    .unwrap();
    let witness = &report["report"]["execution_witness"];
    let count = |name: &str| {
        witness[name]
            .as_u64()
            .unwrap_or_else(|| panic!("execution witness reports {name}"))
    };
    Some(SharedAnonymousCycles {
        memslots: Memslots {
            peak: count("peak_memslots"),
            live: count("live_memslots"),
        },
        live_windows: count("live_window_slots"),
        reclaimed_windows: count("reclaimed_window_slots"),
    })
}

/// Run `x86_shared_anonymous_cycles.c` with `rounds` sequential 4 KiB
/// shared anonymous map and unmap cycles and `forks` cycles whose child
/// holds the object's last mapping, against the native oracle.
fn shared_anonymous_cycles(rounds: u64, forks: u64, run_id: &str) -> Option<SharedAnonymousCycles> {
    window_cycles(
        "x86_shared_anonymous_cycles.c",
        &[
            format!("-DROUNDS={rounds}"),
            format!("-DFORKS={forks}"),
            "-DCHILDREN=0".into(),
        ],
        b"A\n",
        run_id,
    )
}

fn shared_anonymous_child_cycles(children: u64, run_id: &str) -> Option<SharedAnonymousCycles> {
    window_cycles(
        "x86_shared_anonymous_cycles.c",
        &[
            "-DROUNDS=0".into(),
            "-DFORKS=0".into(),
            format!("-DCHILDREN={children}"),
        ],
        b"A\n",
        run_id,
    )
}

/// Run `x86_shared_file_window_cycles.c` with `rounds` sequential map,
/// touch and unmap cycles of a 4 KiB `MAP_SHARED` file page, each at a fresh
/// 2 MiB window chunk.
fn shared_file_window_cycles(rounds: u64, run_id: &str) -> Option<SharedAnonymousCycles> {
    window_cycles(
        "x86_shared_file_window_cycles.c",
        &[format!("-DROUNDS={rounds}")],
        b"F\n",
        run_id,
    )
}

/// #3176: a shared file window slot goes back to the carrier with the last
/// mapping of its chunk. 10,000 sequential `mmap`+touch+`munmap` cycles of a
/// `MAP_SHARED` file page, each at a fresh 2 MiB chunk, hold no more
/// memslots or window slots than 2 cycles do, and the carrier reclaims every
/// chunk but at most the last one. Every store reaches the file. On main no
/// unmapped chunk's slot came back: past the window budget (2048 chunks on
/// KVM) the next `mmap` answered a counted ENOSYS (exit 96).
#[test]
fn mounted_static_x86_shared_file_window_slots_go_with_their_last_mapping() {
    let Some(few) = shared_file_window_cycles(2, "x86-shared-file-window-cycles-2") else {
        return;
    };
    let many = shared_file_window_cycles(10_000, "x86-shared-file-window-cycles-10000")
        .expect("a carrier ran the short cycles");
    eprintln!("#3176 shared file window cycles: 2 {few:?}, 10000 {many:?}");
    assert!(
        many.memslots.peak <= few.memslots.peak
            && many.memslots.live <= few.memslots.live
            && many.live_windows <= few.live_windows
            && few.live_windows <= 1,
        "10000 cycles held {many:?} against {few:?} for two: a file window \
         slot outlived the last mapping of its chunk"
    );
    for (cycles, rounds) in [(&few, 2), (&many, 10_000)] {
        assert_eq!(
            cycles.live_windows + cycles.reclaimed_windows,
            rounds,
            "{rounds} rounds: every chunk is either still held or reclaimed: {cycles:?}"
        );
    }
}

/// #3176: a shared anonymous object, its window slot, host mapping and
/// inode lease go when its last mapping does. 10,000 sequential 4 KiB
/// `mmap`+`munmap` cycles touching the page, 10,000 never touching it (no
/// owed return settles their unmap), then 32 whose forked child holds the last
/// mapping while the parent unmaps it, hold no more memslots or window
/// slots than 2 cycles do, and the carrier reclaims one window per object:
/// on the last child's retirement too, with no later map request.
/// On the base every object kept its slot: soft x86 ran out of memslots
/// after about 40 cycles and KVM after 2048 (exit 99, ENOSYS).
#[test]
fn mounted_static_x86_shared_anonymous_objects_go_with_their_last_mapping() {
    let Some(few) = shared_anonymous_cycles(2, 2, "x86-shared-anonymous-cycles-2") else {
        return;
    };
    // No fork: the last cycle's object is released only by the next map
    // request, and no unmap or child retirement follows that request.
    let unforked = shared_anonymous_cycles(3, 0, "x86-shared-anonymous-cycles-unforked")
        .expect("a carrier ran the short cycles");
    let many = shared_anonymous_cycles(10_000, 32, "x86-shared-anonymous-cycles-10000")
        .expect("a carrier ran the short cycles");
    eprintln!("#3176 shared anonymous cycles: 2 {few:?}, 3 unforked {unforked:?}, 10000 {many:?}");
    assert!(
        many.memslots.peak <= few.memslots.peak
            && many.memslots.live <= few.memslots.live
            && many.live_windows <= few.live_windows,
        "10000 cycles held {many:?} against {few:?} for two: a shared \
         anonymous object outlived its last mapping"
    );
    // Exactly the two pages the fixture keeps are live at exit, and every
    // other object was reclaimed: each sequential cycle's (released by the
    // next map request) and each fork cycle's (the last one by its child's
    // retirement alone; with no fork, the last cycle's by the map request
    // that released it).
    for (cycles, rounds, forks) in [(&few, 2, 2), (&unforked, 3, 0), (&many, 10_000, 32)] {
        assert_eq!(
            (cycles.live_windows, cycles.reclaimed_windows),
            (2, 2 * rounds + forks),
            "{rounds} rounds, {forks} forks: {cycles:?}"
        );
    }
}

/// #3176: address-space retirement releases a child-created shared window
/// through the production lifecycle owner. KVM and soft x86 both run 3,000
/// sequential children inside the 120 s bound (exceeding the carrier's
/// 2,048-slot budget if one slot leaks per child; #3894 brought soft x86's
/// fork+exit cost back inside it), and the exact `(live_windows,
/// reclaimed_windows) == (2, children)` assertion catches any per-child leak
/// deterministically.
/// Every child creates, faults, writes and reads back its own shared-anonymous
/// object, writes to the inherited shared report page, and alternating children
/// explicitly unmap their window before exit. No later request from that child
/// can flush placement bookkeeping. The root's two mappings remain live and
/// every child window is reclaimed.
#[test]
fn mounted_static_x86_child_created_shared_windows_retire_with_the_address_space() {
    // More children than the carrier's 2,048 window slots, on every venue.
    let children = 3_000;
    let run_id = format!("x86-child-created-shared-anonymous-cycles-{children}");
    let Some(cycles) = shared_anonymous_child_cycles(children, &run_id) else {
        return;
    };
    assert_eq!(
        (cycles.live_windows, cycles.reclaimed_windows),
        (2, children),
        "every child-created window retires with its address space: {cycles:?}"
    );
    assert!(
        cycles.memslots.live <= cycles.memslots.peak
            && cycles.memslots.peak <= cycles.memslots.live + 2,
        "sequential children leave bounded memslot headroom: {cycles:?}"
    );
}

/// #3176: a first fault retains its admitted window slot across supply and
/// descriptor settlement while a sibling thread unmaps the reservation and
/// maps a fresh shared object. The fault may complete or take SIGSEGV after
/// the unmap; the carrier must never revoke the slot under the in-flight
/// operation. The production race runs 3,000 schedules with varying skew.
#[test]
fn mounted_static_x86_shared_anonymous_window_fault_survives_sibling_unmap_remap() {
    let Some(cycles) = window_cycles(
        "x86_shared_window_fault_unmap_race.c",
        &["-DROUNDS=3000".into()],
        b"R\n",
        "x86-shared-anonymous-window-fault-unmap-race-3000",
    ) else {
        return;
    };
    assert!(
        cycles.live_windows <= 1,
        "the race leaves at most its final released source: {cycles:?}"
    );
}

/// #3176 follow-up: `mremap(MREMAP_MAYMOVE)` growth of a shared anonymous
/// mapping keeps its shared bytes, and a touch past the object is SIGBUS.
/// A known gap: growth of a shared window is a counted ENOSYS.
#[test]
#[ignore = "mremap growth of a shared window is unrouted, see #3841"]
fn mounted_static_x86_shared_anonymous_mremap_growth_matches_native() {
    let dir = tempfile::tempdir().unwrap();
    let Some((native, guest, _, stderr)) = shared_anonymous_rows(&dir.path().join("census")) else {
        return;
    };
    assert_eq!(
        shared_anonymous_select(&guest, Some(SHARED_ANONYMOUS_GAPS[0])),
        shared_anonymous_select(&native, Some(SHARED_ANONYMOUS_GAPS[0])),
        "stderr: {stderr}"
    );
}

/// #1338 A3: `msync` of a shared file window answers as on Linux. A known
/// gap until A3 lands it with the shrink revoke.
#[test]
#[ignore = "msync of a shared file window is #1338 A3"]
fn mounted_static_x86_shared_file_window_msync_matches_native() {
    if let Some(rows) = shared_file_write_rows() {
        rows.assert_matches(Some(SHARED_FILE_WRITE_GAPS[1]));
    }
}

/// #2808: a shared file window is `rw-s` in `/proc/self/maps`. A known gap
/// until x86 serves the open of `/proc/self/maps` (ENOSYS today).
#[test]
#[ignore = "open of /proc/self/maps is ENOSYS on x86, see #2808"]
fn mounted_static_x86_shared_file_window_maps_line_matches_native() {
    if let Some(rows) = shared_file_write_rows() {
        rows.assert_matches(Some(SHARED_FILE_WRITE_GAPS[2]));
    }
}

/// #1338 v3 C5 / #4275: a non-private futex WAIT and WAKE on a shared file
/// window now meet through the neutral `ZoneTables` owner (keyed by backing
/// `(st_dev, st_ino, offset)`), never returning the retired `-ENOSYS` fence or
/// hanging either process.
#[test]
fn mounted_static_x86_shared_file_window_futex_is_fenced_never_hangs() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("window-futex");
    compile_assembly_with_flags(
        "x86_shared_file_window_futex.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let work = tempfile::tempdir().unwrap();
    let native = clean_command(&elf)
        .current_dir(work.path())
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native window-futex oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    let guest = run_mounted_binary(&elf, "window-futex", false);
    let stdout = String::from_utf8_lossy(&guest.stdout);
    let mut rows: Vec<&str> = stdout.lines().collect();
    rows.sort_unstable();
    assert_eq!(
        guest.status.code(),
        Some(7),
        "stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(rows.len(), 2, "unexpected rows: {rows:?}");
    let wake = rows[0];
    let wait = rows[1];
    assert!(
        wake == "child_wake=0000000000000000" || wake == "child_wake=0000000000000001",
        "child_wake must be 0 or 1, got {wake:?} (all: {rows:?})"
    );
    assert!(
        wait == "root_wait=0000000000000000" || wait == "root_wait=fffffffffffffff5",
        "root_wait must be 0 (woken) or -EAGAIN, got {wait:?} (all: {rows:?})"
    );
    if wake == "child_wake=0000000000000001" {
        assert_eq!(wait, "root_wait=0000000000000000");
    }
}

/// #1338 A1 interim shrink fence: a shrink of a host file a shared file
/// window maps would pull the host's pages out from under live window
/// leaves. Until the revoke path lands (#1338 A3), every shrink of such a
/// file is a counted ENOSYS (-38) before the host applies it: a forked
/// child's ftruncate, hole punch and collapse on its inherited descriptor,
/// and the root's truncate and O_TRUNC open by name. The file keeps its
/// size (both processes still read their byte on the second page, where
/// native Linux kills the child with SIGBUS); growth of the mapped file and
/// a shrink of an unmapped one are served. Red before the fence: the host
/// shrink pulled the page out from under a live window leaf, and the
/// child's touch hung the run until the KVM deadline.
#[test]
fn mounted_static_x86_shared_file_window_shrink_is_fenced_before_the_host() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("window-shrink");
    compile_assembly_with_flags(
        "x86_shared_file_window_shrink.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let work = tempfile::tempdir().unwrap();
    let native = clean_command(&elf)
        .current_dir(work.path())
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native window-shrink oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    let guest = run_mounted_binary(&elf, "window-shrink", false);
    let stdout = String::from_utf8_lossy(&guest.stdout);
    let mut rows: Vec<&str> = stdout.lines().collect();
    rows.sort_unstable();
    assert_eq!(
        (guest.status.code(), rows),
        (
            Some(7),
            vec![
                "child_collapse=ffffffffffffffda",
                "child_ftruncate=ffffffffffffffda",
                "child_punch=ffffffffffffffda",
                "child_status=0000000000000000",
                "child_touch=0000000000000042",
                "plain_shrink=0000000000000000",
                "root_grow=0000000000000000",
                "root_otrunc=ffffffffffffffda",
                "root_page2=0000000000000042",
                "root_truncate=ffffffffffffffda",
            ]
        ),
        "stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #1338 A1: the served surface of a range edit over shared file window
/// pages. A munmap of a private page and a window page is served while at
/// most one of them is faulted; with both faulted no one edit step covers
/// both, so it is a counted ENOSYS (-38) that leaves both pages mapped, and
/// each page then unmaps alone. PROT_NONE over a faulted window page is a
/// counted ENOSYS, as over a faulted private page on x86 (no present
/// inaccessible user leaf); over an unfaulted one it is served, and the
/// restored page reads the file. Native Linux serves every row; the two
/// refusals are the known gaps of this surface, pinned so a change to
/// either is seen.
#[test]
fn mounted_static_x86_shared_file_window_mixed_range_edits_are_served_or_counted() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("window-mixed");
    compile_assembly_with_flags(
        "x86_shared_file_window_mixed.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let work = tempfile::tempdir().unwrap();
    let native = clean_command(&elf)
        .current_dir(work.path())
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native window-mixed oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    let native_stdout = String::from_utf8_lossy(&native.stdout);
    assert_eq!(
        native_stdout.lines().collect::<Vec<_>>(),
        vec![
            "mixed_both_faulted_munmap=0000000000000000",
            "mixed_window_faulted_munmap=0000000000000000",
            "mixed_private_faulted_munmap=0000000000000000",
            "protnone_faulted=0000000000000000",
            "protnone_unfaulted=0000000000000000",
            "protnone_unfaulted_restore=0000000000000000",
            "protnone_unfaulted_reads=0000000000000043",
        ],
        "native oracle"
    );
    let guest = run_mounted_binary(&elf, "window-mixed", false);
    let stdout = String::from_utf8_lossy(&guest.stdout);
    assert_eq!(
        (guest.status.code(), stdout.lines().collect::<Vec<_>>()),
        (
            Some(7),
            vec![
                "mixed_both_faulted_munmap=ffffffffffffffda",
                "mixed_both_faulted_kept=0000000000000001",
                "mixed_both_faulted_split=0000000000000000",
                "mixed_window_faulted_munmap=0000000000000000",
                "mixed_private_faulted_munmap=0000000000000000",
                "protnone_faulted=ffffffffffffffda",
                "protnone_unfaulted=0000000000000000",
                "protnone_unfaulted_restore=0000000000000000",
                "protnone_unfaulted_reads=0000000000000043",
            ]
        ),
        "stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #1338 A1 / #2977: the shrink fence keys on the host inode a path routes
/// to, so a shrink by name through a bind mount is fenced as well. A forked
/// child truncates a windowed file by name, with truncate(2) and an O_TRUNC
/// open, where the name is a bind mount of the host directory. The O_TRUNC
/// open is a counted ENOSYS (-38): the host size door refuses it on the
/// descriptor the bind mount opened, before anything is truncated. Path
/// truncate(2) routes through the bind mount (#3000) and is likewise fenced
/// by the host size door as counted ENOSYS (-38). The
/// child still reads its byte on the second page (native Linux kills it
/// with SIGBUS). Red before #2977: the fence asked the rootfs for the
/// name's inode, found none, and admitted the bind mount's host shrink
/// under the live window leaf.
#[test]
fn mounted_static_x86_shared_file_window_shrink_through_a_bind_mount_is_fenced() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("window-bind-shrink");
    compile_assembly_with_flags(
        "x86_shared_file_window_bind_shrink.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let work = tempfile::tempdir().unwrap();
    std::fs::create_dir(work.path().join("data")).unwrap();
    let native = clean_command(&elf)
        .current_dir(work.path())
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native window-bind-shrink oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert!(
        String::from_utf8_lossy(&native.stdout).contains("child_status=0000000000000007"),
        "native oracle: {}",
        String::from_utf8_lossy(&native.stdout)
    );
    let data = tempfile::tempdir().unwrap();
    let (guest, _) = run_mounted_binary_within(
        &elf,
        "window-bind-shrink",
        false,
        &empty_image_archive(),
        None,
        Duration::from_secs(5),
        &[format!("{}:/data", data.path().display())],
    );
    let stdout = String::from_utf8_lossy(&guest.stdout);
    let mut rows: Vec<&str> = stdout.lines().collect();
    rows.sort_unstable();
    assert_eq!(
        (guest.status.code(), rows),
        (
            Some(7),
            vec![
                "child_otrunc=ffffffffffffffda",
                "child_status=0000000000000000",
                "child_touch=0000000000000042",
                "child_truncate=ffffffffffffffda",
            ]
        ),
        "stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(
        std::fs::metadata(data.path().join("win")).unwrap().len(),
        8192,
        "the host file keeps its size"
    );
}

/// #1338 A1 / #2975 P0 3: a shared file window slot is admitted and installed
/// at `mmap` time under `WindowSlotBudget`, rather than lazily on first touch
/// without a budget. Exhausting the budget across successive chunks (every
/// mapping kept live: since #3176 an unmapped chunk's slot comes back, which
/// `mounted_static_x86_shared_file_window_slots_go_with_their_last_mapping`
/// witnesses; only the first chunks are touched, since a touched chunk per
/// 2 MiB of VA costs a leaf table the fork row would copy, #3890) makes
/// `mmap` refuse cleanly with a counted `ENOSYS`
/// (`-38`), while an already-installed chunk still maps, a refused fresh file is
/// not pinned in the shrink registry, the windowed file stays fenced, and the
/// carrier's non-window slot headroom still serves anonymous faults and `fork`.
/// Red before the fix: `mmap` always succeeds and touching past the carrier
/// limit fails the run with `TrapError` (`carrier memslot capacity`).
#[test]
fn mounted_static_x86_shared_file_window_slot_budget_is_enforced() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("window-slot-budget");
    compile_assembly_with_flags(
        "x86_shared_file_window_slot_budget.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let census_dir = dir.path().join("census");
    let (guest, _) = run_mounted_binary_within(
        &elf,
        "window-slot-budget",
        false,
        &empty_image_archive(),
        Some(&census_dir),
        Duration::from_secs(60),
        &[],
    );
    let stdout = String::from_utf8_lossy(&guest.stdout);
    assert_eq!(
        (guest.status.code(), stdout.lines().collect::<Vec<_>>(),),
        (
            Some(7),
            vec![
                "noreplace_err=ffffffffffffffef",
                "noreplace_truncate=0000000000000000",
                "chunks_gt_zero=0000000000000001",
                "coarse_err=ffffffffffffffda",
                "fine_err=ffffffffffffffda",
                "post_sat_noreplace=ffffffffffffffef",
                "chunk0_reuse=0000000000000042",
                "other_mmap=ffffffffffffffda",
                "other_truncate=0000000000000000",
                "window_shrink=ffffffffffffffda",
                "anon_after=0000000000000055",
                "child_status=0000000000000000",
            ],
        ),
        "stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    let census_files: Vec<_> = std::fs::read_dir(&census_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(census_files.len(), 1, "one carrier census emitted");
    let census: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&census_files[0]).unwrap()).unwrap();
    assert_eq!(census["refusal_evidence"]["complete"], true);
    let rows = census["refusal_evidence"]["rows"]
        .as_array()
        .expect("refusal rows");
    assert!(
        rows.iter().any(|row| {
            row["nr"] == 9
                && row["refused"].as_u64().is_some_and(|n| n >= 3)
                && row["allowlisted"] == false
        }),
        "expected counted ENOSYS on x86 mmap (nr 9), got: {rows:?}"
    );
}

/// #3153: a first fault on the production shared-file window path is ordered
/// with a sibling thread's munmap of the page. The fault may complete or take
/// SIGSEGV after the unmap; descriptor publication must not quarantine the
/// carrier. This ports #3838's production race without depending on its
/// unmerged shared-anonymous mapping surface. (No remap: a disjoint remap
/// exercises the separate file-source retention race of #3838.)
#[test]
fn mounted_static_x86_shared_window_fault_survives_sibling_unmap_remap() {
    shared_window_race("x86-shared-window-fault-unmap-race-3000", &[]);
}

/// #3153: the same first fault raced by a sibling's `mprotect(PROT_READ)` of
/// the page. The ring applied the fault's Map and released the editor; the
/// sibling's `ProtectWindow` rewrote the leaf's WRITE bit in place before the
/// host published the Map. That publication used to demand the Map's exact
/// access bits and quarantined the carrier ("guest MMU publication live
/// descriptor mismatch", exit 125).
#[test]
fn mounted_static_x86_shared_window_fault_survives_sibling_mprotect() {
    shared_window_race(
        "x86-shared-window-fault-mprotect-race-3000",
        &["-DSIBLING_MPROTECT"],
    );
}

/// #3153: the sibling `mprotect` race on the native-service path: the first
/// touch is a `pread(2)` copy-out into the window page, whose Map the
/// native service installs and the host publishes after the editor release.
#[test]
fn mounted_static_x86_shared_window_copy_out_survives_sibling_mprotect() {
    shared_window_race(
        "x86-shared-window-copy-out-mprotect-race-3000",
        &["-DSIBLING_MPROTECT", "-DNATIVE_TOUCH"],
    );
}

/// #3153: a first fault of a `PROT_READ` window page of an `O_RDWR`
/// `MAP_SHARED` file raced by a sibling's legal
/// `mprotect(PROT_READ | PROT_WRITE)` upgrade. A publication that read the
/// leaf after the ring's editor release saw WRITE above the read-only Map's
/// MAY_WRITE and quarantined the carrier (`entry=0x8000000228000007`, exit
/// 125). The Map now publishes before its editor's release.
#[test]
fn mounted_static_x86_shared_window_fault_survives_sibling_mprotect_upgrade() {
    shared_window_race(
        "x86-shared-window-fault-mprotect-upgrade-race-3000",
        &["-DSIBLING_MPROTECT_UPGRADE"],
    );
}

/// #3153: the upgrade race with a `pwrite(2)` copy-in from the read-only
/// window page as the first touch (a kernel user copy on the CPU lane).
#[test]
fn mounted_static_x86_shared_window_copy_in_survives_sibling_mprotect_upgrade() {
    shared_window_race(
        "x86-shared-window-copy-in-mprotect-upgrade-race-3000",
        &["-DSIBLING_MPROTECT_UPGRADE", "-DNATIVE_TOUCH"],
    );
}

/// #3153: the upgrade race with a ring-served copy-in as the first touch:
/// `nanosleep(2)` reading its zero timespec from the window page. Its grant
/// is taken in the native service (`apply_fault_reply`), whose ring now
/// publishes it under the MM's editor as well.
#[test]
fn mounted_static_x86_shared_window_ring_copy_in_survives_sibling_mprotect_upgrade() {
    shared_window_race(
        "x86-shared-window-ring-copy-in-mprotect-upgrade-race-3000",
        &["-DSIBLING_MPROTECT_UPGRADE", "-DRING_COPY_IN"],
    );
}

/// #3153: the same ring-served copy-in race in a fork child.
#[test]
fn mounted_static_x86_fork_child_window_ring_copy_in_survives_sibling_mprotect_upgrade() {
    shared_window_race(
        "x86-fork-child-window-ring-copy-in-mprotect-upgrade-race-3000",
        &[
            "-DSIBLING_MPROTECT_UPGRADE",
            "-DRING_COPY_IN",
            "-DIN_FORK_CHILD",
        ],
    );
}

/// Run `x86_shared_file_window_fault_unmap_race.c` with `defines`, natively
/// as the oracle and then on the carrier: both print `R` and exit 7.
fn shared_window_race(name: &str, defines: &[&str]) {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join(name);
    let mut flags = vec![
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-O1",
        "-DROUNDS=3000",
    ];
    flags.extend_from_slice(defines);
    compile_assembly_with_flags("x86_shared_file_window_fault_unmap_race.c", &elf, &flags);
    let work = tempfile::tempdir().unwrap();
    let native = clean_command(&elf)
        .current_dir(work.path())
        .timeout(Duration::from_secs(60))
        .output()
        .expect("run native shared-window race oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"R\n", "native oracle");
    let (guest, _) = run_mounted_binary_within(
        &elf,
        name,
        false,
        &empty_image_archive(),
        None,
        Duration::from_secs(60),
        &[],
    );
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (Some(7), b"R\n".as_slice()),
        "95 is an unexpected pread result, 96 a lost touch, 98 a failed \
         mprotect, 99 a failed map or munmap, 125 a carrier failure. \
         stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #3046: a fork child execs after its live parent grew the shared
/// reservation node pool past its bootstrap nodes. CPL0 published a node
/// bank in its bootstrap arena; the host's successor import locked the
/// child's new root with no view of that bank, the lock refused
/// `MetadataRequired`, and the exec answered ENOMEM (exit 112). Go's build
/// hit it as `fork/exec ...: cannot allocate memory`.
#[test]
fn mounted_static_x86_fork_child_execs_after_the_node_pool_grew() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("exec-after-node-pool-growth");
    compile_assembly_with_flags(
        "x86_exec_after_node_pool_growth.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native exec-after-node-pool-growth oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"ok=1\n", "native oracle");

    let guest = run_mounted_binary(&elf, "exec-after-node-pool-growth", false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "112 is an exec refused ENOMEM, 100 + errno another refusal, 96 a \
         refused mapping, 95 a child that did not exit 0. Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #3433: two members of one fork child race to exec the same image.
#[test]
fn mounted_static_x86_concurrent_thread_exec_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("concurrent-thread-exec");
    let successor = dir.path().join("successor");
    let fixture = "x86_concurrent_thread_exec.S";
    compile_assembly(fixture, &elf);
    compile_assembly_with_flags(fixture, &successor, &["-DSUCCESSOR"]);

    let native = clean_command(&elf)
        .arg(&successor)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native concurrent thread exec oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"exec successor\n", "native oracle");
    assert!(native.stderr.is_empty(), "native oracle: {native:?}");

    let (guest, _) = run_mounted_binary_in_archive(
        &elf,
        "concurrent-thread-exec",
        false,
        &image_archive_with_executable(Some(&successor)),
    );
    assert_eq!(
        (
            guest.status.code(),
            guest.stdout.as_slice(),
            guest.stderr.as_slice()
        ),
        (
            native.status.code(),
            native.stdout.as_slice(),
            native.stderr.as_slice()
        ),
        "concurrent thread exec guest: {guest:?}",
    );
}

/// #3435: a cloned non-leader member of a fork child unconditionally calls
/// execve while the thread-group leader spins, proving non-leader exec drains
/// the leader and adopts the successor cleanly.
#[test]
fn mounted_static_x86_non_leader_thread_exec_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("non-leader-thread-exec");
    let successor = dir.path().join("successor");
    let fixture = "x86_concurrent_thread_exec.S";
    compile_assembly_with_flags(fixture, &elf, &["-DNON_LEADER_ONLY"]);
    compile_assembly_with_flags(fixture, &successor, &["-DSUCCESSOR"]);

    let native = clean_command(&elf)
        .arg(&successor)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native non-leader thread exec oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"exec successor\n", "native oracle");
    assert!(native.stderr.is_empty(), "native oracle: {native:?}");

    let (guest, _) = run_mounted_binary_in_archive(
        &elf,
        "non-leader-thread-exec",
        false,
        &image_archive_with_executable(Some(&successor)),
    );
    assert_eq!(
        (
            guest.status.code(),
            guest.stdout.as_slice(),
            guest.stderr.as_slice()
        ),
        (
            native.status.code(),
            native.stdout.as_slice(),
            native.stderr.as_slice()
        ),
        "non-leader thread exec guest: {guest:?}",
    );
}

/// #3204: four fork children of a small root exec a static image with
/// 256 MiB of zero fill at once, for two rounds. Each exec successor's CPL0
/// build kept one publication record per page in a doubling `Vec` (64 Ki
/// pages here) beside a copy of every page's grant, so a large build failed
/// a multi-MiB heap allocation and the infallible push panicked the carrier
/// (rc 125, `memory allocation of 4194304 bytes failed`): `go build`'s
/// concurrent `compile` execs hit it at smaller sizes.
#[test]
fn mounted_static_x86_fork_children_exec_a_large_image_at_once() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("concurrent-large-execs");
    let successor = dir.path().join("large-successor");
    let flags = [
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-O1",
    ];
    compile_assembly_with_flags("x86_concurrent_large_execs.c", &elf, &flags);
    compile_assembly_with_flags(
        "x86_concurrent_large_execs.c",
        &successor,
        &[flags.as_slice(), &["-DSUCCESSOR"]].concat(),
    );
    let native = clean_command(&elf)
        .arg(&successor)
        .timeout(Duration::from_secs(30))
        .output()
        .expect("run native concurrent-large-execs oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"ok=8\n", "native oracle");

    let (guest, _) = run_mounted_binary_within(
        &elf,
        "concurrent-large-execs",
        false,
        &image_archive_with_executable(Some(&successor)),
        None,
        Duration::from_secs(120),
        &[],
    );
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "125 is a carrier failure (#3204's heap panic), 100 + errno an exec \
         refused before its point of no return, 95 a child that did not exit \
         0 (a build refused past the point of no return kills it with \
         SIGSEGV, #3217), 97 a zero-fill page that was not zero. Stdout: {} \
         Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #3085: a fork whose child's reservation tree needs more nodes than the
/// shared pool holds supplies a node bank and reruns. On main the publish
/// refused `MetadataRequired` and the errno mapping's catch-all answered
/// EFAULT (exit 114): apt-get's `Failed to fork` on the shell row. The
/// second fork, beside the first live child, needs a second bank.
#[test]
fn mounted_static_x86_fork_supplies_node_banks_for_a_large_tree() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("fork-supplies-node-banks");
    compile_assembly_with_flags(
        "x86_fork_supplies_node_banks.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native fork-supplies-node-banks oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"ok=2\n", "native oracle");

    let guest = run_mounted_binary(&elf, "fork-supplies-node-banks", true);
    assert_eq!(
        (
            guest.status.code(),
            guest.stdout.starts_with(native.stdout.as_slice())
        ),
        (native.status.code(), true),
        "114 is a fork refused EFAULT, 100 + errno another refusal, 96 a \
         refused mapping, 95 a child that did not exit 0. Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&guest.stdout[native.stdout.len()..]).expect("run JSON receipt");
    // The path ran: the pool grew by a bank for each fork's tree.
    let banks = report["report"]["execution_witness"]["reservation_node_banks"]
        .as_u64()
        .expect("the KVM run reports its node banks");
    assert!(banks >= 2, "node banks supplied: {banks}");
}

/// #2851: seven threads of an exec'd fork child map, protect, advise and
/// unmap memory at once. A call that waited for another's edit reruns its
/// saved `SYSCALL`; a preemption before that instruction parked the rewound
/// context again, and the next resume rewound it once more. The thread then
/// ran the two bytes before `SYSCALL` and took a user page fault at the
/// syscall number (`kernel fault policy refused: reason 0x9`). Other
/// defects of the same workload end most runs first (#2832's records: a
/// refused mapping edit, an unregistered crossing CR3, a stopped forward
/// mismatch); run it with `--ignored` until they land.
#[test]
#[ignore = "#2832 records B, D, E and G end the run before #2851's rerun is checked"]
fn mounted_static_x86_exec_child_threads_rerun_contended_mapping_edits() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("exec-child-edits");
    compile_assembly_with_flags(
        "x86_exec_child_threads_edit_mappings.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native exec-child-edits oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"ok=4\n", "native oracle");

    let guest = run_mounted_binary(&elf, "exec-child-threads-edit-mappings", false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "93 is exec failure, 95 a child that did not exit 0. Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// Part of #2820: live fork children observe inherited stdio, `dup2` a pipe
/// over stdout, park until every sibling has cleared its stdout host row and
/// the root has occupied a physical CPU, write across the carrier's CPUs,
/// close 1, and stay alive until the root observes `read == 0` EOF on the
/// pipe. The root then releases the zone's last reference to boot stdout via
/// `close(1)`. On `main` the per-CPU `admit_stdio_cached` resurrects a second
/// stdout description in an uncached child's table, and `close(1)` dies rc 125
/// on `host object release identity mismatch`.
#[test]
fn mounted_static_x86_fork_children_close_a_pipe_over_stdout() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("stdio-pipe-close");
    compile_assembly_with_flags(
        "x86_stdio_pipe_close.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-fno-builtin",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native stdio pipe close oracle");
    assert_eq!(native.stdout, b"eof=1 n=120 c=0,0,0\n", "native oracle");
    assert_eq!(native.stderr, b"rccc", "native oracle stderr");
    assert_eq!(native.status.code(), Some(7), "native oracle");

    let guest = run_mounted_binary(&elf, "stdio-pipe-close", true);
    assert_eq!(
        guest.status.code(),
        native.status.code(),
        "status: {:?}; stdout: {}; stderr: {}",
        guest.status,
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(
        guest.stderr,
        native.stderr,
        "root ('r') and three fork children ('c') write inherited stderr; stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    let envelope = guest
        .stdout
        .strip_prefix(native.stdout.as_slice())
        .unwrap_or_else(|| {
            panic!(
                "expected {:?} prefix on guest stdout, got {:?}; stderr: {}",
                String::from_utf8_lossy(&native.stdout),
                String::from_utf8_lossy(&guest.stdout),
                String::from_utf8_lossy(&guest.stderr)
            )
        });
    let report: serde_json::Value =
        serde_json::from_slice(envelope).expect("parse CPL0 execution witness JSON");
    let witness = &report["report"]["execution_witness"];
    assert_eq!(witness["backend"], expected_backend_label());
    assert!(
        witness["guest_refusal_families"]
            .as_array()
            .is_none_or(|rows| rows.is_empty()),
        "unexpected guest refusals: {witness}"
    );
}

/// `close_range` in the run root and in a fork child (#2904: a counted
/// ENOSYS for both). `x86_close_range.c` opens two pipes and prints each
/// call's return value with `F_GETFD` of its four fds after it: the EINVAL
/// shapes, `CLOSE_RANGE_CLOEXEC`, a range past the table,
/// `CLOSE_RANGE_UNSHARE`, an empty range, and a range holding a host file
/// between ring pipe ends. The root then runs a thread sharing its table
/// (`CLONE_FILES`): its plain `close_range` closes for both threads, and its
/// `CLOSE_RANGE_UNSHARE` must never close the root's descriptor. The ring
/// has no per-thread table yet, so that one call stays unrouted (-38,
/// nothing closed) until #2930; every other line must match Linux. Last, a
/// fork child's leader raw-exits beside its one worker thread, whose
/// `CLOSE_RANGE_UNSHARE` is then a plain range (#2949 review P0-1: the
/// leader's credential row outlives it, the live count does not). Then a
/// fork child's plain `close_range` over a host file it holds a record
/// lock on (#2949 review P0-4): Linux closes it, and a second process's
/// lock then succeeds. An x86 fork child's record locks are the ring's, so
/// the range owes no host close effect and must match Linux exactly.
#[test]
fn mounted_static_x86_close_range_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("close-range");
    compile_assembly_with_flags(
        "x86_close_range.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    // The fixture makes `cr_work` in its working directory.
    let native = clean_command(&elf)
        .current_dir(dir.path())
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native close-range oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");

    let guest = run_mounted_binary(&elf, "close-range", false);
    let native_out = String::from_utf8_lossy(&native.stdout);
    let shared_native = "t shared=0 unshare=0 own=-9 root=0 -9\n";
    let effects_native = "e lock=0 range=0 fd=-9 peer=0\n";
    for line in [shared_native, effects_native] {
        assert!(native_out.contains(line), "native oracle: {native_out}");
    }
    // The thread's UNSHARE needs a table published for it alone (#2930):
    // unrouted, it must leave the shared table as it was.
    let shared_unrouted = "t shared=0 unshare=-38 own=0 root=0 -9\n";
    let expected_unrouted = native_out.replace(shared_native, shared_unrouted);
    let guest_out = String::from_utf8_lossy(&guest.stdout);
    assert!(
        guest_out == native_out || guest_out == expected_unrouted,
        "c is the fork child, r the root, t the root's CLONE_FILES thread, l a \
         lone worker, e the record-lock child; each \
         c/r line is a call's return value, then F_GETFD of the four fds (-9 \
         EBADF, 1 FD_CLOEXEC).\n  left: {guest_out:?}\n right: {native_out:?}\nStderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(guest.status.code(), native.status.code());
}

/// #3373 regression witness: even when run from a clean launching shell,
/// prove `clean_child_fds` strips inherited non-CLOEXEC descriptors (>= 3)
/// before `execve` without mutating the parent test process's fd table.
#[test]
fn clean_child_fds_strips_inherited_non_cloexec_descriptors() {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("close-range");
    compile_assembly_with_flags(
        "x86_close_range.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    // Leak non-CLOEXEC descriptors at exact fds 4 and 7 inside the forked
    // child only (matching the worker harness leak in #3373), then run
    // `clean_child_fds` after that hook so both hooks run in registration order.
    fn leak_fd_in_child(fd: libc::c_int) -> std::io::Result<()> {
        // SAFETY: `fcntl` and `dup2` are async-signal-safe and run only in the
        // forked child between `fork` and `execve`.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 {
            if unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        } else if unsafe { libc::dup2(0, fd) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    let mut oracle = std::process::Command::new(&elf);
    oracle.current_dir(dir.path());
    // SAFETY: `leak_fd_in_child` calls only async-signal-safe syscalls in the child.
    unsafe {
        oracle.pre_exec(|| {
            leak_fd_in_child(4)?;
            leak_fd_in_child(7)
        });
    }
    clean_child_fds(&mut oracle);
    let out = output_with_null_stdin(oracle, Duration::from_secs(10), "clean_child_fds oracle");
    assert_eq!(out.status.code(), Some(7), "native oracle status");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("c open=3 0 0 0 0\n") && stdout.contains("r open=3 0 0 0 0\n"),
        "clean_child_fds must strip leaked fds 4 and 7 before execve:\n{stdout}"
    );

    // Also witness a leaked fd 3 (which would shift `base` without changing
    // `fds[3] - fds[0]` in `x86_close_range.c`) plus fds 4 and 7 directly.
    let mut probe = std::process::Command::new("/bin/sh");
    probe.args([
        "-c",
        "for fd in 3 4 5 6 7; do [ ! -e \"/proc/self/fd/$fd\" ] || exit \"$fd\"; done",
    ]);
    // SAFETY: `leak_fd_in_child` calls only async-signal-safe syscalls in the child.
    unsafe {
        probe.pre_exec(|| {
            leak_fd_in_child(3)?;
            leak_fd_in_child(4)?;
            leak_fd_in_child(7)
        });
    }
    clean_child_fds(&mut probe);
    let probe_out = output_with_null_stdin(probe, Duration::from_secs(5), "clean_child_fds probe");
    assert_eq!(
        probe_out.status.code(),
        Some(0),
        "clean_child_fds left an inherited fd >= 3 open (exit code is the leaked fd): stderr={}",
        String::from_utf8_lossy(&probe_out.stderr)
    );
}

/// #2832 record B: the run root and its thread sleep. The sleep family
/// declined for the run root, leaving the call to a host continuation the
/// x86 crossing set does not carry, so every root `nanosleep` and
/// `clock_nanosleep` answered ENOSYS (-38) at once (`sleep 1` as a
/// container's entry point printed `cannot read realtime clock`).
#[test]
fn mounted_static_x86_root_and_its_thread_sleep_in_ring() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("root-threads-sleep");
    compile_assembly_with_flags(
        "x86_root_threads_sleep.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native root-threads-sleep oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"sleep=ok\n", "native oracle");

    let guest = run_mounted_binary(&elf, "root-threads-sleep", false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "95 is a bad sleep (code 1..3 main, 11..13 thread, +100 early). Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #4151 (x86 ISA witness): a ring-owned worker thread calling `clock_nanosleep`
/// (relative `CLOCK_MONOTONIC`, relative `CLOCK_REALTIME`, and `TIMER_ABSTIME`
/// `CLOCK_MONOTONIC`) while the root thread is parked on an untimed futex wakes
/// at its deadline and joins cleanly (exit 42). Absolute `CLOCK_REALTIME` keeps
/// the tracked x86 ring-first `-ENOSYS` refusal (`#1981`), reported explicitly.
#[test]
fn mounted_static_x86_clock_nanosleep_wakes_with_every_other_thread_parked() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("x86-clock-nanosleep-parked");
    compile_assembly_with_flags(
        "x86_clock_nanosleep_parked.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native x86-clock-nanosleep-parked oracle");
    assert_eq!(
        (native.status.code(), native.stdout.as_slice()),
        (Some(42), b"T:R=0\n".as_slice()),
        "native oracle failed: stderr={}",
        String::from_utf8_lossy(&native.stderr)
    );

    let started = Instant::now();
    let guest = run_mounted_binary(&elf, "x86-clock-nanosleep-parked", false);
    let elapsed = started.elapsed();
    assert_eq!(
        guest.status.code(),
        Some(42),
        "x86 ring clock_nanosleep with root parked failed (91..98 name the step): stdout={} stderr={}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
    assert!(
        guest.stdout == b"T:R=-38\n" || guest.stdout == b"T:R=0\n",
        "unexpected x86 clock_nanosleep output: {:?}",
        String::from_utf8_lossy(&guest.stdout)
    );
    assert!(
        elapsed >= Duration::from_millis(60),
        "three 20 ms ring clock_nanosleep cases finished too early: {elapsed:?}"
    );
}

/// Run `command` with its stdin a pipe the harness writes one byte to only
/// after the guest printed `lines` `S` lines, each one a timed park's
/// expiry. When they have not all come by `give_up` the harness closes
/// stdin instead, ending the guest's read with EOF. Returns stdout, the
/// status and stderr.
fn run_writing_stdin_after_timer_lines(
    command: std::process::Command,
    lines: usize,
    give_up: Duration,
) -> (Vec<u8>, std::process::ExitStatus, Vec<u8>) {
    run_writing_stdin_after_lines(
        command,
        |so_far| {
            so_far
                .split(|&b| b == b'\n')
                .filter(|line| *line == b"S")
                .count()
                >= lines
        },
        give_up,
        false,
    )
}

/// Run `command` with its stdin a pipe the harness writes one byte to once
/// the guest's stdout so far satisfies `ready`. When it has not by
/// `give_up`, the harness writes the byte anyway when `write_on_give_up`,
/// and otherwise closes stdin, ending the guest's read with EOF. Returns
/// stdout, the status and stderr.
fn run_writing_stdin_after_lines(
    command: std::process::Command,
    ready: impl Fn(&[u8]) -> bool,
    give_up: Duration,
    write_on_give_up: bool,
) -> (Vec<u8>, std::process::ExitStatus, Vec<u8>) {
    run_writing_stdin_after_lines_checked(command, ready, give_up, write_on_give_up, || Ok(())).0
}

/// The release callback observes the live carrier once at the marker boundary.
/// A failed precondition closes stdin without supplying the wake byte.
type StdinRunOutput = (Vec<u8>, std::process::ExitStatus, Vec<u8>);

fn run_writing_stdin_after_lines_checked(
    mut command: std::process::Command,
    ready: impl Fn(&[u8]) -> bool,
    give_up: Duration,
    write_on_give_up: bool,
    before_release: impl FnOnce() -> Result<(), String>,
) -> (StdinRunOutput, Result<(), String>) {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn the timer-line guest");
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take().expect("guest stdout");
    let mut stderr = child.stderr.take().expect("guest stderr");
    let (line_sent, seen) = std::sync::mpsc::channel::<Vec<u8>>();
    let reader = std::thread::spawn(move || {
        let mut all = Vec::new();
        let mut byte = [0u8; 1];
        while let Ok(1) = stdout.read(&mut byte) {
            all.push(byte[0]);
            if byte[0] == b'\n' {
                let _ = line_sent.send(all.clone());
            }
        }
        all
    });
    let errors = std::thread::spawn(move || {
        let mut all = Vec::new();
        let _ = stderr.read_to_end(&mut all);
        all
    });
    let start = Instant::now();
    let mut before_release = Some(before_release);
    let mut precondition = Err("guest did not reach the release marker".to_owned());
    while let Some(remaining) = give_up.checked_sub(start.elapsed()) {
        match seen.recv_timeout(remaining) {
            Ok(so_far) if ready(&so_far) => {
                precondition = before_release.take().unwrap()();
                if precondition.is_ok()
                    && let Some(mut pipe) = stdin.take()
                {
                    let _ = pipe.write_all(b"x");
                }
                break;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    if write_on_give_up && let Some(mut pipe) = stdin.take() {
        let _ = pipe.write_all(b"x");
    }
    // Writing nothing and closing ends the root's read with EOF.
    drop(stdin);
    let status = match child
        .wait_timeout(Duration::from_secs(60))
        .expect("wait for the timer-line guest")
    {
        Some(status) => status,
        None => {
            let _ = child.kill();
            panic!("the timer-line guest did not exit within 60 s of its stdin closing");
        }
    };
    (
        (
            reader.join().expect("guest stdout reader"),
            status,
            errors.join().expect("guest stderr reader"),
        ),
        precondition,
    )
}

/// #3563: timed parks on the boot CPU's slot expire on time while the run
/// root waits on the host. The root, pinned to CPU 0, blocks in a host read
/// of stdin, and its executor leaves vCPU 0 for the host run queue; a
/// sleeper's 300 ms `nanosleep` parked on slot 0's timer was served by
/// nothing until the root's read returned. The harness writes stdin only
/// after every sleeper's line, so on main a sleeper parked there woke only
/// after the harness gave up and closed stdin (`R0` before the last `S`).
/// Linux prints the `S` lines, then `R1`. Runs on KVM and, under
/// `CARRICK_VCPU=soft`, on the soft carrier, two CPUs each.
fn boot_slot_timer_expires_while_root_waits_on_host(
    defines: &[&str],
    sleepers: usize,
    label: &str,
) {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join(label);
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/x86_root_host_wait_peer_timer.c");
    let mut flags = vec!["-O2", "-pthread"];
    flags.extend_from_slice(defines);
    x86_process_entry::compile_static_fixture(&source, &elf, &flags);
    // A long give-up keeps the verdict about ordering, not speed: on time,
    // every sleeper's line comes 300 ms after its park.
    let give_up = Duration::from_secs(if using_soft_vcpu() { 60 } else { 10 });
    let mut expected = b"S\n".repeat(sleepers);
    expected.extend_from_slice(b"R1\n");
    if host_affinity_allows_contiguous_cpus(2) {
        let mut native = clean_std_command("taskset");
        native.args(["-c", "0-1"]).arg(&elf);
        let (native_stdout, native_status, _) =
            run_writing_stdin_after_timer_lines(native, sleepers, give_up);
        assert_eq!(
            (native_status.code(), native_stdout.as_slice()),
            (Some(7), expected.as_slice()),
            "native oracle"
        );
    }
    let run_dir = dir.path().join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    let (mut command, _scope) = mounted_run_command(
        &elf,
        label,
        false,
        &empty_image_archive(),
        None,
        &[],
        &run_dir,
    );
    command.env("CARRICK_EXPOSED_CPUS", "2");
    let (stdout, status, stderr) = run_writing_stdin_after_timer_lines(command, sleepers, give_up);
    assert_eq!(
        (status.code(), stdout.as_slice()),
        (Some(7), expected.as_slice()),
        "`R0` before an `S`: a sleeper's park on slot 0 expired only after the \
         root's host read ended. stdout: {:?} stderr: {}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
}

/// #3563: eight sleepers spread over both CPUs; those parked on slot 0's
/// timer move to the idle peer, which adopts them at its idle pass.
#[test]
fn mounted_static_x86_boot_slot_timer_expires_while_root_waits_on_host() {
    boot_slot_timer_expires_while_root_waits_on_host(&[], 8, "root-host-wait-peer-timer");
}

/// #3563: the peer never idles (a spinner pinned to CPU 1 holds it) and
/// arms no timer of its own, so only the reschedule that announces the lent
/// park makes it adopt the park.
#[test]
fn mounted_static_x86_boot_slot_timer_expires_on_a_busy_peer_while_root_waits_on_host() {
    boot_slot_timer_expires_while_root_waits_on_host(
        &["-DBUSY_PEER"],
        1,
        "root-host-wait-busy-peer-timer",
    );
}

/// One side's exit status and stdout lines in a pinned-park run.
type PinnedParkSide = (Option<i32>, Vec<String>);

/// Run the pinned-park fixture natively (`taskset -c 0-<cpus-1>`) when the
/// host satisfies its precondition (`host_cpus_have_identity_apic_ids(cpus)`)
/// and unconditionally on the mounted carrier with `cpus` exposed CPUs; the
/// harness writes stdin once a `P` line came, or at `give_up` writes it anyway
/// (`write_on_give_up`) or closes it. Returns the optional native side's status
/// and stdout lines, the carrier side's status and stdout lines (sorted when
/// `sort`, so the order of the root's and sleeper's lines is then not the
/// claim), and the carrier stderr.
fn pinned_park_lines(
    defines: &[&str],
    cpus: usize,
    label: &str,
    give_up: Duration,
    write_on_give_up: bool,
    sort: bool,
) -> (Option<PinnedParkSide>, PinnedParkSide, String) {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join(label);
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/x86_root_host_wait_pinned_park.c");
    let mut flags = vec!["-O2", "-pthread"];
    flags.extend_from_slice(defines);
    x86_process_entry::compile_static_fixture(&source, &elf, &flags);
    let p_line = |so_far: &[u8]| {
        so_far
            .split(|&b| b == b'\n')
            .any(|l| l.first() == Some(&b'P'))
    };
    let sorted = |out: &[u8]| {
        let mut lines: Vec<String> = String::from_utf8_lossy(out)
            .lines()
            .map(str::to_owned)
            .collect();
        if sort {
            lines.sort();
        }
        lines
    };
    // Precondition for the native oracle: the fixture uses
    // `CPUID.(EAX=1):EBX[31:24]` as the logical CPU index (`apic_id(cpu) == cpu`
    // for every `cpu in 0..cpus`), which holds on Carrick's vCPUs and on hosts
    // with identity APIC IDs, but not on hosts (e.g. Hyper-V/Azure runners)
    // where logical CPU 1 has initial APIC ID 2.
    let native = if host_cpus_have_identity_apic_ids(cpus) {
        let mut native = clean_std_command("taskset");
        native.args(["-c", &format!("0-{}", cpus - 1)]).arg(&elf);
        let (native_stdout, native_status, _) =
            run_writing_stdin_after_lines(native, p_line, give_up, write_on_give_up);
        Some((native_status.code(), sorted(&native_stdout)))
    } else {
        None
    };
    let run_dir = dir.path().join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    let (mut command, _scope) = mounted_run_command(
        &elf,
        label,
        false,
        &empty_image_archive(),
        None,
        &[],
        &run_dir,
    );
    command.env("CARRICK_EXPOSED_CPUS", cpus.to_string());
    let (stdout, status, stderr) =
        run_writing_stdin_after_lines(command, p_line, give_up, write_on_give_up);
    (
        native,
        (status.code(), sorted(&stdout)),
        String::from_utf8_lossy(&stderr).into_owned(),
    )
}

/// #3843 P0-1: a thread pinned to CPU 0 with `sched_setaffinity` parks on
/// CPU 0's timer, and the root's host read takes CPU 0 out of the guest. Its
/// lent park may be adopted only by a CPU its live affinity allows: it runs
/// on CPU 0 (`P0`), never on the busy peer. x86 CPL0 threads are born with
/// no bound affinity source, so the peer read their birth mask and ran the
/// pinned thread on CPU 1 (`P1`). Two live threads besides the root: the
/// pinned sleeper and the spinner holding CPU 1.
#[test]
fn mounted_static_x86_lent_park_of_a_pinned_thread_stays_on_its_cpu() {
    if skip_without_kvm() {
        return;
    }
    let give_up = Duration::from_secs(if using_soft_vcpu() { 6 } else { 3 });
    let expected = (Some(7), vec!["P0".to_owned(), "R1".to_owned()]);
    let (native, carrick, stderr) =
        pinned_park_lines(&[], 2, "root-host-wait-pinned-park", give_up, true, true);
    if let Some(native) = native {
        assert_eq!(native, expected, "native oracle");
    }
    assert_eq!(
        carrick, expected,
        "`P1`: a peer adopted the park of a thread pinned to CPU 0. stderr: {stderr}"
    );
}

/// #3843 P0-2: the pinned sleeper's lent park waits in the carrier deadline
/// heap, refused by both peers. The spinner moves the sleeper's affinity to
/// the third CPU while the park is lent; that CPU is idle with no timer, so
/// only the change can prompt it to take the park over and run the sleeper
/// when its 1 s nap ends, before the root's read returns (`PT`, then `R1`,
/// as on Linux). A change that strands the park leaves the sleeper parked
/// until the harness gives up. Two live threads besides the root.
#[test]
fn mounted_static_x86_affinity_change_rehomes_a_lent_park() {
    if skip_without_kvm() {
        return;
    }
    let give_up = Duration::from_secs(if using_soft_vcpu() { 30 } else { 10 });
    let expected = (Some(7), vec!["PT".to_owned(), "R1".to_owned()]);
    let (native, carrick, stderr) = pinned_park_lines(
        &["-DMOVE"],
        3,
        "root-host-wait-moved-park",
        give_up,
        false,
        false,
    );
    if let Some(native) = native {
        assert_eq!(native, expected, "native oracle");
    }
    assert_eq!(
        carrick, expected,
        "no `PT` line while the root waited: the moved park was stranded. stderr: {stderr}"
    );
}

/// #2876: the interval-timer family is served in ring. `alarm` (x86 37),
/// `setitimer`/`getitimer` (ITIMER_REAL) and `pause` (x86 34) answer as on
/// native Linux for the run root, its fork child, its exec image and two
/// live threads (one blocks SIGALRM, the other takes it in `pause`). On main
/// every one of these calls was a counted ENOSYS (-38).
#[test]
fn mounted_static_x86_itimer_alarm_pause_match_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("itimer-alarm-pause");
    compile_assembly_with_flags(
        "x86_itimer_alarm_pause.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(30))
        .output()
        .expect("run native itimer-alarm-pause oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");

    let guest = run_mounted_binary(&elf, "itimer-alarm-pause", false);
    assert_eq!(
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&native.stdout),
        "guest lines differ from native. Stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(guest.status.code(), native.status.code(), "exit status");
}

/// #3821: an in-ring `ITIMER_REAL` comes due in every state, not only at a
/// signal-wait decision. A member running user code is preempted; one
/// blocked in `read`, `epoll_wait`, `futex` or `wait4` is interrupted with
/// EINTR; with two live threads, the one blocked in `read` takes it while
/// the other blocks SIGALRM in a futex wait.
///
/// This row is the semantics half, required on KVM and on soft x86: every
/// fixture line except the `*_on_time=` lines (alarm counts, EINTR results,
/// the right thread) matches native. The on-time half is
/// [`mounted_static_x86_itimer_real_due_on_time_in_every_state_on_kvm`].
#[test]
fn mounted_static_x86_itimer_real_due_in_every_state_matches_native() {
    if skip_without_kvm() {
        return;
    }
    itimer_real_deadline_matches_native(ItimerDeadlineLines::Semantics);
}

/// #3821: each handler of
/// [`mounted_static_x86_itimer_real_due_in_every_state_matches_native`] runs
/// no earlier than its due point and within the fixture's `BOUND_MS` after
/// it, as natively: the full fixture output, `*_on_time=` lines included.
///
/// This row is the KVM half. On soft x86, SIGALRM reaches a busy or
/// `read`-blocked member late under load (#3828, a soft-CPU timer-delivery
/// defect), so the soft half is its own row below, ignored with that reason
/// until #3828 lands; this row defers to it there.
#[test]
fn mounted_static_x86_itimer_real_due_on_time_in_every_state_on_kvm() {
    if using_soft_vcpu() || skip_without_kvm() {
        return;
    }
    itimer_real_deadline_matches_native(ItimerDeadlineLines::All);
}

/// The soft x86 half of
/// [`mounted_static_x86_itimer_real_due_on_time_in_every_state_on_kvm`]:
/// the same on-time witness under `CARRICK_VCPU=soft`. Remove the ignore in
/// #3828's fix.
#[test]
#[ignore = "#3828: soft x86 SIGALRM lateness under load"]
fn mounted_static_x86_itimer_real_due_on_time_in_every_state_on_soft_x86() {
    if skip_without_kvm() {
        return;
    }
    itimer_real_deadline_matches_native(ItimerDeadlineLines::All);
}

/// Which `x86_itimer_deadline.c` lines a row compares against native.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ItimerDeadlineLines {
    /// Every line: the semantics and the `*_on_time=` deadline lines.
    All,
    /// Every line except the `*_on_time=` deadline lines.
    Semantics,
}

impl ItimerDeadlineLines {
    fn select(self, stdout: &[u8]) -> String {
        let text = String::from_utf8_lossy(stdout);
        match self {
            Self::All => text.into_owned(),
            Self::Semantics => text
                .lines()
                .filter(|line| {
                    !line
                        .split_once('=')
                        .is_some_and(|(name, _)| name.ends_with("_on_time"))
                })
                .map(|line| format!("{line}\n"))
                .collect(),
        }
    }
}

fn itimer_real_deadline_matches_native(lines: ItimerDeadlineLines) {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("itimer-deadline");
    compile_assembly_with_flags(
        "x86_itimer_deadline.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(30))
        .output()
        .expect("run native itimer-deadline oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    let native_lines = lines.select(&native.stdout);
    if lines == ItimerDeadlineLines::Semantics {
        // The filter must keep the semantics: every state reports its count
        // and its result, and the thread row names the taker.
        for key in [
            "busy_alarms=1",
            "read_ret=-4",
            "thread_took_it=1",
            "repeat_busy_reached=1",
            "pause_busy_reached=1",
            "sleep_merge_done=1",
            "itimer_merge_done=1",
            "park_merge_alarms=1",
        ] {
            assert!(
                native_lines.lines().any(|line| line == key),
                "native semantics lines lack {key}: {native_lines}"
            );
        }
        assert!(!native_lines.contains("_on_time="), "{native_lines}");
    }

    let guest = run_mounted_binary(&elf, "itimer-deadline", false);
    assert_eq!(
        lines.select(&guest.stdout),
        native_lines,
        "guest lines differ from native. Stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(guest.status.code(), native.status.code(), "exit status");
}

/// #3703: `clock_gettime(CLOCK_MONOTONIC)` never steps back between two live
/// threads taking strict turns, whichever vCPU each read runs on. The soft
/// carrier's vCPUs share one block-floor counter and publish their blocks to
/// it in batches; a read that ran ahead of what its sibling can see would
/// show here as a step back.
#[test]
fn mounted_static_x86_clock_monotonic_holds_across_two_threads() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("clock-monotonic-two-threads");
    compile_assembly_with_flags(
        "x86_clock_monotonic_two_threads.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native clock-monotonic oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"clock=ok\n", "native oracle");

    let guest = run_mounted_binary(&elf, "clock-monotonic-two-threads", false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "95 is a CLOCK_MONOTONIC step back between the two threads. Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #3081: `exit_group` ends every thread of the group, whatever it is
/// blocked in. Four `CLONE_THREAD` siblings park in `nanosleep` loops and
/// the root calls `exit_group(7)` once they all have. Linux exits 7 at
/// once; a group exit that leaves a sleeper parked holds the run open, and
/// the root's answer never becomes the run's status.
fn exit_group_beside_sleepers_matches_native(defines: &[&str], label: &str) {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join(label);
    let mut flags = vec![
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-O1",
    ];
    flags.extend_from_slice(defines);
    compile_assembly_with_flags("x86_exit_group_beside_sleepers.c", &elf, &flags);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native exit-group-beside-sleepers oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");

    let guest = run_mounted_binary(&elf, label, false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "None is a run still open at its bound: a sibling outlived exit_group. \
         96 a failed stack map, 97 a failed clone, 98 siblings that never parked, \
         99 a root that came back from exit_group. Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// The siblings sleep a second at a time, as #3050's readers did.
#[test]
fn mounted_static_x86_exit_group_ends_siblings_sleeping_in_nanosleep() {
    exit_group_beside_sleepers_matches_native(&[], "exit-group-sleepers");
}

/// The siblings' sleep outlasts the bound, so no sleep timeout can end
/// them first: only the group exit can.
#[test]
fn mounted_static_x86_exit_group_ends_siblings_in_a_long_nanosleep() {
    exit_group_beside_sleepers_matches_native(&["-DSLEEP_SECS=30"], "exit-group-long-sleepers");
}

/// #3105: four threads of one MM first-touch fresh anonymous pages, as Go's
/// and pip's heaps grow. A first touch fills a not-present entry, and x86
/// caches translations only from present entries (Intel SDM vol. 3A 4.10.2.3
/// and 4.10.3.1), so it needs no translation drain on another CPU. On main
/// every committed fault published a cross-CPU shootdown rendezvous while a
/// sibling ran the MM: the run's rendezvous count grew with the pages
/// touched, and each fault cost about 0.9 ms against 0.5 us natively.
/// Contract `x86.mm.first-touch-drain` (its affine `cross_cpu_shootdowns`
/// budget, read from the registry): the count is bounded by a constant at
/// every scale point. The run must also show the threads faulted on both
/// CPUs with the other CPU inside the guest, so a run whose threads never
/// overlapped cannot pass for the wrong reason.
#[test]
fn mounted_static_x86_threads_first_touch_publishes_no_shootdown_per_fault() {
    if skip_without_kvm() {
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let registry = carrick_conformance_contract::ContractRegistry::load(&root)
        .expect("the conformance contract registry loads");
    let contract = registry
        .require("x86.mm.first-touch-drain")
        .expect("contract x86.mm.first-touch-drain");
    let (base, per_unit) = contract
        .structural_budgets
        .iter()
        .find_map(|budget| match budget.budget {
            carrick_conformance_contract::Budget::Affine {
                metric: carrick_conformance_contract::WorkMetric::CrossCpuShootdowns,
                base,
                per_unit,
            } => Some((base, per_unit)),
            _ => None,
        })
        .expect("an affine cross_cpu_shootdowns budget");
    let dir = tempfile::tempdir().unwrap();
    let mut observed = Vec::new();
    let mut peer_grants = 0;
    let mut cpu_mask = 0;
    for pages in [32u64, 128, 512] {
        let elf = dir.path().join(format!("threads-first-touch-{pages}"));
        let define = format!("-DPAGES={pages}");
        compile_assembly_with_flags(
            "x86_threads_first_touch.c",
            &elf,
            &[
                "-fno-stack-protector",
                "-fno-asynchronous-unwind-tables",
                "-O1",
                &define,
            ],
        );
        let native = clean_command(&elf)
            .timeout(Duration::from_secs(10))
            .output()
            .expect("run native threads-first-touch oracle");
        assert_eq!(native.status.code(), Some(7), "native oracle");
        assert_eq!(native.stdout, b"ok\n", "native oracle");

        let guest = run_mounted_binary(&elf, &format!("threads-first-touch-{pages}"), true);
        assert_eq!(
            guest.status.code(),
            Some(7),
            "93 is a failed map (its errno is printed), 94 a thread that did not \
             start, 99 a page that did not read back. Stdout: {} Stderr: {}",
            String::from_utf8_lossy(&guest.stdout),
            String::from_utf8_lossy(&guest.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(
            guest
                .stdout
                .strip_prefix(b"ok\n".as_slice())
                .expect("threads-first-touch stdout"),
        )
        .expect("run JSON receipt");
        let witness = &report["report"]["execution_witness"];
        let rendezvous = witness["shootdown_rendezvous"]
            .as_u64()
            .expect("the KVM run reports its shootdown rendezvous");
        let private_pages = witness["anonymous_private_pages"]
            .as_u64()
            .expect("the KVM run reports its private pages");
        // The touches happened: every fresh page became a private leaf.
        assert!(
            private_pages >= 4 * pages,
            "{pages} pages per thread made only {private_pages} private pages"
        );
        peer_grants += witness["peer_active_private_grants"]
            .as_u64()
            .expect("the KVM run reports its peer-active grants");
        for mm in witness["anonymous_private_mms"]
            .as_array()
            .expect("the KVM run reports its private MMs")
        {
            cpu_mask |= mm["cpu_mask"].as_u64().expect("an MM's CPU mask");
        }
        observed.push((pages, rendezvous));
    }
    println!(
        "first-touch shootdown rendezvous (pages per thread, count): {observed:?} \
         peer-active grants {peer_grants} cpu mask {cpu_mask:#x}"
    );
    // The threads overlapped: grants were settled on both CPUs, and at
    // least one while the other CPU was inside the guest.
    assert!(
        cpu_mask == 0b11 && peer_grants > 0,
        "the four threads never ran on both CPUs at once: cpu mask {cpu_mask:#x}, \
         peer-active grants {peer_grants}"
    );
    assert!(
        observed
            .iter()
            .all(|(pages, rendezvous)| *rendezvous <= base + per_unit * pages),
        "a first touch published a cross-CPU shootdown: (pages per thread, \
         rendezvous) {observed:?}, budget {base} + {per_unit} per page"
    );
}

/// #3105: four threads first-touch fresh pages of 2 MiB-aligned heaps, as
/// Go's arenas are laid out. Each fresh guest-physical page used to cost the
/// hypervisor one stage-2 page fault, a nested exit of about 7.6 us on KVM,
/// because every owner-grant window was a page-aligned host mapping at a
/// page-aligned GPA and KVM filled its EPT/NPT one 4 KiB entry at a time.
/// A window of whole 2 MiB pages is now placed on a 2 MiB GPA boundary with
/// a 2 MiB-aligned host mapping, so on a host that backs it with a huge page
/// the hypervisor maps it with one large entry. Contract `x86.mm.first-touch-stage2-fill` (its
/// affine `host_stage2_faults` budget, read from the registry): the run's
/// stage-2 faults, from the carrier's own `KVM_GET_STATS_FD`, stay bounded
/// as the pages touched grow from 4 x 512 to 4 x 2048.
#[test]
fn mounted_static_x86_threads_first_touch_of_large_windows_takes_no_stage2_fault_per_page() {
    if skip_without_kvm() {
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let registry = carrick_conformance_contract::ContractRegistry::load(&root)
        .expect("the conformance contract registry loads");
    let contract = registry
        .require("x86.mm.first-touch-stage2-fill")
        .expect("contract x86.mm.first-touch-stage2-fill");
    let (base, per_unit) = contract
        .structural_budgets
        .iter()
        .find_map(|budget| match budget.budget {
            carrick_conformance_contract::Budget::Affine {
                metric: carrick_conformance_contract::WorkMetric::HostStage2Faults,
                base,
                per_unit,
            } => Some((base, per_unit)),
            _ => None,
        })
        .expect("an affine host_stage2_faults budget");
    let soft = using_soft_vcpu();
    let vm_free_binding = if soft {
        let reason = contract
            .bindings
            .unresolved
            .get("vm_free")
            .expect("contract x86.mm.first-touch-stage2-fill records its vm_free binding");
        assert!(
            !reason.trim().is_empty(),
            "contract {} bindings.unresolved.vm_free must explain why stage-2 fill is N/A",
            contract.id
        );
        Some(reason.as_str())
    } else {
        // The hypervisor maps a window with one large entry only when the host
        // backs it with a huge page. Carrick gives no huge page advice (host
        // memory follows the host's policy, #3143), so only a host whose policy
        // is `always` can show the effect. The typed prerequisite writes the
        // policy to the log on every host, counts a `SKIP thp` elsewhere, and
        // fails instead under the KVM gate (`CARRICK_REQUIRE_KVM=1`).
        carrick_test_support::require_huge_pages!();
        None
    };
    let dir = tempfile::tempdir().unwrap();
    let mut observed = Vec::new();
    let mut observed_soft = Vec::new();
    for pages in [512u64, 1024, 2048] {
        let elf = dir
            .path()
            .join(format!("threads-first-touch-large-{pages}"));
        let define = format!("-DPAGES={pages}");
        compile_assembly_with_flags(
            "x86_threads_first_touch.c",
            &elf,
            &[
                "-fno-stack-protector",
                "-fno-asynchronous-unwind-tables",
                "-O1",
                "-DLARGE_ALIGN",
                &define,
            ],
        );
        let native = clean_command(&elf)
            .timeout(Duration::from_secs(10))
            .output()
            .expect("run native threads-first-touch oracle");
        assert_eq!(native.status.code(), Some(7), "native oracle");
        assert_eq!(native.stdout, b"ok\n", "native oracle");

        let guest = run_mounted_binary(&elf, &format!("threads-first-touch-large-{pages}"), true);
        assert_eq!(
            guest.status.code(),
            Some(7),
            "93 is a failed map (its errno is printed), 94 a thread that did not \
             start, 99 a page that did not read back. Stdout: {} Stderr: {}",
            String::from_utf8_lossy(&guest.stdout),
            String::from_utf8_lossy(&guest.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(
            guest
                .stdout
                .strip_prefix(b"ok\n".as_slice())
                .expect("threads-first-touch stdout"),
        )
        .expect("run JSON receipt");
        let witness = &report["report"]["execution_witness"];
        let private_pages = witness["anonymous_private_pages"]
            .as_u64()
            .expect("the carrier run reports its private pages");
        // The touches happened: every fresh page became a private leaf, so
        // a run that faulted nothing cannot pass for the wrong reason.
        assert!(
            private_pages >= 4 * pages,
            "{pages} pages per thread made only {private_pages} private pages"
        );
        // The mechanism happened: each thread's aligned heap was granted as
        // whole 2 MiB windows placed on large host pages.
        let large_windows = witness["large_page_windows"]
            .as_u64()
            .expect("the carrier run reports its large-page windows");
        assert!(
            large_windows >= 4 * (pages / 512),
            "{pages} pages per thread from 2 MiB boundaries made only \
             {large_windows} large-page windows"
        );
        if soft {
            assert!(
                witness["host_stage2_faults"].is_null(),
                "soft carrier has no hypervisor stage-2 fill and must report \
                 host_stage2_faults = None, got {}",
                witness["host_stage2_faults"]
            );
            observed_soft.push((pages, private_pages, large_windows));
        } else {
            let faults = witness["host_stage2_faults"].as_u64().expect(
                "IncompleteMeasurement: the KVM run reports no host_stage2_faults \
                 (KVM_GET_STATS_FD pf_taken)",
            );
            observed.push((pages, faults));
        }
    }
    if let Some(reason) = vm_free_binding {
        println!(
            "first-touch stage-2 faults: not applicable under soft carrier \
             (contract {} bindings.unresolved.vm_free: {reason}); \
             verified (pages per thread, anonymous_private_pages, large_page_windows): \
             {observed_soft:?}",
            contract.id
        );
    } else {
        println!("first-touch stage-2 faults (pages per thread, count): {observed:?}");
        assert!(
            observed
                .iter()
                .all(|(pages, faults)| *faults <= base + per_unit * pages),
            "a first touch of a large-page window took a stage-2 fault per page: \
             (pages per thread, faults) {observed:?}, budget {base} + {per_unit} per page"
        );
    }
}

/// #3105: four threads of one MM each map, touch and unmap 16 fresh pages
/// round after round, as Go's and pip's heaps grow and shrink. A fresh map
/// takes back the MM's own vacated slot of the same size (#3623). On main
/// that reuse discarded the slot's host pages (`MADV_DONTNEED`), which also
/// zapped their stage-2 entries, so every touch of every round exited to the
/// hypervisor to fault in and clear a new host page: about three nested page
/// faults per touch, and 38 us per first touch against 1.1 us natively. The
/// reuse now zeroes the slot's resident host pages in place. Contract
/// `x86.mm.first-touch-reuse-stage2` (its affine `host_stage2_faults`
/// budget per round, read from the registry). The fixture also checks that
/// every page of every round reads zero before its first store (exit 97),
/// so a reuse that skipped the zeroing cannot pass, and the run must have
/// made every final page a private leaf.
#[test]
fn mounted_static_x86_threads_reused_first_touch_takes_no_stage2_fault_per_page() {
    if skip_without_kvm() {
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let registry = carrick_conformance_contract::ContractRegistry::load(&root)
        .expect("the conformance contract registry loads");
    let contract = registry
        .require("x86.mm.first-touch-reuse-stage2")
        .expect("contract x86.mm.first-touch-reuse-stage2");
    let (base, per_unit) = contract
        .structural_budgets
        .iter()
        .find_map(|budget| match budget.budget {
            carrick_conformance_contract::Budget::Affine {
                metric: carrick_conformance_contract::WorkMetric::HostStage2Faults,
                base,
                per_unit,
            } => Some((base, per_unit)),
            _ => None,
        })
        .expect("an affine host_stage2_faults budget");
    let soft = using_soft_vcpu();
    let dir = tempfile::tempdir().unwrap();
    let mut observed = Vec::new();
    // The soft CPU runs only the zero-read check, over four rounds: it has
    // no stage-2 to count, and at about 0.3 ms per first touch (a debug
    // build takes longer) the scale points would meet the fixture's own
    // ten-second bound.
    let scale: &[u64] = if soft { &[4] } else { &[32, 64, 128] };
    for &rounds in scale {
        let elf = dir
            .path()
            .join(format!("threads-reused-first-touch-{rounds}"));
        let define = format!("-DREUSE_ROUNDS={rounds}");
        compile_assembly_with_flags(
            "x86_threads_first_touch.c",
            &elf,
            &[
                "-fno-stack-protector",
                "-fno-asynchronous-unwind-tables",
                "-O1",
                "-DPAGES=16",
                &define,
            ],
        );
        let native = clean_command(&elf)
            .timeout(Duration::from_secs(10))
            .output()
            .expect("run native threads-reused-first-touch oracle");
        assert_eq!(native.status.code(), Some(7), "native oracle");
        assert_eq!(native.stdout, b"ok\n", "native oracle");

        let guest = run_mounted_binary(&elf, &format!("threads-reused-first-touch-{rounds}"), true);
        assert_eq!(
            guest.status.code(),
            Some(7),
            "93 is a failed map (its errno is printed), 94 a thread that did not \
             start, 97 a fresh page of a reuse round that did not read zero, 99 a \
             page that did not read back. Stdout: {} Stderr: {}",
            String::from_utf8_lossy(&guest.stdout),
            String::from_utf8_lossy(&guest.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(
            guest
                .stdout
                .strip_prefix(b"ok\n".as_slice())
                .expect("threads-reused-first-touch stdout"),
        )
        .expect("run JSON receipt");
        let witness = &report["report"]["execution_witness"];
        let private_pages = witness["anonymous_private_pages"]
            .as_u64()
            .expect("the carrier run reports its private pages");
        assert!(
            private_pages >= 4 * 16 * (rounds + 1),
            "{rounds} rounds of 16 pages per thread made only {private_pages} private pages"
        );
        if soft {
            assert!(
                witness["host_stage2_faults"].is_null(),
                "soft carrier has no hypervisor stage-2 fill and must report \
                 host_stage2_faults = None, got {}",
                witness["host_stage2_faults"]
            );
        } else {
            let faults = witness["host_stage2_faults"].as_u64().expect(
                "IncompleteMeasurement: the KVM run reports no host_stage2_faults \
                 (KVM_GET_STATS_FD pf_taken)",
            );
            observed.push((rounds, faults));
            // Checked at each scale point as it is measured, so a run whose
            // reuse refaults fails on its budget before a longer one meets
            // the run deadline.
            assert!(
                faults <= base + per_unit * rounds,
                "a reused first touch took a stage-2 fault per page: (rounds, faults) \
                 {observed:?}, budget {base} + {per_unit} per round"
            );
        }
    }
    if soft {
        let reason = contract
            .bindings
            .unresolved
            .get("vm_free")
            .expect("contract x86.mm.first-touch-reuse-stage2 records its vm_free binding");
        println!("reused first-touch stage-2 faults: not applicable under soft carrier ({reason})");
        return;
    }
    println!("reused first-touch stage-2 faults (rounds, count): {observed:?}");
}

/// #2890: the Go runtime's `fork/exec` once it runs more than one P. A
/// thread forks with `clone(CLONE_VM | CLONE_VFORK)` on its own stack and
/// execs this image sixteen times (`x86_threads_vfork_exec.c`). `go build`
/// and `go vet` die with `fork/exec ...: bad address` or a carrier error
/// (`guest MMU publication live descriptor mismatch`, an unexpected physical
/// production port `0xcc`) on main, and on #2855's parent with
/// `GOMAXPROCS=2`. `flags` pick the shape: `-DWORKERS=0` drops the four
/// memory-editing siblings, `-DFROM_MAIN` forks from the root's own thread.
fn threads_vfork_exec_matches_native(flags: &[&str], run_id: &str) {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join(run_id);
    let mut all = vec![
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-O1",
    ];
    all.extend_from_slice(flags);
    compile_assembly_with_flags("x86_threads_vfork_exec.c", &elf, &all);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native threads-vfork-exec oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"ok=16\n", "native oracle");

    let guest = run_mounted_binary(&elf, run_id, false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "92 an unreadable image, 93 a host-file read into a fresh map that did not \
         answer the image's size (its errno is printed), \
         94 is a failed vfork clone (its errno is the printed status), 95 a failed \
         round (the exec errno is the status's exit code), 98 threads past five \
         seconds, 99 a memory edit that did not answer as Linux does. \
         Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// The control: the root's only thread vforks and execs.
#[test]
fn mounted_static_x86_root_vfork_exec_matches_native() {
    threads_vfork_exec_matches_native(&["-DWORKERS=0", "-DFROM_MAIN"], "root-vfork-exec");
}

/// A second thread vforks while the root's thread sleeps. On main the
/// clone answers -EFAULT (status `0x000e`) in round 0 or 1: Go's
/// `fork/exec ...: bad address`.
#[test]
fn mounted_static_x86_thread_vfork_exec_matches_native() {
    threads_vfork_exec_matches_native(&["-DWORKERS=0"], "thread-vfork-exec");
}

/// #3799: run `x86_vfork_shares_mm.c` built with `flags` and require the
/// native answer (`ok=8`, exit 7). The vfork child stores a distinct
/// high-bit word per round into the parent's memory before it leaves; Linux
/// shares the MM, so the parent sees the store when its clone returns. On
/// main the child is a copy-on-write fork, so the store is hidden (exit 91).
fn vfork_shares_mm_matches_native(flags: &[&str], run_id: &str) {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join(run_id);
    let mut all = vec![
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-O1",
    ];
    all.extend_from_slice(flags);
    compile_assembly_with_flags("x86_vfork_shares_mm.c", &elf, &all);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native vfork-shares-mm oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"ok=8\n", "native oracle");

    let guest = run_mounted_binary(&elf, run_id, false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "87 the parent was released by the exec'd image's exit, not its exec \
         commit, 89 the parent returned before the child's post-failed-exec pipe \
         byte, 91 the child's store was not visible when the clone returned (a \
         copy-on-write child), 92 the store after a failed exec was not \
         visible (the parent ran before the child left), 93 a wrong wait \
         status, 94 a failed clone, 95 the sibling never ran during a vfork, \
         96 the sibling did not start. Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #3799: the vfork child's store before `_exit` is the parent's.
#[test]
fn mounted_static_x86_vfork_child_store_is_visible_to_its_parent() {
    vfork_shares_mm_matches_native(&[], "vfork-shares-mm");
}

/// #3799 step 6: every vfork child that exits returns the lifecycle record
/// it borrowed. 400 rounds of vfork and `_exit` take far more records than
/// the carrier's stock holds at once, so a borrower that left without
/// returning its record runs the stock dry and a later clone fails (94).
#[test]
fn mounted_static_x86_vfork_rounds_return_every_borrowed_lifecycle_record() {
    vfork_shares_mm_matches_native(&["-DROUNDS=400"], "vfork-shares-mm-rounds");
}

/// #3799: a failed exec keeps the parent suspended (the child stores again
/// after it), and the good exec releases it.
#[test]
fn mounted_static_x86_vfork_parent_stays_suspended_across_a_failed_exec() {
    vfork_shares_mm_matches_native(&["-DEXEC"], "vfork-shares-mm-exec");
}

/// #3799: Linux releases a vfork parent at the child's exec commit (or
/// exit), never at a failed exec. The child writes a pipe byte after its
/// failed exec; the parent must find it when its clone returns. A pipe is
/// shared under a copy-on-write child too, so this row holds the release
/// point on its own (`-DORDER_ONLY` skips the shared-memory checks). On
/// main the parent was released when the failed exec's arguments were
/// staged and returned before the byte was written (exit 89). The exec'd
/// image lingers 100 ms, and the parent's `wait4(WNOHANG)` must find it
/// still running: a parent released only by the child's exit, not its exec
/// commit, exits 87.
#[test]
fn mounted_static_x86_vfork_parent_is_released_by_the_exec_commit_not_a_failed_exec() {
    vfork_shares_mm_matches_native(&["-DEXEC", "-DORDER_ONLY"], "vfork-release-order");
}

/// #3799: a child SIGKILLed before exec releases its parent, and wait4
/// reports the kill.
#[test]
fn mounted_static_x86_vfork_child_killed_before_exec_releases_its_parent() {
    vfork_shares_mm_matches_native(&["-DKILLED"], "vfork-shares-mm-killed");
}

/// #3799, two live threads: the root vforks while a sibling thread runs, and
/// the sibling keeps running while the vfork parent is suspended.
#[test]
fn mounted_static_x86_vfork_beside_a_running_sibling_shares_the_mm() {
    vfork_shares_mm_matches_native(&["-DSIBLING", "-DEXEC"], "vfork-shares-mm-sibling");
}

/// #3799 step 8, two live processes: a vfork lender's worker thread calls
/// `exit_group` while the vfork child still runs on the lender's MM. The
/// child then faults sixteen untouched pages of that MM and reads its words
/// back, so the MM must outlive its owner for its last holder. Linux
/// answers `ok=1`, exit 7. A lender whose exit retired the MM under its
/// borrower kills the child or the carrier (84, or no exit status).
#[test]
fn mounted_static_x86_vfork_child_outlives_its_lenders_exit_group_and_faults_its_mm() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("vfork-lender-exits");
    compile_assembly_with_flags(
        "x86_vfork_lender_exits.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native vfork-lender-exits oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"ok=1\n", "native oracle");

    let guest = run_mounted_binary(&elf, "vfork-lender-exits", false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "83 the lender's wait status was not exit 5, 84 the child's report \
         was not `k` (`b` a faulted page lost its word, `t` the lender never \
         left, 0 the child died first), 85 no worker thread, 86 the lender's \
         vfork returned. Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #3680: the vfork/exec fixture on carriers of `cpus` CPUs, set through the
/// one neutral topology source (`CARRICK_EXPOSED_CPUS`), so the witness does
/// not depend on the host's CPU count. Every non-boot CPU is an idle peer.
fn threads_vfork_exec_matches_native_on_cpus(flags: &[&str], run_id: &str, cpus: &[u32]) {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join(run_id);
    let mut all = vec![
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-O1",
    ];
    all.extend_from_slice(flags);
    compile_assembly_with_flags("x86_threads_vfork_exec.c", &elf, &all);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native threads-vfork-exec oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"ok=16\n", "native oracle");
    for &count in cpus {
        let run_dir = dir.path().join(format!("run-{count}"));
        std::fs::create_dir_all(&run_dir).unwrap();
        let label = format!("{run_id}-{count}cpu");
        let (mut command, _scope) = mounted_run_command(
            &elf,
            &label,
            false,
            &empty_image_archive(),
            None,
            &[],
            &run_dir,
        );
        command.env("CARRICK_EXPOSED_CPUS", count.to_string());
        let mut child = command.spawn().expect("spawn x86_threads_vfork_exec");
        assert!(
            child
                .wait_timeout(Duration::from_secs(30))
                .expect("wait for x86_threads_vfork_exec")
                .is_some(),
            "cpus={count}: x86_threads_vfork_exec timed out after 30s"
        );
        let guest = child
            .wait_with_output()
            .expect("collect x86_threads_vfork_exec output");
        assert_eq!(
            (guest.status.code(), guest.stdout.as_slice()),
            (native.status.code(), native.stdout.as_slice()),
            "cpus={count}: stdout={} stderr={}",
            String::from_utf8_lossy(&guest.stdout),
            String::from_utf8_lossy(&guest.stderr),
        );
    }
}

/// #3680: carriers of three, four and eight CPUs, chosen through the one
/// neutral topology source (`CARRICK_EXPOSED_CPUS`), boot and expose every
/// CPU, and one live thread per CPU, each pinned to its own CPU, is alive at
/// once. The native oracle runs the same binary under `taskset` on the same
/// count. Runs on KVM and, under `CARRICK_VCPU=soft`, on the soft carrier.
/// On main the CPL0 image held two CPUs and the guest saw `cpus=2`.
#[test]
fn mounted_static_x86_live_thread_per_cpu_on_three_or_more_cpus() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("topology-threads");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/x86_topology_threads.c");
    x86_process_entry::compile_static_fixture(&source, &elf, &["-O2", "-pthread"]);
    for count in [3u32, 4, 8] {
        let expected = format!("cpus={count}\n");
        // Run the native oracle only when the host's online/affinity CPU set
        // includes every CPU `0..count`. `taskset -c 0-<count-1>` intersects
        // with the allowed set and exits 0 on fewer-CPU hosts, printing the
        // host's smaller CPU count instead of failing.
        if host_affinity_allows_contiguous_cpus(count as usize) {
            let native = clean_command("taskset")
                .arg("-c")
                .arg(format!("0-{}", count - 1))
                .arg(&elf)
                .timeout(Duration::from_secs(10))
                .output()
                .expect("run native topology oracle");
            assert!(
                native.status.success(),
                "native oracle failed on cpus={count}: status={:?} stderr={}",
                native.status.code(),
                String::from_utf8_lossy(&native.stderr),
            );
            assert_eq!(native.stdout, expected.as_bytes(), "native oracle");
        }
        let run_dir = dir.path().join(format!("run-{count}"));
        std::fs::create_dir_all(&run_dir).unwrap();
        let (mut command, _scope) = mounted_run_command(
            &elf,
            &format!("topology-threads-{count}cpu"),
            false,
            &empty_image_archive(),
            None,
            &[],
            &run_dir,
        );
        command.env("CARRICK_EXPOSED_CPUS", count.to_string());
        let guest = Command::from_std(command)
            .timeout(Duration::from_secs(60))
            .output()
            .expect("run topology threads guest");
        assert_eq!(
            (guest.status.code(), String::from_utf8_lossy(&guest.stdout)),
            (Some(0), expected.as_str().into()),
            "cpus={count}: stderr={}",
            String::from_utf8_lossy(&guest.stderr),
        );
    }
}

/// #3916: native oracle applicability checks reflect the host's real
/// `sched_getaffinity` mask and CPUID leaf-1 initial APIC IDs rather than
/// `taskset`'s exit status or assuming identity APIC IDs on every runner.
#[test]
fn native_oracle_host_cpu_preconditions_reject_short_sparse_and_non_identity_apic_hosts() {
    let make_mask = |cpus: &[usize]| {
        // SAFETY: `cpu_set_t` is a plain bitset.
        let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::CPU_ZERO(&mut set);
            for &cpu in cpus {
                libc::CPU_SET(cpu, &mut set);
            }
        }
        set
    };
    let four_cpu = make_mask(&[0, 1, 2, 3]);
    assert!(affinity_mask_allows_contiguous_cpus(&four_cpu, 3));
    assert!(affinity_mask_allows_contiguous_cpus(&four_cpu, 4));
    assert!(!affinity_mask_allows_contiguous_cpus(&four_cpu, 8));
    assert!(!affinity_mask_allows_contiguous_cpus(&four_cpu, 0));

    let sparse = make_mask(&[0, 2, 3, 4]);
    assert!(affinity_mask_allows_contiguous_cpus(&sparse, 1));
    assert!(!affinity_mask_allows_contiguous_cpus(&sparse, 2));
    assert!(!affinity_mask_allows_contiguous_cpus(&sparse, 4));

    assert!(apic_ids_are_identity(&[0, 1, 2]));
    assert!(!apic_ids_are_identity(&[0, 2, 4]));
    assert!(!apic_ids_are_identity(&[0, 2, 1]));
    assert!(!apic_ids_are_identity(&[1, 2, 3]));

    // Live `sched_getaffinity` check on a thread pinned to CPUs 0..4 (the
    // 4-CPU hosted runner shape): 3 and 4 are allowed, 8 is refused.
    if host_affinity_allows_contiguous_cpus(4) {
        let (allow_4, allow_8) = std::thread::spawn(move || {
            // SAFETY: CPUs 0..4 are verified in the caller's affinity mask.
            assert_eq!(
                unsafe {
                    libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &four_cpu)
                },
                0
            );
            (
                host_affinity_allows_contiguous_cpus(4),
                host_affinity_allows_contiguous_cpus(8),
            )
        })
        .join()
        .unwrap();
        assert!(allow_4, "4-CPU affinity mask must allow 4 contiguous CPUs");
        assert!(
            !allow_8,
            "4-CPU affinity mask must refuse 8 contiguous CPUs"
        );
    }

    // Live CPUID probe returns one distinct initial APIC ID per probed CPU.
    if host_affinity_allows_contiguous_cpus(3) {
        let mut apic_ids =
            probe_host_initial_apic_ids(3).expect("probe initial APIC IDs on CPUs 0..3");
        assert_eq!(apic_ids.len(), 3);
        apic_ids.sort_unstable();
        apic_ids.dedup();
        assert_eq!(
            apic_ids.len(),
            3,
            "distinct logical CPUs have distinct APIC IDs"
        );
    }
}

/// #3680: the root's vfork and exec on carriers of three, four and eight
/// CPUs.
#[test]
fn mounted_static_x86_root_vfork_exec_matches_native_on_three_or_more_cpus() {
    threads_vfork_exec_matches_native_on_cpus(
        &["-DWORKERS=0", "-DFROM_MAIN"],
        "root-vfork-exec",
        &[3, 4, 8],
    );
}

/// #3680: a second thread's vfork and exec on carriers of three, four and
/// eight CPUs. A file-backed fault an idle peer above CPU 1 stops on was
/// served as CPU 1's: the host paired CPU 1's `CurrentTask` and binding with
/// the stopped CPU's live root, and the carrier died with `stopped forward
/// execution mismatch` (executor worker index 2 on a 4-CPU carrier).
#[test]
fn mounted_static_x86_thread_vfork_exec_matches_native_on_three_or_more_cpus() {
    threads_vfork_exec_matches_native_on_cpus(&["-DWORKERS=0"], "thread-vfork-exec", &[3, 4, 8]);
}

/// #3680: four siblings `pread` a host file into fresh maps beside a
/// vforking thread on carriers of three and four CPUs; the reads'
/// file-backed faults land on idle peers above CPU 1. Eight CPUs is left
/// out: under load this shape ends on the fixture's own five-second
/// deadline (exit 98) from host custody contention, which is #3275, not
/// this defect.
#[test]
fn mounted_static_x86_host_file_reads_beside_a_vfork_on_three_or_more_cpus() {
    let counts = readers_cpu_counts(&[3, 4]);
    if counts.is_empty() {
        eprintln!(
            "skipped on the soft CPU: the readers shape runs at most \
             {SOFT_READERS_MAX_CPUS} soft CPUs until #3275 (tracked for soft in #3747)"
        );
        return;
    }
    threads_vfork_exec_matches_native_on_cpus(
        &["-DREADERS"],
        "threads-vfork-exec-readers",
        &counts,
    );
}

/// The most soft CPUs the readers rows run on. Each sibling's `pread` into a
/// fresh map is supplied one destination page per rerun, and the reruns
/// contend for the MM's custody with the other readers and the vforker:
/// #3275's pathology (~600x native). On soft one such read takes 6 to 10 s
/// at 2 CPUs on main and on #3690 alike, so a reader finishing its last
/// iteration after `stop` already brushes the fixture's own five-second
/// deadline at 2 CPUs (2.2 to 5.6 s on main), and a third soft core's
/// extra contention crosses it (3.8 to 5.1 s, #3690's review). Raise this
/// with #3275's fix; #3747 tracks the soft gap. The other #3680 rows reach
/// eight on soft.
const SOFT_READERS_MAX_CPUS: u32 = 2;

/// The readers rows' CPU counts on this venue: every count on hardware,
/// and on the soft CPU only those within [`SOFT_READERS_MAX_CPUS`],
/// whatever the order of `counts`.
fn readers_cpu_counts(counts: &[u32]) -> Vec<u32> {
    counts
        .iter()
        .copied()
        .filter(|&count| !using_soft_vcpu() || count <= SOFT_READERS_MAX_CPUS)
        .collect()
}

/// A fifth thread vforks while four siblings map, touch and unmap memory.
/// On main a sibling's memory edit answers wrongly (99), or the carrier
/// dies (an unregistered forward CR3).
#[test]
#[ignore = "red until the #2890 siblings shape lands; see #2890"]
fn mounted_static_x86_thread_vfork_exec_beside_memory_editing_siblings() {
    threads_vfork_exec_matches_native(&[], "threads-vfork-exec-siblings");
}

/// #3050: Go's build reads package archives into fresh heap spans while
/// another thread vforks and execs `compile`. Here four siblings `pread`
/// this image (a host file) into never-touched anonymous maps beside the
/// vforking thread. Linux makes each destination page resident as the read
/// writes it; on main a read's completion copy is refused and the read
/// answers EFAULT (exit 93, `read errno 0014`): Go's `read ...: bad address`.
/// Every read must answer the image's size (a zero-byte answer is wrong too)
/// and leave the image's bytes in the destination (exit 90 otherwise).
#[test]
fn mounted_static_x86_host_file_reads_into_fresh_maps_beside_a_vfork() {
    threads_vfork_exec_matches_native(&["-DREADERS"], "threads-vfork-exec-readers");
}

/// #3860: four siblings `dup` and `close` a descriptor in a loop beside a
/// thread whose vfork child execs sixteen times. The child runs on its
/// lender's address space, so its exec builds the successor there, with the
/// descriptor stage held, and every edit of that space waits for the CPUs
/// running it to acknowledge a TLB shootdown. A sibling waiting for the
/// descriptor lock has interrupts masked: unless its wait acknowledges, the
/// two CPUs wait on each other until the exec's five-second bound ends the
/// run (rc 125, "unexpected idle peer physical doorbell 0xcc", the ring's
/// `fatal_unacknowledged_shootdown`). Linux answers `ok=16` and 7.
#[test]
fn mounted_static_x86_descriptor_edits_beside_a_vfork_exec() {
    threads_vfork_exec_matches_native(&["-DCLOSERS"], "threads-vfork-exec-closers");
}

/// #3860 review P0-1: a root and a forked peer repeatedly vfork+exec beside
/// two root siblings taking the production graph lock, on four CPUs. With `SpinLock::lock`
/// reduced to a plain spin, one exec owner holds the fd-map lock while a
/// second holds the graph lock waiting for it and a third spins on the graph
/// lock without acknowledging the first owner's TLB shootdown. KVM then dies
/// at `fatal_unacknowledged_shootdown`; Linux prints `ok=16` and exits 7.
#[test]
fn mounted_static_x86_parallel_vfork_exec_graph_waiters_acknowledge_shootdowns() {
    threads_vfork_exec_matches_native_on_cpus(
        &["-DPARALLEL_EXEC", "-DWORKERS=2", "-DROUNDS=60"],
        "parallel-vfork-exec-graph-waiters",
        &[4],
    );
}

/// #3860 review P0-2: a lender thread is suspended in vfork while the child
/// blocks on a pipe and the lender's root sibling execs. Linux kills the
/// suspended thread, installs the successor, and leaves the child running on
/// the old MM until it receives and acknowledges the successor's pipe byte.
#[test]
fn mounted_static_x86_vfork_lender_sibling_exec_orphans_the_old_mm() {
    threads_vfork_exec_matches_native(&["-DLENDER_EXEC"], "vfork-lender-sibling-exec");
}

/// The forked-lender exec rows (`x86_vfork_lender_execs.c`) against the
/// native oracle, on four exposed CPUs.
fn vfork_lender_execs_matches_native(flags: &[&str], run_id: &str, rounds: u32) {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join(run_id);
    let rounds_flag = format!("-DROUNDS={rounds}");
    let mut all = vec![
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-O1",
        rounds_flag.as_str(),
    ];
    all.extend_from_slice(flags);
    compile_assembly_with_flags("x86_vfork_lender_execs.c", &elf, &all);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(60))
        .output()
        .expect("run native vfork-lender-execs oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(
        native.stdout,
        format!("ok={rounds:04x}\n").as_bytes(),
        "native oracle"
    );
    // A run on its deadline is a hang: the capture names where it parked.
    let (guest, capture) = run_mounted_binary_within_on_cpus(
        &elf,
        run_id,
        false,
        &empty_image_archive(),
        None,
        Duration::from_secs(if using_soft_vcpu() { 600 } else { 120 }),
        &[],
        Some(4),
    );
    assert_eq!(
        capture, None,
        "x86_vfork_lender_execs hung past its deadline"
    );
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "82 a fork failed (round, errno), 83 a lender's status was not exit 0 \
         (round, status), 87 the successor could not reap the vfork child, 88 \
         the child's fault report was not `C`. Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr),
    );
}

/// #3860 review round 3, P0-1 (1): a forked lender's main thread execs while
/// its worker is suspended in vfork. Two live tasks run on the old MM's
/// lineage: the successor image and the vfork child, which then maps four
/// fresh pages, faults sixteen untouched ones and reads every word back.
/// Linux keeps the old MM for the child. A stock that quarantines the lent
/// predecessor refuses those faults: rc 125, `owner grant physical table
/// credit refused: StaleExecution`.
#[test]
fn mounted_static_x86_vfork_child_faults_its_forked_lenders_mm_after_the_lenders_exec() {
    vfork_lender_execs_matches_native(&[], "vfork-lender-execs-fault", 3);
}

/// #3860 review round 3, P0-1 (2): 500 rounds of the same shape. Every
/// round's old MM must return to the fork stock when its last holder, the
/// vfork child, exits: the stock is finite, and a leaked MM per round ends
/// the run at round 282 with the lender's `SIGSEGV` (exit 83).
#[test]
fn mounted_static_x86_forked_lender_execs_return_their_old_mm_for_500_rounds() {
    vfork_lender_execs_matches_native(&[], "vfork-lender-execs-reuse", 500);
}

/// #3860 review round 3, P0-2: the vfork child exits between 0 and 3 ms
/// after its start, in 50 us steps, while its lender's exec is in flight,
/// so the loan ends before, during and after the exec's commit. The loan
/// table decides the old MM's last holder once, after the adoption: the
/// exec's caller or the child retires it, never both and never neither. A
/// second check after the adoption is fatal 206 (`vfork_loan_mismatch`, rc
/// 125) whenever the child left in between.
#[test]
fn mounted_static_x86_vfork_child_exit_races_its_lenders_exec() {
    vfork_lender_execs_matches_native(&["-DRACE"], "vfork-lender-execs-race", 1500);
}

/// The same race with the child leaving by its own exec commit (#3861: 200
/// rounds exceeds the ~56-round stock cliff where an unreclaimed orphaned MM
/// left by the last borrower's exec exhausts exec tables with ENOMEM).
#[test]
fn mounted_static_x86_vfork_child_exec_races_its_lenders_exec() {
    vfork_lender_execs_matches_native(&["-DRACE_EXEC"], "vfork-lender-execs-race-exec", 200);
}

/// #3759: `exit_group` beside four threads mid host-file `pread` into fresh
/// maps (`-DREADERS -DEXIT_MID_READ`: the root sleeps 1.5 s, then calls
/// `exit_group(42)` with no vfork). A reader whose copy faulted while a
/// sibling edited the space parks with the contended-fault metadata
/// receipt; woken before the close, it is retired by the closing group
/// instead of replaying. On main the terminal release kept that receipt as a
/// pending operation and the run died with rc 125, "native process
/// quarantined at native_process_runtime.rs:8497:36" (KVM and soft x86,
/// most runs at 2 or 3 exposed CPUs). Linux answers 42 every time.
///
/// This row is the KVM half. On soft x86 the same close sometimes hangs the
/// run (#3778, a separate defect that predates this fix), so the soft half is
/// its own row below, ignored with that reason until #3778 lands; this row
/// defers to it there instead of running a witness that row owns.
#[test]
fn mounted_static_x86_exit_group_beside_host_file_readers_reports_its_status_on_kvm() {
    if using_soft_vcpu() || skip_without_kvm() {
        return;
    }
    exit_group_beside_host_file_readers_answers_its_status();
}

/// The soft x86 half of
/// [`mounted_static_x86_exit_group_beside_host_file_readers_reports_its_status_on_kvm`]:
/// the same witness under `CARRICK_VCPU=soft`. Remove the ignore in #3778's
/// fix.
#[test]
#[ignore = "#3778: on soft x86, exit_group beside host-file readers sometimes hangs the run"]
fn mounted_static_x86_exit_group_beside_host_file_readers_reports_its_status_on_soft_x86() {
    if skip_without_kvm() {
        return;
    }
    exit_group_beside_host_file_readers_answers_its_status();
}

fn exit_group_beside_host_file_readers_answers_its_status() {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("threads-readers-exit-group");
    compile_assembly_with_flags(
        "x86_threads_vfork_exec.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
            "-DREADERS",
            "-DEXIT_MID_READ",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native readers exit_group oracle");
    assert_eq!(native.status.code(), Some(42), "native oracle");
    assert!(native.stdout.is_empty(), "native oracle");
    let deadline = if using_soft_vcpu() {
        Duration::from_secs(30)
    } else {
        Duration::from_secs(10)
    };
    // One close races the readers differently each run; main quarantined
    // most of them, so a few runs per CPU count make the witness reliable.
    for cpus in [2u32, 3] {
        for run in 0..3 {
            let run_dir = dir.path().join(format!("run-{cpus}-{run}"));
            std::fs::create_dir_all(&run_dir).unwrap();
            let label = format!("threads-readers-exit-group-{cpus}cpu-{run}");
            let (mut command, _scope) = mounted_run_command(
                &elf,
                &label,
                false,
                &empty_image_archive(),
                None,
                &[],
                &run_dir,
            );
            command.env("CARRICK_EXPOSED_CPUS", cpus.to_string());
            let mut child = command
                .spawn()
                .expect("spawn x86_threads_vfork_exec -DREADERS -DEXIT_MID_READ");
            if child
                .wait_timeout(deadline)
                .expect("wait for x86_threads_vfork_exec")
                .is_none()
            {
                let _ = child.kill();
                let output = child.wait_with_output().expect("collect hung run");
                panic!(
                    "cpus={cpus} run={run}: exit_group beside readers hung past {deadline:?}; \
                     stderr={}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            let output = child
                .wait_with_output()
                .expect("collect x86_threads_vfork_exec output");
            assert_eq!(
                (output.status.code(), output.stdout.as_slice()),
                (native.status.code(), native.stdout.as_slice()),
                "cpus={cpus} run={run}: 125 is a carrier failure such as the #3759 \
                 quarantine. stderr={}",
                String::from_utf8_lossy(&output.stderr),
            );
        }
    }
}

#[test]
fn mounted_static_x86_host_file_map_refusal_reaches_guest_and_census() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("host-file-map-refusal");
    compile_assembly("x86_host_file_map_refusal.S", &elf);

    let guest = run_mounted_binary(&elf, "host-file-map-refusal", true);
    assert_eq!(
        guest.status.code(),
        Some(libc::ENOSYS),
        "the guest mmap must receive the host-file refusal: {}",
        String::from_utf8_lossy(&guest.stderr),
    );
    let report: serde_json::Value =
        serde_json::from_slice(&guest.stdout).expect("parse CPL0 execution witness JSON");
    let witness = &report["report"]["execution_witness"];
    assert_eq!(witness["backend"], expected_backend_label());
    assert_eq!(
        witness["host_forward_families"],
        serde_json::json!([{ "family": "host-file", "count": 1 }]),
        "one MapPrivate record must cross the CPL0 host-file trap",
    );
    assert_eq!(
        witness["guest_refusal_families"],
        serde_json::json!([{ "family": "host_file_venue", "count": 1 }]),
        "the refused mapping must be counted once by the run",
    );
}

/// #3275: a host-file `pread64` into a fresh anonymous map must cross to the
/// host a small constant number of times per call, not once per destination
/// page. `threads` threads each read this image (about 130 fresh pages) into
/// a fresh map `ITERATIONS` times; the EL1 census counts every crossing of
/// the syscall: its forwards (the host read and each destination supply),
/// host services and continuation redispatches.
fn host_file_pread_into_fresh_maps_crosses_a_bounded_number_of_times(threads: u32) {
    // Per host read (one `HOST_FILE_CHUNK_BYTES` call): the read itself,
    // plus a "not now" rerun when a destination supply meets another
    // thread's MM editor. Never one per destination page (16 per call here).
    const CROSSINGS_PER_CALL: u64 = 4;
    // `x86_pread_fresh_map.c`'s ITERATIONS.
    const FRESH_MAP_READS_PER_THREAD: u64 = 8;
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let run_id = format!("pread-fresh-map-{threads}t");
    let elf = dir.path().join(&run_id);
    let threads_flag = format!("-DTHREADS={threads}");
    compile_assembly_with_flags(
        "x86_pread_fresh_map.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
            &threads_flag,
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native pread-fresh-map oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    let census_dir = dir.path().join("census");
    let (guest, _) = run_mounted_binary_in_archive_with_census(
        &elf,
        &run_id,
        false,
        &empty_image_archive(),
        Some(&census_dir),
    );
    // A read may be short (the call count is not compared); every image
    // read must still answer the image's bytes.
    assert_eq!(
        guest.status.code(),
        native.status.code(),
        "92 an unreadable image, 93 a wrong read answer, 90 wrong bytes, 99 a failed \
         mmap or munmap. Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
    let preads: u64 = std::str::from_utf8(&guest.stdout)
        .unwrap()
        .trim()
        .strip_prefix("preads=")
        .and_then(|count| count.parse().ok())
        .expect("preads=<count>");
    let census_files: Vec<_> = std::fs::read_dir(&census_dir)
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
    let crossings = count("el1_forwarded") + count("host_services") + count("redispatches");
    println!(
        "pread64 into fresh maps, {threads} thread(s): {preads} calls (plus the root's \
         warm read), {crossings} crossings: {row}"
    );
    // Each image read (the fixture's ITERATIONS per thread, plus the root's
    // warm read of the image) takes one call per host-file chunk, plus the
    // one that reads EOF. The bound is per image read, so shorter answers
    // (more calls) cannot hide a per-page cost.
    let image_len = std::fs::metadata(&elf).unwrap().len();
    let chunk = carrick_core_abi::host_file::HOST_FILE_CHUNK_BYTES as u64;
    let calls_per_image_read = image_len.div_ceil(chunk) + 1;
    let image_reads = u64::from(threads) * FRESH_MAP_READS_PER_THREAD + 1;
    assert!(
        preads <= calls_per_image_read * (image_reads - 1),
        "{preads} pread64 calls for {} image reads of {image_len} bytes: answers shorter \
         than a {chunk}-byte chunk",
        image_reads - 1
    );
    let bound = CROSSINGS_PER_CALL * calls_per_image_read * image_reads;
    assert!(
        crossings <= bound,
        "host-file pread64s into fresh maps crossed {crossings} times for {image_reads} \
         image reads ({preads} calls), over {CROSSINGS_PER_CALL} per {chunk}-byte call \
         ({bound}; #3275): {row}"
    );
}

#[test]
fn mounted_static_x86_host_file_pread_into_a_fresh_map_crosses_a_bounded_number_of_times() {
    host_file_pread_into_fresh_maps_crosses_a_bounded_number_of_times(1);
}

/// Two live readers share one MM's supply and editor.
#[test]
fn mounted_static_x86_host_file_preads_from_two_threads_cross_a_bounded_number_of_times() {
    host_file_pread_into_fresh_maps_crosses_a_bounded_number_of_times(2);
}

/// Witnesses 1 & 2 (#3633): under continuous shared-MM editors (four readers
/// doing host-file preads into fresh maps beside a vforking thread) across 2,
/// 3, and 8 exposed CPUs, fork-intent handoff bounds ordinary-editor reruns to
/// at most one per completed fork (plus any give-ups):
/// `editor_held_ordinary <= fork_completed + fork_intent_give_ups`.
/// Red on `origin/main` and under the `NoMarker` mutant, where readers re-enter
/// `active_editor` ahead of the woken vfork.
#[test]
fn mounted_static_x86_host_file_reads_beside_vfork_bounds_editor_reruns_by_intent() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("threads-vfork-exec-readers-intent");
    compile_assembly_with_flags(
        "x86_threads_vfork_exec.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
            "-DREADERS",
        ],
    );

    for cpus in readers_cpu_counts(&[2, 3, 8]) {
        let census_dir = dir.path().join(format!("census-{cpus}"));
        std::fs::create_dir_all(&census_dir).unwrap();
        let run_dir = dir.path().join(format!("run-{cpus}"));
        std::fs::create_dir_all(&run_dir).unwrap();
        let label = format!("threads-vfork-readers-intent-{cpus}cpu");
        let (mut command, _scope) = mounted_run_command(
            &elf,
            &label,
            false,
            &empty_image_archive(),
            Some(&census_dir),
            &[],
            &run_dir,
        );
        command.env("CARRICK_EXPOSED_CPUS", cpus.to_string());
        let mut child = command
            .spawn()
            .expect("spawn x86_threads_vfork_exec -DREADERS with census");
        assert!(
            child
                .wait_timeout(Duration::from_secs(10))
                .expect("wait for x86_threads_vfork_exec")
                .is_some(),
            "cpus={cpus}: x86_threads_vfork_exec -DREADERS timed out after 10s"
        );
        let output = child
            .wait_with_output()
            .expect("collect x86_threads_vfork_exec output");
        assert_eq!(
            (output.status.code(), output.stdout.as_slice()),
            (Some(7), b"ok=16\n".as_slice()),
            "cpus={cpus}: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        let census_files: Vec<_> = std::fs::read_dir(&census_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
            .collect();
        assert_eq!(census_files.len(), 1, "cpus={cpus}: expected 1 census json");
        let census: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&census_files[0]).unwrap()).unwrap();
        let capacity = &census["capacity"];
        let completed = capacity["fork_completed"].as_u64().unwrap_or(0);
        let give_ups = capacity["fork_intent_give_ups"].as_u64().unwrap_or(0);
        let marks = capacity["fork_intent_marks"].as_u64().unwrap_or(0);
        let causes = &capacity["fork_rerun_causes"];
        let editor_ordinary = causes["editor_held_ordinary"].as_u64().unwrap_or(0);
        let editor_passing = causes["editor_held_passing"].as_u64().unwrap_or(0);
        let editor_foreign = causes["editor_held_foreign_intent"].as_u64().unwrap_or(0);
        let gate = causes["gate"].as_u64().unwrap_or(0);
        let pc_meta = causes["parent_changed_metadata"].as_u64().unwrap_or(0);
        let pc_word = causes["parent_changed_word"].as_u64().unwrap_or(0);
        let other = causes["other"].as_u64().unwrap_or(0);
        eprintln!(
            "cpus={cpus} completed={completed} marks={marks} give_ups={give_ups} \
             editor_ordinary={editor_ordinary} editor_passing={editor_passing} \
             editor_foreign={editor_foreign} gate={gate} pc_meta={pc_meta} \
             pc_word={pc_word} other={other}"
        );
        assert!(
            completed >= 16,
            "cpus={cpus}: expected at least 16 completed forks, got {completed}"
        );
        assert!(
            editor_ordinary <= completed + give_ups,
            "cpus={cpus}: ordinary-editor fork reruns ({editor_ordinary}) exceeded \
             fork_completed ({completed}) + fork_intent_give_ups ({give_ups}); \
             fork-intent handoff failed to bound ordinary-editor starvation"
        );
    }
}

/// #3170: a first-touch write to a read-only private file mapping. Linux
/// answers SIGSEGV with `SEGV_ACCERR` at the written byte: the page is mapped
/// and its protection denies the write. The root admits a host-backed page
/// whatever its protection, so the first-touch window selection is where the
/// protection is judged; on main its `Limit` refusal was reported as a hole,
/// `SEGV_MAPERR` (exit 94).
#[test]
fn mounted_static_x86_first_write_to_a_read_only_file_map_is_an_access_error() {
    first_write_segv_code_matches_native(&[], "94 is SEGV_MAPERR where Linux gives SEGV_ACCERR");
}

/// #3170: the shared policy's cause decides the `si_code` of every declined
/// fault. A write into the page unmapped between two anonymous maps is
/// `SEGV_MAPERR` at the written byte, as Linux answers: no mapping covers it.
#[test]
fn mounted_static_x86_write_to_a_hole_between_maps_is_a_map_error() {
    first_write_segv_code_matches_native(
        &["-DHOLE"],
        "94 is SEGV_ACCERR where Linux gives SEGV_MAPERR",
    );
}

/// Run `x86_write_readonly_file_map.c` (with `defines`) natively and in the
/// guest; both must take the expected SIGSEGV (exit 7).
fn first_write_segv_code_matches_native(defines: &[&str], wrong: &str) {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("write-readonly-file-map");
    let mut flags = vec![
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-O1",
    ];
    flags.extend_from_slice(defines);
    compile_assembly_with_flags("x86_write_readonly_file_map.c", &elf, &flags);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native read-only file map oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");

    let guest = run_mounted_binary(&elf, "write-readonly-file-map", false);
    assert_eq!(
        guest.status.code(),
        native.status.code(),
        "{wrong}; 93 the write landed; \
         95 another si_code; 96 a wrong si_addr; 90-92 setup. Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #3004: Go's preemption shape. Two clone threads each register a mapped,
/// never-touched alternate signal stack and a `SA_ONSTACK` SIGURG handler,
/// and the root sends SIGURG at them. Linux makes each stack page resident
/// as it writes the frame and runs the handler there. On main the ring's
/// frame write is refused (the copy may not supply a backing page) and each
/// thread is killed by a forced SIGSEGV: the run exits 139.
#[test]
fn mounted_static_x86_thread_handlers_run_on_untouched_alternate_stacks() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("untouched-altstack-threads");
    compile_assembly_with_flags(
        "x86_signal_untouched_altstack_threads.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native untouched-altstack oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");

    let guest = run_mounted_binary(&elf, "untouched-altstack-threads", false);
    assert_eq!(
        guest.status.code(),
        native.status.code(),
        "139 is a refused signal frame (a forced SIGSEGV); 95 a handler off its \
         alternate stack or wrong delivery count; 96 a lost signal; 97 tgkill failed. \
         Stdout: {} Stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #3174: glibc's `pthread_cond_timedwait`, `sem_timedwait` and timed locks
/// wait with `FUTEX_WAIT_BITSET` and an absolute deadline on MONOTONIC or
/// (with `FUTEX_CLOCK_REALTIME`) REALTIME, and abort on an unexpected errno.
/// The fixture runs each Linux answer of that wait between two live threads,
/// in a fork child and then in the run root: ETIMEDOUT on both clocks (never
/// early), a past deadline, EAGAIN, EINVAL, EFAULT, the timespec read before
/// an empty bitset or a misaligned word (EFAULT first, then EINVAL), a
/// counted wake, EINTR with and without SA_RESTART, and 16 timed waits on
/// an unchanging word that all answer 0 while the main thread keeps running
/// and its FUTEX_WAKE counts sum to 16. On main the ring declined every timed bitset wait, which a fork
/// child answers ENOSYS.
#[test]
fn mounted_static_x86_timed_futex_bitset_matches_native_in_root_and_fork_child() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("timed-futex-bitset");
    compile_assembly_with_flags(
        "x86_timed_futex_bitset.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(20))
        .output()
        .expect("run native timed-futex oracle");
    let expected = |who: &str| {
        format!(
            "{who} mono=-110 rt=-110 past=-110 eagain=-11 einval=-22 efault=-14 \
             zmask=-22 zmaskfault=-14 misalign=-22 misalignfault=-14 wake=0 \
             eintr=-4 sarestart=-4 pool=16\n"
        )
    };
    let expected = format!("{}{}", expected("child"), expected("root"));
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(
        String::from_utf8_lossy(&native.stdout),
        expected,
        "native oracle"
    );

    let guest = run_mounted_binary_within(
        &elf,
        "timed-futex-bitset",
        false,
        &empty_image_archive(),
        None,
        Duration::from_secs(30),
        &[],
    )
    .0;
    assert_eq!(
        (
            guest.status.code(),
            String::from_utf8_lossy(&guest.stdout).into_owned()
        ),
        (native.status.code(), expected),
        "a field reading -38 is the declined (ENOSYS) wait; \"early\" or \"late\" a \
         wait that returned before or long after its deadline. Stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #3191: a futex wait that finds its bucket held waits for the holder's
/// short section, and never answers for it. Two player threads take 20000
/// turns each on one futex word, so their waits and wakes contend one
/// bucket every round, while 16 more threads stay blocked in untimed
/// waits; in a fork child, then in the run root. Linux answers every wait 0
/// or EAGAIN, and the final wake's count equals the pool waits that
/// answered 0 (`park=1`), however many had parked by then. This is a
/// population check against the native oracle, not a red witness: the
/// production adapter already waited for a held bucket on main (the
/// 1024-spin decline was the fixture lane's), and `park=1` holds whether
/// or not any pool waiter parked.
#[test]
fn mounted_static_x86_futex_bucket_hammer_matches_native_in_root_and_fork_child() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("futex-bucket-hammer");
    compile_assembly_with_flags(
        "x86_futex_bucket_hammer.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(20))
        .output()
        .expect("run native futex-hammer oracle");
    let expected = "child ping=20000 wrong=0 park=1\nroot ping=20000 wrong=0 park=1\n";
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(
        String::from_utf8_lossy(&native.stdout),
        expected,
        "native oracle"
    );

    let guest = run_mounted_binary_within(
        &elf,
        "futex-bucket-hammer",
        false,
        &empty_image_archive(),
        None,
        Duration::from_secs(60),
        &[],
    )
    .0;
    assert_eq!(
        (
            guest.status.code(),
            String::from_utf8_lossy(&guest.stdout).into_owned()
        ),
        (native.status.code(), expected.to_owned()),
        "a nonzero `wrong` counts futex answers Linux never gives (a declined \
         wait reads ENOSYS). Stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #2792: a user page fault that ends in a fatal signal leaves its entry
/// frame for the scheduler. Its CPU must stop holding that fault: the next
/// task there takes its own page faults. Sixteen fork children die of
/// SIGSEGV beside three siblings that fault in fresh pages; the carrier
/// died on a CPL0 `ud2` (kernel fault vector 6) at the next sibling fault.
#[test]
fn mounted_static_x86_fault_death_leaves_the_cpu_to_faulting_siblings() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("fault-death");
    compile_assembly_with_flags(
        "x86_fault_death_beside_faulting_siblings.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native fault-death oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"segv=16 clean=3\n", "native oracle");

    let guest = run_mounted_binary(&elf, "fault-death-beside-siblings", false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #2813: a copy-on-write whose residency row finds no slot is not dropped.
/// Parent and child both write all 2048 pages of an anonymous mapping they
/// share after a fork. Each resolved write replaces the page's residency row; with the
/// table's probe chains full the replacement row was silently not
/// published, and the carrier refused the completion (`owner COW
/// replacement residency absent`), ending the run.
#[test]
fn mounted_static_x86_fork_cow_keeps_residency_when_the_table_is_full() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("fork-cow-residency");
    compile_assembly_with_flags(
        "x86_fork_cow_residency_capacity.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native fork-COW residency oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"rounds=1 ok\n", "native oracle");

    let guest = run_mounted_binary(&elf, "fork-cow-residency-capacity", false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #2813: a munmap that splits a residency row keeps the parts it leaves.
/// After a fork the parent unmaps every other page of an 8192-page
/// anonymous mapping, so each hole splits a row and the row count passes
/// what the table's probe chains hold. A part that found no slot was
/// silently dropped, and the parent's next write to such a page ended the
/// run (`owner COW source residency`).
#[test]
fn mounted_static_x86_munmap_split_keeps_residency_when_the_table_is_full() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("munmap-split-residency");
    compile_assembly_with_flags(
        "x86_munmap_split_residency_capacity.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native munmap-split residency oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"split ok\n", "native oracle");

    // 4096 one-page munmaps and 12288 copy-on-writes: about ten seconds on
    // a release carrier, so this fixture has its own deadline.
    let (guest, _) = run_mounted_binary_within(
        &elf,
        "munmap-split-residency-capacity",
        false,
        &empty_image_archive(),
        None,
        Duration::from_secs(90),
        &[],
    );
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// `mremap` of private anonymous rows, in the root and in a forked child
/// beside its live parent (#3152): grow in place, shrink, and grow by move
/// past a blocker, each with Linux's address and bytes. Before #3152 the x86
/// ring had no `mremap` arm and every shape answered a counted ENOSYS.
#[test]
fn mounted_static_x86_mremap_grows_shrinks_and_moves_anonymous_rows_as_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("mremap-anonymous-growth");
    compile_assembly_with_flags(
        "x86_mremap_anonymous_growth.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native mremap oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"mremap ok\n", "native oracle");
    let guest = run_mounted_binary(&elf, "mremap-anonymous-growth", false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "11-14 a root shape (grow in place, shrink, grow by move, the moved \
         source vacant), 21-24 the child's, 25 the child's shrink of its \
         inherited row, 33 a parent row the child changed, 9 \
         a setup map; the errno or bad value is printed. stdout: {} \
         stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// `mremap` of an old range that is not one mapping (#3171), in the root and
/// in a forked child beside its live parent, answered as native Linux
/// answers each shape: a shrink across mappings of the same type, of
/// different protections or sharing, or over holes, returns `old_address`
/// and retires the whole tail; a same-size call returns `old_address`;
/// only an unmapped `old_address` is EFAULT, before any effect; growth
/// across mappings is EFAULT. Each line carries the result and which of the
/// four pages are vacant afterwards. Before #3171 the ring left the
/// cross-mapping shrinks unrouted (a counted ENOSYS, `r=-38`).
#[test]
fn mounted_static_x86_mremap_shrink_across_mappings_answers_as_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("mremap-shrink-across-mappings");
    compile_assembly_with_flags(
        "x86_mremap_shrink_across_mappings.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native mremap shrink oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    let native_lines = String::from_utf8_lossy(&native.stdout);
    assert!(
        native_lines.starts_with("child\n")
            && native_lines.contains("rw_then_r_shrink_1 r=0 v=0111 h=1\n")
            && native_lines.contains("hole_at_start_shrink_1 r=-14 v=1000 h=-\n"),
        "native oracle: {native_lines}"
    );
    let guest = run_mounted_binary(&elf, "mremap-shrink-across-mappings", false);
    assert_eq!(
        (guest.status.code(), String::from_utf8_lossy(&guest.stdout)),
        (native.status.code(), native_lines.clone()),
        "lines after `child` are the forked child's; r=-38 is an unrouted \
         shape. stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// The census row of one syscall by name, from the run's single census file.
fn census_row(census_dir: &std::path::Path, name: &str) -> serde_json::Value {
    let census_files: Vec<_> = std::fs::read_dir(census_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(census_files.len(), 1, "one carrier census emitted");
    let census: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&census_files[0]).unwrap()).unwrap();
    census["rows"]
        .as_array()
        .expect("census rows")
        .iter()
        .find(|row| row["name"] == name)
        .cloned()
        .unwrap_or_else(|| panic!("no census row for {name}: {census}"))
}

/// Asserts the census served every `mremap` of the run in ring: at least
/// `served` calls, none forwarded to the host and none refused.
fn assert_mremap_served_in_ring(census_dir: &std::path::Path, served: u64) {
    let row = census_row(census_dir, "mremap");
    assert!(
        row["el1_served"].as_u64().is_some_and(|n| n >= served)
            && row["el1_forwarded"] == 0
            && row["refused"] == 0
            && row["venue_refused"] == 0,
        "every mremap is served in ring, at least {served}: {row}"
    );
}

/// `mremap(MREMAP_MAYMOVE)` of a populated private anonymous row (#2611),
/// in the root and in a forked child beside its live parent: a written
/// two-page row with a blocker after it grows to four pages at a new
/// address, keeps both bytes, reads 0 in the growth and takes a store
/// there, and its old address is vacant again. The child also moves a
/// populated row it still shares with its parent, and the parent's copy
/// keeps its address and bytes. The census must show every call served in
/// ring. On main the ring refuses a move whose source has pages (#3165
/// serves only an untouched source), so the root's move answers a counted
/// ENOSYS (exit 11, `-38`).
#[test]
#[ignore = "red until the populated move lands on the memory core's TransferRange (#2611)"]
fn mounted_static_x86_mremap_moves_a_populated_row_as_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("mremap-populated-move");
    compile_assembly_with_flags(
        "x86_mremap_populated_move.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native populated mremap oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"populated move ok\n", "native oracle");
    let census_dir = dir.path().join("census");
    let (guest, _) = run_mounted_binary_within(
        &elf,
        "mremap-populated-move",
        false,
        &empty_image_archive(),
        Some(&census_dir),
        Duration::from_secs(5),
        &[],
    );
    assert_eq!(
        (guest.status.code(), String::from_utf8_lossy(&guest.stdout)),
        (
            native.status.code(),
            String::from_utf8_lossy(&native.stdout)
        ),
        "11-15 the root's move (11 the call, 12 a lost byte, 13 the growth, \
         14 the source not vacant, 15 the blocker), 21-25 the child's, 26-27 \
         the child's move of a row shared with its parent, 33 the parent's \
         shared row changed, 34 the parent's moved row changed, 9 a setup \
         call; the errno or bad value is printed. stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    // Three moves (root, child, child's shared row), each served in ring.
    assert_mremap_served_in_ring(&census_dir, 3);
}

/// apt's package-cache growth through static glibc (#2611): a filled 24 MiB
/// private anonymous map grows 1 MiB at a time with `MREMAP_MAYMOVE`, 28
/// times, in the root and then in a forked child (apt-get's own case). A
/// blocker one MiB past the map keeps the first step in place and makes
/// the second move, as in apt's native trace. Every step must keep each
/// byte written so far and zero-fill the new MiB, against native Linux.
/// On main the second step's populated move is a counted ENOSYS, so the
/// run prints `FAIL root step=2 mremap errno 38` where apt-get stops with
/// `Dynamic MMap ran out of room`.
#[test]
#[ignore = "red until the populated move lands on the memory core's TransferRange (#2611)"]
fn mounted_static_x86_glibc_apt_cache_growth_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("glibc-apt-cache-growth");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/x86_glibc_apt_cache_growth.c");
    x86_process_entry::compile_static_fixture(&source, &elf, &["-O2"]);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(20))
        .output()
        .expect("run native apt cache growth oracle");
    let native_lines = String::from_utf8_lossy(&native.stdout).into_owned();
    assert_eq!(
        (native.status.code(), native_lines.as_str()),
        (
            Some(7),
            "root steps=28 bytes=54525952 in_place_then_moved moved=yes\n\
             child steps=28 bytes=54525952 in_place_then_moved moved=yes\n\
             apt cache growth ok\n"
        ),
        "native oracle"
    );
    let census_dir = dir.path().join("census");
    // Two runs of 28 steps over a 52 MiB map: first touch of about 26,000
    // pages, so the fixture has its own deadline.
    let (guest, _) = run_mounted_binary_within(
        &elf,
        "glibc-apt-cache-growth",
        false,
        &empty_image_archive(),
        Some(&census_dir),
        Duration::from_secs(60),
        &[],
    );
    assert_eq!(
        (
            guest.status.code(),
            String::from_utf8_lossy(&guest.stdout).into_owned()
        ),
        (native.status.code(), native_lines),
        "stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_mremap_served_in_ring(&census_dir, 2 * 28);
}

/// A counted in-ring refusal appears in the run's compat report (#3152).
/// The ring answers `tuxcall` (x86_64 184, never implemented by Linux)
/// with ENOSYS, as Linux does, and counts it; before #3152 the report was built only from host
/// dispatch and showed no gap for such a run.
#[test]
fn mounted_static_x86_ring_refusal_appears_in_the_compat_report() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("unrouted-syscall-counted");
    compile_assembly_with_flags(
        "x86_unrouted_syscall_counted.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native tuxcall oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"U\n", "native oracle");
    let guest = run_mounted_binary(&elf, "unrouted-syscall-counted", true);
    assert_eq!(
        guest.status.code(),
        Some(7),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
    let envelope = guest
        .stdout
        .strip_prefix(b"U\n")
        .expect("guest tuxcall output");
    let report: serde_json::Value = serde_json::from_slice(envelope).unwrap();
    let rows = report["report"]["ring_refused_syscalls"]
        .as_array()
        .unwrap_or_else(|| panic!("no ring refusals in the report: {}", report["report"]));
    // `tuxcall` has no canonical syscall, so the ring counts it in its
    // overflow bucket (native 512, "unknown"): two calls, one root row.
    assert!(
        rows.iter().any(|row| row["native"] == 512
            && row["name"] == "unknown"
            && row["caller"] == "root"
            && row["count"] == 2),
        "two tuxcalls are one root ring-refusal row of count 2: {rows:?}"
    );
    let summary = &report["report"]["summary"];
    assert_eq!(
        summary["distinct_ring_refused_syscalls"],
        rows.len(),
        "{summary}"
    );
    let invocations: u64 = rows
        .iter()
        .map(|row| {
            row["count"]
                .as_u64()
                .expect("every row has a numeric count")
        })
        .sum();
    assert_eq!(
        summary["ring_refused_invocations"].as_u64(),
        Some(invocations),
        "{summary}"
    );
}

#[test]
fn mounted_static_x86_exec_refuses_before_replacement_identity() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("exec-dependency");
    compile_assembly("x86_exec_dependency.S", &elf);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .unwrap();
    assert_eq!(native.status.code(), Some(7));
    assert_eq!(native.stdout, b"E\n");
    assert!(native.stderr.is_empty());
    let guest = run_mounted_binary(&elf, "exec-dependency", false);
    assert_eq!(
        guest.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(
        guest.stdout, b"E\n",
        "x86 root self-exec must replace the image and match native stdout"
    );
    assert!(guest.stderr.is_empty());
}

#[test]
fn mounted_static_x86_identity_eperm_matches_native() {
    compare_mounted_assembly_with_native("x86_identity_eperm.S", b"P\n");
}

#[test]
fn mounted_static_x86_identity_fork_matches_native() {
    compare_mounted_assembly_with_native("x86_identity_fork.S", b"K\n");
}

#[test]
fn mounted_static_x86_ipc_msg_round_trip_matches_native() {
    compare_mounted_assembly_with_native("x86_ipc_msg.S", b"M\n");
}

#[test]
fn mounted_static_x86_ipc_sem_blocked_waiter_matches_native() {
    compare_mounted_assembly_with_native("x86_ipc_sem.S", b"S\n");
}

#[test]
fn mounted_static_x86_ipc_sem_undo_matches_native() {
    compare_mounted_assembly_with_native("x86_ipc_sem_undo.S", b"U\n");
}

#[test]
fn mounted_static_x86_ipc_sem_rmid_matches_native() {
    compare_mounted_assembly_with_native("x86_ipc_sem_rmid.S", b"R\n");
}

#[test]
fn mounted_static_x86_ipc_shm_unrouted_refusal() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("shm-unrouted");
    compile_assembly("x86_ipc_shm_unrouted.S", &elf);
    let run = run_mounted_binary(&elf, "x86_ipc_shm_unrouted.S", false);
    assert_eq!(
        run.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(run.stdout, b"U\n");
}

#[test]
fn mounted_static_x86_ipc_perm_eacces_matches_native() {
    compare_mounted_assembly_with_native("x86_ipc_perm.S", b"P\n");
}

#[test]
fn mounted_static_x86_guest_owned_calls_refuse_without_host_effects() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("authority-refusal");
    compile_assembly("x86_authority_refusal.S", &elf);
    let run = run_mounted_binary(&elf, "authority-refusal", true);
    assert_eq!(
        run.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let envelope = run
        .stdout
        .strip_prefix(b"R\n")
        .expect("guest refusal witness");
    let report: serde_json::Value = serde_json::from_slice(envelope).unwrap();
    let witness = &report["report"]["execution_witness"];
    assert_eq!(witness["host_forwards"], 1); // write only; exit uses its owned receipt
    assert_eq!(witness["portal_exits"], 2); // write and the owned root-exit receipt
    assert!(witness["guest_refusal_families"].is_null(), "{report}");
    assert_eq!(report["report"]["summary"]["distinct_partial_syscalls"], 0);
}

#[test]
#[ignore = "CPL0 mprotect needs the shared anonymous descriptor editor and x86 SIGSEGV delivery"]
fn mounted_static_x86_mprotect_none_faults_like_native() {
    compare_mounted_fault_with_native("x86_mprotect_fault.S");
}

#[test]
#[ignore = "CPL0 munmap needs the shared anonymous descriptor editor and x86 SIGSEGV delivery"]
fn mounted_static_x86_munmap_faults_like_native() {
    compare_mounted_fault_with_native("x86_munmap_fault.S");
}

#[test]
fn mounted_static_x86_arch_prctl_preserves_user_tls_bases() {
    compare_mounted_assembly_with_native("x86_dispatch_segments.S", b"T\n");
}

#[test]
fn mounted_static_x86_poll_stdio_matches_native() {
    compare_mounted_assembly_with_native("x86_poll_stdio.S", b"P\n");
}

#[test]
fn mounted_static_x86_poll_closed_stdio_matches_native() {
    compare_mounted_assembly_with_native("x86_poll_closed_stdio.S", b"C\n");
}

#[test]
fn mounted_static_x86_sched_inring_matches_native() {
    compare_mounted_assembly_with_native("x86_sched_inring.S", b"S\n");
}

/// #1092: `sched_getaffinity` and `sched_setaffinity` by the x86 root, a
/// second live thread and a fork child print what the native run prints.
#[test]
fn mounted_static_x86_affinity_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("affinity");
    let source =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/x86_affinity.c");
    x86_process_entry::compile_static_fixture(&source, &elf, &[]);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("run native x86 affinity oracle");
    assert_eq!(
        native.status.code(),
        Some(0),
        "native oracle stderr: {}",
        String::from_utf8_lossy(&native.stderr)
    );
    let guest = run_mounted_binary(&elf, "affinity", false);
    assert_eq!(
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&native.stdout),
        "guest stdout vs the native oracle; status: {:?}; stderr: {}",
        guest.status,
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(guest.status.code(), Some(0));
}

/// #3312: two live processes. A native child with a running sibling thread
/// discards touched pages, touches half of them again inside the owed
/// return, settles it with an edit and exits with the sibling running; the
/// parent waits. Linux keeps the new bytes and zeroes the rest.
#[test]
fn mounted_static_x86_native_child_owed_retouch_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("owed-retouch");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/native_child_owed_retouch.c");
    x86_process_entry::compile_static_fixture(&source, &elf, &["-O2", "-pthread"]);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native x86 owed-retouch oracle");
    assert_eq!(native.stdout, b"owed retouch ok\n");
    assert_eq!(native.status.code(), Some(0));
    let guest = run_mounted_binary(&elf, "owed-retouch", false);
    assert_eq!(
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&native.stdout),
        "guest stdout vs the native oracle; status: {:?}; stderr: {}",
        guest.status,
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(guest.status.code(), Some(0));
}

/// #3415: fork(2) with anonymous pages neither process has touched, two
/// live processes per case. A private page is each process's own on its
/// first store and a shared page is one object both see; the native run is
/// the oracle.
#[test]
fn mounted_static_x86_fork_untouched_anonymous_pages_match_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("fork-untouched-anon");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/fork_untouched_anon.c");
    x86_process_entry::compile_static_fixture(
        &source,
        &elf,
        &["-O2", "-nostdlib", "-fno-stack-protector"],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native x86 fork-untouched-anon oracle");
    assert!(
        String::from_utf8_lossy(&native.stdout).ends_with("FORK_UNTOUCHED_OK\n"),
        "native oracle: {:?}; stderr: {}",
        native.status,
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.status.code(), Some(0));
    // The differences allowed: x86 refuses to fork a space holding a page
    // that was stored to and is now PROT_NONE (#2875, #4317), to make a
    // touched shared page PROT_NONE at all, and to map shared anonymous
    // memory at a high hint. Anything else there, the parent's bytes
    // included, changes this list.
    let mut expected = String::from_utf8_lossy(&native.stdout).into_owned();
    for (case, refusal) in [
        ("shared_hinted", "parent mmap_hinted got=-38"),
        ("shared_hinted_none", "parent mmap_hinted got=-38"),
        ("shared_data_none", "parent mprotect_none got=-38"),
        ("shared_fixed_data_none", "parent mprotect_none got=-38"),
        ("prot_none_data", "parent fork got=-5"),
        ("prot_none_image_data", "parent fork got=-5"),
        ("prot_none_toggled", "parent fork got=-5"),
        ("prot_none_copyout", "parent fork got=-5"),
        ("prot_none_arena", "parent fork got=-5"),
        ("prot_none_child_data", "child fork got=-5"),
    ] {
        let served = format!("CASE {case} OK\n");
        assert!(expected.contains(&served), "native oracle: {expected}");
        expected = expected.replace(&served, &format!("REFUSED {case} {refusal}\n"));
    }
    let guest = run_mounted_binary(&elf, "fork-untouched-anon", false);
    assert_eq!(
        String::from_utf8_lossy(&guest.stdout),
        expected,
        "guest stdout vs the native oracle; status: {:?}; stderr: {}",
        guest.status,
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(guest.status.code(), Some(0));
}

/// #3312: the single-threaded form. The child's retouch faults on pages its
/// own discard left owed; the supply settles the owed return before it
/// publishes (x86 also settles at the served boundary, so this guards the
/// shared fault path rather than reaching it red), then `mprotect` edits the
/// range and the child retires.
#[test]
fn mounted_static_x86_native_child_owed_retouch_nothread_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("owed-retouch-nothread");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/native_child_owed_retouch.c");
    x86_process_entry::compile_static_fixture(
        &source,
        &elf,
        &["-O2", "-pthread", "-DOWED_RETOUCH_NOTHREAD"],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native x86 owed-retouch oracle");
    assert_eq!(native.stdout, b"owed retouch ok\n");
    assert_eq!(native.status.code(), Some(0));
    let guest = run_mounted_binary(&elf, "owed-retouch-nothread", false);
    assert_eq!(
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&native.stdout),
        "guest stdout vs the native oracle; status: {:?}; stderr: {}",
        guest.status,
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(guest.status.code(), Some(0));
}

#[test]
fn mounted_static_x86_descriptor_stdio_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("descriptor-stdio");
    compile_assembly("x86_descriptor_stdio.S", &elf);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .unwrap();
    assert_eq!(native.stdout, b"D\n");
    assert!(native.stderr.is_empty());
    assert_eq!(native.status.code(), Some(7));
    let run = run_mounted_binary(&elf, "descriptor-stdio", false);
    assert_eq!(
        run.stdout, native.stdout,
        "status: {:?}; stderr: {:?}",
        run.status, run.stderr
    );
    assert_eq!(run.stderr, native.stderr);
    assert_eq!(run.status.code(), native.status.code());
}

#[test]
fn mounted_static_x86_remapped_writev_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("descriptor-writev");
    compile_assembly("x86_descriptor_writev.S", &elf);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .unwrap();
    assert!(native.stdout.is_empty());
    assert_eq!(native.stderr, b"V\n");
    assert_eq!(native.status.code(), Some(7));
    let run = run_mounted_binary(&elf, "descriptor-writev", false);
    assert_eq!(
        run.stdout, native.stdout,
        "status: {:?}; stderr: {:?}",
        run.status, run.stderr
    );
    assert_eq!(run.stderr, native.stderr);
    assert_eq!(run.status.code(), native.status.code());
}

#[test]
fn mounted_static_x86_poll_empty_stdin_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("poll-empty-stdin");
    compile_assembly("x86_poll_empty_stdin.S", &elf);
    let native = run_poll_with_open_empty_stdin(clean_std_command(&elf));
    assert_eq!(native, (b"E\n".to_vec(), Some(7)));

    let archive = dir.path().join("image.tar");
    std::fs::write(&archive, empty_image_archive()).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.path().join("home");
    let load = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .expect("load local image");
    assert!(
        load.status.success(),
        "{}",
        String::from_utf8_lossy(&load.stderr)
    );
    let mut command = clean_std_command(&cli);
    command
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "x86-kvm-empty-poll-test")
        .args([
            "run",
            "--platform",
            "linux/amd64",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", elf.display()),
            "x86-kvm-hello:latest",
        ]);
    assert_eq!(run_poll_with_open_empty_stdin(command), native);
}

#[test]
fn mounted_static_x86_blocking_poll_wakes_once_on_stdin_data() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("poll-blocking-stdin");
    compile_assembly("x86_poll_blocking_stdin.S", &elf);
    let native = run_with_empty_stdin_then_write(clean_std_command(&elf));
    assert_eq!(native, (b"R\nP\n".to_vec(), Some(7)));
    let command = mounted_poll_command(dir.path(), &elf);
    assert_eq!(run_with_empty_stdin_then_write(command), native);
}

#[test]
fn mounted_static_x86_poll_timeout_returns_zero() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("poll-timeout");
    compile_assembly("x86_poll_timeout.S", &elf);
    let native = run_poll_with_open_empty_stdin(clean_std_command(&elf));
    assert_eq!(native, (b"T\n".to_vec(), Some(7)));
    let command = mounted_poll_command(dir.path(), &elf);
    assert_eq!(run_poll_with_open_empty_stdin(command), native);
}

#[test]
fn mounted_static_x86_poll_empty_sets_sleep_until_timeout() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("poll-empty-sets");
    compile_assembly("x86_poll_empty_sets.S", &elf);
    let native = run_poll_timeout_markers(clean_std_command(&elf), &[b"B\n", b"N\n", b"T\n"]);
    assert_eq!(native, (b"B\nN\nT\n".to_vec(), Some(7)));
    let command = mounted_poll_command(dir.path(), &elf);
    assert_eq!(
        run_poll_timeout_markers(command, &[b"B\n", b"N\n", b"T\n"]),
        native
    );
}

#[test]
fn mounted_static_x86_ppoll_waits_and_rejects_bad_nsec() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("ppoll-timeout");
    compile_assembly("x86_ppoll_timeout.S", &elf);
    let native = run_poll_timeout_markers(clean_std_command(&elf), &[b"B\n", b"T\n"]);
    assert_eq!(native, (b"B\nT\n".to_vec(), Some(7)));
    let command = mounted_poll_command(dir.path(), &elf);
    assert_eq!(run_poll_timeout_markers(command, &[b"B\n", b"T\n"]), native);
}

const POLL_TIMEOUT_FLOOR: Duration = Duration::from_millis(100);

#[must_use]
struct PollStartEpoch<Stamp> {
    after_marker: usize,
    stamp: Stamp,
}

trait PollEpochClock {
    type Stamp;

    fn start_epoch(&mut self, after_marker: usize) -> PollStartEpoch<Self::Stamp>;
    fn elapsed_since(&mut self, epoch: PollStartEpoch<Self::Stamp>) -> Duration;
}

struct MonotonicPollClock;

impl PollEpochClock for MonotonicPollClock {
    type Stamp = Instant;

    fn start_epoch(&mut self, after_marker: usize) -> PollStartEpoch<Instant> {
        PollStartEpoch {
            after_marker,
            stamp: Instant::now(),
        }
    }

    fn elapsed_since(&mut self, epoch: PollStartEpoch<Instant>) -> Duration {
        epoch.stamp.elapsed()
    }
}

#[derive(Debug)]
enum PollObserverError {
    MissingMarker {
        index: usize,
    },
    ReadFailed {
        index: usize,
        error: std::io::Error,
        output: Vec<u8>,
    },
    UnexpectedMarker {
        index: usize,
        expected: [u8; 2],
        actual: [u8; 2],
    },
    ReleaseWriteFailed {
        after_marker: usize,
        error: std::io::Error,
    },
    PrematureCompletion {
        after_marker: usize,
        elapsed: Duration,
        minimum: Duration,
    },
}

impl std::fmt::Display for PollObserverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingMarker { index } => write!(f, "poll marker {index} missing"),
            Self::ReadFailed {
                index,
                error,
                output,
            } => write!(
                f,
                "poll marker {index} read failed: {error}; output={output:?}"
            ),
            Self::UnexpectedMarker {
                index,
                expected,
                actual,
            } => write!(
                f,
                "poll marker {index} mismatch: expected {expected:?}, got {actual:?}"
            ),
            Self::ReleaseWriteFailed {
                after_marker,
                error,
            } => write!(
                f,
                "poll release write after marker {after_marker} failed: {error}"
            ),
            Self::PrematureCompletion {
                after_marker,
                elapsed,
                minimum,
            } => write!(
                f,
                "poll returned after {elapsed:?}, before its {minimum:?} deadline after marker {after_marker}"
            ),
        }
    }
}

fn run_poll_timeout_markers(
    mut command: std::process::Command,
    markers: &[&[u8; 2]],
) -> (Vec<u8>, Option<i32>) {
    let mut child = ReapChild(
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn empty-set poll witness"),
    );
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut clock = MonotonicPollClock;
    let observed = observe_poll_timeout_markers(
        &mut stdin,
        &mut stdout,
        markers,
        5_000,
        &mut clock,
        |_, _, _| (),
    );
    drop(stdin);
    if let Err(ref error) = observed {
        let status = match child.wait_timeout(Duration::from_secs(1)).unwrap() {
            Some(status) => status,
            None => {
                let _ = child.kill();
                child.wait().unwrap()
            }
        };
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(
            observed.is_ok(),
            "{error}; status={status}; stderr={stderr}"
        );
    }
    let output = observed.unwrap();
    let status = child.wait().unwrap();
    (output, status.code())
}

fn observe_poll_timeout_markers<R, W, C>(
    stdin: &mut W,
    stdout: &mut R,
    markers: &[&[u8; 2]],
    wait_timeout_ms: i32,
    clock: &mut C,
    mut after_release: impl FnMut(&mut C, i32, usize),
) -> Result<Vec<u8>, PollObserverError>
where
    R: Read + AsRawFd,
    W: Write,
    C: PollEpochClock,
{
    assert!(
        !markers.is_empty(),
        "poll marker sequence must not be empty"
    );
    let mut output = Vec::with_capacity(markers.len() * 2);
    let mut start_epoch: Option<PollStartEpoch<C::Stamp>> = None;
    for (index, expected) in markers.iter().enumerate() {
        if !poll_readable(stdout.as_raw_fd(), wait_timeout_ms) {
            return Err(PollObserverError::MissingMarker { index });
        }
        let mut marker = [0u8; 2];
        if let Err(error) = stdout.read_exact(&mut marker) {
            return Err(PollObserverError::ReadFailed {
                index,
                error,
                output,
            });
        }
        if &marker != *expected {
            return Err(PollObserverError::UnexpectedMarker {
                index,
                expected: **expected,
                actual: marker,
            });
        }
        output.extend_from_slice(&marker);
        if let Some(epoch) = start_epoch.take() {
            let after_marker = epoch.after_marker;
            let elapsed = clock.elapsed_since(epoch);
            if elapsed < POLL_TIMEOUT_FLOOR {
                return Err(PollObserverError::PrematureCompletion {
                    after_marker,
                    elapsed,
                    minimum: POLL_TIMEOUT_FLOOR,
                });
            }
        }
        if index + 1 < markers.len() {
            assert!(
                start_epoch.is_none(),
                "previous poll start epoch must be consumed before minting the next"
            );
            start_epoch = Some(clock.start_epoch(index));
            stdin
                .write_all(b"X")
                .and_then(|()| stdin.flush())
                .map_err(|error| PollObserverError::ReleaseWriteFailed {
                    after_marker: index,
                    error,
                })?;
            after_release(clock, stdout.as_raw_fd(), index);
        }
    }
    assert!(
        start_epoch.is_none(),
        "final poll marker must consume the last start epoch"
    );
    Ok(output)
}

#[test]
fn host_poll_observer_late_marker_uses_original_start_epoch() {
    struct ScriptedPollClock {
        now: Duration,
        minted: Vec<(usize, Duration)>,
        consumed: Vec<(usize, Duration, Duration)>,
    }

    impl ScriptedPollClock {
        fn new() -> Self {
            Self {
                now: Duration::ZERO,
                minted: Vec::new(),
                consumed: Vec::new(),
            }
        }

        fn advance(&mut self, delta: Duration) {
            self.now += delta;
        }
    }

    impl PollEpochClock for ScriptedPollClock {
        type Stamp = Duration;

        fn start_epoch(&mut self, after_marker: usize) -> PollStartEpoch<Duration> {
            let stamp = self.now;
            self.minted.push((after_marker, stamp));
            PollStartEpoch {
                after_marker,
                stamp,
            }
        }

        fn elapsed_since(&mut self, epoch: PollStartEpoch<Duration>) -> Duration {
            let elapsed = self
                .now
                .checked_sub(epoch.stamp)
                .expect("scripted poll clock is monotonic");
            self.consumed
                .push((epoch.after_marker, epoch.stamp, self.now));
            elapsed
        }
    }

    // Late observer / already-buffered marker: each completion marker arrives
    // at +100ms, then the observer reaches poll_readable strictly later (+150ms
    // and +5ms) with zero clock progress between poll_readable and read_exact.
    // Measuring from poll_readable entry instead of the owned start epoch would
    // observe 0ms (< 100ms) and fail.
    let (mut peer_stdin, mut observer_stdin) = std::os::unix::net::UnixStream::pair().unwrap();
    let (mut observer_stdout, mut peer_stdout) = std::os::unix::net::UnixStream::pair().unwrap();
    peer_stdout.write_all(b"B\n").unwrap();
    let mut clock = ScriptedPollClock::new();
    let observed = observe_poll_timeout_markers(
        &mut observer_stdin,
        &mut observer_stdout,
        &[b"B\n", b"N\n", b"T\n"],
        0,
        &mut clock,
        |clock, stdout_fd, index| {
            assert!(
                !poll_readable(stdout_fd, 0),
                "completion marker must not precede release {index}"
            );
            assert_eq!(
                clock.minted.len(),
                index + 1,
                "start epoch must be minted before writing release byte"
            );
            assert!(
                poll_readable(peer_stdin.as_raw_fd(), 0),
                "release byte {index} must be readable by peer"
            );
            let mut release = [0u8; 1];
            peer_stdin.read_exact(&mut release).unwrap();
            assert_eq!(&release, b"X");
            assert!(
                !poll_readable(peer_stdin.as_raw_fd(), 0),
                "each epoch must emit exactly one release byte"
            );
            let (marker, observer_delay_ms): (&[u8; 2], u64) = match index {
                0 => (b"N\n", 150),
                1 => (b"T\n", 5),
                _ => (&[0, 0], 0),
            };
            assert_ne!(marker, &[0, 0], "unexpected release index {index}");
            clock.advance(POLL_TIMEOUT_FLOOR);
            peer_stdout.write_all(marker).unwrap();
            clock.advance(Duration::from_millis(observer_delay_ms));
            assert!(
                poll_readable(stdout_fd, 0),
                "completion marker after {index} must be buffered before observer polls"
            );
        },
    )
    .expect("late markers must measure elapsed time from their owned start epochs");
    assert_eq!(observed, b"B\nN\nT\n");
    assert_eq!(
        clock.minted,
        vec![(0, Duration::ZERO), (1, Duration::from_millis(250))]
    );
    assert_eq!(
        clock.consumed,
        vec![
            (0, Duration::ZERO, Duration::from_millis(250)),
            (1, Duration::from_millis(250), Duration::from_millis(355)),
        ]
    );

    // Owned epoch consumption: after a valid 250ms first wait, a 99ms second
    // wait must fail against the newly minted second epoch (250ms -> 349ms),
    // even though 349ms has elapsed since the first epoch.
    let (mut peer_stdin, mut observer_stdin) = std::os::unix::net::UnixStream::pair().unwrap();
    let (mut observer_stdout, mut peer_stdout) = std::os::unix::net::UnixStream::pair().unwrap();
    peer_stdout.write_all(b"B\n").unwrap();
    let mut clock = ScriptedPollClock::new();
    let premature = observe_poll_timeout_markers(
        &mut observer_stdin,
        &mut observer_stdout,
        &[b"B\n", b"N\n", b"T\n"],
        0,
        &mut clock,
        |clock, stdout_fd, index| {
            let mut release = [0u8; 1];
            peer_stdin.read_exact(&mut release).unwrap();
            assert_eq!(&release, b"X");
            if index == 0 {
                clock.advance(Duration::from_millis(250));
                peer_stdout.write_all(b"N\n").unwrap();
            } else {
                clock.advance(Duration::from_millis(99));
                peer_stdout.write_all(b"T\n").unwrap();
            }
            assert!(poll_readable(stdout_fd, 0));
        },
    );
    assert!(
        matches!(
            premature,
            Err(PollObserverError::PrematureCompletion {
                after_marker: 1,
                elapsed,
                minimum,
            }) if elapsed == Duration::from_millis(99) && minimum == POLL_TIMEOUT_FLOOR
        ),
        "expected premature completion on second epoch, got {premature:?}"
    );

    // Bounded wait without marker arrival returns MissingMarker without retry.
    let (mut peer_stdin, mut observer_stdin) = std::os::unix::net::UnixStream::pair().unwrap();
    let (mut observer_stdout, mut peer_stdout) = std::os::unix::net::UnixStream::pair().unwrap();
    peer_stdout.write_all(b"B\n").unwrap();
    let mut clock = ScriptedPollClock::new();
    let missing = observe_poll_timeout_markers(
        &mut observer_stdin,
        &mut observer_stdout,
        &[b"B\n", b"N\n"],
        0,
        &mut clock,
        |_, _, _| {
            let mut release = [0u8; 1];
            peer_stdin.read_exact(&mut release).unwrap();
            assert_eq!(&release, b"X");
        },
    );
    assert!(
        matches!(missing, Err(PollObserverError::MissingMarker { index: 1 })),
        "expected missing marker 1, got {missing:?}"
    );
}

fn mounted_poll_command(dir: &std::path::Path, elf: &std::path::Path) -> std::process::Command {
    let archive = dir.join("image.tar");
    std::fs::write(&archive, empty_image_archive()).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.join("home");
    let load = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .expect("load local image");
    assert!(
        load.status.success(),
        "{}",
        String::from_utf8_lossy(&load.stderr)
    );
    let mut command = clean_std_command(&cli);
    let scope = std::env::var("CARRICK_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    let run_id = format!(
        "{scope}-x86-kvm-poll-{}-{}",
        std::process::id(),
        dir.file_name().unwrap().to_string_lossy()
    );
    command
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", run_id)
        .args([
            "run",
            "--platform",
            "linux/amd64",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", elf.display()),
            "x86-kvm-hello:latest",
        ]);
    command
}

#[test]
fn mounted_poll_commands_use_distinct_carrier_scopes() {
    let first_dir = tempfile::tempdir().unwrap();
    let second_dir = tempfile::tempdir().unwrap();
    let first = mounted_poll_command(first_dir.path(), &first_dir.path().join("hello"));
    let second = mounted_poll_command(second_dir.path(), &second_dir.path().join("hello"));
    let run_id = |command: &std::process::Command| {
        command
            .get_envs()
            .find(|(key, _)| *key == std::ffi::OsStr::new("CARRICK_RUN_ID"))
            .and_then(|(_, value)| value)
            .unwrap()
            .to_owned()
    };
    assert_ne!(
        run_id(&first),
        run_id(&second),
        "parallel poll carriers must not claim the same debug endpoint"
    );
}

struct ReapChild(Child);

impl std::ops::Deref for ReapChild {
    type Target = Child;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ReapChild {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ReapChild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn run_poll_with_open_empty_stdin(mut command: std::process::Command) -> (Vec<u8>, Option<i32>) {
    let mut child = ReapChild(
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn empty-stdin poll witness"),
    );
    let mut stdout = child.stdout.take().unwrap();
    let completed = poll_readable(stdout.as_raw_fd(), 5_000);
    if !completed {
        child.kill().unwrap();
        child.wait().unwrap();
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(completed, "empty-stdin poll did not complete: {stderr}");
    }
    assert!(completed, "empty-stdin poll did not complete");
    let mut output = Vec::new();
    stdout.read_to_end(&mut output).unwrap();
    let status = child.wait().unwrap();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(stderr.is_empty(), "{stderr}");
    (output, status.code())
}

#[test]
fn mounted_static_x86_blocking_stdin_read_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("blocking-stdin");
    compile_assembly("x86_blocking_stdin.S", &elf);
    let native = run_with_empty_stdin_then_write(clean_std_command(&elf));
    assert_eq!(native.0, b"R\nB\n");
    assert_eq!(native.1, Some(7));

    let archive = dir.path().join("image.tar");
    std::fs::write(&archive, empty_image_archive()).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.path().join("home");
    let load = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .expect("load local image");
    assert!(
        load.status.success(),
        "{}",
        String::from_utf8_lossy(&load.stderr)
    );
    let mut command = clean_std_command(&cli);
    command
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "x86-kvm-blocking-read-test")
        .args([
            "run",
            "--platform",
            "linux/amd64",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", elf.display()),
            "x86-kvm-hello:latest",
        ]);
    let observed = run_with_empty_stdin_then_write(command);
    assert_eq!(
        observed, native,
        "blocking read must complete like native Linux"
    );
}

/// A guest held in its read wait must remain inspectable before the test
/// releases stdin. This exercises the production carrier, not a model zone.
#[test]
fn mounted_static_x86_blocked_read_has_live_kernel_capture() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("blocked-read");
    compile_assembly("x86_blocking_stdin.S", &elf);
    let archive = dir.path().join("image.tar");
    std::fs::write(&archive, empty_image_archive()).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.path().join("home");
    let load = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        load.status.success(),
        "{}",
        String::from_utf8_lossy(&load.stderr)
    );

    let run_id = format!("x86-kvm-blocked-capture-{}", std::process::id());
    let mut child = ReapChild(
        clean_std_command(&cli)
            .env("CARRICK_HOME", &home)
            .env("CARRICK_RUN_ID", &run_id)
            .args([
                "run",
                "--platform",
                "linux/amd64",
                "--pull",
                "never",
                "--volume",
                &format!("{}:/hello:ro", elf.display()),
                "x86-kvm-hello:latest",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stdout = child.stdout.take().unwrap();
    assert!(
        poll_readable(stdout.as_raw_fd(), 5_000),
        "guest ready marker missing"
    );
    let mut marker = [0; 2];
    stdout.read_exact(&mut marker).unwrap();
    assert_eq!(&marker, b"R\n");

    let capture_dir = std::env::var_os("CARRICK_KVM_CAPTURE_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| dir.path().to_path_buf());
    std::fs::create_dir_all(&capture_dir).unwrap();
    let capture_dir = capture_dir.join(&run_id);
    let capture_path = capture_dir.join("post-mortem.json");
    let capture = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .args(["debug", "capture", "--run-id", &run_id, "--output-dir"])
        .arg(&capture_dir)
        .output()
        .unwrap();
    assert!(
        capture.status.success(),
        "live KVM capture failed: {}",
        String::from_utf8_lossy(&capture.stderr)
    );
    let snapshot: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&capture_path).unwrap()).unwrap();
    assert!(
        snapshot["degraded_kernel"]["tasks"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty()),
        "capture did not name a task: {}",
        capture_path.display()
    );

    child.stdin.as_mut().unwrap().write_all(b"X").unwrap();
    let mut rest = Vec::new();
    stdout.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"B\n");
    assert_eq!(child.wait().unwrap().code(), Some(7));
}

fn run_with_empty_stdin_then_write(mut command: std::process::Command) -> (Vec<u8>, Option<i32>) {
    let mut child = ReapChild(
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn blocking stdin witness"),
    );
    let mut stdout = child.stdout.take().unwrap();
    let mut first = [0; 2];
    assert!(
        poll_readable(stdout.as_raw_fd(), 5_000),
        "ready marker missing"
    );
    let marker = stdout.read_exact(&mut first);
    if let Err(ref error) = marker {
        let status = child.wait().unwrap();
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(
            marker.is_ok(),
            "ready marker read: {error}; status: {status}; stderr: {stderr}"
        );
    }
    assert_eq!(&first, b"R\n");
    // The write end remains open and empty. The guest must remain blocked
    // until the parent supplies its byte; EOF or an immediate error is red.
    let premature = poll_readable(stdout.as_raw_fd(), 50);
    if premature {
        drop(child.stdin.take());
        let mut rest = Vec::new();
        stdout.read_to_end(&mut rest).unwrap();
        let status = child.wait().unwrap();
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(
            !premature,
            "read completed before input: status={status}, stdout={rest:?}, stderr={stderr}"
        );
    }
    assert!(
        child.try_wait().unwrap().is_none(),
        "reader exited before input"
    );
    child.stdin.take().unwrap().write_all(b"X").unwrap();
    assert!(
        poll_readable(stdout.as_raw_fd(), 5_000),
        "completion marker missing"
    );
    let mut rest = Vec::new();
    stdout.read_to_end(&mut rest).unwrap();
    let status = child.wait().unwrap();
    let mut output = first.to_vec();
    output.extend(rest);
    (output, status.code())
}

fn poll_readable(fd: i32, timeout_ms: i32) -> bool {
    poll_readable_with(fd, timeout_ms, |_, _| ())
}

fn poll_readable_with<Guard>(
    fd: i32,
    timeout_ms: i32,
    before_wait: impl FnOnce(&libc::timespec, &libc::sigset_t) -> Guard,
) -> bool {
    assert!(timeout_ms >= 0, "stdout observation must be bounded");
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let timeout = libc::timespec {
        tv_sec: (timeout_ms / 1_000).into(),
        tv_nsec: ((timeout_ms % 1_000) * 1_000_000).into(),
    };
    // SAFETY: a null input mask only queries this thread's mask into valid
    // storage, without changing thread or process signal state.
    let mut mask = unsafe { std::mem::zeroed::<libc::sigset_t>() };
    assert_eq!(
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut mask) },
        0
    );
    // assert_cmd's wait-timeout installs a process-wide SIGCHLD handler.
    // Any concurrent child exit can interrupt poll, even with SA_RESTART.
    // This observation waits for stdout, not child signals: defer SIGCHLD
    // atomically for one ppoll, preserving every other caller mask bit and
    // the original timeout. ppoll restores the mask before returning.
    // SAFETY: mask is initialized and SIGCHLD is a valid signal number.
    assert_eq!(unsafe { libc::sigaddset(&mut mask, libc::SIGCHLD) }, 0);
    let _guard = before_wait(&timeout, &mask);
    // SAFETY: initialized stack allocations borrowed only for this call.
    let result = unsafe { libc::ppoll(&mut pollfd, 1, &timeout, &mask) };
    assert!(
        result >= 0,
        "host poll failed: {}",
        std::io::Error::last_os_error()
    );
    result > 0
}

#[test]
fn host_poll_observation_defers_sigchld_without_retry() {
    struct RestoreMask(libc::sigset_t);
    impl Drop for RestoreMask {
        fn drop(&mut self) {
            // SAFETY: the saved mask belongs to this thread.
            assert_eq!(
                unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut()) },
                0
            );
        }
    }
    // Hold the setup child alive until handler installation has completed.
    // Keep stdin outside Child: wait_timeout otherwise closes it before
    // initializing the handler, letting cat exit before registration.
    let mut setup_child = ReapChild(
        std::process::Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let _setup_input = setup_child.stdin.take().unwrap();
    // Install the same wait-timeout SIGCHLD handler used by mounted runs,
    // without replacing a process-wide disposition in this witness. The
    // handler is initialized before wait_timeout checks child status, even
    // for a zero duration. Child completion is not an initialization barrier:
    // a timed assert_cmd output can kill its child and fail before ppoll.
    // Keeping cat alive forces initialization-before-exit deterministically;
    // requiring a successful exit here instead is red on this ordering.
    assert_eq!(
        setup_child.wait_timeout(Duration::ZERO).unwrap(),
        None,
        "handler installation must not depend on child completion"
    );
    // SAFETY: query only, with valid output storage. Handler installation
    // belongs to wait-timeout, so no test replaces a shared disposition.
    unsafe {
        let mut action = std::mem::zeroed();
        assert_eq!(
            libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action),
            0
        );
        assert_ne!(action.sa_sigaction, libc::SIG_DFL);
        assert_ne!(action.sa_sigaction, libc::SIG_IGN);
    }
    // Give the caller an unrelated blocked signal. The observation must
    // preserve it, and must restore an initially unblocked SIGCHLD.
    // SAFETY: valid thread-local masks, no process-wide disposition change.
    let _caller_mask = unsafe {
        let mut original = std::mem::zeroed::<libc::sigset_t>();
        assert_eq!(
            libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut original),
            0
        );
        let mut caller = original;
        assert_eq!(libc::sigaddset(&mut caller, libc::SIGUSR1), 0);
        assert_eq!(libc::sigdelset(&mut caller, libc::SIGCHLD), 0);
        assert_eq!(
            libc::pthread_sigmask(libc::SIG_SETMASK, &caller, std::ptr::null_mut()),
            0
        );
        RestoreMask(original)
    };
    let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
    for (timeout_ms, data_ready) in [(0, false), (50, false), (50, true)] {
        if data_ready {
            writer.write_all(b"X").unwrap();
        }
        let mut calls = 0;
        let ready = poll_readable_with(reader.as_raw_fd(), timeout_ms, |timeout, mask| {
            calls += 1;
            assert_eq!(timeout.tv_sec, 0);
            assert_eq!(timeout.tv_nsec, i64::from(timeout_ms) * 1_000_000);

            // Force a pending SIGCHLD at the native wait boundary. ppoll
            // installs the supplied mask atomically: an unmasked SIGCHLD
            // deterministically returns EINTR, even without scheduling delay.
            // SAFETY: initialized masks and a live calling-thread identity.
            unsafe {
                assert_eq!(libc::sigismember(mask, libc::SIGUSR1), 1);
                let mut blocked = *mask;
                assert_eq!(libc::sigaddset(&mut blocked, libc::SIGCHLD), 0);
                let mut original = std::mem::zeroed();
                assert_eq!(
                    libc::pthread_sigmask(libc::SIG_SETMASK, &blocked, &mut original),
                    0
                );
                let restore = RestoreMask(original);
                assert_eq!(libc::pthread_kill(libc::pthread_self(), libc::SIGCHLD), 0);
                let mut pending = std::mem::zeroed();
                assert_eq!(libc::sigpending(&mut pending), 0);
                assert_eq!(libc::sigismember(&pending, libc::SIGCHLD), 1);
                restore
            }
        });
        assert_eq!(ready, data_ready, "a child signal is not stdout readiness");
        assert_eq!(calls, 1, "one native wait, no retry or deadline reset");
        // SAFETY: query only; validate the caller's mask after the wait.
        unsafe {
            let mut after = std::mem::zeroed();
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut after),
                0
            );
            assert_eq!(libc::sigismember(&after, libc::SIGCHLD), 0);
            assert_eq!(libc::sigismember(&after, libc::SIGUSR1), 1);
        }
    }
}

#[test]
#[ignore = "CPL0 startup needs guest rt_sigaction, lifecycle copy, and anonymous mprotect"]
fn mounted_static_x86_dispatches_libc_startup_calls() {
    compare_mounted_assembly_with_native("x86_dispatch_startup.S", b"S\n");
}

#[test]
fn mounted_static_x86_glibc_hello_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("glibc-hello");
    let source =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/x86_glibc_hello.c");
    x86_process_entry::compile_static_fixture(&source, &elf, &[]);
    compare_mounted_binary_with_native(&elf, b"hello, x86_64 world\n", 0, "glibc-hello");
}

/// #3818: a glibc-dynamic guest loads through the host's own `ld.so` and
/// `libc.so.6` (packed into the image) and matches the native run. Debian's
/// `ld.so` executes SSE2 forms such as PSLLDQ before `main`; the soft x86 CPU
/// must run every one of them (`CARRICK_VCPU=soft` under `just test-soft-x86`).
#[test]
fn mounted_dynamic_x86_glibc_hello_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("glibc-dynamic-hello");
    let source =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/x86_glibc_hello.c");
    let build = std::process::Command::new("timeout")
        .args(["15", "cc", "-O2", "-Wl,--build-id=none"])
        .arg(&source)
        .arg("-o")
        .arg(&elf)
        .output()
        .expect("compile dynamic glibc fixture");
    assert!(
        build.status.success(),
        "compile {}: {}",
        source.display(),
        String::from_utf8_lossy(&build.stderr)
    );
    let interp = "/lib64/ld-linux-x86-64.so.2";
    let libc_so = "/lib/x86_64-linux-gnu/libc.so.6";
    let mut layer = Vec::new();
    {
        let mut tar = tar::Builder::new(&mut layer);
        for directory in ["lib", "lib64", "lib/x86_64-linux-gnu"] {
            tar.append_dir(directory, "/").unwrap();
        }
        for path in [interp, libc_so] {
            let real = std::fs::canonicalize(path).unwrap();
            tar.append_path_with_name(&real, path.trim_start_matches('/'))
                .unwrap();
        }
        tar.finish().unwrap();
    }
    let config = br#"{"architecture":"amd64","os":"linux","config":{"Cmd":["/hello"]}}"#;
    let manifest =
        br#"[{"Config":"config.json","RepoTags":["x86-kvm-hello:latest"],"Layers":["layer.tar"]}]"#;
    let mut archive = Vec::new();
    {
        let mut tar = tar::Builder::new(&mut archive);
        append_tar(&mut tar, "manifest.json", manifest);
        append_tar(&mut tar, "config.json", config);
        append_tar(&mut tar, "layer.tar", &layer);
        tar.finish().unwrap();
    }

    let native = output_with_null_stdin(
        clean_std_command(&elf),
        Duration::from_secs(5),
        "native dynamic glibc hello",
    );
    assert_eq!(native.stdout, b"hello, x86_64 world\n");
    assert_eq!(native.status.code(), Some(0));

    let (run, _) = run_mounted_binary_in_archive(&elf, "issue-3818-glibc-dynamic", false, &archive);
    assert_eq!(
        run.status.code(),
        native.status.code(),
        "Carrick status: {:?}; stderr: {}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(run.stdout, native.stdout);
    assert!(
        run.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// Root Prepare must borrow more than twelve linked tables from shared stock
/// through the real container entry point.
#[test]
fn mounted_static_x86_root_maps_sixteen_table_regions() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("root-tables");
    let source =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/x86_root_tables.c");
    x86_process_entry::compile_static_fixture(&source, &elf, &[]);
    compare_mounted_binary_with_native(&elf, b"ROOT_TABLES_OK\n", 0, "root-tables");
}

#[test]
#[ignore = "musl startup needs CPL0 signal actions and anonymous first-touch backing"]
fn mounted_static_x86_musl_hello_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../carrick-vmm-bhyve/fixtures/hello-x86_64");
    // `just test-kvm` declares and builds this input before the test target.
    // A missing artifact is a gate error, not a passing skip or a nested
    // Cargo build inside an already running test process.
    let elf = fixture.join("target/x86_64-unknown-linux-musl/release/carrick-hello-x86_64");
    assert!(
        elf.is_file(),
        "missing KVM lane musl build input: {}",
        elf.display()
    );
    compare_mounted_binary_with_native(&elf, b"hello, x86_64 world\n", 0, "musl-hello");
}

#[test]
#[ignore = "fork returns a CPL0 lifecycle handoff; production fork wiring awaits #82"]
fn mounted_static_x86_memory_and_fork_wait_match_native() {
    compare_mounted_assembly_with_native("x86_memory_fork_wait.S", b"F\n");
}

#[test]
fn mounted_static_x86_signal_handler_and_rt_sigreturn_match_native() {
    compare_mounted_assembly_with_native("x86_signal_handler.S", b"HK\n");
}

#[test]
fn mounted_static_x86_signal_block_pending_and_unblock_match_native() {
    compare_mounted_assembly_with_native("x86_signal_block_pending.S", b"BHU\n");
}

#[test]
fn mounted_static_x86_signal_kill_child_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_kill_child.S", b"W\n");
}

#[test]
fn mounted_static_x86_signal_timedwait_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_timedwait.S", b"PT\n");
}

#[test]
fn mounted_static_x86_signal_segv_fault_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_segv_fault.S", b"SC\n");
}

fn using_soft_vcpu() -> bool {
    std::env::var("CARRICK_VCPU")
        .ok()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("soft"))
}

fn expected_backend_label() -> &'static str {
    if using_soft_vcpu() {
        "soft-x86-cpl0"
    } else {
        "kvm-x86-cpl0"
    }
}

fn skip_without_kvm() -> bool {
    if using_soft_vcpu() {
        return false;
    }
    !carrick_test_support::kvm_host::usable_or_skip()
}

fn compare_mounted_assembly_with_native(fixture: &str, expected_stdout: &[u8]) {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("assembly-guest");
    compile_assembly(fixture, &elf);
    compare_mounted_binary_with_native(&elf, expected_stdout, 7, fixture);
}

fn compare_mounted_fault_with_native(fixture: &str) {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("fault-guest");
    compile_assembly(fixture, &elf);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("run native x86 fault oracle");
    assert_eq!(native.status.signal(), Some(libc::SIGSEGV));
    assert!(native.stdout.is_empty());
    let run = run_mounted_binary(&elf, fixture, false);
    assert!(run.stdout.is_empty());
    assert!(
        run.status.signal() == Some(libc::SIGSEGV)
            || run.status.code() == Some(128 + libc::SIGSEGV),
        "CPL0 must deliver SIGSEGV like native Linux; status: {:?}; stderr: {}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
}

fn compile_assembly(fixture: &str, elf: &std::path::Path) {
    compile_assembly_with_flags(fixture, elf, &[]);
}

fn compile_assembly_with_flags(fixture: &str, elf: &std::path::Path, flags: &[&str]) {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(15))
        .args(flags)
        .args([
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,--build-id=none",
            "-o",
        ])
        .arg(elf)
        .arg(&source)
        .output()
        .expect("compile native x86 assembly oracle");
    assert!(
        compile.status.success(),
        "compile native x86 assembly oracle {}: cc status: {}; stdout: {}; stderr: {}",
        source.display(),
        compile.status,
        String::from_utf8_lossy(&compile.stdout),
        String::from_utf8_lossy(&compile.stderr)
    );
}

fn compare_mounted_binary_with_native(
    elf: &std::path::Path,
    expected_stdout: &[u8],
    expected_exit: i32,
    run_id: &str,
) {
    let mut native_command = clean_std_command(elf);
    if run_id == "x86_signal_abort.S" {
        // Only the native oracle child changes its limit. A core-class signal
        // must not imply that a core file was actually written.
        unsafe {
            native_command.pre_exec(|| {
                let limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let native = Command::from_std(native_command)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("run native x86 Linux oracle");
    assert_eq!(native.stdout, expected_stdout);
    assert!(native.stderr.is_empty());
    assert_eq!(native.status.code(), Some(expected_exit));

    let run = run_mounted_binary(elf, run_id, false);
    assert_eq!(
        run.stdout,
        native.stdout,
        "Carrick status: {:?}; stderr: {}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        run.status.code(),
        native.status.code(),
        "Carrick stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(run.stderr.is_empty());
}

/// Run a native oracle with stdin at /dev/null, bounded by `deadline`.
fn output_with_null_stdin(
    mut command: std::process::Command,
    deadline: Duration,
    what: &str,
) -> std::process::Output {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("spawn {what}: {error}"));
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let out = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.read_to_end(&mut bytes).map(|_| bytes)
    });
    let err = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).map(|_| bytes)
    });
    let status = match child.wait_timeout(deadline).unwrap() {
        Some(status) => status,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{what} did not exit within {deadline:?}");
        }
    };
    std::process::Output {
        status,
        stdout: out.join().unwrap().unwrap(),
        stderr: err.join().unwrap().unwrap(),
    }
}

fn run_mounted_binary(elf: &std::path::Path, run_id: &str, json: bool) -> std::process::Output {
    run_mounted_binary_with_capture(elf, run_id, json).0
}

fn run_mounted_binary_with_capture(
    elf: &std::path::Path,
    run_id: &str,
    json: bool,
) -> (std::process::Output, Option<std::path::PathBuf>) {
    run_mounted_binary_in_archive(elf, run_id, json, &empty_image_archive())
}

fn run_mounted_binary_in_archive(
    elf: &std::path::Path,
    run_id: &str,
    json: bool,
    image_archive: &[u8],
) -> (std::process::Output, Option<std::path::PathBuf>) {
    run_mounted_binary_in_archive_with_census(elf, run_id, json, image_archive, None)
}

fn run_mounted_binary_in_archive_with_census(
    elf: &std::path::Path,
    run_id: &str,
    json: bool,
    image_archive: &[u8],
    census_dir: Option<&std::path::Path>,
) -> (std::process::Output, Option<std::path::PathBuf>) {
    run_mounted_binary_within(
        elf,
        run_id,
        json,
        image_archive,
        census_dir,
        if using_soft_vcpu() {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(5)
        },
        &[],
    )
}

fn mounted_carrier_scope(label: &str, dir: &std::path::Path) -> String {
    // Parallel fixtures can reuse a label. Each launch owns its temp directory
    // until the carrier exits, including while timeout diagnostics look it up.
    let instance = dir.file_name().expect("mounted run directory name");
    let run_id = format!(
        "x86-kvm-{label}-{}-{}",
        std::process::id(),
        instance.to_string_lossy()
    );
    match std::env::var("CARRICK_RUN_ID") {
        Ok(scope) => format!("{scope}-{run_id}"),
        Err(_) => run_id,
    }
}

#[test]
fn mounted_carriers_with_the_same_label_publish_distinct_debug_endpoints() {
    use carrick_kernel::kernel::debug::DebugEndpoint;
    use std::os::unix::net::UnixListener;

    let base = tempfile::Builder::new()
        .prefix("ck")
        .tempdir_in("/tmp")
        .unwrap();
    let first_dir = tempfile::tempdir().unwrap();
    let second_dir = tempfile::tempdir().unwrap();
    let endpoint = |dir: &tempfile::TempDir| {
        let scope = mounted_carrier_scope("root-network", dir.path());
        DebugEndpoint::in_base(base.path().to_owned(), &scope).expect("resolve endpoint")
    };

    let first = endpoint(&first_dir);
    first.claim(1).expect("claim first endpoint");
    let _first_listener = UnixListener::bind(first.socket_path()).expect("bind first listener");
    first.write_owner(1).expect("publish first owner");

    let second = endpoint(&second_dir);
    second
        .claim(2)
        .expect("claim second endpoint with first still live");
    let _second_listener = UnixListener::bind(second.socket_path()).expect("bind second listener");
    second.write_owner(2).expect("publish second owner");

    for endpoint in [first, second] {
        assert_eq!(endpoint.live_owner_pid().unwrap(), std::process::id());
    }
}

/// One mounted run with its own deadline, for a fixture whose work is large
/// by design. Every other fixture keeps the five-second deadline.
/// The `carrick run` command for a mounted x86 binary: the image loaded into
/// a fresh `CARRICK_HOME` under `dir`, the run scoped by `run_id`, in its own
/// process group, stdin `/dev/null` and both streams piped. Returns the
/// command and its scoped run id.
fn mounted_run_command(
    elf: &std::path::Path,
    run_id: &str,
    json: bool,
    image_archive: &[u8],
    census_dir: Option<&std::path::Path>,
    volumes: &[String],
    dir: &std::path::Path,
) -> (std::process::Command, String) {
    let archive = dir.join("image.tar");
    std::fs::write(&archive, image_archive).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.join("home");
    let load = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .expect("load local image");
    assert!(
        load.status.success(),
        "load stderr: {}",
        String::from_utf8_lossy(&load.stderr)
    );
    let mut command = clean_std_command(&cli);
    let scoped_run_id = mounted_carrier_scope(run_id, dir);
    command
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", &scoped_run_id);
    if let Some(census_dir) = census_dir {
        command.env("CARRICK_EL1_CENSUS", census_dir);
    }
    if json {
        command.arg("run").arg("--json");
    } else {
        command.arg("run");
    }
    command.args([
        "--platform",
        "linux/amd64",
        "--pull",
        "never",
        "--volume",
        &format!("{}:/hello:ro", elf.display()),
    ]);
    for volume in volumes {
        command.args(["--volume", volume]);
    }
    command.arg("x86-kvm-hello:latest");
    // The guest's stdin is /dev/null whatever the harness's stdin is, so a
    // fixture that observes fd 0 sees what its native oracle sees.
    command
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    (command, scoped_run_id)
}

fn run_mounted_binary_within(
    elf: &std::path::Path,
    run_id: &str,
    json: bool,
    image_archive: &[u8],
    census_dir: Option<&std::path::Path>,
    deadline: Duration,
    volumes: &[String],
) -> (std::process::Output, Option<std::path::PathBuf>) {
    run_mounted_binary_within_on_cpus(
        elf,
        run_id,
        json,
        image_archive,
        census_dir,
        deadline,
        volumes,
        None,
    )
}

/// [`run_mounted_binary_within`] on `cpus` exposed CPUs (the venue's
/// default when `None`), with the same deadline capture.
#[allow(clippy::too_many_arguments)]
fn run_mounted_binary_within_on_cpus(
    elf: &std::path::Path,
    run_id: &str,
    json: bool,
    image_archive: &[u8],
    census_dir: Option<&std::path::Path>,
    deadline: Duration,
    volumes: &[String],
    cpus: Option<u32>,
) -> (std::process::Output, Option<std::path::PathBuf>) {
    let dir = tempfile::tempdir().unwrap();
    let (mut command, scoped_run_id) = mounted_run_command(
        elf,
        run_id,
        json,
        image_archive,
        census_dir,
        volumes,
        dir.path(),
    );
    if let Some(cpus) = cpus {
        command.env("CARRICK_EXPOSED_CPUS", cpus.to_string());
    }
    let mut run = MountedRun::spawn(command);
    if let Some(status) = run
        .child
        .wait_timeout(deadline)
        .expect("wait for mounted x86 Linux binary")
    {
        return (run.output(status), None);
    }
    match capture_at_deadline(run, &scoped_run_id) {
        DeadlineEvidence::Captured {
            output,
            capture_path,
        } => (output, Some(capture_path)),
        DeadlineEvidence::EndedAfterDeadline { output } => panic!(
            "the run overran its {deadline:?} deadline and then ended (status {:?}) before the \
             deadline capture reached it\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

/// Run a mounted binary as [`run_mounted_binary_in_archive_with_census`] does,
/// timing it for an [`OverheadBudget`] and counting its instructions if `checks`
/// needs them. A run still alive at `hang_timeout` is captured and killed, and has
/// no timing.
fn run_mounted_binary_timed(
    elf: &std::path::Path,
    run_id: &str,
    census_dir: &std::path::Path,
    hang_timeout: Duration,
    checks: Checks,
) -> (std::process::Output, Option<RunTiming>) {
    let dir = tempfile::tempdir().unwrap();
    let (mut command, scoped_run_id) = mounted_run_command(
        elf,
        run_id,
        false,
        &empty_image_archive(),
        Some(census_dir),
        &[],
        dir.path(),
    );
    // Opened here, after the image load above: it counts the next process.
    let counter = match checks {
        Checks::Wait => None,
        Checks::WaitAndWork => Some(std::sync::Arc::new(std::sync::Mutex::new(
            InstructionCounter::for_next_exec(),
        ))),
    };
    let probe = PaceProbe::start();
    let mut child = command
        .spawn()
        .expect("run mounted x86 Linux binary through carrick");
    let lines = probe.time_lines(
        counter.as_ref(),
        child.stdout.take().expect("piped mounted run stdout"),
    );
    let mut stderr = child.stderr.take().expect("piped mounted run stderr");
    let err = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).map(|_| bytes)
    });
    if !overhead_budget::exits_within(&child, hang_timeout) {
        probe.finish();
        let out = lines.bytes;
        return match capture_at_deadline(MountedRun { child, out, err }, &scoped_run_id) {
            DeadlineEvidence::Captured { output, .. } => (output, None),
            DeadlineEvidence::EndedAfterDeadline { output } => panic!(
                "the run overran its {hang_timeout:?} hang timeout and then ended: {output:?}"
            ),
        };
    }
    // Drained first, so that no line is stamped after the end.
    let stdout = lines.bytes.join().unwrap().unwrap();
    let end = Moment {
        at_ms: probe.elapsed_ms(),
        executed: counter.map(|counter| counter.lock().unwrap().read()),
    };
    let pace = probe.finish();
    let stderr = err.join().unwrap().unwrap();
    let output = std::process::Output {
        status: child.wait().expect("reap mounted run"),
        stdout,
        stderr,
    };
    let markers = std::mem::take(&mut *lines.markers.lock().unwrap());
    (output, Some(RunTiming { end, markers, pace }))
}

/// A spawned mounted run whose stdout and stderr drain concurrently, so a
/// run whose JSON receipt exceeds the 64 KiB Linux pipe buffer cannot
/// deadlock on write(1) until the deadline fires after the carrier has
/// already exited.
struct MountedRun {
    child: Child,
    out: std::thread::JoinHandle<std::io::Result<Vec<u8>>>,
    err: std::thread::JoinHandle<std::io::Result<Vec<u8>>>,
}

impl MountedRun {
    fn spawn(mut command: std::process::Command) -> Self {
        let mut child = command
            .spawn()
            .expect("run mounted x86 Linux binary through carrick");
        let mut stdout = child.stdout.take().expect("piped mounted run stdout");
        let mut stderr = child.stderr.take().expect("piped mounted run stderr");
        let out = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            stdout.read_to_end(&mut bytes).map(|_| bytes)
        });
        let err = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            stderr.read_to_end(&mut bytes).map(|_| bytes)
        });
        Self { child, out, err }
    }

    fn output(self, status: std::process::ExitStatus) -> std::process::Output {
        std::process::Output {
            status,
            stdout: self.out.join().unwrap().unwrap(),
            stderr: self.err.join().unwrap().unwrap(),
        }
    }
}

/// What the deadline path found for a run still unreaped at its deadline.
enum DeadlineEvidence {
    /// The carrier was live: its post-mortem, zone dump and host stacks are
    /// beside `capture_path`, and its process group was then killed.
    Captured {
        output: std::process::Output,
        capture_path: std::path::PathBuf,
    },
    /// The run released its kernel debug endpoint before the capture reached
    /// it: it ended by itself after the deadline, so there was no live
    /// carrier to capture.
    EndedAfterDeadline { output: std::process::Output },
}

/// Capture a mounted run that `wait_timeout` left unreaped at its deadline.
fn capture_at_deadline(run: MountedRun, scoped_run_id: &str) -> DeadlineEvidence {
    let MountedRun {
        mut child,
        out,
        err,
    } = run;
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    // The carrier is still live here. Request evidence before killing its
    // scoped process group; a failed capture is a named test failure.
    let capture_dir = std::env::var_os("CARRICK_KVM_CAPTURE_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("carrick-kvm-deadlines"));
    std::fs::create_dir_all(&capture_dir).expect("create KVM capture directory");
    let capture_dir = tempfile::Builder::new()
        .prefix("kvm-deadline-")
        .tempdir_in(&capture_dir)
        .expect("reserve KVM capture directory")
        .keep();
    let capture_path = capture_dir.join("post-mortem.json");
    let capture = clean_command(&cli)
        .timeout(Duration::from_secs(4))
        .args([
            "debug",
            "capture",
            "--run-id",
            scoped_run_id,
            "--output-dir",
        ])
        .arg(&capture_dir)
        .output();
    // #2646: the same live endpoint serves the zone dump; keep it beside the
    // capture for the deadline witness.
    let zonedump = clean_command(&cli)
        .timeout(Duration::from_secs(4))
        .args(["debug", "zonedump", "--run-id", scoped_run_id])
        .output()
        .expect("run live KVM zonedump");
    std::fs::write(capture_dir.join("zonedump.txt"), &zonedump.stdout).expect("keep live zonedump");
    let endpoint = carrick_kernel::kernel::debug::DebugEndpoint::for_run_id(scoped_run_id)
        .expect("resolve KVM carrier endpoint");
    if !zonedump.status.success() {
        // The run may have ended on its own since `wait_timeout` gave up
        // (#2994). Settle that race before naming the failure: kill the
        // group, so its state can no longer change, and reap it. Only the
        // run's own debug server removes its socket, when it is released at
        // the end of the run; SIGKILL leaves a live server's socket behind.
        // So an absent socket now means the run ended by itself after its
        // deadline, and a present one that a live carrier failed its capture.
        // SAFETY: this test created an exclusive process group for this run.
        unsafe { libc::killpg(child.id() as i32, libc::SIGKILL) };
        let output = std::process::Output {
            status: child.wait().expect("reap timed-out KVM run"),
            stdout: out.join().unwrap().unwrap(),
            stderr: err.join().unwrap().unwrap(),
        };
        let released = !endpoint
            .socket_path()
            .try_exists()
            .expect("look up the run's debug socket");
        if released {
            return DeadlineEvidence::EndedAfterDeadline { output };
        }
        panic!(
            "live zonedump failed (run status {:?}, run stderr {:?}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&zonedump.stderr)
        );
    }
    let stack_result = endpoint
        .live_owner_pid()
        .map_err(|error| error.to_string())
        .and_then(|pid| {
            let pid = i32::try_from(pid).expect("carrier PID fits i32");
            let request = carrick_kernel::wedge_capture::WedgeCaptureRequest {
                label: "kvm-deadline".to_owned(),
                pid,
                run_id: Some(scoped_run_id.to_owned()),
                budget_ms: 5_000,
                elapsed_ms: 5_000,
                out_root: capture_dir.clone(),
            };
            carrick_kernel::wedge_capture::capture_wedged_carrier(request)
                .map(|capture| capture.dir.display().to_string())
                .map_err(|error| error.to_string())
        });
    match stack_result {
        Ok(dir) => eprintln!("KVM deadline host stacks: {dir}"),
        Err(error) => eprintln!("KVM deadline host stack capture failed: {error}"),
    }
    // SAFETY: this test created an exclusive process group for this exact run.
    unsafe { libc::killpg(child.id() as i32, libc::SIGKILL) };
    let status = child.wait().expect("reap timed-out KVM run");
    let output = std::process::Output {
        status,
        stdout: out.join().unwrap().unwrap(),
        stderr: err.join().unwrap().unwrap(),
    };
    let capture = capture.expect("run KVM deadline capture");
    assert!(
        capture.status.success(),
        "KVM deadline capture {} failed (child status {:?}, child stderr {:?}): {}",
        capture_path.display(),
        output.status.code(),
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&capture.stderr)
    );
    eprintln!("KVM deadline capture: {}", capture_path.display());
    DeadlineEvidence::Captured {
        output,
        capture_path,
    }
}

/// #2994: a run that ends on its own after `wait_timeout` gave up, but
/// before the deadline capture reaches it, overran its deadline; it is not a
/// live carrier whose capture failed. Under load, 32 of 198 runs of
/// `mounted_static_x86_child_socket_wake_matches_native` on main ended 0 to
/// 250 ms past the 5 s deadline with status 0; the capture, started 8 ms
/// after the deadline, found the debug socket already released and the test
/// reported "live zonedump failed". This forces that order on a real
/// carrier: the run has exited, unreaped, when the deadline path starts.
#[test]
fn deadline_capture_names_a_run_that_ended_after_its_deadline() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("hello");
    compile_assembly("x86_hello.S", &elf);
    let run_dir = tempfile::tempdir().unwrap();
    let (command, scoped_run_id) = mounted_run_command(
        &elf,
        "deadline-ended",
        false,
        &empty_image_archive(),
        None,
        &[],
        run_dir.path(),
    );
    let run = MountedRun::spawn(command);
    // Wait for the carrier's exit without reaping it: the state the deadline
    // path meets when the run ends between `wait_timeout` and the capture.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid siginfo_t; the pid is this test's own child.
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            run.child.id(),
            &mut info,
            libc::WEXITED | libc::WNOWAIT,
        )
    };
    assert_eq!(rc, 0, "waitid: {}", std::io::Error::last_os_error());
    match capture_at_deadline(run, &scoped_run_id) {
        DeadlineEvidence::EndedAfterDeadline { output } => {
            assert_eq!(output.status.code(), Some(7), "{output:?}");
            assert_eq!(output.stdout, b"hello\n");
        }
        DeadlineEvidence::Captured { capture_path, .. } => panic!(
            "a run that had already exited was reported live, capture {}",
            capture_path.display()
        ),
    }
}

/// #3153: four threads of one MM each map, touch and unmap 16 fresh pages
/// round after round (`x86_threads_first_touch.c`, `-DREUSE_ROUNDS`), on
/// four CPUs. One thread's first touch is granted a window that also covers
/// a sibling's adjacent fresh map, and that sibling can touch and `munmap`
/// its pages before the host settles the grant: the leaf is then retired,
/// or already cleared by another CPU's settlement of the owed return. The
/// carrier used to quarantine itself on either ("guest MMU publication live
/// descriptor mismatch", "private witness terminal/backing mismatch", exit
/// 125): 4 of 40 debug runs under load on main. Every round also checks
/// that its fresh pages read zero (exit 97) and its words read back (99),
/// so a grant settled over the wrong page cannot pass. The same fixture
/// runs natively first as the oracle.
#[test]
fn mounted_static_x86_threads_map_touch_unmap_rounds_settle_beside_sibling_unmaps() {
    if skip_without_kvm() {
        return;
    }
    let soft = using_soft_vcpu();
    // The soft CPU takes about 0.3 ms per first touch; four rounds stay
    // inside the fixture's own ten-second bound.
    let (rounds, runs) = if soft { (4, 1) } else { (64, 4) };
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("threads-map-touch-unmap");
    let define = format!("-DREUSE_ROUNDS={rounds}");
    compile_assembly_with_flags(
        "x86_threads_first_touch.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
            "-DPAGES=16",
            &define,
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native threads-map-touch-unmap oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"ok\n", "native oracle");
    for run in 0..runs {
        let run_dir = tempfile::tempdir().unwrap();
        let (mut command, _) = mounted_run_command(
            &elf,
            &format!("threads-map-touch-unmap-{run}"),
            false,
            &empty_image_archive(),
            None,
            &[],
            run_dir.path(),
        );
        command.env("CARRICK_EXPOSED_CPUS", "4");
        let guest = Command::from_std(command)
            .timeout(Duration::from_secs(60))
            .output()
            .expect("run the threads-map-touch-unmap guest");
        assert_eq!(
            guest.status.code(),
            Some(7),
            "run {run}: 93 is a failed map, 94 a thread that did not start, 97 a fresh \
             page that did not read zero, 99 a page that did not read back, 125 a \
             carrier failure. Stdout: {} Stderr: {}",
            String::from_utf8_lossy(&guest.stdout),
            String::from_utf8_lossy(&guest.stderr)
        );
        assert_eq!(guest.stdout, b"ok\n", "run {run}");
    }
}

// Host stack capture may attach to and stop its carrier. Keep this witness
// outside the parallel KVM test population while preserving the normal
// parallelism of every other KVM test.
mod serial_host {
    use super::*;

    #[test]
    fn mounted_static_x86_deadline_captures_parked_wait() {
        if skip_without_kvm() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let elf = dir.path().join("wait-forever");
        compile_assembly("x86_wait_forever.S", &elf);
        let (output, capture_path) =
            run_mounted_binary_with_capture(&elf, "x86_wait_forever.S", false);
        assert_eq!(output.status.signal(), Some(libc::SIGKILL));
        let capture_path = capture_path.expect("deadline must write a capture");
        let capture: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&capture_path).unwrap()).unwrap();
        let wedge_manifest = std::fs::read_dir(capture_path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path().join("manifest.json"))
            .find(|path| path.is_file())
            .expect("deadline must invoke carrier host stack capture");
        let wedge: serde_json::Value =
            serde_json::from_slice(&std::fs::read(wedge_manifest).unwrap()).unwrap();
        assert_eq!(wedge["schema"], "carrick.wedge-capture.v1");
        assert_eq!(wedge["run_id"], capture["run_id"]);
        assert_eq!(capture["schema"], "carrick.kernel-post-mortem.v1");
        assert!(
            capture["event_ring"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
        );
        let zone_census = capture["physical"]["zone_census"].as_str().unwrap();
        // #2646: the census names the slot maps and each vCPU's current task.
        assert!(
            zone_census.contains("zone maps: idle_slots=["),
            "{zone_census}"
        );
        assert!(
            zone_census.contains("el1 task slot ") && zone_census.contains(" service_notice="),
            "{zone_census}"
        );
        let live = std::fs::read_to_string(capture_path.with_file_name("zonedump.txt")).unwrap();
        assert!(live.starts_with("run: "), "{live}");
        assert!(live.contains("zone maps: idle_slots=["), "{live}");
        assert!(live.contains("el1 task slot "), "{live}");
        let cli = assert_cmd::cargo::cargo_bin("carrick");
        let replay = clean_command(&cli)
            .timeout(Duration::from_secs(5))
            .args(["debug", "zonedump", "--post-mortem"])
            .arg(&capture_path)
            .output()
            .expect("zonedump a written post-mortem");
        assert!(replay.status.success());
        let replay = String::from_utf8(replay.stdout).unwrap();
        assert!(replay.contains(zone_census), "{replay}");
        assert!(
            capture["physical"]["vcpus"]
                .as_array()
                .is_some_and(|rows| rows.len() == 2
                    && rows.iter().all(|row| row
                        .as_str()
                        .is_some_and(|text| text.contains("last_stopped_gprs="))))
        );
        assert!(capture["scheduler_aux"]["scheduler"].as_array().is_some());
        // The empty poll parks in the ring's own object wait (#2909), not a
        // host wait, so the host kernel's thread row still reads Running:
        // the zone census names the wait. It must name a parked record of a
        // captured thread (its tid and serial), that record's object wait,
        // and the live queue of the same generation with that record
        // enrolled at its head or tail.
        let threads: Vec<(u64, u64)> = capture["degraded_kernel"]["tasks"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|task| task["threads"].as_array().into_iter().flatten())
            .filter_map(|thread| {
                Some((
                    thread["key"]["tid"].as_u64()?,
                    thread["key"]["serial"].as_u64()?,
                ))
            })
            .collect();
        let field = |text: &str, name: &str| -> Option<String> {
            text.split_whitespace()
                .find_map(|word| word.strip_prefix(&format!("{name}=")))
                .map(str::to_owned)
        };
        let named_wait = zone_census.lines().any(|line| {
            let Some((record, state)) = line
                .strip_prefix("zone record ")
                .and_then(|rest| rest.split_once(": claim=Parked "))
            else {
                return false;
            };
            let parked_thread = threads.iter().any(|(tid, serial)| {
                field(state, "tid") == Some(tid.to_string())
                    && field(state, "serial") == Some(serial.to_string())
            });
            let wait = zone_census
                .lines()
                .find_map(|line| line.strip_prefix(&format!("zone record {record} object wait: ")));
            let enrolled = wait.is_some_and(|wait| {
                let (Some(queue), Some(generation)) =
                    (field(wait, "queue"), field(wait, "generation"))
                else {
                    return false;
                };
                zone_census.lines().any(|line| {
                    line.strip_prefix(&format!("zone object queue {queue}: "))
                        .is_some_and(|live| {
                            field(live, "generation").as_ref() == Some(&generation)
                                && (field(live, "head").as_deref() == Some(record)
                                    || field(live, "tail").as_deref() == Some(record))
                                && field(live, "waiters").is_some_and(|n| n != "0")
                        })
                })
            });
            parked_thread && enrolled
        });
        assert!(
            named_wait,
            "deadline capture did not name the parked task and wait: {}\n{zone_census}",
            capture_path.display()
        );
    }

    /// Kills a carrier's exclusive process group when a witness ends early,
    /// so a failed assertion never leaves a stopped or running carrier.
    struct CarrierGroup(i32);

    impl CarrierGroup {
        /// The carrier was reaped: its group id may be reused, so never
        /// signal it again.
        fn reaped(self) {
            std::mem::forget(self);
        }
    }

    impl Drop for CarrierGroup {
        fn drop(&mut self) {
            // SAFETY: the group was created for this test's child; SIGKILL
            // ends even a ptrace-stopped member. ESRCH after reaping is fine.
            unsafe { libc::killpg(self.0, libc::SIGKILL) };
        }
    }

    /// Wait for one seized thread's ptrace stop with a bound, never a
    /// blocking `waitpid`. `None`: no stop within the bound.
    fn wait_ptrace_stop(tid: libc::pid_t, deadline: Instant) -> Option<libc::c_int> {
        loop {
            let mut status: libc::c_int = 0;
            // SAFETY: non-blocking wait for a thread this process traces.
            let waited = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
            if waited == tid {
                return libc::WIFSTOPPED(status).then_some(status);
            }
            if waited != 0 || Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Seize every carrier thread, interrupt each into a ptrace stop, and
    /// detach. Returns how many threads were stopped and then successfully
    /// detached (running again); any thread that stopped but failed to
    /// detach is an error, since it would leave the carrier stopped.
    fn ptrace_stop_and_detach_all_threads(carrier_pid: i32) -> Result<usize, String> {
        const PTRACE_SEIZE: libc::c_uint = 0x4206;
        const PTRACE_INTERRUPT: libc::c_uint = 0x4207;

        let task_dir = format!("/proc/{carrier_pid}/task");
        let Ok(entries) = std::fs::read_dir(&task_dir) else {
            return Ok(0);
        };
        let mut tids = Vec::new();
        for entry in entries.flatten() {
            if let Ok(tid) = entry.file_name().to_string_lossy().parse::<libc::pid_t>() {
                // SAFETY: PTRACE_SEIZE attaches without injecting SIGSTOP; ESRCH
                // on a concurrently exiting worker thread is harmless.
                if unsafe { libc::ptrace(PTRACE_SEIZE, tid, 0, 0) } == 0 {
                    tids.push(tid);
                }
            }
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut detached = 0usize;
        let mut failures = Vec::new();
        for tid in tids {
            // SAFETY: `tid` was seized above by this parent test process.
            let interrupted = unsafe { libc::ptrace(PTRACE_INTERRUPT, tid, 0, 0) } == 0;
            let stop = if interrupted {
                wait_ptrace_stop(tid, deadline)
            } else {
                None
            };
            // Preserve a non-event signal that raced the interrupt.
            let inject = stop.map_or(0, |status| {
                if (status >> 16) != 0 {
                    0
                } else {
                    libc::WSTOPSIG(status)
                }
            });
            // SAFETY: detaches a thread this process seized.
            let released = unsafe { libc::ptrace(libc::PTRACE_DETACH, tid, 0, inject) } == 0;
            match (stop.is_some(), released) {
                (true, true) => detached += 1,
                (true, false) => failures.push(format!(
                    "thread {tid} stopped but PTRACE_DETACH failed: {}",
                    std::io::Error::last_os_error()
                )),
                // A thread that exited was not counted. One that is still
                // alive but neither stopped nor released is a failure.
                (false, false)
                    if std::path::Path::new(&format!("/proc/{carrier_pid}/task/{tid}"))
                        .exists() =>
                {
                    failures.push(format!(
                        "thread {tid} did not stop within the bound and could not be detached"
                    ))
                }
                (false, _) => {}
            }
        }
        if failures.is_empty() {
            Ok(detached)
        } else {
            Err(failures.join("; "))
        }
    }

    fn wait_carrier_job_state(child: &mut Child, flag: libc::c_int, what: &str) -> bool {
        let pid = child.id();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut timed_out = true;
        while Instant::now() < deadline {
            if child.try_wait().expect("poll carrier exit").is_some() {
                return false;
            }
            // SAFETY: zeroed siginfo_t for non-reaping stop/continue poll.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::waitid(libc::P_PID, pid, &mut info, flag | libc::WNOHANG) };
            // SAFETY: POSIX si_pid union field populated on waitid match.
            if rc == 0 && unsafe { info.si_pid() } == pid as i32 {
                timed_out = false;
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!timed_out, "timed out waiting for carrier {pid} {what}");
        true
    }

    /// #2962: a multi-threaded + forked guest running on KVM must survive
    /// repeated host `SIGSTOP`/`SIGCONT` and `ptrace` stop/detach cycles mid-run
    /// and finish with the exact native Linux output and exit code.
    #[test]
    fn mounted_static_x86_multithreaded_guest_survives_sigstop_and_ptrace_cycles() {
        if skip_without_kvm() {
            return;
        }
        let fixture_dir = tempfile::tempdir().unwrap();
        let elf = fixture_dir.path().join("threads-stop-cont");
        compile_assembly_with_flags(
            "x86_threads_stop_cont.c",
            &elf,
            &[
                "-fno-stack-protector",
                "-fno-asynchronous-unwind-tables",
                "-O1",
            ],
        );
        let native = clean_command(&elf)
            .timeout(Duration::from_secs(10))
            .output()
            .expect("run native threads-stop-cont oracle");
        assert_eq!(native.status.code(), Some(7), "native oracle status");
        assert_eq!(native.stdout, b"READY\nOK 2672\n", "native oracle stdout");

        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("image.tar");
        std::fs::write(&archive, empty_image_archive()).unwrap();
        let cli = assert_cmd::cargo::cargo_bin("carrick");
        let home = dir.path().join("home");
        let load = clean_command(&cli)
            .timeout(Duration::from_secs(5))
            .env("CARRICK_HOME", &home)
            .args(["load", "--input", archive.to_str().unwrap()])
            .output()
            .expect("load local image");
        assert!(
            load.status.success(),
            "load stderr: {}",
            String::from_utf8_lossy(&load.stderr)
        );

        let scoped_run_id = mounted_carrier_scope("threads-stop-cont", dir.path());
        let mut command = clean_std_command(&cli);
        command
            .env("CARRICK_HOME", &home)
            .env("CARRICK_RUN_ID", &scoped_run_id)
            .args([
                "run",
                "--platform",
                "linux/amd64",
                "--pull",
                "never",
                "--volume",
                &format!("{}:/hello:ro", elf.display()),
                "x86-kvm-hello:latest",
            ])
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn KVM carrier");
        let carrier_pid = child.id() as i32;
        let group = CarrierGroup(carrier_pid);
        let mut stdout_pipe = child.stdout.take().expect("piped stdout");
        let mut stderr_pipe = child.stderr.take().expect("piped stderr");

        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let stdout_reader = std::thread::spawn(move || {
            let mut collected = Vec::new();
            let mut buf = [0u8; 64];
            let mut signalled_ready = false;
            loop {
                match stdout_pipe.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        collected.extend_from_slice(&buf[..n]);
                        if !signalled_ready && collected.starts_with(b"READY\n") {
                            signalled_ready = true;
                            let _ = ready_tx.send(());
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        assert_eq!(
                            e.kind(),
                            std::io::ErrorKind::Interrupted,
                            "read carrier stdout: {e}"
                        );
                        break;
                    }
                }
            }
            collected
        });
        let stderr_reader = std::thread::spawn(move || {
            let mut collected = Vec::new();
            let _ = stderr_pipe.read_to_end(&mut collected);
            collected
        });

        let reached_ready = ready_rx.recv_timeout(Duration::from_secs(10)).is_ok();
        if !reached_ready {
            let status = child.wait_timeout(Duration::from_secs(2)).unwrap();
            if status.is_none() {
                unsafe { libc::killpg(carrier_pid, libc::SIGKILL) };
                let _ = child.wait();
            }
            group.reaped();
            let out = stdout_reader.join().unwrap_or_default();
            let err = stderr_reader.join().unwrap_or_default();
            assert!(
                reached_ready,
                "guest did not reach READY barrier: status={status:?} stdout={:?} stderr={}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err)
            );
            return;
        }

        let mut stop_cycles = 0usize;
        let mut ptrace_cycles = 0usize;
        for cycle in 0..8 {
            if child.try_wait().expect("poll carrier").is_some() {
                break;
            }
            if cycle % 2 == 0 {
                // SAFETY: `carrier_pid` is our live child process.
                if unsafe { libc::kill(carrier_pid, libc::SIGSTOP) } == 0
                    && wait_carrier_job_state(&mut child, libc::WSTOPPED, "SIGSTOP")
                {
                    stop_cycles += 1;
                    assert_eq!(unsafe { libc::kill(carrier_pid, libc::SIGCONT) }, 0);
                    let _ = wait_carrier_job_state(&mut child, libc::WCONTINUED, "SIGCONT");
                } else {
                    let _ = unsafe { libc::kill(carrier_pid, libc::SIGCONT) };
                    break;
                }
            } else {
                let stopped_threads = ptrace_stop_and_detach_all_threads(carrier_pid)
                    .unwrap_or_else(|error| panic!("ptrace cycle {cycle}: {error}"));
                if stopped_threads == 0 {
                    break;
                }
                ptrace_cycles += 1;
            }
            std::thread::sleep(Duration::from_millis(8));
        }

        let waited = child
            .wait_timeout(Duration::from_secs(15))
            .expect("wait for KVM carrier");
        if waited.is_none() {
            // SAFETY: exclusive process group created for this child.
            unsafe { libc::killpg(carrier_pid, libc::SIGKILL) };
            let _ = child.wait();
        }
        group.reaped();
        let Some(status) = waited else {
            assert!(
                waited.is_some(),
                "KVM carrier hung after {stop_cycles} SIGSTOP and {ptrace_cycles} ptrace cycles"
            );
            return;
        };
        let guest_stdout = stdout_reader.join().expect("join stdout reader");
        let guest_stderr = stderr_reader.join().expect("join stderr reader");
        assert!(
            stop_cycles >= 2 && ptrace_cycles >= 2,
            "carrier ended before mid-run stop/ptrace cycles completed (stop_cycles={stop_cycles}, ptrace_cycles={ptrace_cycles}, status={status:?}, stderr={})",
            String::from_utf8_lossy(&guest_stderr)
        );
        assert_eq!(
            (status.code(), guest_stdout.as_slice()),
            (native.status.code(), native.stdout.as_slice()),
            "stdout: {:?} stderr: {}",
            String::from_utf8_lossy(&guest_stdout),
            String::from_utf8_lossy(&guest_stderr)
        );
    }

    /// #2962: attaching gdb (a ptrace stop) to a live KVM carrier blocked in a
    /// guest wait and detaching must leave the carrier running until its
    /// deadline kills it, never ending it with `unregistered forward CR3`.
    #[test]
    fn mounted_static_x86_gdb_attach_preserves_parked_wait_carrier() {
        if skip_without_kvm() {
            return;
        }
        let fixture_dir = tempfile::tempdir().unwrap();
        let elf = fixture_dir.path().join("wait-forever-gdb");
        compile_assembly("x86_wait_forever.S", &elf);

        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("image.tar");
        std::fs::write(&archive, empty_image_archive()).unwrap();
        let cli = assert_cmd::cargo::cargo_bin("carrick");
        let home = dir.path().join("home");
        let load = clean_command(&cli)
            .timeout(Duration::from_secs(5))
            .env("CARRICK_HOME", &home)
            .args(["load", "--input", archive.to_str().unwrap()])
            .output()
            .expect("load local image");
        assert!(load.status.success());

        let scoped_run_id = mounted_carrier_scope("gdb-parked-wait", dir.path());
        let mut child = clean_std_command(&cli)
            .env("CARRICK_HOME", &home)
            .env("CARRICK_RUN_ID", &scoped_run_id)
            .args([
                "run",
                "--platform",
                "linux/amd64",
                "--pull",
                "never",
                "--volume",
                &format!("{}:/hello:ro", elf.display()),
                "x86-kvm-hello:latest",
            ])
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn parked KVM carrier");
        let carrier_pid = child.id() as i32;
        let group = CarrierGroup(carrier_pid);

        let park_deadline = Instant::now() + Duration::from_secs(5);
        let mut parked = false;
        while Instant::now() < park_deadline {
            let dump = clean_command(&cli)
                .timeout(Duration::from_secs(2))
                .args(["debug", "zonedump", "--run-id", &scoped_run_id])
                .output()
                .expect("poll zonedump for parked wait");
            if dump.status.success()
                && String::from_utf8_lossy(&dump.stdout).contains(": claim=Parked ")
            {
                parked = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            parked,
            "carrier never reached parked guest wait before gdb attach"
        );

        let yama_allows_sibling = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
            .map(|s| s.trim() == "0")
            .unwrap_or(true);
        let gdb_attached = if yama_allows_sibling {
            Command::new("gdb")
                .timeout(Duration::from_secs(30))
                .args([
                    "-nx",
                    "--batch",
                    "-ex",
                    "info threads",
                    "-p",
                    &carrier_pid.to_string(),
                ])
                .output()
                .ok()
                .filter(|out| {
                    out.status.success() && String::from_utf8_lossy(&out.stdout).contains("Thread ")
                })
                .is_some()
        } else {
            false
        };
        let stopped_threads = ptrace_stop_and_detach_all_threads(carrier_pid)
            .unwrap_or_else(|error| panic!("ptrace stop/detach: {error}"));
        assert!(
            gdb_attached || stopped_threads >= 2,
            "neither gdb nor direct ptrace attached to live carrier threads (gdb_attached={gdb_attached}, stopped_threads={stopped_threads})"
        );

        std::thread::sleep(Duration::from_millis(150));
        let early = child.try_wait().expect("poll carrier after detach");
        if let Some(early_status) = early {
            let output = child
                .wait_with_output()
                .expect("collect failed carrier output");
            group.reaped();
            assert!(
                early.is_none(),
                "carrier died after debugger detach instead of staying parked (gdb_attached={gdb_attached}, stopped_threads={stopped_threads}, status={early_status:?}): {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        // SAFETY: exclusive process group created for this child.
        unsafe { libc::killpg(carrier_pid, libc::SIGKILL) };
        let output = child.wait_with_output().expect("reap killed carrier");
        group.reaped();
        assert_eq!(output.status.signal(), Some(libc::SIGKILL));
    }
}

#[test]
fn mounted_static_x86_signal_return_flags_match_native() {
    compare_mounted_assembly_with_native("x86_signal_return_flags.S", b"HK\n");
}

#[test]
fn mounted_static_x86_signal_return_badframe_matches_native() {
    compare_mounted_fault_with_native("x86_signal_return_badframe.S");
}

#[test]
fn mounted_static_x86_signal_sse_state_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_sse.S", b"HK\n");
}

#[test]
fn mounted_static_x86_signal_nested_without_nodefer_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_nested.S", b"HHK\n");
}
#[test]
fn mounted_static_x86_signal_handler_direction_flag_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_direction_flag.S", b"HK\n");
}

#[test]
fn mounted_static_x86_signal_altstack_overflow_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_altstack.S", b"S\n");
}

#[test]
fn mounted_static_x86_signal_failed_frame_setup_matches_native() {
    compare_mounted_fault_with_native("x86_signal_badstack.S");
}

#[test]
fn mounted_static_x86_signal_resethand_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_resethand.S", b"HK\n");
}

#[test]
#[ignore = "x86 child-MM retirement"]
fn mounted_static_x86_signal_sigsuspend_loop_matches_native() {
    // Three fork rounds also expose the shared child-MM stock retirement debt.
    compare_mounted_assembly_with_native("x86_signal_sigsuspend.S", b"S\n");
}
#[test]
#[ignore = "x86 child-MM retirement"]
fn mounted_static_x86_signal_wait_child_matches_native() {
    // Repeated child creation depends on shared child-MM stock retirement.
    compare_mounted_assembly_with_native("x86_signal_wait_child.S", b"W\n");
}

#[test]
fn mounted_static_x86_signal_wait_copyfault_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_wait_copyfault.S", b"F\n");
}

#[test]
fn mounted_static_x86_signal_sigsuspend_pingpong_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_sigsuspend_pingpong.S", b"S\n");
}
#[test]
fn mounted_static_x86_signal_wait_pingpong_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_wait_pingpong.S", b"W\n");
}

#[test]
#[ignore = "x86 child-MM retirement"]
fn mounted_static_x86_fork_reuses_retired_stock_matches_native() {
    compare_mounted_assembly_with_native("x86_fork_stock_reuse.S", b"R\n");
}

#[test]
fn mounted_static_x86_exiting_last_writer_reaches_host_eof() {
    // `compare_mounted_assembly_with_native` waits for the host stdout pipe's
    // EOF as well as the final writer's exit status.
    compare_mounted_assembly_with_native("x86_last_writer.S", b"E\n");
}

#[test]
fn mounted_static_x86_forked_child_stdout_matches_native_while_parent_waits() {
    compare_mounted_assembly_with_native("x86_forked_child_stdout.S", b"E");
}

/// A forked child execs the mounted ELF and reads its host-backed header
/// while the root remains alive in wait4.
#[test]
fn mounted_x86_fork_exec_child_reads_host_file() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("fork-exec-read");
    compile_assembly("x86_fork_exec_host_read.S", &elf);
    let guest = run_mounted_binary(&elf, "fork-exec-host-read", false);
    assert_eq!(
        guest.stdout,
        b"F",
        "{}",
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(
        guest.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// An issue number: a typed owner, checked OPEN by
/// `scripts/check-x86-child-gap-owners.sh`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct IssueNumber(u32);

/// One allowlisted crossing that an exec'd native child still refuses with a
/// counted ENOSYS on x86_64.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ChildCrossingGap {
    /// The canonical (AArch64) syscall number, validated against
    /// `carrick_abi::syscall`.
    canonical: u64,
    name: String,
    owner: IssueNumber,
    kind: ChildCrossingGapKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildCrossingGapKind {
    /// A counted ENOSYS refusal in the census for the exec'd child.
    Refusal,
    /// Served, but the guest result differs from the native oracle.
    Divergence,
}

/// Count ceiling for the gap table, in the manner of `AuthorityDebtCeilings`:
/// the table may only fall. Raising it needs a new entry in
/// `CHILD_CROSSING_GAP_ADMISSIONS` (count, linked issue, reason); the last
/// entry is the live ceiling. Lowering is automatic: the witness fails while
/// the table is shorter than the ceiling, so the same change that serves a
/// crossing removes its row and lowers the ceiling.
const CHILD_CROSSING_GAP_CEILING: usize = 27;
const CHILD_CROSSING_GAP_ADMISSIONS: &[(usize, IssueNumber, &str)] = &[(
    CHILD_CROSSING_GAP_CEILING,
    IssueNumber(2581),
    "initial typed ratchet of the exec'd-child crossing gaps",
)];

fn parse_child_crossing_gaps(text: &str) -> Result<Vec<ChildCrossingGap>, String> {
    let mut gaps = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let at = |what: &str| format!("gap table line {}: {what}: {line:?}", index + 1);
        let cols: Vec<&str> = line.split('\t').collect();
        let [canonical, name, owner, kind] = cols[..] else {
            return Err(at(
                "want 4 tab-separated columns (canonical, name, owner, kind)",
            ));
        };
        let kind = match kind {
            "refusal" => ChildCrossingGapKind::Refusal,
            "divergence" => ChildCrossingGapKind::Divergence,
            _ => return Err(at("kind must be refusal or divergence")),
        };
        let canonical: u64 = canonical
            .parse()
            .map_err(|_| at("canonical is not a number"))?;
        let owner: u32 = owner
            .strip_prefix('#')
            .unwrap_or(owner)
            .parse()
            .map_err(|_| at("owner is not an issue number"))?;
        match carrick_abi::syscall::lookup_aarch64(canonical) {
            Some(syscall) if syscall.name == name => {}
            other => {
                return Err(at(&format!(
                    "canonical number does not name this syscall in carrick-abi: {other:?}"
                )));
            }
        }
        gaps.push(ChildCrossingGap {
            canonical,
            name: name.to_owned(),
            owner: IssueNumber(owner),
            kind,
        });
    }
    Ok(gaps)
}

/// The allowlisted crossings named by the flip table, by canonical number.
fn parse_flip_allowlist(tsv: &str) -> Result<std::collections::BTreeMap<u64, &str>, String> {
    let mut lines = tsv.lines();
    let header: Vec<&str> = lines
        .next()
        .ok_or("flip table is empty")?
        .split('\t')
        .collect();
    let column = |name: &str| {
        header
            .iter()
            .position(|col| *col == name)
            .ok_or_else(|| format!("flip table has no {name:?} column: {header:?}"))
    };
    let (nr_col, name_col, routing_col) = (column("nr")?, column("name")?, column("flip_routing")?);
    let mut allowlist = std::collections::BTreeMap::new();
    for (index, line) in lines.enumerate() {
        let cols: Vec<&str> = line.split('\t').collect();
        let field = |col: usize| {
            cols.get(col)
                .copied()
                .ok_or_else(|| format!("flip table row {} is short: {line:?}", index + 2))
        };
        if matches!(
            field(routing_col)?,
            "Forward-Allowlist" | "Temporary-forward"
        ) {
            let nr = field(nr_col)?
                .parse()
                .map_err(|_| format!("flip table row {}: bad nr: {line:?}", index + 2))?;
            allowlist.insert(nr, field(name_col)?);
        }
    }
    Ok(allowlist)
}

/// How a served crossing's guest result is compared with the native Linux
/// oracle. Everything is `Exact` (same success value, or same errno) unless
/// the value depends on the host or the run, which is named here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OracleComparison {
    Exact,
    /// Same success or same errno; the success value differs by design.
    SuccessOrSameErrno(&'static str),
}

fn oracle_comparison(name: &str) -> OracleComparison {
    match name {
        "getcwd" => OracleComparison::SuccessOrSameErrno("length of a run-specific cwd path"),
        "readlinkat" => OracleComparison::SuccessOrSameErrno("length of the run-specific exe path"),
        "times" => {
            OracleComparison::SuccessOrSameErrno("clock ticks since an arbitrary past point")
        }
        "getdents64" => {
            OracleComparison::SuccessOrSameErrno("record sizes depend on the directory")
        }
        _ => OracleComparison::Exact,
    }
}

fn oracle_agrees(comparison: OracleComparison, native: i64, guest: i64) -> bool {
    match comparison {
        OracleComparison::Exact => native == guest,
        OracleComparison::SuccessOrSameErrno(_) => {
            if native < 0 || guest < 0 {
                native == guest
            } else {
                true
            }
        }
    }
}

#[test]
fn child_crossing_gap_table_is_typed_and_ratcheted() {
    let gaps = parse_child_crossing_gaps(include_str!("fixtures/x86_child_crossing_gaps.tsv"))
        .unwrap_or_else(|error| panic!("{error}"));
    let (ceiling, _, _) = *CHILD_CROSSING_GAP_ADMISSIONS.last().expect("admissions");
    assert_eq!(ceiling, CHILD_CROSSING_GAP_CEILING);
    assert!(
        CHILD_CROSSING_GAP_ADMISSIONS
            .iter()
            .all(|(_, _, reason)| !reason.is_empty()),
        "every ceiling admission states its reason"
    );
    assert!(
        gaps.len() <= CHILD_CROSSING_GAP_CEILING,
        "the gap table grew past its ceiling ({} > {}); a new gap needs a recorded admission in CHILD_CROSSING_GAP_ADMISSIONS",
        gaps.len(),
        CHILD_CROSSING_GAP_CEILING
    );
    assert_eq!(
        gaps.len(),
        CHILD_CROSSING_GAP_CEILING,
        "the gap table fell below its ceiling: lower CHILD_CROSSING_GAP_CEILING and record the admission"
    );
    let mut seen = std::collections::BTreeSet::new();
    assert!(
        gaps.iter().all(|gap| seen.insert(gap.canonical)),
        "duplicate gap rows"
    );
    assert!(
        parse_child_crossing_gaps("14\tremovexattr").is_err()
            && parse_child_crossing_gaps("14\tmkdirat\t1\trefusal").is_err()
            && parse_child_crossing_gaps("14\tremovexattr\t1\tother").is_err(),
        "a malformed or mislabelled row must fail the parse, not panic"
    );
    assert!(parse_flip_allowlist("nr\tname\tflip_routing\n1\tx\tForward-Allowlist\n").is_ok());
    assert!(
        parse_flip_allowlist("nr\tname\n").is_err(),
        "missing column"
    );
    assert!(
        parse_flip_allowlist("nr\tname\tflip_routing\n1\tx\n").is_err(),
        "short row"
    );
}

#[test]
fn mounted_x86_exec_child_allowlisted_crossings_class_witness() {
    if skip_without_kvm() {
        return;
    }
    let mut expected_allowlist =
        parse_flip_allowlist(include_str!("../../../docs/design/arm-ring-first-flip.tsv"))
            .unwrap_or_else(|error| panic!("{error}"));
    expected_allowlist.insert(93, "exit");
    expected_allowlist.insert(94, "exit_group");

    let parse_rows = |stdout: &[u8], label: &str| -> Vec<(u64, u64, String, i64)> {
        let text = std::str::from_utf8(stdout).unwrap_or_else(|e| panic!("{label} utf8: {e}"));
        let rows: Vec<_> = text
            .lines()
            .map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                assert_eq!(parts.len(), 4, "{label} malformed row: {line:?}");
                (
                    parts[0].parse::<u64>().unwrap(),
                    parts[1].parse::<u64>().unwrap(),
                    parts[2].to_owned(),
                    parts[3].parse::<i64>().unwrap(),
                )
            })
            .collect();
        let observed: std::collections::BTreeMap<u64, &str> = rows
            .iter()
            .map(|(canon, _, name, _)| (*canon, name.as_str()))
            .collect();
        assert_eq!(
            observed, expected_allowlist,
            "{label} must exercise every allowlisted crossing in crossing.rs / arm-ring-first-flip.tsv"
        );
        rows
    };

    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("child-crossing-class");
    compile_assembly_with_flags(
        "x86_child_crossing_class.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O2",
        ],
    );

    let work = dir.path().join("native-work");
    std::fs::create_dir(&work).unwrap();
    let native = clean_command(&elf)
        .current_dir(&work)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native x86 Linux crossing class oracle");
    assert_eq!(
        native.status.code(),
        Some(7),
        "native oracle stderr: {}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(
        std::fs::read_dir(&work).unwrap().count(),
        0,
        "fixture must clean up its scratch directory"
    );
    let native_rows = parse_rows(&native.stdout, "native");
    let native_enosys: Vec<_> = native_rows
        .iter()
        .filter(|(_, _, _, ret)| *ret == -(libc::ENOSYS as i64))
        .collect();
    assert!(
        native_enosys.is_empty(),
        "native Linux returned ENOSYS for allowlisted crossings: {native_enosys:?}"
    );

    let census_dir = dir.path().join("census");
    let (guest, _) = run_mounted_binary_in_archive_with_census(
        &elf,
        "exec-child-crossing-class",
        false,
        &empty_image_archive(),
        Some(&census_dir),
    );
    assert_eq!(
        guest.status.code(),
        Some(7),
        "guest exit {:?}; stderr: {}; stdout: {}",
        guest.status.code(),
        String::from_utf8_lossy(&guest.stderr),
        String::from_utf8_lossy(&guest.stdout),
    );
    assert!(
        guest.stderr.is_empty(),
        "guest stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    let guest_rows = parse_rows(&guest.stdout, "guest");

    // Routing, from the census refusal counters (#2650): which x86 ordinals
    // the exec'd child's crossings refused, whichever venue counted them.
    #[derive(serde::Deserialize)]
    struct Envelope {
        refusal_evidence: carrick_spec::syscall_census::RefusalEvidence,
    }
    let census_files: Vec<_> = std::fs::read_dir(&census_dir)
        .expect("census directory")
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(census_files.len(), 1, "{census_files:?}");
    let census: Envelope =
        serde_json::from_slice(&std::fs::read(&census_files[0]).unwrap()).expect("census json");
    let evidence = census.refusal_evidence;
    assert!(evidence.complete, "{evidence:?}");
    assert_eq!(
        evidence.isa,
        carrick_spec::syscall_census::CensusIsa::X86_64
    );
    let refused_by = |caller| -> std::collections::BTreeMap<u64, u64> {
        evidence
            .rows
            .iter()
            .filter(|row| row.caller == caller)
            .map(|row| (row.nr, row.refused + row.venue_refused))
            .filter(|&(_, total)| total != 0)
            .collect()
    };
    use carrick_spec::syscall_census::CallerClass;
    assert_eq!(
        refused_by(CallerClass::Root),
        Default::default(),
        "the root only forks, execs and waits: nothing of it may refuse"
    );
    let child_refused = refused_by(CallerClass::NativeChild);

    let gaps = parse_child_crossing_gaps(include_str!("fixtures/x86_child_crossing_gaps.tsv"))
        .unwrap_or_else(|error| panic!("{error}"));
    let mut failures = Vec::new();
    let mut expected_refusals = std::collections::BTreeMap::new();
    for ((canon, x86_nr, name, guest_ret), (_, _, _, native_ret)) in
        guest_rows.iter().zip(&native_rows)
    {
        let gap = gaps.iter().find(|gap| gap.canonical == *canon);
        let refused = child_refused.get(x86_nr).copied().unwrap_or(0);
        let comparison = oracle_comparison(name);
        match gap.map(|gap| (gap, gap.kind)) {
            Some((gap, ChildCrossingGapKind::Refusal)) => {
                expected_refusals.insert(*x86_nr, 1);
                if refused == 0 {
                    failures.push(format!(
                        "{name} (canonical={canon}, x86={x86_nr}, ret={guest_ret}) is now served; retire its row (owner #{}) and lower the ceiling",
                        gap.owner.0
                    ));
                } else if *guest_ret != -(libc::ENOSYS as i64) {
                    failures.push(format!(
                        "{name} (x86={x86_nr}) is a counted refusal but returned {guest_ret}, not -ENOSYS"
                    ));
                }
            }
            Some((gap, ChildCrossingGapKind::Divergence)) => {
                if refused != 0 {
                    failures.push(format!(
                        "{name} (x86={x86_nr}) is a divergence row but refused"
                    ));
                }
                if oracle_agrees(OracleComparison::Exact, *native_ret, *guest_ret) {
                    failures.push(format!(
                        "{name} (canonical={canon}) now matches the oracle ({guest_ret}); retire its row (owner #{}) and lower the ceiling",
                        gap.owner.0
                    ));
                } else if !oracle_agrees(
                    OracleComparison::SuccessOrSameErrno("known divergence"),
                    *native_ret,
                    *guest_ret,
                ) {
                    failures.push(format!(
                        "{name} (canonical={canon}): guest {guest_ret} vs native {native_ret} differ beyond the known divergence (owner #{})",
                        gap.owner.0
                    ));
                }
            }
            None => {
                if refused != 0 {
                    failures.push(format!(
                        "{name} (canonical={canon}, x86={x86_nr}) refused {refused}x in the census but is not a known gap"
                    ));
                }
                if !oracle_agrees(comparison, *native_ret, *guest_ret) {
                    failures.push(format!(
                        "{name} (canonical={canon}, x86={x86_nr}): guest returned {guest_ret}, native oracle {native_ret} ({comparison:?})"
                    ));
                }
            }
        }
    }
    assert_eq!(
        child_refused, expected_refusals,
        "census native_child refusals (x86 ordinal -> count) must be exactly the known gaps, once each"
    );
    assert!(
        failures.is_empty(),
        "exec'd native child crossings disagree with the oracle or the gap table ({}):\n  {}",
        failures.len(),
        failures.join("\n  ")
    );
}

/// The run root's host network family on x86 (#1906): a TCP connection to a
/// loopback listener and a UDP exchange (socket, bind, listen, connect,
/// accept and accept4, socket options and names, sendto/recvfrom,
/// sendmsg/recvmsg, sendmmsg/recvmmsg, shutdown), and readiness on a host
/// socket through poll, pselect6 and epoll. The root's sockets are
/// host-backed descriptions of its own ring table, served by the typed
/// socket venue its children use, so a fork child selects on, reads and
/// writes the sockets it inherits. Every line must match the native oracle,
/// and the census must show no refusal of the family by any caller (before
/// the venue admitted the root, `socket` and `pselect6` were counted ENOSYS
/// and the rest failed EBADF).
#[test]
fn mounted_static_x86_root_network_family_matches_native() {
    compare_socket_fixture_with_native("x86_root_network.c");
}

/// The netlink route socket glibc's resolver opens (#1906), made by the
/// run root and by a fork child, matches the native run, and no caller's
/// socket call is refused. Before the venue decoded its `socket`, it was a
/// counted ENOSYS for every caller. AF_UNIX is not here: a local socket is
/// a compat-zone object and has no in-zone owner yet (#2847).
#[test]
fn mounted_static_x86_netlink_sockets_match_native() {
    compare_socket_fixture_with_native("x86_local_sockets.c");
}

/// #3834: both the run root and a fork child on x86 (KVM and soft-x86) open
/// and read kernel-wide `/proc` nodes (`/proc/modules`, `/proc/version`,
/// `/proc/filesystems`, `/proc/cpuinfo` as x86_64) identically to ARM while
/// task-relative `/proc/self/status` stays refused (`ENOSYS`), get
/// `EAFNOSUPPORT` for known-but-unserved socket address families,
/// `EPROTONOSUPPORT` for unsupported protocols within
/// `AF_INET`/`AF_INET6`/`AF_NETLINK`, `ESOCKTNOSUPPORT` for unsupported
/// `AF_NETLINK`/`AF_INET`/`AF_INET6` socket types, and `EINVAL` for invalid
/// socket types/flags, while `AF_UNIX` remains an unrouted counted `ENOSYS`
/// (#2847).
#[test]
fn mounted_static_x86_proc_modules_and_socket_errnos() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("proc-modules-and-socket-errnos");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join("x86_proc_modules_and_socket_errnos.c");
    x86_process_entry::compile_static_fixture(&source, &elf, &[]);
    let census_dir = dir.path().join("census");
    let (guest, _) = run_mounted_binary_in_archive_with_census(
        &elf,
        "proc-modules-and-socket-errnos",
        false,
        &empty_image_archive(),
        Some(&census_dir),
    );
    let stdout = String::from_utf8_lossy(&guest.stdout);
    let stderr = String::from_utf8_lossy(&guest.stderr);
    assert_eq!(
        guest.status.code(),
        Some(0),
        "guest exited {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        guest.status.code()
    );
    let version = format!(
        "Linux version {} (carrick@bootstrap) (rustc) {}\n",
        carrick_abi::CARRICK_KERNEL_RELEASE,
        carrick_abi::CARRICK_KERNEL_VERSION,
    );
    let version_escaped = version.replace('\n', "\\n");
    let filesystems = "nodev\ttmpfs\nnodev\tproc\nnodev\tsysfs\nnodev\toverlay\n";
    let filesystems_escaped = filesystems.replace('\n', "\\n").replace('\t', "\\t");
    let mut expected = String::new();
    for who in ["root", "child"] {
        expected.push_str(&format!(
            "{who}.proc_modules fd 0 \n\
             {who}.proc_modules.wronly -13\n\
             {who}.proc_modules.dir -20\n\
             {who}.proc_version fd {} {version_escaped}\n\
             {who}.proc_filesystems fd {} {filesystems_escaped}\n\
             {who}.proc_cpuinfo fd x86=1\n\
             {who}.proc_self_status -38\n\
             {who}.sock.unspec -97\n\
             {who}.sock.rds -97\n\
             {who}.sock.can -97\n\
             {who}.sock.tipc -97\n\
             {who}.sock.bt -97\n\
             {who}.sock.alg -97\n\
             {who}.sock.vsock -97\n\
             {who}.sock.qipcrtr -97\n\
             {who}.sock.unknown -97\n\
             {who}.sock.can_bad_type -22\n\
             {who}.sock.inet_bad_type -22\n\
             {who}.sock.inet_bad_flags -22\n\
             {who}.sock.netlink_bad_type -22\n\
             {who}.sock.inet_stream_neg -22\n\
             {who}.sock.inet_dgram_neg -22\n\
             {who}.sock.inet_rdm_neg -22\n\
             {who}.sock.inet_seqpacket_neg -22\n\
             {who}.sock.inet6_stream_neg -22\n\
             {who}.sock.inet_stream_udp -93\n\
             {who}.sock.inet_dgram_tcp -93\n\
             {who}.sock.inet_dgram_icmpv6 -93\n\
             {who}.sock.inet_raw_zero -93\n\
             {who}.sock.inet6_stream_udp -93\n\
             {who}.sock.inet6_dgram_icmp -93\n\
             {who}.sock.netlink_bad_proto -93\n\
             {who}.sock.netlink_stream -94\n\
             {who}.sock.netlink_seqpacket -94\n\
             {who}.sock.netlink_rdm -94\n\
             {who}.sock.inet_rdm -94\n\
             {who}.sock.inet6_rdm -94\n\
             {who}.sock.inet_seqpacket -94\n\
             {who}.sock.inet6_seqpacket -94\n\
             {who}.sock.inet_seqpacket_sctp -94\n\
             {who}.sock.inet6_seqpacket_sctp -94\n\
             {who}.sock.inet_sctp fd\n\
             {who}.sock.netlink_route fd\n\
             {who}.sock.unix -38\n",
            version.len(),
            filesystems.len(),
        ));
    }
    assert_eq!(stdout, expected, "guest stderr:\n{stderr}");

    let census_files: Vec<_> = std::fs::read_dir(&census_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(census_files.len(), 1, "{census_files:?}");
    #[derive(serde::Deserialize)]
    struct Envelope {
        refusal_evidence: carrick_spec::syscall_census::RefusalEvidence,
    }
    let census: Envelope =
        serde_json::from_slice(&std::fs::read(&census_files[0]).unwrap()).expect("census json");
    assert!(census.refusal_evidence.complete);
    let refused_by_nr: std::collections::BTreeMap<u64, u64> = census
        .refusal_evidence
        .rows
        .iter()
        .filter(|row| matches!(row.nr, 2 | 41 | 257))
        .filter_map(|row| {
            let total = row.refused + row.venue_refused;
            (total > 0).then_some((row.nr, total))
        })
        .fold(std::collections::BTreeMap::new(), |mut acc, (nr, count)| {
            *acc.entry(nr).or_insert(0) += count;
            acc
        });
    // Only the two explicit AF_UNIX `socket(2)` calls (x86 nr 41, once in root
    // and once in child) and the two explicit `/proc/self/status` `openat(2)`
    // calls (x86 nr 257) may be counted ENOSYS; zero refusals on kernel-wide
    // `/proc` reads and zero refusals on any EAFNOSUPPORT/EPROTONOSUPPORT/
    // ESOCKTNOSUPPORT/EINVAL socket call.
    assert_eq!(
        refused_by_nr,
        std::collections::BTreeMap::from([(41_u64, 2_u64), (257_u64, 2_u64)]),
        "unexpected ENOSYS refusals on open/openat/socket: {refused_by_nr:?}"
    );
}

/// Blocking waits between the run root and a fork child, with no select
/// (#1051's gap 2): the child's socket write reaches the root's timed
/// receive; the root's blocking read of its accepted socket wakes on the
/// child's later write; and the root's pipe write wakes the child parked
/// in its poll. A root `O_NONBLOCK` set after the fork on a socket both
/// hold reaches the child, and the child's receive leaves it set for the
/// root, as on Linux, where the flag is the shared description's. Socket
/// receive and send timeouts that must wait answer EAGAIN when they pass,
/// and a write within a receive timeout wakes the receive (#2878). A signal
/// interrupting a timed receive or send answers EINTR even under
/// `SA_RESTART`, never a restart (#2920). Each wait is bounded by a
/// receive timeout, a poll timeout or the other process's later write, so
/// a lost wake prints a wrong line against the oracle instead of hanging.
///
/// On KVM the run is also held to the wait budget of
/// [`CHILD_SOCKET_WAKE_BUDGET`], which needs no instruction counter, so every
/// lane catches an added wait. The instructions are
/// [`mounted_static_x86_child_socket_wake_stays_within_its_overhead_budget`]'s,
/// on hosts that can count them (#4336).
#[test]
fn mounted_static_x86_child_socket_wake_matches_native() {
    compare_socket_fixture_with_native_limited(
        "x86_child_socket_wake.c",
        RunLimit::Budget(&CHILD_SOCKET_WAKE_BUDGET, Checks::Wait),
    );
}

/// What `x86_child_socket_wake.c` may cost on KVM (#3642): the instructions each
/// part of the run executes, and its wall time beyond the 3.5 s the fixture
/// sleeps by design. The contract `kernel.x86.socket-wake-overhead` records how
/// the budgets were set and what they can catch. They are KVM's: the soft CPU's
/// cost is its interpreter's.
const CHILD_SOCKET_WAKE_BUDGET: OverheadBudget = OverheadBudget {
    hang_timeout: Duration::from_secs(15),
    phases: &[
        Phase {
            name: "boot_and_connect",
            ends_at: Some("child.connect"),
            designed_sleep_ms: 200.0,
            user_budget_m: 400.0,
            kernel_budget_m: 170.0,
        },
        Phase {
            name: "rows_b_a_c_d",
            ends_at: Some("child.d.write"),
            // 200 (a), 200 (c), 200 + 800 (d).
            designed_sleep_ms: 1400.0,
            user_budget_m: 60.0,
            kernel_budget_m: 25.0,
        },
        Phase {
            name: "fill_row_f",
            ends_at: Some("child.f.filled"),
            designed_sleep_ms: 0.0,
            user_budget_m: 550.0,
            kernel_budget_m: 280.0,
        },
        Phase {
            name: "rows_f_e_g_h",
            ends_at: Some("child.h.send"),
            // 300 (f), 300 + 200 + 300 (e), 400 (g), 400 (h).
            designed_sleep_ms: 1900.0,
            user_budget_m: 75.0,
            kernel_budget_m: 50.0,
        },
        Phase {
            name: "exit_and_census",
            ends_at: None,
            designed_sleep_ms: 0.0,
            user_budget_m: 60.0,
            kernel_budget_m: 50.0,
        },
    ],
    // What the 5 s cap this replaces left beyond the sleeps.
    quiet_total_ms: 1500.0,
};

/// [`mounted_static_x86_child_socket_wake_matches_native`] with the instruction
/// budgets of [`CHILD_SOCKET_WAKE_BUDGET`] as well. The budgeted run must pass the
/// same correctness checks, or its cost means nothing.
///
/// A host that cannot count instructions, the kernel's included, fails this row.
/// A lane on such a host leaves it out of `just test-kvm` by name
/// (`_kvm_counter_tests`); the Willow KVM lane runs it on every landing (#4336).
#[test]
fn mounted_static_x86_child_socket_wake_stays_within_its_overhead_budget() {
    if using_soft_vcpu() {
        return;
    }
    compare_socket_fixture_with_native_limited(
        "x86_child_socket_wake.c",
        RunLimit::Budget(&CHILD_SOCKET_WAKE_BUDGET, Checks::WaitAndWork),
    );
}

/// A mixed readiness wait (#1051), the shape of apt's `http` method: a fork
/// child's `pselect6` over its stdin pipe (in-zone) and a connected TCP
/// socket (host) together, while the run root makes the pipe, the socket,
/// both or neither ready, and once with a `pselect6` mask that holds off a
/// signal the root sends during the wait. Every line matches the native
/// run and no caller's `pselect6` is refused. Before the mixed set had an
/// owner, every such call was a counted ENOSYS for a native process.
#[test]
fn mounted_static_x86_mixed_select_matches_native() {
    compare_socket_fixture_with_native("x86_mixed_select.c");
}

/// #3668: readiness waits with a timeout over an in-zone pipe the caller
/// itself holds both ends of. `select`, `pselect6`, `poll` and `ppoll` on
/// the read end answer what Linux answers: 0 with every set clear when the
/// timeout expires, the read end once a byte or a hangup is there. A
/// descriptor that is not open is still `EBADF` for select and `POLLNVAL`
/// for poll, alone or beside the open pipe, and the pipe is usable after
/// the refused call. The native run of the same ELF is the oracle.
#[test]
fn mounted_static_x86_pipe_readiness_timeout_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("pipe-readiness-timeout");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join("x86_pipe_readiness_timeout.c");
    x86_process_entry::compile_static_fixture(&source, &elf, &[]);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("run native pipe readiness oracle");
    let native_out = String::from_utf8_lossy(&native.stdout);
    assert_eq!(native.status.code(), Some(0), "native oracle: {native_out}");
    // The oracle's own answers, pinned: a drifted oracle must not carry a
    // drifted run with it.
    for line in [
        "freshbad.select -9 r= w=\n",
        "freshbad.pselect6 -9 r= w=\n",
        "freshbadtmo.select -9 r= w=\n",
        "freshbadtmo.pselect6 -9 r= w=\n",
        "empty.select 0 r= w=\n",
        "empty.pselect6 0 r= w=\n",
        "empty.poll 0 20:0\n",
        "empty.ppoll 0 20:0\n",
        "python.pselect6 0 r= w=\n",
        "ready.pselect6 1 r=20, w=\n",
        "ready.ppoll 1 20:0x1\n",
        "hup.pselect6 1 r=20, w=\n",
        "hup.ppoll 1 20:0x10\n",
        "bad.select -9 r= w=\n",
        "bad.pselect6 -9 r= w=\n",
        "bad.ppoll 1 23:0x20\n",
        "badbeside.pselect6 -9 r= w=\n",
        "badbeside.ppoll 1 20:0 23:0x20\n",
        "badhigh.select -9 r= w=\n",
        "badhigh.pselect6 -9 r= w=\n",
        "badhigh.poll 1 20:0 40:0x20\n",
        "badhigh.ppoll 1 20:0 40:0x20\n",
        "closedend.pselect6 -9 r= w=\n",
    ] {
        assert!(native_out.contains(line), "native oracle: {native_out}");
    }

    let guest = run_mounted_binary(&elf, "pipe-readiness-timeout", false);
    let guest_out = String::from_utf8_lossy(&guest.stdout);
    assert_eq!(
        guest_out,
        native_out,
        "each line is `row.call result`, a failure as -errno (-9 EBADF); \
         left is the run, right the oracle. Status {:?}; stderr: {}",
        guest.status,
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(guest.status.code(), native.status.code());
}

/// Run a static socket fixture natively and as the mounted x86 root: the
/// two outputs match, and the census holds no refusal of the socket family
/// by any caller.
fn compare_socket_fixture_with_native(fixture: &str) {
    compare_socket_fixture_with_native_limited(fixture, RunLimit::Deadline(Duration::from_secs(5)));
}

/// What bounds a fixture's mounted run on KVM. The soft CPU has its own deadline.
#[derive(Clone, Copy)]
enum RunLimit<'a> {
    /// A run still alive this long after it started is hung.
    Deadline(Duration),
    /// The run is measured against a budget, which has its own hang timeout.
    Budget(&'a OverheadBudget, Checks),
}

/// [`compare_socket_fixture_with_native`] with its mounted run held to `limit`.
fn compare_socket_fixture_with_native_limited(fixture: &str, limit: RunLimit<'_>) {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("root-network");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    x86_process_entry::compile_static_fixture(&source, &elf, &[]);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("run native x86 network oracle");
    assert_eq!(
        native.status.code(),
        Some(0),
        "native oracle stderr: {}",
        String::from_utf8_lossy(&native.stderr)
    );

    // The carrier fsyncs its census before it exits. That is evidence this
    // harness asks for, not a cost of the run, and on a disk it takes as long
    // as every other writer's journal commit: 66 ms was seen beside a cargo
    // build. On tmpfs an fsync does not wait.
    let memory = tempfile::tempdir_in("/dev/shm").expect("a tmpfs at /dev/shm");
    let census_dir = memory.path().join("census");
    let limit = if using_soft_vcpu() {
        RunLimit::Deadline(Duration::from_secs(30))
    } else {
        limit
    };
    let (guest, timed) = match limit {
        RunLimit::Budget(budget, checks) => {
            let (guest, timing) = run_mounted_binary_timed(
                &elf,
                "root-network",
                &census_dir,
                budget.hang_timeout,
                checks,
            );
            (guest, timing.map(|timing| (timing, budget)))
        }
        RunLimit::Deadline(deadline) => {
            let (guest, _) = run_mounted_binary_within(
                &elf,
                "root-network",
                false,
                &empty_image_archive(),
                Some(&census_dir),
                deadline,
                &[],
            );
            (guest, None)
        }
    };
    // A run that hangs past its deadline writes no census: say what it
    // printed, against the oracle, rather than only that the census is
    // missing.
    let census_files: Vec<_> = std::fs::read_dir(&census_dir)
        .unwrap_or_else(|error| {
            panic!(
                "census directory: {error}; guest status {:?}\nguest stdout:\n{}\nnative stdout:\n{}\nguest stderr:\n{}",
                guest.status.code(),
                String::from_utf8_lossy(&guest.stdout),
                String::from_utf8_lossy(&native.stdout),
                String::from_utf8_lossy(&guest.stderr)
            )
        })
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(census_files.len(), 1, "{census_files:?}");
    #[derive(serde::Deserialize)]
    struct Envelope {
        refusal_evidence: carrick_spec::syscall_census::RefusalEvidence,
    }
    let census: Envelope =
        serde_json::from_slice(&std::fs::read(&census_files[0]).unwrap()).expect("census json");
    let evidence = census.refusal_evidence;
    assert!(evidence.complete, "{evidence:?}");
    // x86_64 socket..getsockopt, pselect6, accept4, recvmmsg, sendmmsg.
    let family: Vec<u64> = (41..=55).chain([270, 288, 299, 307]).collect();
    let root_refused: std::collections::BTreeMap<(String, u64), u64> = evidence
        .rows
        .iter()
        .filter(|row| family.contains(&row.nr))
        .map(|row| {
            (
                (format!("{:?}", row.caller), row.nr),
                row.refused + row.venue_refused,
            )
        })
        .filter(|&(_, total)| total != 0)
        .collect();
    assert_eq!(
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&native.stdout),
        "guest stdout vs the native oracle; refusals ((caller, x86 ordinal) -> count): {root_refused:?}; stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(
        root_refused,
        Default::default(),
        "no caller's network call may be refused"
    );
    assert_eq!(guest.status.code(), Some(0));
    assert!(
        guest.stderr.is_empty(),
        "guest stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    if let Some((timing, budget)) = timed {
        let report = timing.report(budget);
        // Straight to stderr, past libtest's capture: a passing run's costs
        // belong in the lane log too.
        let costs = format!("{fixture} overhead (#3642):\n{report}");
        std::io::stderr().write_all(costs.as_bytes()).unwrap();
        assert!(
            !report.exceeded(),
            "{fixture} exceeds its non-sleep overhead budget (#3642):\n{report}"
        );
    }
}

#[test]
fn mounted_static_x86_signal_thread_identity_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_thread_identity.S", b"T\n");
}

#[test]
fn mounted_static_x86_signal_thread_child_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_thread_child.S", b"T\n");
}

#[test]
fn mounted_static_x86_signal_kills_busy_child_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_kill_loop.S", b"K\n");
}

#[test]
#[ignore = "x86 in-ring pipe2/read fd-table continuations"]
fn mounted_static_x86_signal_kills_reading_child_matches_native() {
    // Red until the director-owned x86 in-zone pipe/fd-table lane admits pipe2.
    compare_mounted_assembly_with_native("x86_signal_kill_read.S", b"K\n");
}

#[test]
fn mounted_static_x86_signal_segv_resume_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_segv_resume.S", b"S\n");
}

#[test]
fn mounted_static_x86_signal_interrupts_owned_wait4_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_wait4_interrupt.S", b"I\n");
}

#[test]
fn mounted_static_x86_signal_restarts_owned_wait4_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_wait4_restart.S", b"R\n");
}

#[test]
fn mounted_static_x86_signal_stop_continue_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_stop_continue.S", b"J\n");
}

#[test]
fn mounted_static_x86_group_stop_threads_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("group-stop-threads");
    compile_assembly_with_flags(
        "group_stop_threads.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native group-stop-threads oracle");
    assert_eq!(
        (native.status.code(), native.stdout.as_slice()),
        (Some(42), b"GST_OK\n".as_slice()),
        "native oracle stderr: {}",
        String::from_utf8_lossy(&native.stderr)
    );
    let guest = run_mounted_binary(&elf, "group-stop-threads", false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "guest diverged from native oracle; stderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
}

#[test]
fn mounted_static_x86_signal_chld_exit_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_chld_exit.S", b"C\n");
}
#[test]
fn mounted_static_x86_signal_chld_killed_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_chld_killed.S", b"D\n");
}

#[test]
fn mounted_static_x86_signal_concurrent_timeouts_match_native() {
    compare_mounted_assembly_with_native("x86_signal_wait_concurrent.S", b"T\n");
}

#[test]
fn mounted_static_x86_signal_blocked_fault_forces_segv() {
    compare_mounted_assembly_with_native("x86_signal_blocked.S", b"F\n");
}
#[test]
fn mounted_static_x86_signal_ignored_fault_forces_segv() {
    compare_mounted_assembly_with_native("x86_signal_ignored.S", b"F\n");
}
#[test]
fn mounted_static_x86_signal_fault_badstack_forces_segv() {
    compare_mounted_assembly_with_native("x86_signal_fault_badstack.S", b"F\n");
}

#[test]
fn mounted_static_x86_signal_segv_child_action_and_resume_match_native() {
    compare_mounted_assembly_with_native("x86_signal_segv_child.S", b"S\nP");
}

#[test]
fn mounted_static_x86_signal_abort_without_core_matches_native() {
    compare_mounted_assembly_with_native("x86_signal_abort.S", b"A\n");
}

#[test]
fn mounted_static_x86_signal_noncanonical_handler_matches_native() {
    compare_mounted_fault_with_native("x86_signal_bad_handler.S");
    compare_mounted_fault_with_native("x86_signal_bad_fault_handler.S");
}

/// Spawn `command` (piped stdout and stderr, its own process group), read
/// its stdout until it shows `ready`, send `signal` to the process it
/// spawned, and collect it. `None` for the status: it didn't show `ready`, or
/// didn't exit within `deadline` of the signal, and was killed with its
/// process group. Returns the status and both streams.
fn signal_once_ready(
    command: std::process::Command,
    ready: &[u8],
    signal: i32,
    deadline: Duration,
) -> (Option<std::process::ExitStatus>, Vec<u8>, Vec<u8>) {
    signal_sequence_once_ready(command, ready, |pid| pid, &[signal], deadline)
}

fn signal_once_ready_after(
    command: std::process::Command,
    ready: &[u8],
    signal: i32,
    deadline: Duration,
    before_signal: impl FnOnce(),
) -> (Option<std::process::ExitStatus>, Vec<u8>, Vec<u8>) {
    signal_sequence_once_ready_with(
        command,
        ready,
        |pid| pid,
        &[signal],
        deadline,
        before_signal,
    )
}

/// Spawn `command`, wait for `ready` on its stdout, then send each of
/// `signals` in order to `target(child pid)` and wait up to `deadline`.
fn signal_sequence_once_ready(
    command: std::process::Command,
    ready: &[u8],
    target: impl Fn(i32) -> i32,
    signals: &[i32],
    deadline: Duration,
) -> (Option<std::process::ExitStatus>, Vec<u8>, Vec<u8>) {
    signal_sequence_once_ready_with(command, ready, target, signals, deadline, || {})
}

fn signal_sequence_once_ready_with(
    mut command: std::process::Command,
    ready: &[u8],
    target: impl Fn(i32) -> i32,
    signals: &[i32],
    deadline: Duration,
    before_signal: impl FnOnce(),
) -> (Option<std::process::ExitStatus>, Vec<u8>, Vec<u8>) {
    let mut child = ReapChild(command.spawn().expect("spawn the signalled run"));
    // wait-timeout drops Child.stdin before waiting. Keep the writer alive so
    // BLOCK_READ can be ended by the signal instead of an accidental EOF.
    let _held_stdin = child.stdin.take();
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let (chunks, received) = std::sync::mpsc::channel::<Vec<u8>>();
    let out_reader = std::thread::spawn(move || {
        let mut buf = [0u8; 256];
        while let Ok(n) = stdout.read(&mut buf) {
            if n == 0 || chunks.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let err_reader = std::thread::spawn(move || {
        let mut all = Vec::new();
        let _ = stderr.read_to_end(&mut all);
        all
    });
    let mut out = Vec::new();
    let ready_by = Instant::now() + Duration::from_secs(10);
    let shown = loop {
        if out.windows(ready.len()).any(|w| w == ready) {
            break true;
        }
        let left = ready_by.saturating_duration_since(Instant::now());
        match received.recv_timeout(left) {
            Ok(chunk) => out.extend(chunk),
            Err(_) => break false,
        }
    };
    let pid = child.id() as i32;
    let status = if shown {
        before_signal();
        let to = target(pid);
        for &signal in signals {
            // SAFETY: `to` is this test's live, unreaped child or that
            // child's own child (a PID namespace's init under `unshare`).
            assert_eq!(unsafe { libc::kill(to, signal) }, 0, "send the signal");
        }
        child.wait_timeout(deadline).expect("wait for the run")
    } else {
        None
    };
    if status.is_none() {
        // SAFETY: the run has its own process group, created by this test.
        unsafe { libc::killpg(pid, libc::SIGKILL) };
    }
    // Reap on every path; after a collected status this returns at once.
    let _ = child.wait();
    out_reader.join().unwrap();
    out.extend(received.try_iter().flatten());
    (status, out, err_reader.join().unwrap())
}

fn wait_for_kvm_host_wait(run_id: &str) -> usize {
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let capture_dir = tempfile::tempdir().expect("capture wait enrollment");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let capture = clean_command(&cli)
            .timeout(Duration::from_secs(2))
            .args(["debug", "capture", "--run-id", run_id, "--output-dir"])
            .arg(capture_dir.path())
            .output()
            .expect("capture KVM wait state");
        if capture.status.success() {
            let snapshot: serde_json::Value = serde_json::from_slice(
                &std::fs::read(capture_dir.path().join("post-mortem.json"))
                    .expect("read KVM wait capture"),
            )
            .expect("parse KVM wait capture");
            let tasks = snapshot["degraded_kernel"]["tasks"].as_array();
            let root = tasks.and_then(|tasks| {
                tasks.iter().find(|task| {
                    task["diagnostic_name"] == "cpl0-prepared-launch" && task["lifecycle"] == "live"
                })
            });
            let thread = root.and_then(|task| {
                task["threads"].as_array().and_then(|threads| {
                    threads.iter().find(|thread| {
                        thread["key"]["tid"] == task["key"]["id"]
                            && thread["execution"].as_str().is_some_and(|state| {
                                state.contains("reason: HostWait, continuation: Some(")
                                    && state.contains("task_state=true continuation=true")
                            })
                    })
                })
            });
            let settled = thread
                .and_then(|thread| {
                    snapshot["scheduler_aux"]["executor_receipts"]
                        .as_array()
                        .map(|receipts| {
                            receipts
                                .iter()
                                .filter(|receipt| {
                                    receipt["event"] == "SettledBlocked"
                                        && receipt["thread"] == thread["key"]
                                })
                                .count()
                        })
                })
                .unwrap_or(0);
            if settled > 0 && snapshot["scheduler_aux"]["scheduler"][0]["waiters"] == 1 {
                return settled;
            }
        }
        assert!(
            Instant::now() < deadline,
            "KVM root never enrolled a host wait"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Waits until the KVM run's root is parked in ring in `pause(2)` (x86
/// syscall 34) and every guest CPU is halted idle (#3862): the state in which
/// a host signal must wake a halted CPU to drain the shared ingress, since no
/// running thread meets a return boundary. Read through the live zone dump,
/// which does not stop the carrier.
fn wait_for_kvm_ring_pause_idle(run_id: &str) {
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let dump = clean_command(&cli)
            .timeout(Duration::from_secs(2))
            .args(["debug", "zonedump", "--run-id", run_id])
            .output()
            .expect("dump the KVM zone");
        let text = String::from_utf8_lossy(&dump.stdout);
        let parked = text
            .lines()
            .any(|line| line.contains(" parked: ") && line.contains("saved_nr=34 "));
        let slots: Vec<&str> = text
            .lines()
            .filter(|line| line.starts_with("zone slot ") && line.contains(" state="))
            .collect();
        let all_idle = !slots.is_empty() && slots.iter().all(|line| line.contains("state=IdleWfi"));
        if dump.status.success() && parked && all_idle {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "KVM root never parked in ring pause on idle CPUs: {text}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Waits until native `pid` is blocked in `read(2)` (syscall 0), the native
/// counterpart of [`wait_for_kvm_host_wait`]: by then the fixture has run all
/// of its setup syscalls, including any `rt_sigprocmask` before the read.
fn wait_for_native_read(pid: u32, context: &str) {
    let syscall = format!("/proc/{pid}/syscall");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let current = std::fs::read_to_string(&syscall).expect("read native syscall state");
        if current.split_whitespace().next() == Some("0") {
            return;
        }
        assert!(Instant::now() < deadline, "{context}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn signal_read_then_complete(
    mut command: std::process::Command,
    run_id: Option<&str>,
    handler_before_byte: bool,
) {
    struct RunReaper(Option<String>);
    impl Drop for RunReaper {
        fn drop(&mut self) {
            if let Some(run_id) = &self.0 {
                let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../scripts/sudo/kill.sh");
                let _ = Command::new(script).arg(run_id).output();
            }
        }
    }
    let _reaper = RunReaper(run_id.map(str::to_owned));
    let mut child = ReapChild(
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn masked-signal read"),
    );
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut marker = [0; 2];
    assert!(poll_readable(stdout.as_raw_fd(), 5_000), "ready marker");
    stdout.read_exact(&mut marker).expect("read ready marker");
    assert_eq!(&marker, b"R\n");
    if let Some(run_id) = run_id {
        wait_for_kvm_host_wait(run_id);
    } else {
        // The fixture writes "R\n" before its masked variant blocks SIGTERM,
        // so the marker alone does not order the signal after the mask
        // (#3520). Blocked in read(2) means every setup syscall has run.
        wait_for_native_read(child.id(), "native oracle never blocked in read");
    }
    // SAFETY: this test owns the live unreaped child process.
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
    if handler_before_byte {
        assert!(
            poll_readable(stdout.as_raw_fd(), 5_000),
            "restart handler marker"
        );
        let mut handler = [0; 2];
        stdout
            .read_exact(&mut handler)
            .expect("read handler marker");
        assert_eq!(&handler, b"T\n");
    } else {
        assert!(
            !poll_readable(stdout.as_raw_fd(), 200),
            "masked SIGTERM must leave read and stdout parked"
        );
    }
    assert!(child.try_wait().expect("check masked reader").is_none());
    let mut writer = child.stdin.take().expect("held read pipe");
    writer.write_all(b"X").expect("complete read");
    let status = child
        .wait_timeout(Duration::from_secs(5))
        .expect("wait for pending handler");
    if status.is_none() {
        // SAFETY: the test owns this child and must bound a failed witness.
        unsafe { libc::kill(child.id() as i32, libc::SIGKILL) };
    }
    let status = child.wait().expect("reap masked reader");
    let mut rest = Vec::new();
    stdout.read_to_end(&mut rest).expect("read handler marker");
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("piped stderr")
        .read_to_string(&mut stderr)
        .expect("read carrier stderr");
    let expected = if handler_before_byte {
        &b"D\n"[..]
    } else {
        &b"T\n"[..]
    };
    assert_eq!(
        (status.code(), rest.as_slice()),
        (Some(0), expected),
        "read signal completion run_id={run_id:?}; stderr: {stderr}"
    );
}

#[test]
fn mounted_static_x86_masked_host_signal_keeps_enrolled_read_pending() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("masked-host-term-read");
    compile_assembly_with_flags("x86_signal_host_term_ring.S", &elf, &["-DBLOCK_MASK_READ"]);
    let mut native = clean_std_command(&elf);
    native.process_group(0);
    signal_read_then_complete(native, None, false);

    let run_dir = tempfile::tempdir().unwrap();
    let (mut command, run_id) = mounted_run_command(
        &elf,
        "masked-host-term-read",
        false,
        &empty_image_archive(),
        None,
        &[],
        run_dir.path(),
    );
    command.process_group(0);
    signal_read_then_complete(command, Some(&run_id), false);
}

fn signal_handler_read_retains_masked_pending(
    mut command: std::process::Command,
    run_id: Option<&str>,
) {
    let mut child = ReapChild(
        command
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn handler read"),
    );
    let mut stdout = child.stdout.take().expect("handler stdout");
    let mut marker = [0; 2];
    assert!(poll_readable(stdout.as_raw_fd(), 5_000), "ready marker");
    stdout.read_exact(&mut marker).expect("read ready marker");
    assert_eq!(&marker, b"R\n");
    // SAFETY: this test owns the unreaped child process.
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
    let initial_wait = if let Some(run_id) = run_id {
        Some(wait_for_kvm_host_wait(run_id))
    } else {
        wait_for_native_read(child.id(), "native handler never blocked in read");
        None
    };
    // SAFETY: this test owns the unreaped child process.
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
    assert!(
        !poll_readable(stdout.as_raw_fd(), 200),
        "masked second SIGTERM interrupted handler read"
    );
    assert!(child.try_wait().expect("check handler read").is_none());
    if let (Some(run_id), Some(initial_wait)) = (run_id, initial_wait) {
        assert_eq!(
            wait_for_kvm_host_wait(run_id),
            initial_wait,
            "masked signal replaced the enrolled host read"
        );
    }
    child
        .stdin
        .take()
        .expect("handler stdin")
        .write_all(b"X")
        .expect("complete handler read");
    let status = child
        .wait_timeout(Duration::from_secs(5))
        .expect("wait handler");
    if status.is_none() {
        // SAFETY: the test owns this child and bounds the failed witness.
        unsafe { libc::killpg(child.id() as i32, libc::SIGKILL) };
    }
    let status = child.wait().expect("reap handler");
    let mut rest = Vec::new();
    stdout
        .read_to_end(&mut rest)
        .expect("read pending handler output");
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("handler stderr")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    assert_eq!(
        (status.code(), rest.as_slice()),
        (Some(0), &b"D\nU\n"[..]),
        "handler read run_id={run_id:?}; stderr: {stderr}"
    );
}

#[test]
fn mounted_static_x86_signal_handler_read_refreshes_retained_mask() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("handler-masked-read");
    compile_assembly_with_flags(
        "x86_signal_host_term_ring.S",
        &elf,
        &["-DBLOCK_HANDLER_READ"],
    );
    signal_handler_read_retains_masked_pending(clean_std_command(&elf), None);

    let run_dir = tempfile::tempdir().unwrap();
    let (command, run_id) = mounted_run_command(
        &elf,
        "handler-masked-read",
        false,
        &empty_image_archive(),
        None,
        &[],
        run_dir.path(),
    );
    signal_handler_read_retains_masked_pending(command, Some(&run_id));
}

#[test]
fn mounted_static_x86_sa_restart_host_signal_resumes_enrolled_read() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("restart-host-term-read");
    compile_assembly_with_flags(
        "x86_signal_host_term_ring.S",
        &elf,
        &["-DBLOCK_RESTART_READ"],
    );
    let mut native = clean_std_command(&elf);
    native.process_group(0);
    signal_read_then_complete(native, None, true);

    let run_dir = tempfile::tempdir().unwrap();
    let (mut command, run_id) = mounted_run_command(
        &elf,
        "restart-host-term-read",
        false,
        &empty_image_archive(),
        None,
        &[],
        run_dir.path(),
    );
    command.process_group(0);
    signal_read_then_complete(command, Some(&run_id), true);
}

/// A non-restarting read handler raises SIGSEGV before another syscall can
/// clear its interrupted-call marker. The nested SA_RESTART signal must keep
/// the handler's RAX=-EINTR in its saved ucontext on both native Linux and KVM.
#[test]
fn mounted_static_x86_nonrestart_read_nested_fault_keeps_handler_registers() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("nested-fault-read");
    compile_assembly_with_flags(
        "x86_signal_host_term_ring.S",
        &elf,
        &["-DBLOCK_NESTED_FAULT_READ"],
    );
    let mut native = clean_std_command(&elf);
    native
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let (status, stdout, stderr) =
        signal_once_ready(native, b"R\n", libc::SIGTERM, Duration::from_secs(5));
    assert_eq!(
        (status.and_then(|status| status.code()), stdout.as_slice()),
        (Some(0), &b"R\nN\n"[..]),
        "native stderr: {}",
        String::from_utf8_lossy(&stderr)
    );

    let run_dir = tempfile::tempdir().unwrap();
    let (mut command, run_id) = mounted_run_command(
        &elf,
        "nested-fault-read",
        false,
        &empty_image_archive(),
        None,
        &[],
        run_dir.path(),
    );
    command
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let (status, stdout, stderr) = signal_once_ready_after(
        command,
        b"R\n",
        libc::SIGTERM,
        Duration::from_secs(5),
        || {
            let _ = wait_for_kvm_host_wait(&run_id);
        },
    );
    assert_eq!(
        (status.and_then(|status| status.code()), stdout.as_slice()),
        (Some(0), &b"R\nN\n"[..]),
        "KVM run_id={run_id}; stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
}

/// #3258: a signal the host sends a process whose thread stays in system
/// calls carrick serves in ring (`getppid`) reaches it. The fixture catches
/// SIGTERM, writes `R`, then calls `getppid` forever; the test sends SIGTERM
/// once it reads `R`, to the native oracle and to the carrier. The handler
/// writes `T` and exits 0. On x86 KVM the host's signal ingress found no
/// ring target for the root, so the signal stayed pending on the host and
/// the thread never left its loop. The `pause` and `read` rows block the
/// root instead (in `pause()`, and in `read(0)` on a pipe the test keeps
/// open), so the signal must also end a wait rather than meet a spinning
/// thread at its next boundary.
#[test]
fn mounted_static_x86_host_signal_reaches_a_ring_bound_thread_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let fixture = "x86_signal_host_term_ring.S";
    for block in ["SPIN", "BLOCK_PAUSE", "BLOCK_READ"] {
        let dir = tempfile::tempdir().unwrap();
        let elf = dir.path().join(format!("host-term-ring-{block}"));
        let flag = format!("-D{block}");
        compile_assembly_with_flags(fixture, &elf, &[flag.as_str()]);
        // The read row's stdin is a pipe this test holds open until the run ends.
        let stdin = || {
            if block == "BLOCK_READ" {
                Stdio::piped()
            } else {
                Stdio::null()
            }
        };
        let mut native = clean_std_command(&elf);
        native
            .process_group(0)
            .stdin(stdin())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let (status, stdout, _) =
            signal_once_ready(native, b"R\n", libc::SIGTERM, Duration::from_secs(5));
        assert_eq!(
            (status.and_then(|s| s.code()), stdout.as_slice()),
            (Some(0), &b"R\nT\n"[..]),
            "native Linux oracle (see {fixture}, {block})"
        );
        let run_dir = tempfile::tempdir().unwrap();
        let (mut command, run_id) = mounted_run_command(
            &elf,
            &format!("host-term-ring-{block}"),
            false,
            &empty_image_archive(),
            None,
            &[],
            run_dir.path(),
        );
        command.stdin(stdin());
        let (status, stdout, stderr) = signal_once_ready_after(
            command,
            b"R\n",
            libc::SIGTERM,
            Duration::from_secs(5),
            || {
                if block == "BLOCK_READ" {
                    wait_for_kvm_host_wait(&run_id);
                }
                // #3862: pause is served in ring, so the signal must find
                // the root parked there with every CPU halted.
                if block == "BLOCK_PAUSE" {
                    wait_for_kvm_ring_pause_idle(&run_id);
                }
            },
        );
        assert_eq!(
            (status.and_then(|s| s.code()), stdout.as_slice()),
            (Some(0), &b"R\nT\n"[..]),
            "the SIGTERM reaches the ring-bound root under carrick as on Linux \
             ({block}, run {run_id}, status {status:?}, stdout {:?}); stderr: {}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        );
    }
}

/// The one child of `unshare --fork`: the PID namespace's init.
fn unshare_init_pid(unshare: i32) -> i32 {
    let children = std::fs::read_to_string(format!("/proc/{unshare}/task/{unshare}/children"))
        .expect("read unshare's children");
    let mut pids = children.split_whitespace();
    let init = pids
        .next()
        .expect("unshare forked its init")
        .parse()
        .unwrap();
    assert!(pids.next().is_none(), "unshare has exactly one child");
    init
}

/// #3321 (the director's ruling on #3297, `pid_namespaces(7)`): the guest
/// root is its PID namespace's init, so a host-sent SIGTERM, SIGINT, SIGQUIT
/// or SIGHUP it has left at SIG_DFL is dropped and the run goes on; a signal
/// it catches is delivered. Each row sends the SIG_DFL signal, then a caught
/// one (`RELEASE`), to the init once it writes `R`:
/// - `ROOT`: the handler releases the spin, 1000 more ring-served calls give
///   a delivered SIGNO its boundaries, then `H` and exit 0;
/// - `CHILD` (two processes): the root forks a SIG_DFL child, and after the
///   release `kill`s it with SIGTERM. The child takes the default action and
///   the root's `wait4` sees it killed by 15 (`K`, exit 0): only init is
///   protected, and the host signal left both processes running.
///
/// The oracle is the same binary as init of a new PID namespace (`unshare
/// --user --map-root-user --pid --fork`); where the host refuses user
/// namespaces it is skipped and the rows are checked against the man page's
/// answer alone. A non-init native process dies 143 on every row.
#[test]
#[ignore = "#3321: the ring delivers a default-action signal to namespace init"]
fn mounted_static_x86_host_default_signal_to_init_is_dropped_matches_pid_namespace_init() {
    if skip_without_kvm() {
        return;
    }
    let oracle_ns = clean_std_command("unshare")
        .args(["--user", "--map-root-user", "--pid", "--fork", "true"])
        .status()
        .is_ok_and(|status| status.success());
    eprintln!("pid-namespace oracle available: {oracle_ns}");
    let mut differences = Vec::new();
    for (mode, signo, release, expected) in [
        ("ROOT", libc::SIGTERM, libc::SIGHUP, &b"R\nH\n"[..]),
        ("ROOT", libc::SIGINT, libc::SIGHUP, &b"R\nH\n"[..]),
        ("ROOT", libc::SIGQUIT, libc::SIGHUP, &b"R\nH\n"[..]),
        ("ROOT", libc::SIGHUP, libc::SIGTERM, &b"R\nH\n"[..]),
        ("CHILD", libc::SIGTERM, libc::SIGHUP, &b"R\nK\n"[..]),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let elf = dir.path().join(format!("init-{mode}-{signo}"));
        let flags = [
            format!("-DMODE_{mode}"),
            format!("-DSIGNO={signo}"),
            format!("-DRELEASE={release}"),
        ];
        let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
        compile_assembly_with_flags("x86_signal_host_init_default.S", &elf, &flags);
        if oracle_ns {
            let mut native = clean_std_command("unshare");
            native
                .args(["--user", "--map-root-user", "--pid", "--fork"])
                .arg(&elf)
                .process_group(0)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let (status, out, _) = signal_sequence_once_ready(
                native,
                b"R\n",
                unshare_init_pid,
                &[signo, release],
                Duration::from_secs(10),
            );
            assert_eq!(
                (status.and_then(|s| s.code()), out.as_slice()),
                (Some(0), expected),
                "known answer: the pid-namespace oracle, {mode} signal {signo}"
            );
        }
        let run_dir = tempfile::tempdir().unwrap();
        let (mut command, run_id) = mounted_run_command(
            &elf,
            &format!("init-dfl-{mode}-{signo}"),
            false,
            &empty_image_archive(),
            None,
            &[],
            run_dir.path(),
        );
        command.stdin(Stdio::null());
        let (status, out, err) = signal_sequence_once_ready(
            command,
            b"R\n",
            |pid| pid,
            &[signo, release],
            Duration::from_secs(10),
        );
        let got = (status.and_then(|s| s.code()), out.clone());
        if got != (Some(0), expected.to_vec()) {
            differences.push(format!(
                "{mode} signal {signo}: carrick {status:?} {:?} (run {run_id}), want exit 0 {:?}; \
                 stderr tail: {}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(expected),
                String::from_utf8_lossy(&err).lines().last().unwrap_or("")
            ));
        }
    }
    assert!(
        differences.is_empty(),
        "rows that differ from a PID namespace's init:\n{}",
        differences.join("\n")
    );
}

#[test]
#[ignore = "x86 CLONE_THREAD admission"]
fn mounted_static_x86_signal_group_exit_names_its_custody_dependency() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("group-exit");
    let fixture = "x86_signal_group_exit_dependency.S";
    compile_assembly(fixture, &elf);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .unwrap();
    assert_eq!(native.status.signal(), Some(libc::SIGTERM));
    let run = run_mounted_binary(&elf, fixture, false);
    assert_eq!(run.status.code(), Some(125));
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(stderr.contains("x86 group exit custody"), "{stderr}");
    assert!(!stderr.contains("unexpected initial process port"));
    let run = run_mounted_binary(&elf, fixture, true);
    let json: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    assert!(
        json["report"]["execution_witness"]["physical_crossing_families"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["family"] == "run_failure" && row["count"] == 1)
    );
}

/// Run an x86 B1 host-crossing fixture (#2157): `under_carrick` false runs it
/// on the host with a fresh scratch directory as its cwd; otherwise carrick
/// runs it in the root file system's writable layer (a bind mount has no
/// `user.*` attributes, mknod or truncate under carrick), which is fresh per
/// run. Every fixture removes what it creates.
fn run_crossing_fixture(
    fixture: &str,
    flags: &[&str],
    under_carrick: bool,
) -> std::process::Output {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("crossing-guest");
    compile_assembly_with_flags(fixture, &elf, flags);
    if under_carrick {
        // Tests run in parallel: each variant needs its own scoped run id.
        let run_id = format!("{fixture}{}", flags.concat());
        run_mounted_binary(&elf, &run_id, false)
    } else {
        let work = dir.path().join("work");
        std::fs::create_dir(&work).unwrap();
        let output = clean_command(&elf)
            .current_dir(&work)
            .timeout(Duration::from_secs(5))
            .output()
            .expect("run native x86 Linux oracle");
        // Name what was left and how the oracle ended: its exit code is the
        // first step whose result differed, which says why it never reached
        // its cleanup.
        let left: Vec<String> = std::fs::read_dir(&work)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            left.is_empty(),
            "{fixture} must remove what it creates: left {left:?} in {}; native oracle {output:?}",
            work.display()
        );
        output
    }
}

/// The run root performs a B1 crossing family's calls; carrick returns what
/// native Linux returns, step for step.
fn compare_root_crossings_with_native(fixture: &str) {
    if skip_without_kvm() {
        return;
    }
    let native = run_crossing_fixture(fixture, &[], false);
    assert_eq!(native.stdout, b"F\n", "native oracle {fixture}: {native:?}");
    assert_eq!(native.status.code(), Some(7));
    let run = run_crossing_fixture(fixture, &[], true);
    assert_eq!(
        run.stdout,
        native.stdout,
        "{fixture}: carrick exit {:?} (the exit code is the first step that differed from native); stderr: {}",
        run.status.code(),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(run.status.code(), native.status.code(), "{fixture}");
    assert!(run.stderr.is_empty(), "{fixture}: {:?}", run.stderr);
}

/// A forked child performs a B1 crossing family's calls. The root's fork
/// seeds the child's cwd (#2155), so the calls the child mutation venue serves
/// (mkdirat, truncate, newfstatat) run against it and the parent proves their
/// host effect; a path call with no child route is the ring's counted ENOSYS
/// (as on ARM) and a closed descriptor is EBADF. The fixture's own exit code
/// carries the first step that differed.
fn forked_child_crossings_refuse_in_ring(fixture: &str) {
    if skip_without_kvm() {
        return;
    }
    let run = run_crossing_fixture(fixture, &["-DCHILD"], true);
    assert_eq!(
        run.stdout,
        b"F\n",
        "{fixture} child: exit {:?} (the first step whose result differed); stderr: {}",
        run.status.code(),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(run.status.code(), Some(7), "{fixture} child");
    assert!(run.stderr.is_empty(), "{fixture} child: {:?}", run.stderr);
}

#[test]
fn mounted_static_x86_files_crossings_match_native() {
    compare_root_crossings_with_native("x86_b1_files.S");
}

/// The run root's `sync(2)` crosses to the host and returns 0, as Linux's
/// does ("sync() is always successful", man 2 sync); the fixture checks only
/// that return value. Its native oracle waits for the whole host's
/// writeback, which a loaded host can stretch past seconds, so the oracle's
/// bound is an environment allowance sized for that writeback
/// (`SYNC_ORACLE_BOUND`); carrick's own run keeps the harness budget. This
/// is why `x86_b1_files.S` uses `syncfs`. The run report must count the call
/// as a host forward, so a ring that answered 0 without crossing fails.
#[test]
fn mounted_static_x86_sync_returns_zero() {
    if skip_without_kvm() {
        return;
    }
    /// The native oracle's bound: Linux's `sync(2)` waits for every dirty
    /// page on the host, not only the oracle's, so this sizes for host
    /// writeback under load. It bounds Linux, never carrick.
    const SYNC_ORACLE_BOUND: Duration = Duration::from_secs(60);
    let fixture = "x86_b1_sync.S";
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("sync-guest");
    compile_assembly(fixture, &elf);
    let work = dir.path().join("work");
    std::fs::create_dir(&work).unwrap();
    let native = clean_command(&elf)
        .current_dir(&work)
        .timeout(SYNC_ORACLE_BOUND)
        .output()
        .expect("run native x86 Linux sync oracle");
    assert_eq!(native.stdout, b"F\n", "native oracle {fixture}: {native:?}");
    assert_eq!(native.status.code(), Some(7), "native oracle {fixture}");
    let run = run_mounted_binary(&elf, fixture, true);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert_eq!(
        run.status.code(),
        Some(7),
        "{fixture}: carrick exit {:?} (11 means sync returned nonzero); stderr: {stderr}",
        run.status.code(),
    );
    let report = run
        .stdout
        .strip_prefix(b"F\n")
        .unwrap_or_else(|| panic!("{fixture} output: {:?}", run.stdout));
    let report: serde_json::Value = serde_json::from_slice(report).unwrap();
    let witness = &report["report"]["execution_witness"];
    // Two host forwards: the sync, and the write of "F\n".
    assert_eq!(
        witness["host_forwards"], 2,
        "{fixture}: sync must cross to the host: {witness}"
    );
    assert_eq!(
        witness["host_forward_families"],
        serde_json::json!([{ "family": "host_crossing", "count": 2 }]),
        "{fixture}: {witness}"
    );
}

/// A directory the root's staged `openat` holds is the ring's description:
/// its number names nothing in the root's host task. A relative pathname
/// resolves through that description on both Linux and Carrick (#2216).
/// The test keeps its historical identity for the gate's receipts.
#[test]
fn mounted_static_x86_ring_held_dirfd_relative_paths_are_a_counted_enosys() {
    if skip_without_kvm() {
        return;
    }
    let fixture = "x86_b1_files.S";
    let flags = ["-DRING_DIRFD"];
    let native = run_crossing_fixture(fixture, &flags, false);
    assert_eq!(native.stdout, b"F\n", "native ring dirfd: {native:?}");
    assert_eq!(native.status.code(), Some(7));
    let run = run_crossing_fixture(fixture, &flags, true);
    assert_eq!(
        run.stdout,
        b"F\n",
        "ring-held dirfd: exit {:?} (the first step whose result differed); stderr: {}",
        run.status.code(),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(run.status.code(), native.status.code());
    assert!(run.stderr.is_empty(), "{:?}", run.stderr);
}

#[test]
fn mounted_static_x86_files_crossings_in_a_fork_child_refuse_in_ring() {
    forked_child_crossings_refuse_in_ring("x86_b1_files.S");
}

#[test]
fn mounted_static_x86_metadata_crossings_match_native() {
    compare_root_crossings_with_native("x86_b1_metadata.S");
}

#[test]
fn mounted_static_x86_metadata_crossings_in_a_fork_child_refuse_in_ring() {
    forked_child_crossings_refuse_in_ring("x86_b1_metadata.S");
}

#[test]
fn mounted_static_x86_xattr_crossings_match_native() {
    compare_root_crossings_with_native("x86_b1_xattr.S");
}

#[test]
fn mounted_static_x86_xattr_crossings_in_a_fork_child_refuse_in_ring() {
    if skip_without_kvm() {
        return;
    }
    let fixture = "x86_b1_xattr.S";
    let native = run_crossing_fixture(fixture, &["-DCHILD", "-DNATIVE_ORACLE"], false);
    assert_eq!(native.stdout, b"F\n", "native child xattr: {native:?}");
    assert_eq!(native.status.code(), Some(7));

    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("xattr-child");
    compile_assembly_with_flags(fixture, &elf, &["-DCHILD"]);
    let archive = dir.path().join("image.tar");
    std::fs::write(&archive, empty_image_archive()).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.path().join("home");
    let census_dir = dir.path().join("census");
    let load = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .expect("load local xattr image");
    assert!(
        load.status.success(),
        "load stderr: {}",
        String::from_utf8_lossy(&load.stderr)
    );
    let scoped_run_id = match std::env::var("CARRICK_RUN_ID") {
        Ok(scope) => format!("{scope}-x86-kvm-xattr-child-test"),
        Err(_) => "x86-kvm-xattr-child-test".to_owned(),
    };
    let run = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", &scoped_run_id)
        .env("CARRICK_EL1_CENSUS", &census_dir)
        .args([
            "run",
            "--platform",
            "linux/amd64",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", elf.display()),
            "x86-kvm-hello:latest",
        ])
        .output()
        .expect("run child xattr crossing witness");
    assert_eq!(
        run.stdout,
        b"F\n",
        "{fixture} child: exit {:?}; stderr: {}",
        run.status.code(),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(run.status.code(), Some(7), "{fixture} child");
    assert!(run.stderr.is_empty(), "{fixture} child: {:?}", run.stderr);
    let census_files: Vec<_> = std::fs::read_dir(&census_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(census_files.len(), 1);
    let census: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&census_files[0]).unwrap()).unwrap();
    assert_eq!(census["refusal_evidence"]["complete"], true);
    assert_eq!(
        census["refusal_evidence"]["rows"],
        serde_json::json!([{
            "nr": 197,
            "caller": "native_child",
            "refused": 2,
            "venue_refused": 0,
            "allowlisted": true,
        }]),
        "only the two unrouted removexattr calls refuse in ring: {census}"
    );
    // #2646: the operator view ranks the child's refusal first, by name,
    // without anyone reading the counters by hand.
    let ranked = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .args(["debug", "el1-census", "--refusals"])
        .arg(&census_dir)
        .output()
        .expect("rank census refusals");
    let table = String::from_utf8_lossy(&ranked.stdout);
    assert!(
        ranked.status.success(),
        "--refusals failed: {}",
        String::from_utf8_lossy(&ranked.stderr)
    );
    let top = table
        .lines()
        .find(|line| line.starts_with("| 1 |"))
        .unwrap_or_else(|| panic!("no ranked refusal row: {table}"));
    assert_eq!(
        top, "| 1 | removexattr | x86_64 | 197 | 14 | native_child | 2 | 0 | 2 | yes |",
        "{table}"
    );
    let json = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .args(["debug", "el1-census", "--refusals", "--json"])
        .arg(&census_dir)
        .output()
        .expect("rank census refusals as JSON");
    assert!(json.status.success());
    let ranking: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(ranking["complete"], true);
    assert_eq!(ranking["rows"][0]["name"], "removexattr");
    assert_eq!(ranking["rows"][0]["caller"], "native_child");
    assert_eq!(ranking["rows"][0]["unrouted"], 2);
}

/// One run of `x86_fork_until_refused.c` built to fork up to `children`
/// live children (after its native oracle, which forks them all): the
/// guest's fork count and errno, its terminal census, and the census
/// directory, kept alive by the returned temporary directory.
struct ForkUntilRefused {
    forked: u64,
    errno: u64,
    census: serde_json::Value,
    census_dir: std::path::PathBuf,
    cli: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

use carrick_vmm_kvm::cpl0_boot::{FORK_LIFECYCLE_RESERVE_SLOTS, FORK_LIFECYCLE_SLOTS};

fn run_fork_until_refused(tag: &str, children: u64) -> ForkUntilRefused {
    run_fork_waves(tag, children, 1)
}

/// [`run_fork_until_refused`] in `waves` waves: each wave forks up to
/// `children` live children, then releases and reaps them all.
fn run_fork_waves(tag: &str, children: u64, waves: u64) -> ForkUntilRefused {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("fork-until-refused");
    let define = format!("-DCHILDREN={children}");
    let define_waves = format!("-DWAVES={waves}");
    compile_assembly_with_flags(
        "x86_fork_until_refused.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-fno-builtin",
            "-O1",
            &define,
            &define_waves,
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native fork-until-refused oracle");
    assert_eq!(
        String::from_utf8_lossy(&native.stdout),
        format!("forked={} errno=0\n", children * waves),
        "native oracle"
    );
    assert_eq!(native.status.code(), Some(7), "native oracle");

    let archive = dir.path().join("image.tar");
    std::fs::write(&archive, empty_image_archive()).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.path().join("home");
    let census_dir = dir.path().join("census");
    let load = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .expect("load local fork image");
    assert!(
        load.status.success(),
        "load stderr: {}",
        String::from_utf8_lossy(&load.stderr)
    );
    let scoped_run_id = match std::env::var("CARRICK_RUN_ID") {
        Ok(scope) => format!("{scope}-x86-kvm-{tag}"),
        Err(_) => format!("x86-kvm-{tag}"),
    };
    let run = clean_command(&cli)
        .timeout(Duration::from_secs(60))
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", &scoped_run_id)
        .env("CARRICK_EL1_CENSUS", &census_dir)
        .args([
            "run",
            "--platform",
            "linux/amd64",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", elf.display()),
            "x86-kvm-hello:latest",
        ])
        .output()
        .expect("run the fork refusal witness");
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&run.stderr).into_owned();
    assert_eq!(
        run.status.code(),
        Some(7),
        "stdout: {stdout}; stderr: {stderr}"
    );
    let line = stdout
        .lines()
        .find_map(|line| line.strip_prefix("forked="))
        .unwrap_or_else(|| panic!("no fork report: {stdout}"));
    let (forked, errno) = line
        .split_once(" errno=")
        .map(|(forked, errno)| {
            (
                forked.parse::<u64>().unwrap(),
                errno.parse::<u64>().unwrap(),
            )
        })
        .unwrap_or_else(|| panic!("malformed fork report: {line}"));
    let census_files: Vec<_> = std::fs::read_dir(&census_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(census_files.len(), 1);
    let census: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&census_files[0]).unwrap()).unwrap();
    ForkUntilRefused {
        forked,
        errno,
        census,
        census_dir,
        cli,
        _dir: dir,
    }
}

/// #3012: a fork the carrier refuses past its live-children bound is
/// EAGAIN and names the stage that refused it. The root forks up to 200 live
/// children (Linux forks them all); x86 holds its 8 boot lifecycle records
/// plus its lifecycle reserve, so a fork past that bound must be refused.
/// The refusal must be EAGAIN, the fork live-children contract's errno for a
/// system-imposed limit, and a fork stock capacity refusal in the terminal
/// census, counted under the one resource that refused it
/// (`capacity_refusal.<resource>`), with the last refusal's values, and
/// `carrick debug el1-census --refusals` must print both. The children past
/// 64 prove the reserve was drawn before the refusal. On main the census
/// carries no fork refusals at all.
#[test]
fn mounted_static_x86_fork_refusal_names_its_resource() {
    if skip_without_kvm() {
        return;
    }
    let ForkUntilRefused {
        forked,
        errno,
        census,
        census_dir,
        cli,
        _dir,
    } = run_fork_until_refused("fork-refusal-test", 200);
    let fork = &census["fork_refusals"];
    assert!(
        fork.is_object(),
        "the x86 census names its fork refusals: {census}"
    );
    eprintln!("fork-until-refused: forked={forked} errno={errno} fork_refusals={fork}");
    assert_eq!(
        errno, 11,
        "a fork past the live-children bound is EAGAIN (forked={forked}): {fork}"
    );
    // Linux forks all 200; carrick's bound is the boot records and the
    // reserve, exactly (#3207 ties it to carrier memory).
    let bound = FORK_LIFECYCLE_SLOTS + FORK_LIFECYCLE_RESERVE_SLOTS;
    assert_eq!(
        forked, bound,
        "the boot records and the reserve keep exactly {bound} children live: {fork}"
    );
    let refusals = fork["refusals"].as_object().unwrap();
    let named: Vec<(&str, u64)> = refusals
        .iter()
        .filter_map(|(family, count)| {
            family
                .strip_prefix("capacity_refusal.")
                .map(|resource| (resource, count.as_u64().unwrap()))
        })
        .collect();
    let capacity = refusals
        .get("capacity_refusal")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    assert!(
        capacity >= 1,
        "an EAGAIN fork is a counted stock refusal: {fork}"
    );
    assert_eq!(
        named.iter().map(|(_, count)| count).sum::<u64>(),
        capacity,
        "every capacity refusal names its resource: {fork}"
    );
    let resource = fork["last_refusal"]["resource"]
        .as_str()
        .unwrap_or_else(|| panic!("the last refusal is kept: {fork}"));
    assert!(
        named.iter().any(|(named, _)| *named == resource),
        "the last refusal's resource {resource} is counted: {fork}"
    );
    assert_eq!(
        resource, "Lifecycle",
        "the bound refuses for lifecycle records: {fork}"
    );
    let drawn = fork["reserve_lifecycles_drawn"].as_u64().unwrap_or(0);
    assert_eq!(
        drawn, FORK_LIFECYCLE_RESERVE_SLOTS,
        "every child past the boot records drew one reserve record: {fork}"
    );
    // #3231: the x86 CPL0 kernel counts the same refusal in its counters
    // page: the `stock_crossing` stage row (the loan the carrier refused)
    // names it with its rendering, and the one fork boundary answers
    // exactly one typed EAGAIN, the errno the guest saw.
    let kernel = &census["capacity"];
    eprintln!("fork-until-refused: capacity={kernel}");
    assert_eq!(
        kernel["fork_refusals"]["stock_crossing/eagain"].as_u64(),
        Some(capacity),
        "each carrier loan refusal is the kernel's stock-crossing refusal: {kernel}"
    );
    assert!(
        kernel["fork_refusal_samples"][0]
            .as_str()
            .is_some_and(|text| text.contains("stage: StockCrossing")
                && text.contains("StockReservation(Capacity(Lifecycle))")),
        "the kernel keeps the refusal's rendering: {kernel}"
    );
    assert_eq!(
        kernel["fork_attempts"]["eagain"].as_u64(),
        Some(capacity),
        "the refused attempt is counted once: {kernel}"
    );
    assert_eq!(
        kernel["fork_finals"],
        serde_json::json!({ "eagain": 1 }),
        "the guest was answered EAGAIN once: {kernel}"
    );
    assert!(
        kernel["fork_untyped"]
            .as_object()
            .is_none_or(serde_json::Map::is_empty),
        "the answer carried its stage: {kernel}"
    );
    let ranked = clean_command(&cli)
        .timeout(Duration::from_secs(5))
        .args(["debug", "el1-census", "--refusals"])
        .arg(&census_dir)
        .output()
        .expect("rank census refusals");
    let table = String::from_utf8_lossy(&ranked.stdout);
    assert!(ranked.status.success(), "{table}");
    assert!(
        table.contains(&format!("  capacity_refusal.{resource}: ")),
        "--refusals prints the resource's count: {table}"
    );
    assert!(
        table.contains(&format!("resource {resource} on cpu")),
        "--refusals prints the last refusal: {table}"
    );
}

/// #3012: a root keeps 64 children live at once, as on Linux. The carrier
/// booted only `FORK_LIFECYCLE_SLOTS` (8) lifecycle records, so main's 9th
/// fork answered EAGAIN (`forked=8 errno=11`). The fork stock now draws a
/// never-issued record from its lifecycle reserve whenever none is free to
/// reuse, and the census counts each draw: the witness requires the draws,
/// not only the fork count.
#[test]
fn mounted_static_x86_keeps_64_forked_children_live_as_linux() {
    if skip_without_kvm() {
        return;
    }
    let run = run_fork_until_refused("fork-64-live-test", 64);
    let fork = &run.census["fork_refusals"];
    eprintln!(
        "fork-64-live: forked={} errno={} fork_refusals={fork}",
        run.forked, run.errno
    );
    assert_eq!(
        (run.forked, run.errno),
        (64, 0),
        "Linux forks all 64 live children: {fork}"
    );
    // Every child is live when the next forks, so each fork past the boot
    // records draws exactly one record: none is free to reuse.
    let drawn = fork["reserve_lifecycles_drawn"].as_u64().unwrap_or(0);
    assert_eq!(
        drawn,
        64 - FORK_LIFECYCLE_SLOTS,
        "each child past the boot records drew one reserve record: {fork}"
    );
}

/// #3012: records drawn from the lifecycle reserve come back. A first wave
/// keeps 24 children live (8 boot records and 16 drawn), then reaps them all;
/// the second wave's 24 live children reuse those records, so the run draws
/// 16 in all. A reserve record the x86 carrier failed to clear and return
/// would make the second wave draw 16 more.
#[test]
fn mounted_static_x86_reserve_records_return_for_a_second_wave() {
    if skip_without_kvm() {
        return;
    }
    let run = run_fork_waves("fork-waves-test", 24, 2);
    let fork = &run.census["fork_refusals"];
    eprintln!(
        "fork-waves: forked={} errno={} fork_refusals={fork}",
        run.forked, run.errno
    );
    assert_eq!(
        (run.forked, run.errno),
        (48, 0),
        "Linux forks both waves of 24 live children: {fork}"
    );
    assert_eq!(
        fork["reserve_lifecycles_drawn"].as_u64(),
        Some(24 - FORK_LIFECYCLE_SLOTS),
        "the second wave reuses the first wave's returned records: {fork}"
    );
}

/// #2107: the mounted CLI root must share the host file authority, even
/// though the production pool's synthetic root already owns ring stdio.
#[test]
fn mounted_root_fcntl_redirect_restore_preserves_host_description_owner() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("root-fcntl");
    compile_assembly(
        "../../../carrick-vmm-kvm/tests/fixtures/native_root_fcntl.S",
        &elf,
    );
    let guest = run_mounted_binary(&elf, "root-fcntl", false);
    assert_eq!(
        guest.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&guest.stderr)
    );
    assert!(guest.stdout.is_empty(), "redirect must reach pipe");
}

/// #2848: empty-set select/pselect6 (and nfds=0 poll/ppoll) sleep for the
/// requested timeout or wake on a signal with -EINTR instead of returning
/// -ENOSYS (-38) for root and fork child.
#[test]
fn mounted_static_x86_empty_select_sleep() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("empty-select-sleep");
    compile_assembly_with_flags(
        "x86_empty_select_sleep.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native empty-select-sleep oracle");
    let native_stdout = String::from_utf8_lossy(&native.stdout);
    assert_eq!(
        native.status.code(),
        Some(7),
        "native oracle failed: stdout={native_stdout} stderr={}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert!(
        !native_stdout.is_empty() && native_stdout.lines().all(|line| line.ends_with(" ok=1")),
        "native oracle must pass every row:\n{native_stdout}"
    );

    let guest = run_mounted_binary(&elf, "empty-select-sleep", false);
    let guest_stdout = String::from_utf8_lossy(&guest.stdout);
    assert_eq!(
        guest.status.code(),
        native.status.code(),
        "guest exit {:?} stderr={}\nstdout:\n{guest_stdout}",
        guest.status.code(),
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(
        guest_stdout, native_stdout,
        "guest empty-set select/poll differed from native oracle"
    );
}

/// #2909: the run root's `select` and `pselect6` over host descriptors (a
/// host regular file, stdin and stdout, a host UDP socket) and over sets
/// that mix a ring pipe with a host descriptor, both already ready and
/// woken later by a fork child, match the native run line for line. The
/// ring poll owner admits the x86 root only for sets it can serve; a host
/// member must never answer EBADF or ENOSYS.
#[test]
fn mounted_static_x86_root_select_host_descriptors_match_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("root-select-host");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/x86_root_select_host.c");
    x86_process_entry::compile_static_fixture(&source, &elf, &[]);
    // The fixture selects on stdin, so the oracle's stdin is /dev/null, as
    // the guest's is. `assert_cmd` gives the oracle a pipe it closes only
    // once its wait begins: a select that ran before that saw an idle pipe,
    // and the verdict followed host load.
    let native = output_with_null_stdin(
        clean_std_command(&elf),
        Duration::from_secs(10),
        "native root-select-host oracle",
    );
    let native_stdout = String::from_utf8_lossy(&native.stdout);
    assert_eq!(
        native.status.code(),
        Some(0),
        "native oracle failed: stdout={native_stdout} stderr={}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert!(
        native_stdout.ends_with("done\n"),
        "native oracle must finish:\n{native_stdout}"
    );

    let guest = run_mounted_binary(&elf, "root-select-host", false);
    let guest_stdout = String::from_utf8_lossy(&guest.stdout);
    assert_eq!(
        guest.status.code(),
        native.status.code(),
        "guest exit {:?} stderr={}\nstdout:\n{guest_stdout}",
        guest.status.code(),
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(
        guest_stdout, native_stdout,
        "the root's select over host descriptors differed from the native oracle"
    );
}

fn assert_l3c_ipc_handback(flags: &[&str], label: &str, syscall: &str) {
    assert!(!skip_without_kvm(), "L3c needs the requested CPL0 carrier");
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join(label);
    compile_assembly_with_flags("x86_ipc_handback.S", &elf, flags);
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("run the Linux/amd64 IPC oracle");
    assert_eq!(
        (native.status.code(), native.stdout.as_slice()),
        (Some(42), &b"IPC\n"[..]),
        "{label}: native Linux must deliver the expected byte and event"
    );

    let census_dir = dir.path().join("census");
    let (guest, capture) = run_mounted_binary_within_on_cpus(
        &elf,
        label,
        true,
        &empty_image_archive(),
        Some(&census_dir),
        Duration::from_secs(if using_soft_vcpu() { 30 } else { 5 }),
        &[],
        Some(1),
    );
    let stdout = String::from_utf8_lossy(&guest.stdout);
    let stderr = String::from_utf8_lossy(&guest.stderr);
    assert_eq!(
        guest.status.code(),
        native.status.code(),
        "{label}: guest IPC result (91..97 identify setup, wait, or data failures); stdout: {stdout}; stderr: {stderr}; capture: {capture:?}"
    );
    let envelope = guest
        .stdout
        .strip_prefix(native.stdout.as_slice())
        .unwrap_or_else(|| {
            panic!("{label}: guest did not match the native marker before its run report: {stdout}")
        });
    let report: serde_json::Value = serde_json::from_slice(envelope).expect("run report");
    let witness = &report["report"]["execution_witness"];
    assert_eq!(witness["backend"], expected_backend_label(), "{label}");
    let row = census_row(&census_dir, syscall);
    assert_eq!(
        row["el1_forwarded"], 0,
        "{label}: the IPC wait must not complete via host syscall forwarding: {row}"
    );
    assert!(
        witness["ipc_handbacks"]
            .as_u64()
            .is_some_and(|count| count > 0),
        "{label}: expected a host IPC handback in the carrier counter, got {}",
        witness["ipc_handbacks"]
    );
    let by_syscall = &witness["ipc_handbacks_by_syscall"];
    assert!(
        by_syscall[syscall].as_u64().is_some_and(|count| count > 0),
        "{label}: expected a host IPC handback for {syscall}: {by_syscall}"
    );
}

#[test]
#[ignore = "red until #3948 (L3c)"]
fn mounted_static_x86_l3c_pipe_read_takes_host_ipc_handback() {
    assert_l3c_ipc_handback(&[], "l3c-pipe", "read");
}

#[test]
#[ignore = "red until #3948 (L3c)"]
fn mounted_static_x86_l3c_epoll_pwait_takes_host_ipc_handback() {
    assert_l3c_ipc_handback(&["-DEPOLL"], "l3c-epoll", "epoll_pwait");
}

#[test]
#[ignore = "handoff to #4008 (L3b): host read and switched peer only"]
fn mounted_static_x86_l3b_parked_read_keeps_switched_peer_until_wake() {
    assert!(!using_soft_vcpu(), "L3b needs the KVM idle kick boundary");
    assert!(!skip_without_kvm(), "L3b needs a usable KVM device");
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("l3b-idle-kick");
    compile_assembly("x86_idle_kick.S", &elf);
    let ready = |stdout: &[u8]| stdout.starts_with(b"C\n");
    let give_up = Duration::from_secs(10);
    let (native_stdout, native_status, native_stderr) =
        run_writing_stdin_after_lines(clean_std_command(&elf), ready, give_up, false);
    assert_eq!(
        (native_status.code(), native_stdout.as_slice()),
        (Some(42), &b"C\nR\n"[..]),
        "native root must consume the wake byte and reap the child killed by SIGKILL: {}",
        String::from_utf8_lossy(&native_stderr)
    );

    let (mut command, scope) = mounted_run_command(
        &elf,
        "l3b-idle-kick",
        true,
        &empty_image_archive(),
        None,
        &[],
        dir.path(),
    );
    command.env("CARRICK_EXPOSED_CPUS", "2");
    let ((stdout, status, stderr), precondition) = run_writing_stdin_after_lines_checked(
        command,
        ready,
        give_up,
        false,
        || {
            let cli = assert_cmd::cargo::cargo_bin("carrick");
            let dump = clean_command(&cli)
                .timeout(Duration::from_secs(4))
                .args(["debug", "zonedump", "--run-id", &scope])
                .output()
                .map_err(|error| format!("idle precondition: live zonedump failed: {error}"))?;
            if !dump.status.success() {
                return Err(format!(
                    "idle precondition: live zonedump exited {}: {}",
                    dump.status,
                    String::from_utf8_lossy(&dump.stderr)
                ));
            }
            let text = String::from_utf8_lossy(&dump.stdout);
            let slots: Vec<_> = text
                .lines()
                .filter(|line| line.starts_with("zone slot "))
                .collect();
            let has_word =
                |line: &str, word: &str| line.split_whitespace().any(|field| field == word);
            let parked_root = slots.iter().any(|line| {
                line.starts_with("zone slot 0: ")
                    && has_word(line, "host_record=1")
                    && has_word(line, "current=0")
            });
            let switched_peer = slots.iter().any(|line| {
                line.starts_with("zone slot 1: ")
                    && has_word(line, "cpu+1=2")
                    && has_word(line, "current=2")
                    && has_word(line, "host_record=0")
            });
            if !parked_root || !switched_peer {
                return Err(format!(
                    "L3b workload precondition: parent host read not parked or physical peer lacks the switched record; zonedump:\n{text}"
                ));
            }
            Ok(())
        },
    );
    assert!(precondition.is_ok(), "{}", precondition.unwrap_err());
    assert_eq!(
        status.code(),
        native_status.code(),
        "root must resume after the stdin wake ({scope}); stdout: {}; stderr: {}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    let envelope = stdout
        .strip_prefix(native_stdout.as_slice())
        .expect("guest must publish the same wake and reap markers as Linux before its run report");
    let report: serde_json::Value = serde_json::from_slice(envelope).expect("run report");
    let witness = &report["report"]["execution_witness"];
    assert_eq!(witness["backend"], "kvm-x86-cpl0");
    // #4008 owns the authenticated occupied-idle proof and its mutants. This
    // CLI control establishes a live host read and a physical switched peer
    // before the wake, then checks the Linux protocol end to end.
}

/// #4269: `/proc/<pid>/task/<tid>/syscall` reports the blocked syscall
/// number, six argument words, SP, and PC in proc(5) format for two live
/// threads (one parked in `futex`, one parked in `read` on a pipe).
#[test]
fn mounted_static_x86_proc_syscall_reports_futex_and_pipe_read_threads() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("proc-syscall-two-threads");
    compile_assembly_with_flags(
        "x86_proc_syscall_two_threads.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let native = clean_command(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native proc-syscall-two-threads oracle");
    assert_eq!(
        (native.status.code(), native.stdout.as_slice()),
        (Some(7), b"proc_syscall=ok\n".as_slice()),
        "native oracle failed: status={:?} stdout={} stderr={}",
        native.status,
        String::from_utf8_lossy(&native.stdout),
        String::from_utf8_lossy(&native.stderr)
    );

    let guest = run_mounted_binary(&elf, "proc-syscall-two-threads", false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "guest /proc/<pid>/task/<tid>/syscall mismatch: stdout={} stderr={}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #4269 P0-1: `/proc/<pid>/syscall` enforces ptrace-attach realcreds access
/// (`EACCES` across uid boundaries, same-uid sibling allowed) and reports
/// mode `0o400` owned by the target's `euid:egid`.
#[test]
fn mounted_static_x86_proc_syscall_access_enforces_realcreds_and_mode_0400() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("proc-syscall-access");
    compile_assembly_with_flags(
        "x86_proc_syscall_access.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    // Running the native oracle requires uid 0 to call setresuid/setresgid.
    // SAFETY: `geteuid` has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        let native = clean_command(&elf)
            .timeout(Duration::from_secs(10))
            .output()
            .expect("run native proc-syscall-access oracle");
        assert_eq!(
            (native.status.code(), native.stdout.as_slice()),
            (Some(7), b"proc_syscall_access=ok\n".as_slice()),
            "native oracle failed: status={:?} stdout={} stderr={}",
            native.status,
            String::from_utf8_lossy(&native.stdout),
            String::from_utf8_lossy(&native.stderr)
        );
    }

    let guest = run_mounted_binary(&elf, "proc-syscall-access", false);
    assert_eq!(
        (guest.status.code(), guest.stdout.as_slice()),
        (Some(7), b"proc_syscall_access=ok\n".as_slice()),
        "guest /proc/<pid>/syscall access check mismatch: status={:?} stdout={} stderr={}",
        guest.status,
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
}

/// #4281 x86 KVM counterpart: run the exact same freestanding fixture as
/// soft-a64 (`host_write_faults.c`) against the native x86_64 Linux oracle.
#[test]
fn mounted_static_x86_host_write_faults_matches_native() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("host_write_faults");
    compile_assembly("host_write_faults.c", &elf);
    compare_mounted_binary_with_native(&elf, b"HOST_WRITE_FAULTS_OK\n", 0, "host_write_faults.c");
}

/// #4275: two live processes (parent and forked child) synchronize through
/// non-private `MAP_SHARED` futexes in the ring (`MAP_SHARED|MAP_ANONYMOUS`
/// and file-backed at distinct guest VAs and mapping offsets), verifying
/// exact wait/wake returns, distinct-offset and distinct-object isolation,
/// private/shared disjointness, relative timeout `ETIMEDOUT`, and
/// `FUTEX_WAIT_BITSET` (monotonic and `FUTEX_CLOCK_REALTIME` absolute
/// deadlines + bitset filtering).
#[test]
fn mounted_static_x86_shared_futex_two_proc() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/shared_futex_two_proc.c");
    let elf = dir.path().join("shared-futex-two-proc");
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(30))
        .args([
            "-nostdlib",
            "-static",
            "-no-pie",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-o",
        ])
        .arg(&elf)
        .arg(&source)
        .output()
        .expect("compile shared_futex_two_proc.c");
    assert!(
        compile.status.success(),
        "compile failed: {}; stderr: {}",
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
    let work = tempfile::tempdir().unwrap();
    let native = clean_command(&elf)
        .current_dir(work.path())
        .timeout(Duration::from_secs(15))
        .output()
        .expect("run native shared-futex-two-proc oracle");
    assert_eq!(
        native.status.code(),
        Some(7),
        "native oracle stderr: {}",
        String::from_utf8_lossy(&native.stderr)
    );
    let guest = run_mounted_binary(&elf, "shared-futex-two-proc", false);
    assert_eq!(
        guest.status.code(),
        Some(7),
        "guest stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&guest.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&guest.stdout),
        String::from_utf8_lossy(&native.stdout),
        "guest output must match native Linux oracle"
    );
}

/// #4275 review P0: a read-only `MAP_SHARED` file mapping in a forked native
/// child is private copied custody (`SHARED_READ_ONLY`), not a live window.
/// After a writable parent mapping stores 1 and wakes, the child's
/// `FUTEX_WAIT(w, 0)` must never block (returning `-ENOSYS` when unrouted, or
/// `-EAGAIN` if read-only shared maps become live windows — never `ETIMEDOUT`
/// or `0`).
#[test]
fn mounted_static_x86_shared_ro_file_futex_never_blocks() {
    if skip_without_kvm() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/shared_ro_file_futex.c");
    let elf = dir.path().join("shared-ro-file-futex");
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(30))
        .args([
            "-nostdlib",
            "-static",
            "-no-pie",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-o",
        ])
        .arg(&elf)
        .arg(&source)
        .output()
        .expect("compile shared_ro_file_futex.c");
    assert!(
        compile.status.success(),
        "compile failed: {}; stderr: {}",
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
    let work = tempfile::tempdir().unwrap();
    let native = clean_command(&elf)
        .current_dir(work.path())
        .timeout(Duration::from_secs(15))
        .output()
        .expect("run native shared-ro-file-futex oracle");
    assert_eq!(
        native.status.code(),
        Some(7),
        "native oracle stderr: {}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&native.stdout).trim(),
        "ro_wait_ret=-1 ro_wait_err=11",
        "native Linux oracle must return EAGAIN on live read-only MAP_SHARED"
    );
    let guest = run_mounted_binary(&elf, "shared-ro-file-futex", false);
    let stdout = String::from_utf8_lossy(&guest.stdout);
    assert_eq!(
        guest.status.code(),
        Some(7),
        "guest stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&guest.stderr)
    );
    let line = stdout.trim();
    assert!(
        line == "ro_wait_ret=-1 ro_wait_err=38" || line == "ro_wait_ret=-1 ro_wait_err=11",
        "read-only MAP_SHARED FUTEX_WAIT must return ENOSYS (unrouted) or EAGAIN (live window), never block: got {line:?}"
    );
}
