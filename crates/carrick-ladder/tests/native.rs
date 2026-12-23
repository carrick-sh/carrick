//! Verifies the committed ladder programs against their source and real Linux output.

use carrick_ladder::native::{
    NativeRecord, RecordError, RecordStatus, compare_run, parse_and_verify_program, sha256_hex,
};

#[cfg(target_os = "linux")]
fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("carrick-ladder-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn the_programs_are_built_from_their_source() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::programs::{self, ProgramKind, TargetArch};
        use std::{fs, process::Command};

        let dir1 = unique_temp_dir("repro-a");
        let dir2 = unique_temp_dir("repro-b");
        let rustc = programs::rustc_version(&dir1);
        for spec in programs::all() {
            let src = programs::source_path(spec);
            let fmt = Command::new("rustfmt")
                .args(["--edition", "2024", "--check"])
                .arg(&src)
                .output()
                .expect("run rustfmt on program source");
            assert!(
                fmt.status.success(),
                "{} is not rustfmt-clean:\n{}{}",
                src.display(),
                String::from_utf8_lossy(&fmt.stdout),
                String::from_utf8_lossy(&fmt.stderr)
            );
            for arch in TargetArch::ALL {
                let built1 = programs::build(spec, arch, &dir1).unwrap_or_else(|e| {
                    panic!(
                        "build {} for {} with {rustc} failed: {e:?}",
                        spec.name,
                        arch.name()
                    )
                });
                let built2 = programs::build(spec, arch, &dir2).unwrap_or_else(|e| {
                    panic!(
                        "rebuild {} for {} with {rustc} failed: {e:?}",
                        spec.name,
                        arch.name()
                    )
                });
                assert_eq!(
                    sha256_hex(&built1),
                    sha256_hex(&built2),
                    "{} for {} was not byte-reproducible across two directories using {rustc} ({} B vs {} B)",
                    spec.name,
                    arch.name(),
                    built1.len(),
                    built2.len()
                );
                let committed = programs::committed_bytes(spec, arch).unwrap_or_else(|e| {
                    panic!(
                        "read committed {} for {} failed: {e}",
                        spec.name,
                        arch.name()
                    )
                });
                assert_eq!(
                    sha256_hex(&built1),
                    sha256_hex(&committed),
                    "committed {} for {} does not match source build using {rustc} (built {} B, committed {} B)",
                    spec.name,
                    arch.name(),
                    built1.len(),
                    committed.len()
                );
                if spec.kind == ProgramKind::Toy {
                    assert!(
                        committed.len() <= carrick_ladder::toy::MAX_CODE,
                        "{} for {} exceeds MAX_CODE",
                        spec.name,
                        arch.name()
                    );
                }
            }
        }
        let _ = fs::remove_dir_all(&dir1);
        let _ = fs::remove_dir_all(&dir2);
    }
}

#[test]
fn every_record_is_for_the_program_beside_it() {
    use carrick_ladder::{
        native::{load_and_verify_program, record_path},
        programs::{LINUX, TargetArch, committed_bytes},
    };
    for spec in LINUX {
        let program = committed_bytes(spec, TargetArch::Aarch64).expect("read committed program");
        let path = record_path(spec, TargetArch::Aarch64);
        let record =
            load_and_verify_program(&path, spec.name, "aarch64", &program).expect(spec.name);
        for (text, sha) in [
            (record.stdout, record.stdout_sha256),
            (record.stderr, record.stderr_sha256),
        ] {
            assert!(
                text.is_none_or(|text| sha256_hex(text.as_bytes()) == sha),
                "{}",
                spec.name
            );
        }
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn native_linux_agrees_with_the_record() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            native::{
                self, load_and_verify_program, record_from_run, record_path, run_three_times,
            },
            programs::{self, TargetArch},
        };

        let arch = TargetArch::host().expect("supported Linux architecture");
        let kernel = native::linux_kernel_release().expect("read kernel release");
        eprintln!("native linux kernel={kernel} arch={}", arch.name());

        let mut missing = Vec::new();
        for spec in programs::LINUX {
            let bytes = programs::committed_bytes(spec, arch).expect("read committed program");
            let exe = programs::committed_path(spec, arch);

            let run = run_three_times(&exe)
                .unwrap_or_else(|e| panic!("{} failed stability check: {e:?}", spec.name));
            eprintln!(
                "program={} status={:?} stdout_bytes={} stdout_sha256={} stderr_bytes={} stderr_sha256={}",
                spec.name,
                run.status,
                run.stdout_bytes,
                run.stdout_sha256,
                run.stderr_bytes,
                run.stderr_sha256
            );

            match arch {
                TargetArch::X86_64 => {
                    // x86-64 runs natively on KVM hosts, so no committed x86-64 JSON record is
                    // stored; assert the observed contract and compare `edges` with arm64.
                    match spec.name {
                        "hello" => {
                            assert_eq!(run.status, RecordStatus::Exited(7));
                            assert_eq!(run.stdout.as_deref(), Some("hello from carrick\n"));
                            assert_eq!(run.stderr.as_deref(), Some("hello stderr\n"));
                        }
                        "edges" => {
                            assert_eq!(run.status, RecordStatus::Exited(0));
                            assert_eq!(run.stderr_bytes, 0);
                            let arm_bytes = programs::committed_bytes(spec, TargetArch::Aarch64)
                                .expect("read arm64 edges");
                            let arm = load_and_verify_program(
                                &record_path(spec, TargetArch::Aarch64),
                                spec.name,
                                "aarch64",
                                &arm_bytes,
                            )
                            .expect("load arm64 edges record");
                            let got = run.stdout.as_deref().expect("x86_64 edges utf-8 stdout");
                            let want = arm.stdout.as_deref().expect("arm64 edges utf-8 stdout");
                            eprintln!("edges stdout:\n{got}");
                            assert_eq!(got, want, "edges diverged from arm64 (kernel={kernel})");
                        }
                        "limits" => {
                            #[cfg(not(target_arch = "x86_64"))]
                            unreachable!("TargetArch::host() returned X86_64 on non-x86_64");
                            #[cfg(target_arch = "x86_64")]
                            {
                                assert_eq!(run.status, RecordStatus::Exited(0));
                                assert_eq!(run.stderr_bytes, 0);
                                let got =
                                    run.stdout.as_deref().expect("x86_64 limits utf-8 stdout");
                                eprintln!("limits stdout:\n{got}");
                                let five_level = probe_five_level_paging(&kernel);
                                let want = expected_x86_limits(five_level);
                                if got != want {
                                    let kind = if five_level {
                                        "5-level (2^56, derived)"
                                    } else {
                                        "4-level (2^47)"
                                    };
                                    let cpu = cpu_model_name();
                                    let diff = first_diff_line(got, &want);
                                    panic!(
                                        "limits differed ({kind}; cpu={cpu}; kernel={kernel}): {diff}"
                                    );
                                }
                            }
                        }
                        "fault" => {
                            assert_eq!(run.status, RecordStatus::Signalled(11));
                            assert_eq!(run.stdout_bytes, 0);
                            assert_eq!(run.stderr_bytes, 0);
                        }
                        "calls" => {
                            assert_eq!(run.status, RecordStatus::Exited(0));
                            assert_eq!(run.stdout_bytes, 0);
                            assert_eq!(run.stderr_bytes, 0);
                        }
                        "lines" => {
                            assert_eq!(run.status, RecordStatus::Exited(0));
                            assert_eq!(run.stdout_bytes, 4_000_000 * 23);
                            assert_eq!(run.stderr_bytes, 0);
                        }
                        "touches" => {
                            assert_eq!(run.status, RecordStatus::Exited(0));
                            assert_eq!(run.stdout.as_deref(), Some("25600 pages\n"));
                            assert_eq!(run.stderr_bytes, 0);
                        }
                        other => panic!("unexpected program {other}"),
                    }
                }
                TargetArch::Aarch64 => {
                    let path = record_path(spec, arch);
                    if !path.exists() {
                        let observed = record_from_run(spec, arch, &bytes, kernel.clone(), &run);
                        let json =
                            serde_json::to_string_pretty(&observed).expect("serialize record");
                        eprintln!("MISSING RECORD {}\n{json}\nEND RECORD", path.display());
                        missing.push(path.display().to_string());
                        continue;
                    }
                    let record = load_and_verify_program(&path, spec.name, arch.name(), &bytes)
                        .unwrap_or_else(|e| panic!("record check failed for {}: {e:?}", spec.name));
                    compare_run(&record, &kernel, &run)
                        .unwrap_or_else(|e| panic!("native run diverged for {}: {e:?}", spec.name));
                }
            }
        }

        assert!(
            missing.is_empty(),
            "missing real arm64 native records (printed above): {missing:?}"
        );
    }
}

/// Waits for it, and says how long CPUs were busy for it and for all that it has waited for: getrusage(2).
#[cfg(target_os = "linux")]
fn busy(child: std::process::Child) -> std::time::Duration {
    // SAFETY: zeros are a `rusage`.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let mut status = 0;
    // SAFETY: it writes to these two, and the child is ours. Nobody else waits for it.
    let ended = unsafe { libc::wait4(child.id() as i32, &mut status, 0, &mut usage) };
    assert_eq!((ended, status), (child.id() as i32, 0));
    [usage.ru_utime, usage.ru_stime]
        .map(|t| std::time::Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000))
        .iter()
        .sum()
}
/// `against-docker` believes it. So here it says how a program ended, how much it wrote, how long all of that took,
/// and how long CPUs were busy for it.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn times_says_what_a_program_did() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            programs::{LINUX, TIMES, TargetArch, committed_path},
            times::Run,
        };
        use std::{
            io::{Read as _, Write as _},
            path::Path,
            process::{Command, Output, Stdio},
            thread,
            time::{Duration, Instant},
        };

        let arch = TargetArch::host().expect("supported Linux architecture");
        let time = |program: &Path| {
            let mut times = Command::new(committed_path(&TIMES, arch));
            times.arg(program);
            times
        };
        let read = |ran: Output| {
            assert!(ran.status.success(), "{ran:?}");
            let words = String::from_utf8(ran.stdout).expect("text");
            Run::read(&words).unwrap_or_else(|| panic!("it says {words:?}"))
        };
        for (program, status, bytes) in [
            ("hello", RecordStatus::Exited(7), 19),
            ("fault", RecordStatus::Signalled(11), 0),
        ] {
            let spec = LINUX.iter().find(|spec| spec.name == program);
            let program = committed_path(spec.expect(program), arch);
            let run = read(time(&program).output().expect("Linux runs it"));
            assert_eq!((run.status, run.bytes), (status, bytes), "{program:?}");
        }
        let nothing = time(Path::new("/no/such/program")).output();
        let status = read(nothing.expect("Linux runs it")).status;
        assert_eq!(status, RecordStatus::Exited(127));

        // `cat` ends when we want it to. So here we know what the time can't be less than, nor more.
        let start = Instant::now();
        let mut cat = time(Path::new("/bin/cat"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("Linux runs it");
        let mut to_cat = cat.stdin.take().expect("its input");
        // So much that starting `times` takes no time beside it.
        let all = vec![b'x'; 256 << 20];
        // The first part is more than a pipe holds. Once it is written, `cat` runs, and has read some.
        let (first, rest) = all.split_at(1 << 20);
        to_cat.write_all(first).expect("it reads");
        let runs = Instant::now();
        to_cat.write_all(rest).expect("it reads");
        #[expect(
            clippy::disallowed_methods,
            reason = "nobody waits: it makes the time long"
        )]
        thread::sleep(Duration::from_millis(100));
        let least = runs.elapsed();
        drop(to_cat);
        let mut words = String::new();
        let output = cat.stdout.as_mut().expect("its output");
        output.read_to_string(&mut words).expect("text");
        let run = Run::read(&words).unwrap_or_else(|| panic!("it says {words:?}"));
        let busy = busy(cat);
        let most = start.elapsed();
        assert_eq!(run.status, RecordStatus::Exited(0));
        assert_eq!(run.bytes, all.len() as u64);
        assert!(
            (least..=most).contains(&run.took),
            "{run:?} isn't {least:?} to {most:?}"
        );
        assert!(
            (busy / 2..=busy).contains(&run.cpu),
            "{run:?}, and Linux says {busy:?} for all of `times`"
        );
    }
}

#[test]
fn a_record_for_another_program_is_refused() {
    use carrick_ladder::native::RunDigest;

    let real = b"program-a-bytes";
    let other = b"program-b-bytes";
    let record = NativeRecord {
        program: "hello".to_owned(),
        arch: "aarch64".to_owned(),
        program_sha256: sha256_hex(real),
        kernel: "6.8.0".to_owned(),
        status: RecordStatus::Exited(7),
        stdout_bytes: 0,
        stdout_sha256: sha256_hex(b""),
        stdout: Some(String::new()),
        stderr_bytes: 0,
        stderr_sha256: sha256_hex(b""),
        stderr: Some(String::new()),
    };
    let json = serde_json::to_string(&record).expect("serialize");

    // Matching program succeeds.
    assert_eq!(
        parse_and_verify_program(&json, "hello", "aarch64", real).expect("matching record"),
        record
    );

    // A different kernel version is noted but does not fail when answers match.
    let run = RunDigest {
        status: RecordStatus::Exited(7),
        stdout_bytes: 0,
        stdout_sha256: sha256_hex(b""),
        stdout: Some(String::new()),
        stderr_bytes: 0,
        stderr_sha256: sha256_hex(b""),
        stderr: Some(String::new()),
    };
    assert!(compare_run(&record, "7.0.0-1020-azure", &run).is_ok());

    // Inline text that disagrees with its own digest is refused on load.
    let mut bad_text = record.clone();
    bad_text.stdout = Some("tampered".to_owned());
    let bad_text_json = serde_json::to_string(&bad_text).expect("serialize");
    assert!(matches!(
        parse_and_verify_program(&bad_text_json, "hello", "aarch64", real),
        Err(RecordError::OutputMismatch { .. })
    ));

    // Different program bytes are refused.
    assert!(matches!(
        parse_and_verify_program(&json, "hello", "aarch64", other),
        Err(RecordError::ProgramMismatch { expected, found })
            if expected == sha256_hex(real) && found == sha256_hex(other)
    ));

    // Different program name is refused.
    assert!(matches!(
        parse_and_verify_program(&json, "edges", "aarch64", real),
        Err(RecordError::ProgramNameMismatch { .. })
    ));

    // Different arch is refused.
    assert!(matches!(
        parse_and_verify_program(&json, "hello", "x86_64", real),
        Err(RecordError::ArchMismatch { .. })
    ));

    // Corrupted JSON is refused.
    assert!(matches!(
        parse_and_verify_program("{not json", "hello", "aarch64", real),
        Err(RecordError::Json(_))
    ));
}

#[cfg(unix)]
#[test]
fn run_once_times_out_on_a_hung_program() {
    use carrick_ladder::native::run_once_with_timeout;
    use std::{io::ErrorKind, path::Path, time::Duration};

    let err = run_once_with_timeout(Path::new("/usr/bin/yes"), Duration::from_millis(150))
        .expect_err("hung program must time out");
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert!(
        err.to_string().contains("exit"),
        "timeout error must name what did not finish: {err}"
    );
}

/// `(line, 4-level (2^47), 5-level (2^56, DERIVED))`.
///
/// DERIVED: the 5-level column is derived from run 51201729112 and `docs.kernel.org` and has not
/// yet been confirmed in full on a real 5-level host.
const X86_LIMITS: &[(&str, i64, i64)] = &[
    ("top47_zero", 0, 0),
    ("top47_one", -14, -14),
    ("top47_plus1_zero", -14, 0),
    ("last47_zero", -14, 0),
    ("last47_one", -14, -14),
    ("bit47_zero", -14, 0),
    ("bit47_one", -14, -14),
    ("bit48_zero", -14, 0),
    ("bit48_one", -14, -14),
    ("bit49_zero", -14, 0),
    ("bit49_one", -14, -14),
    ("top56_zero", -14, 0),
    ("top56_plus1_zero", -14, -14),
    ("len_cross47", -14, 8192),
    ("len_cross48", -14, 8192),
];

fn expected_x86_limits(five_level: bool) -> String {
    let mut out = String::new();
    for &(name, four, five) in X86_LIMITS {
        let want = if five_level { five } else { four };
        out.push_str(&format!("{name} {want}\n"));
    }
    out
}

fn first_diff_line(got: &str, want: &str) -> String {
    let got_lines: Vec<&str> = got.lines().collect();
    let want_lines: Vec<&str> = want.lines().collect();
    for (idx, (g, w)) in got_lines.iter().zip(want_lines.iter()).enumerate() {
        if g != w {
            return format!("line {}: want {w:?}, got {g:?}", idx + 1);
        }
    }
    format!(
        "line count differed: want {} lines, got {}",
        want_lines.len(),
        got_lines.len()
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn cpu_model_name() -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|line| {
                let (k, v) = line.split_once(':')?;
                (k.trim() == "model name").then(|| v.trim().to_owned())
            })
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Asks the kernel directly whether user space extends past `2^47` by attempting a non-replacing
/// `PROT_NONE` mapping at `1 << 48`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn probe_five_level_paging(kernel: &str) -> bool {
    const SYS_MMAP: u64 = 9;
    const SYS_MUNMAP: u64 = 11;
    const PROBE_ADDR: u64 = 1 << 48;
    const PAGE_SIZE: u64 = 4096;
    const PROT_NONE: u64 = 0;
    const MAP_PRIVATE: u64 = 0x02;
    const MAP_ANONYMOUS: u64 = 0x20;
    const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
    const ENOMEM: i32 = 12;
    const EEXIST: i32 = 17;

    let ret: isize;
    // SAFETY: `MAP_FIXED_NOREPLACE` cannot replace any existing mapping and `PROT_NONE` touches no memory.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MMAP => ret,
            in("rdi") PROBE_ADDR,
            in("rsi") PAGE_SIZE,
            in("rdx") PROT_NONE,
            in("r10") MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            in("r8") u64::MAX,
            in("r9") 0u64,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    if (-4095..=-1).contains(&ret) {
        return match (-ret) as i32 {
            ENOMEM => false,
            EEXIST => true,
            other => panic!(
                "unexpected errno {other} from mmap(1<<48, MAP_FIXED_NOREPLACE); cpu={}; kernel={kernel}",
                cpu_model_name()
            ),
        };
    }
    assert_eq!(
        ret as u64, PROBE_ADDR,
        "MAP_FIXED_NOREPLACE returned unexpected address {ret:#x}"
    );
    let unmap_ret: isize;
    // SAFETY: unmaps the single PROT_NONE page created immediately above.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MUNMAP => unmap_ret,
            in("rdi") PROBE_ADDR,
            in("rsi") PAGE_SIZE,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    assert_eq!(unmap_ret, 0, "munmap(1<<48, 4096) failed: {unmap_ret}");
    true
}

#[test]
fn x86_limits_table_distinguishes_both_paging_kinds() {
    let four = expected_x86_limits(false);
    let five = expected_x86_limits(true);
    assert!(four.contains("last47_zero -14\n"), "{four}");
    assert!(four.contains("top56_zero -14\n"), "{four}");
    assert!(four.contains("len_cross47 -14\n"), "{four}");
    assert!(five.contains("last47_zero 0\n"), "{five}");
    assert!(five.contains("top56_zero 0\n"), "{five}");
    assert!(five.contains("len_cross47 8192\n"), "{five}");
    let diff = first_diff_line(&four, &five);
    assert!(diff.contains("top47_plus1_zero"), "{diff}");
}
