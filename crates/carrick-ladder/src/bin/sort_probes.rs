//! Builds, traces, runs, and sorts `conformance-probes/` programs from `origin/main` by the
//! earliest slice in `docs/design/DESIGN.md` and `docs/design/SLICES.md` that has all their calls.
//!
//! Linux-only. Writes structured JSON data and renders `docs/design/linux-tests.md` from that data.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("sort_probes runs on Linux only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(target_os = "linux")]
mod linux {
    use serde::{Deserialize, Serialize};
    use std::{
        collections::{BTreeMap, BTreeSet},
        env, fs,
        io::{Read, Write},
        os::unix::process::{CommandExt, ExitStatusExt},
        path::{Path, PathBuf},
        process::{Command, Stdio},
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
            mpsc,
        },
        thread,
        time::{Duration, Instant},
    };

    const RUN_TIMEOUT: Duration = Duration::from_secs(10);
    const STRACE_TIMEOUT: Duration = Duration::from_secs(20);
    const BUILD_BATCH: usize = 64;

    /// Startup calls made by static musl + Rust `std` on every probe (verified on `clockgetres`).
    const BASELINE_CALLS: &[&str] = &[
        "arch_prctl",
        "brk",
        "execve",
        "exit",
        "exit_group",
        "mmap",
        "mprotect",
        "munmap",
        "poll",
        "rt_sigaction",
        "rt_sigprocmask",
        "set_tid_address",
        "sigaltstack",
        "write",
    ];

    /// Old-carrick internals judged by what they actually do (never name alone).
    const CARRICK_INTERNALS: &[&str] = &["carrierwindowaccess"];

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct DynamicResult {
        exit_codes: Vec<i32>,
        repeatable: bool,
        diff_lines: Vec<String>,
        lines: usize,
        sample_err: String,
    }

    #[derive(Clone, Debug, Default, Deserialize)]
    struct ProbeNote {
        #[serde(default)]
        slice: Option<String>,
        #[serde(default)]
        action: Option<String>,
        #[serde(default)]
        needs: Vec<String>,
        #[serde(default)]
        category: Option<String>,
        note: String,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct ProbeRow {
        name: String,
        build_ok: bool,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        build_err: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        calls: BTreeMap<String, u64>,
        slice: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        slice_reasons: Vec<String>,
        repeatable: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exit_codes: Vec<i32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        diff_lines: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dynamic_run: Option<DynamicResult>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid1_rc: Option<i32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pid1_diff: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        needs: Vec<String>,
        action: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        reason: String,
        #[serde(skip)]
        category: String,
        #[serde(skip)]
        note: String,
        #[serde(default)]
        arm_only: bool,
        #[serde(default)]
        has_arm_code: bool,
        lines: usize,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        output_digest: String,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct Report {
        arch: String,
        #[serde(default)]
        kernel: String,
        #[serde(default)]
        paging: String,
        target: String,
        dynamic_target: String,
        runs_per_probe: usize,
        baseline_calls: Vec<String>,
        probes: Vec<ProbeRow>,
    }

    #[derive(Clone, Debug)]
    struct TraceInfo {
        counts: BTreeMap<String, u64>,
        clone_flags: Vec<String>,
        kill_sigs: Vec<String>,
        prctl_ops: Vec<String>,
        socket_domains: Vec<String>,
        fcntl_cmds: Vec<String>,
        ioctl_cmds: Vec<String>,
        has_mmap_shared: bool,
        poll_waits: bool,
        sigsegv_handlers: u64,
        sigbus_handlers: u64,
        other_signal_handler: bool,
        open_writes: bool,
        needs_proc: bool,
        needs_sys: bool,
        needs_dev_pty: bool,
        needs_net_inet: bool,
        needs_net_later: bool,
        timed_out: bool,
    }

    impl TraceInfo {
        fn empty() -> Self {
            TraceInfo {
                counts: BTreeMap::new(),
                clone_flags: Vec::new(),
                kill_sigs: Vec::new(),
                prctl_ops: Vec::new(),
                socket_domains: Vec::new(),
                fcntl_cmds: Vec::new(),
                ioctl_cmds: Vec::new(),
                has_mmap_shared: false,
                poll_waits: false,
                sigsegv_handlers: 0,
                sigbus_handlers: 0,
                other_signal_handler: false,
                open_writes: false,
                needs_proc: false,
                needs_sys: false,
                needs_dev_pty: false,
                needs_net_inet: false,
                needs_net_later: false,
                timed_out: false,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum PidMode {
        Regular,
        Pid1,
    }

    #[derive(Clone, Debug)]
    struct RunOut {
        code: i32,
        stdout: String,
        stderr: String,
    }

    struct Args {
        probes_dir: PathBuf,
        work_dir: PathBuf,
        data_path: PathBuf,
        notes_path: PathBuf,
        markdown_path: PathBuf,
        target: String,
        dynamic_target: String,
        only: Option<BTreeSet<String>>,
        runs: usize,
        render_only: bool,
        reapply_notes: bool,
    }

    fn default_targets() -> (&'static str, &'static str) {
        match env::consts::ARCH {
            "x86_64" => ("x86_64-unknown-linux-musl", "x86_64-unknown-linux-gnu"),
            "aarch64" => ("aarch64-unknown-linux-musl", "aarch64-unknown-linux-gnu"),
            other => panic!("unsupported arch {other}"),
        }
    }

    fn parse_args() -> Args {
        let (def_target, def_dyn) = default_targets();
        let mut probes_dir = PathBuf::from("conformance-probes");
        let mut work_dir = env::current_dir()
            .expect("current dir")
            .join("target/sort-probes-tmp");
        let mut data_path = PathBuf::from("crates/carrick-ladder/native/linux-tests.json");
        let mut notes_path = PathBuf::from("crates/carrick-ladder/native/linux-tests-notes.json");
        let mut markdown_path = PathBuf::from("docs/design/linux-tests.md");
        let mut target = def_target.to_owned();
        let mut dynamic_target = def_dyn.to_owned();
        let mut only = None;
        let mut runs = 20usize;
        let mut render_only = false;
        let mut reapply_notes = false;

        let mut it = env::args().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--probes" => probes_dir = PathBuf::from(it.next().expect("--probes value")),
                "--work-dir" => work_dir = PathBuf::from(it.next().expect("--work-dir value")),
                "--data" => data_path = PathBuf::from(it.next().expect("--data value")),
                "--notes" => notes_path = PathBuf::from(it.next().expect("--notes value")),
                "--markdown" => markdown_path = PathBuf::from(it.next().expect("--markdown value")),
                "--target" => target = it.next().expect("--target value"),
                "--dynamic-target" => dynamic_target = it.next().expect("--dynamic-target value"),
                "--only" => {
                    let list = it.next().expect("--only value");
                    only = Some(list.split(',').map(|s| s.trim().to_owned()).collect());
                }
                "--runs" => {
                    runs = it
                        .next()
                        .expect("--runs value")
                        .parse()
                        .expect("usize runs")
                }
                "--render-only" => render_only = true,
                "--reapply-notes" => reapply_notes = true,
                other => panic!("unknown arg: {other}"),
            }
        }
        Args {
            probes_dir,
            work_dir,
            data_path,
            notes_path,
            markdown_path,
            target,
            dynamic_target,
            only,
            runs,
            render_only,
            reapply_notes,
        }
    }

    fn assert_outside_tmp(path: &Path, label: &str) {
        let check = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        assert!(
            !check.starts_with("/tmp"),
            "{label} ({}) must not live under /tmp because the mount namespace replaces /tmp with an empty tmpfs",
            check.display()
        );
    }

    fn write_report_json(report: &Report, path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create data parent dir");
        }
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!(
            "  \"arch\": {},\n  \"kernel\": {},\n  \"paging\": {},\n  \"target\": {},\n  \"dynamic_target\": {},\n  \"runs_per_probe\": {},\n  \"baseline_calls\": {},\n  \"probes\": [\n",
            serde_json::to_string(&report.arch).expect("arch"),
            serde_json::to_string(&report.kernel).expect("kernel"),
            serde_json::to_string(&report.paging).expect("paging"),
            serde_json::to_string(&report.target).expect("target"),
            serde_json::to_string(&report.dynamic_target).expect("dynamic_target"),
            report.runs_per_probe,
            serde_json::to_string(&report.baseline_calls).expect("baseline_calls"),
        ));
        for (i, p) in report.probes.iter().enumerate() {
            let comma = if i + 1 == report.probes.len() {
                ""
            } else {
                ","
            };
            out.push_str("    ");
            out.push_str(&serde_json::to_string(p).expect("probe row"));
            out.push_str(comma);
            out.push('\n');
        }
        out.push_str("  ]\n}\n");
        fs::write(path, out).expect("write data JSON");
    }

    fn load_notes(path: &Path) -> BTreeMap<String, ProbeNote> {
        let text = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("read notes {}: {e}", path.display()));
        serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("parse notes {}: {e}", path.display()))
    }

    fn apply_notes(rows: &mut [ProbeRow], notes: &BTreeMap<String, ProbeNote>, strict: bool) {
        let mut seen = BTreeSet::new();
        for row in rows.iter_mut() {
            if row.slice == "1" {
                row.slice = "2".to_owned();
                if row.slice_reasons.is_empty() {
                    row.slice_reasons
                        .push("2: startup calls (DESIGN.md §7)".to_owned());
                }
            }
            if let Some(n) = notes.get(&row.name) {
                seen.insert(row.name.as_str());
                if let Some(sl) = &n.slice {
                    row.slice = sl.clone();
                }
                if let Some(act) = &n.action {
                    row.action = act.clone();
                }
                for need in &n.needs {
                    if !row.needs.contains(need) {
                        row.needs.push(need.clone());
                    }
                }
                if let Some(cat) = &n.category {
                    row.category = cat.clone();
                }
                row.note = n.note.clone();
            }
        }
        if strict {
            let unknown: Vec<&str> = notes
                .keys()
                .map(String::as_str)
                .filter(|k| !seen.contains(k))
                .collect();
            assert!(
                unknown.is_empty(),
                "linux-tests-notes.json names unknown probes: {unknown:?}"
            );
            let slice1: Vec<&str> = rows
                .iter()
                .filter(|r| r.slice == "1")
                .map(|r| r.name.as_str())
                .collect();
            assert!(
                slice1.is_empty(),
                "no probe belongs in slice 1 (startup calls are slice 2): {slice1:?}"
            );
            let open: Vec<&str> = rows
                .iter()
                .filter(|r| r.slice == "check by hand")
                .map(|r| r.name.as_str())
                .collect();
            assert!(
                open.is_empty(),
                "unresolved check-by-hand probes remain: {open:?}"
            );
            let uncategorized: Vec<&str> = rows
                .iter()
                .filter(|r| {
                    r.build_ok
                        && r.action != "leave"
                        && r.exit_codes != [0]
                        && r.category.is_empty()
                })
                .map(|r| r.name.as_str())
                .collect();
            assert!(
                uncategorized.is_empty(),
                "non-zero/timeout probes missing category (peer|linux) in notes: {uncategorized:?}"
            );
        }
    }

    pub fn main() {
        let args = parse_args();
        let notes = load_notes(&args.notes_path);
        if args.render_only || args.reapply_notes {
            let text = fs::read_to_string(&args.data_path).expect("read data JSON");
            let mut report: Report = serde_json::from_str(&text).expect("parse data JSON");
            apply_notes(&mut report.probes, &notes, true);
            if args.reapply_notes {
                write_report_json(&report, &args.data_path);
            }
            render_markdown(&report, &args.markdown_path);
            print_summary(&report);
            return;
        }

        assert_outside_tmp(&args.probes_dir, "probes directory");
        assert_outside_tmp(&args.work_dir, "work directory");
        fs::create_dir_all(&args.work_dir).expect("create work directory");

        let bin_src_dir = args.probes_dir.join("src/bin");
        let mut names: Vec<String> = fs::read_dir(&bin_src_dir)
            .unwrap_or_else(|e| panic!("read {}: {e}", bin_src_dir.display()))
            .filter_map(|e| {
                let p = e.ok()?.path();
                if p.extension()? == "rs" {
                    Some(p.file_stem()?.to_str()?.to_owned())
                } else {
                    None
                }
            })
            .collect();
        names.sort();
        if let Some(only) = &args.only {
            names.retain(|n| only.contains(n));
        }

        eprintln!(
            "Found {} probes; building with {}",
            names.len(),
            args.target
        );
        let build_errs = build_all(&args.probes_dir, &args.target, &names);
        let musl_bin_dir = args
            .probes_dir
            .join("target")
            .join(&args.target)
            .join("release");

        let vdso_names: Vec<String> = names
            .iter()
            .filter(|n| {
                let src =
                    fs::read_to_string(bin_src_dir.join(format!("{n}.rs"))).unwrap_or_default();
                let low = src.to_ascii_lowercase();
                low.contains("vdso") || low.contains("at_sysinfo_ehdr")
            })
            .cloned()
            .collect();
        let dyn_errs = if !vdso_names.is_empty() {
            eprintln!(
                "Building {} vDSO-referencing probes with {}",
                vdso_names.len(),
                args.dynamic_target
            );
            build_all(&args.probes_dir, &args.dynamic_target, &vdso_names)
        } else {
            BTreeMap::new()
        };
        let dyn_bin_dir = args
            .probes_dir
            .join("target")
            .join(&args.dynamic_target)
            .join("release");
        let vdso_set: BTreeSet<String> = vdso_names.into_iter().collect();

        let total = names.len();
        let mut rows = Vec::with_capacity(total);
        let names_arc = Arc::new(names);
        let workers = 8.min(total.max(1));
        let next_idx = Arc::new(AtomicU64::new(0));
        let work_dir_arc = Arc::new(args.work_dir.clone());
        let mut handles = Vec::new();
        for _ in 0..workers {
            let names = names_arc.clone();
            let next_idx = next_idx.clone();
            let work_dir = work_dir_arc.clone();
            let musl_bin_dir = musl_bin_dir.clone();
            let dyn_bin_dir = dyn_bin_dir.clone();
            let bin_src_dir = bin_src_dir.clone();
            let build_errs = build_errs.clone();
            let dyn_errs = dyn_errs.clone();
            let vdso_set = vdso_set.clone();
            let runs = args.runs;
            handles.push(thread::spawn(move || {
                let mut local = Vec::new();
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed) as usize;
                    if i >= names.len() {
                        break;
                    }
                    let name = &names[i];
                    let row = evaluate_probe(
                        name,
                        &work_dir,
                        &bin_src_dir,
                        &musl_bin_dir,
                        &dyn_bin_dir,
                        build_errs.get(name).map(String::as_str),
                        dyn_errs.get(name).map(String::as_str),
                        vdso_set.contains(name),
                        runs,
                    );
                    eprintln!(
                        "[{:3}/{total}] {:32} slice={:<13} act={:<6} rep={} rc={:?}",
                        i + 1,
                        row.name,
                        row.slice,
                        row.action,
                        row.repeatable,
                        row.exit_codes
                    );
                    local.push(row);
                }
                local
            }));
        }
        for h in handles {
            rows.extend(h.join().expect("worker panicked"));
        }
        rows.sort_by(|a, b| a.name.cmp(&b.name));
        mark_exact_source_duplicates(&args.probes_dir.join("src/bin"), &mut rows);
        apply_notes(&mut rows, &notes, args.only.is_none());

        let kernel = carrick_ladder::native::linux_kernel_release()
            .unwrap_or_else(|e| format!("unknown ({e})"));
        let paging = detect_paging_label();
        let report = Report {
            arch: env::consts::ARCH.to_owned(),
            kernel,
            paging,
            target: args.target,
            dynamic_target: args.dynamic_target,
            runs_per_probe: args.runs,
            baseline_calls: BASELINE_CALLS.iter().map(|s| (*s).to_owned()).collect(),
            probes: rows,
        };
        write_report_json(&report, &args.data_path);
        render_markdown(&report, &args.markdown_path);
        print_summary(&report);
        let _ = fs::remove_dir_all(&args.work_dir);
    }

    fn build_all(probes_dir: &Path, target: &str, names: &[String]) -> BTreeMap<String, String> {
        let mut errs = BTreeMap::new();
        let manifest = probes_dir.join("Cargo.toml");
        for chunk in names.chunks(BUILD_BATCH) {
            let mut cmd = Command::new("cargo");
            cmd.args(["build", "--release", "--target", target, "--manifest-path"])
                .arg(&manifest);
            for n in chunk {
                cmd.args(["--bin", n]);
            }
            let out = cmd.output().expect("run cargo build");
            if out.status.success() {
                continue;
            }
            for n in chunk {
                let single = Command::new("cargo")
                    .args(["build", "--release", "--target", target, "--manifest-path"])
                    .arg(&manifest)
                    .args(["--bin", n])
                    .output()
                    .expect("run single cargo build");
                if !single.status.success() {
                    let stderr = String::from_utf8_lossy(&single.stderr);
                    let first = stderr
                        .lines()
                        .find(|l| l.contains("error"))
                        .or_else(|| stderr.lines().next())
                        .unwrap_or("build failed");
                    errs.insert(n.clone(), first.trim().to_owned());
                }
            }
        }
        errs
    }

    fn unique_cwd(work_dir: &Path, tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = work_dir.join(format!("carrick-sort-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp cwd");
        assert_outside_tmp(&dir, "scratch cwd");
        dir
    }

    fn detect_paging_label() -> String {
        #[cfg(target_arch = "x86_64")]
        {
            let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
            let mut cpu_la57 = false;
            let mut addr_sizes = "unknown".to_owned();
            for line in cpuinfo.lines() {
                if line.trim().is_empty() && addr_sizes != "unknown" {
                    break;
                }
                let Some((k, v)) = line.split_once(':') else {
                    continue;
                };
                match k.trim() {
                    "flags" => cpu_la57 = v.split_whitespace().any(|f| f == "la57"),
                    "address sizes" => addr_sizes = v.trim().to_owned(),
                    _ => {}
                }
            }
            const SYS_MMAP: u64 = 9;
            const SYS_MUNMAP: u64 = 11;
            const PROBE_ADDR: u64 = 1 << 48;
            const PAGE_SIZE: u64 = 4096;
            const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
            let ret: isize;
            // SAFETY: raw `mmap(1<<48, 4096, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE, -1, 0)`
            // cannot replace an existing mapping and touches no Rust memory.
            unsafe {
                core::arch::asm!(
                    "syscall",
                    inlateout("rax") SYS_MMAP => ret,
                    in("rdi") PROBE_ADDR,
                    in("rsi") PAGE_SIZE,
                    in("rdx") 0u64,
                    in("r10") 0x22u64 | MAP_FIXED_NOREPLACE,
                    in("r8") u64::MAX,
                    in("r9") 0u64,
                    lateout("rcx") _,
                    lateout("r11") _,
                    options(nostack),
                );
            }
            let kind = if (-4095..=-1).contains(&ret) {
                match (-ret) as i32 {
                    12 => "4-level (2^47)",
                    17 if cpu_la57 => "5-level (la57, 2^56)",
                    other => {
                        return format!(
                            "unknown (mmap errno {other}; cpu la57={cpu_la57}; address sizes: {addr_sizes})"
                        );
                    }
                }
            } else {
                // SAFETY: unmaps the single PROT_NONE page created immediately above.
                unsafe {
                    core::arch::asm!(
                        "syscall",
                        inlateout("rax") SYS_MUNMAP => _,
                        in("rdi") PROBE_ADDR,
                        in("rsi") PAGE_SIZE,
                        lateout("rcx") _,
                        lateout("r11") _,
                        options(nostack),
                    );
                }
                if cpu_la57 {
                    "5-level (la57, 2^56)"
                } else {
                    "unknown (mmap 1<<48 succeeded without la57)"
                }
            };
            format!("{kind}; cpu la57={cpu_la57}; address sizes: {addr_sizes}")
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            "n/a (not x86_64)".to_owned()
        }
    }

    fn kill_process_group(pgid: u32) {
        let _ = Command::new("/usr/bin/kill")
            .args(["-KILL", "--", &format!("-{pgid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    fn run_with_timeout(mut cmd: Command, timeout: Duration) -> RunOut {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return RunOut {
                    code: -998,
                    stdout: String::new(),
                    stderr: format!("spawn failed: {e}"),
                };
            }
        };
        let pid = child.id();
        let mut stdout = child.stdout.take().expect("stdout pipe");
        let mut stderr = child.stderr.take().expect("stderr pipe");

        enum Done {
            Stdout(String),
            Stderr(String),
            Exit(std::io::Result<std::process::ExitStatus>),
        }

        let (tx, rx) = mpsc::channel();
        let tx_out = tx.clone();
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            let _ = tx_out.send(Done::Stdout(String::from_utf8_lossy(&buf).into_owned()));
        });
        let tx_err = tx.clone();
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
            let _ = tx_err.send(Done::Stderr(String::from_utf8_lossy(&buf).into_owned()));
        });
        thread::spawn(move || {
            let _ = tx.send(Done::Exit(child.wait()));
        });

        let deadline = Instant::now() + timeout;
        let mut out = None;
        let mut err = None;
        let mut exit = None;
        let mut timed_out = false;
        while out.is_none() || err.is_none() || exit.is_none() {
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok(Done::Stdout(s)) => out = Some(s),
                Ok(Done::Stderr(s)) => err = Some(s),
                Ok(Done::Exit(res)) => exit = Some(res),
                Err(_) => {
                    kill_process_group(pid);
                    timed_out = true;
                    break;
                }
            }
        }
        let code = if timed_out {
            -999
        } else {
            match exit {
                Some(Ok(status)) => status
                    .code()
                    .unwrap_or_else(|| -status.signal().unwrap_or(99)),
                _ => -997,
            }
        };
        RunOut {
            code,
            stdout: out.unwrap_or_default(),
            stderr: err.unwrap_or_default(),
        }
    }

    /// Runs `exe` inside its own user, mount (fresh `/tmp` and `/dev/shm`), and network (`lo` up)
    /// namespace so probes never collide over temp paths or TCP/UDP ports.
    fn isolated_cmd(
        cwd: &Path,
        exe: &Path,
        trace_file: Option<&Path>,
        pid_mode: PidMode,
    ) -> Command {
        assert_outside_tmp(exe, "probe binary");
        let mut cmd = Command::new("unshare");
        cmd.args(["--user", "--map-root-user", "--mount", "--net"]);
        if pid_mode == PidMode::Pid1 {
            cmd.args(["--pid", "--fork", "--mount-proc"]);
        }
        cmd.args(["sh", "-c"]);
        if let Some(tf) = trace_file {
            assert_outside_tmp(tf, "trace file");
            cmd.arg(
                "mount -t tmpfs tmpfs /tmp && mount -t tmpfs tmpfs /dev/shm && ip link set lo up && exec strace -f -qq -s 64 -e trace=all -o \"$1\" \"$2\"",
            );
            cmd.arg("sh").arg(tf).arg(exe);
        } else {
            cmd.arg(
                "mount -t tmpfs tmpfs /tmp && mount -t tmpfs tmpfs /dev/shm && ip link set lo up && exec \"$1\"",
            );
            cmd.arg("sh").arg(exe);
        }
        cmd.current_dir(cwd);
        cmd
    }

    fn strip_pid_prefix(line: &str) -> &str {
        if let Some(after) = line.strip_prefix("[pid ")
            && let Some((_, rest)) = after.split_once(']')
        {
            return rest.trim_start();
        }
        if let Some((head, tail)) = line.split_once(char::is_whitespace)
            && head.chars().all(|c| c.is_ascii_digit())
        {
            return tail.trim_start();
        }
        line
    }

    fn validate_trace(text: &str) -> Result<(), &'static str> {
        if text.trim().is_empty() {
            return Err("strace produced an empty trace");
        }
        let mut saw_first = false;
        let mut first_is_execve = false;
        let mut execve_ok = false;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with("---") || line.starts_with("+++") {
                continue;
            }
            let rest = strip_pid_prefix(line);
            if rest.starts_with("---") || rest.starts_with("+++") {
                continue;
            }
            if !saw_first && !rest.starts_with('<') {
                saw_first = true;
                first_is_execve = rest.starts_with("execve(");
            }
            let is_execve_line =
                rest.starts_with("execve(") || rest.starts_with("<... execve resumed>)");
            if is_execve_line
                && !rest.contains("<unfinished ...")
                && rest.rsplit_once('=').map(|(_, rc)| rc.trim()) == Some("0")
            {
                execve_ok = true;
            }
        }
        if !first_is_execve {
            return Err("trace does not start with execve");
        }
        if !execve_ok {
            return Err("trace has no successful execve (= 0)");
        }
        Ok(())
    }

    fn call_args(after: &str) -> &str {
        let mut depth = 1usize;
        let mut in_str = false;
        let mut esc = false;
        for (i, ch) in after.char_indices() {
            if in_str {
                if esc {
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_str = false;
                }
                continue;
            }
            match ch {
                '"' => in_str = true,
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return &after[..i];
                    }
                }
                _ => {}
            }
        }
        after
    }

    fn top_level_args(args: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut start = 0usize;
        let mut depth = 0usize;
        let mut in_str = false;
        let mut esc = false;
        for (i, ch) in args.char_indices() {
            if in_str {
                if esc {
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_str = false;
                }
                continue;
            }
            match ch {
                '"' => in_str = true,
                '[' | '{' | '(' => depth += 1,
                ']' | '}' | ')' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    out.push(args[start..i].trim());
                    start = i + 1;
                }
                _ => {}
            }
        }
        if start <= args.len() {
            out.push(args[start..].trim());
        }
        out
    }

    fn parse_strace(text: &str, timed_out: bool) -> TraceInfo {
        let mut info = TraceInfo::empty();
        info.timed_out = timed_out;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty()
                || line.starts_with("---")
                || line.starts_with("+++")
                || line.starts_with('<')
            {
                continue;
            }
            let rest = strip_pid_prefix(line);
            if rest.starts_with("---") || rest.starts_with("+++") || rest.starts_with('<') {
                continue;
            }
            let Some((name, after)) = rest.split_once('(') else {
                continue;
            };
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            *info.counts.entry(name.to_owned()).or_insert(0) += 1;
            let unfinished = after.contains("<unfinished ...>");
            let args = call_args(after);
            match name {
                "mmap" => {
                    if args.contains("MAP_SHARED") {
                        info.has_mmap_shared = true;
                    }
                }
                "poll" => {
                    let parts = top_level_args(args);
                    if unfinished || parts.get(2).copied() != Some("0") {
                        info.poll_waits = true;
                    }
                }
                "ppoll" => {
                    let parts = top_level_args(args);
                    if unfinished || parts.get(2).copied() != Some("{tv_sec=0, tv_nsec=0}") {
                        info.poll_waits = true;
                    }
                }
                "rt_sigaction" => {
                    let parts = top_level_args(args);
                    let sig = parts.first().copied().unwrap_or("");
                    let act = parts.get(1).copied().unwrap_or("");
                    let installs_fn = act.contains("sa_handler=")
                        && !act.contains("sa_handler=SIG_DFL")
                        && !act.contains("sa_handler=SIG_IGN");
                    if installs_fn {
                        match sig {
                            "SIGSEGV" => info.sigsegv_handlers += 1,
                            "SIGBUS" => info.sigbus_handlers += 1,
                            _ => info.other_signal_handler = true,
                        }
                    }
                }
                "clone" | "clone3" => info.clone_flags.push(args.to_owned()),
                "kill" | "tgkill" | "tkill" => info.kill_sigs.push(args.to_owned()),
                "prctl" => info.prctl_ops.push(args.to_owned()),
                "socket" | "socketpair" => {
                    info.socket_domains.push(args.to_owned());
                    if args.contains("AF_INET") || args.contains("AF_INET6") {
                        info.needs_net_inet = true;
                    } else if args.contains("AF_NETLINK")
                        || args.contains("AF_PACKET")
                        || args.contains("AF_VSOCK")
                        || args.contains("AF_ALG")
                    {
                        info.needs_net_later = true;
                    }
                }
                "fcntl" => info.fcntl_cmds.push(args.to_owned()),
                "ioctl" => info.ioctl_cmds.push(args.to_owned()),
                "open" | "openat" | "openat2" => {
                    let mut path = "";
                    if let Some(q1) = args.find('"')
                        && let Some(q2) = args[q1 + 1..].find('"')
                    {
                        path = &args[q1 + 1..q1 + 1 + q2];
                        if path.starts_with("/proc") {
                            info.needs_proc = true;
                        }
                        if path.starts_with("/sys") {
                            info.needs_sys = true;
                        }
                        if path.starts_with("/dev/pt") {
                            info.needs_dev_pty = true;
                        }
                    }
                    let is_special_dev =
                        matches!(path, "/dev/null" | "/dev/zero") || path.starts_with("/dev/pt");
                    if !is_special_dev
                        && (args.contains("O_WRONLY")
                            || args.contains("O_RDWR")
                            || args.contains("O_CREAT")
                            || args.contains("O_TRUNC")
                            || args.contains("O_APPEND"))
                    {
                        info.open_writes = true;
                    }
                }
                _ => {}
            }
        }
        info
    }

    fn diff_stdout(reference: &str, actual: &str) -> Vec<String> {
        let ref_lines: Vec<&str> = reference.lines().collect();
        let cur: Vec<&str> = actual.lines().collect();
        let mut diff = BTreeSet::new();
        if cur.len() != ref_lines.len() {
            diff.insert("<line-count>".to_owned());
        }
        for (i, (a, b)) in ref_lines.iter().zip(cur.iter()).enumerate() {
            if a != b {
                let key = a.split('=').next().unwrap_or("");
                if !key.is_empty() && a.contains('=') {
                    diff.insert(key.to_owned());
                } else {
                    diff.insert(format!("line{}", i + 1));
                }
            }
        }
        diff.into_iter().collect()
    }

    fn run_many(
        work_dir: &Path,
        exe: &Path,
        runs: usize,
    ) -> (bool, Vec<i32>, Vec<String>, usize, String, String, String) {
        let seq = runs / 2;
        let par = runs - seq;
        let mut outs = Vec::with_capacity(runs);
        let mut timeouts = 0usize;
        for _ in 0..seq {
            let cwd = unique_cwd(work_dir, "seq");
            let r = run_with_timeout(isolated_cmd(&cwd, exe, None, PidMode::Regular), RUN_TIMEOUT);
            let _ = fs::remove_dir_all(&cwd);
            if r.code == -999 {
                timeouts += 1;
            }
            outs.push(r);
            if timeouts >= 2 {
                break;
            }
        }
        if timeouts < 2 {
            let mut hs = Vec::new();
            for _ in 0..par {
                let exe = exe.to_path_buf();
                let work_dir = work_dir.to_path_buf();
                hs.push(thread::spawn(move || {
                    let cwd = unique_cwd(&work_dir, "par");
                    let r = run_with_timeout(
                        isolated_cmd(&cwd, &exe, None, PidMode::Regular),
                        RUN_TIMEOUT,
                    );
                    let _ = fs::remove_dir_all(&cwd);
                    r
                }));
            }
            for h in hs {
                outs.push(h.join().expect("run thread panicked"));
            }
        }
        let mut codes: Vec<i32> = outs.iter().map(|o| o.code).collect();
        codes.sort_unstable();
        codes.dedup();
        let mut diff = BTreeSet::new();
        for o in &outs[1..] {
            for k in diff_stdout(&outs[0].stdout, &o.stdout) {
                diff.insert(k);
            }
        }
        let repeatable = diff.is_empty() && codes.len() == 1;
        let sample_err = outs
            .iter()
            .find(|o| o.code != 0)
            .map(|o| o.stderr.lines().next().unwrap_or("").trim().to_owned())
            .unwrap_or_default();
        let lines = outs[0].stdout.lines().count();
        let digest = carrick_ladder::native::sha256_hex(outs[0].stdout.as_bytes());
        let ref_stdout = outs.swap_remove(0).stdout;
        (
            repeatable,
            codes,
            diff.into_iter().collect(),
            lines,
            sample_err,
            digest,
            ref_stdout,
        )
    }

    fn slice_rank(s: &str) -> u8 {
        match s {
            "1" => 1,
            "2" => 2,
            "3" => 3,
            "4" => 4,
            "5" => 5,
            "6" => 6,
            "7" => 7,
            "8" => 8,
            "later" => 9,
            "check by hand" => 10,
            _ => 10,
        }
    }

    fn bump(cur: &mut &'static str, reasons: &mut Vec<String>, target: &'static str, why: String) {
        if slice_rank(target) > slice_rank(cur) {
            *cur = target;
        }
        if slice_rank(target) >= 2 {
            reasons.push(format!("{target}: {why}"));
        }
    }

    /// Maps each traced syscall (and its arguments for staged calls) to the earliest slice in
    /// `DESIGN.md §7` and `SLICES.md`. Ambiguous staged calls become `check by hand`.
    fn classify_slice(info: &TraceInfo) -> (String, Vec<String>) {
        let baseline: BTreeSet<&str> = BASELINE_CALLS.iter().copied().collect();
        // Slice 1 answers only `write` and `exit_group` (DESIGN.md §7); startup calls belong to slice 2.
        let mut slice = "2";
        let mut reasons = Vec::new();

        let execve_count = info.counts.get("execve").copied().unwrap_or(1);
        for (call, &count) in &info.counts {
            match call.as_str() {
                "execve" => {
                    if count > 1 {
                        bump(&mut slice, &mut reasons, "3", format!("execve x{count}"));
                    }
                }
                "mmap" => {
                    if info.has_mmap_shared {
                        bump(&mut slice, &mut reasons, "3", "mmap(MAP_SHARED)".to_owned());
                    }
                }
                "poll" | "ppoll" => {
                    if info.poll_waits {
                        bump(&mut slice, &mut reasons, "5", format!("{call} (waits)"));
                    }
                }
                "rt_sigaction" => {
                    if info.other_signal_handler
                        || info.sigsegv_handlers > execve_count
                        || info.sigbus_handlers > execve_count
                    {
                        bump(
                            &mut slice,
                            &mut reasons,
                            "5",
                            "rt_sigaction (handler)".to_owned(),
                        );
                    }
                }
                "rt_sigprocmask" => {
                    if count > 1
                        && !info.counts.contains_key("fork")
                        && !info.counts.contains_key("clone")
                        && !info.counts.contains_key("clone3")
                    {
                        bump(
                            &mut slice,
                            &mut reasons,
                            "5",
                            format!("rt_sigprocmask x{count}"),
                        );
                    }
                }
                "clone" | "clone3" => {
                    let mut decided = false;
                    for a in &info.clone_flags {
                        if a.contains("CLONE_THREAD") || a.contains("CLONE_VFORK") {
                            bump(
                                &mut slice,
                                &mut reasons,
                                "4",
                                format!("{call} (thread/vfork)"),
                            );
                            decided = true;
                        } else if a.contains("SIGCHLD") || a.contains("flags=") {
                            bump(&mut slice, &mut reasons, "2", format!("{call} (fork-like)"));
                            decided = true;
                        }
                    }
                    if !decided {
                        bump(
                            &mut slice,
                            &mut reasons,
                            "check by hand",
                            format!("{call} args unclear"),
                        );
                    }
                }
                "kill" | "tgkill" | "tkill" => {
                    for a in &info.kill_sigs {
                        if a.contains("SIGKILL") && call == "kill" {
                            bump(&mut slice, &mut reasons, "2", "kill(SIGKILL)".to_owned());
                        } else {
                            bump(
                                &mut slice,
                                &mut reasons,
                                "5",
                                format!("{call} (non-SIGKILL)"),
                            );
                        }
                    }
                }
                "prctl" => {
                    for a in &info.prctl_ops {
                        if a.contains("PR_SET_CHILD_SUBREAPER")
                            || a.contains("PR_GET_CHILD_SUBREAPER")
                        {
                            bump(&mut slice, &mut reasons, "2", "prctl(subreaper)".to_owned());
                        } else if a.contains("PR_SET_SECCOMP")
                            || a.contains("PR_CAPBSET")
                            || a.contains("PR_SET_NO_NEW_PRIVS")
                            || a.contains("PR_CAP_")
                        {
                            bump(&mut slice, &mut reasons, "later", format!("prctl({a})"));
                        } else {
                            bump(
                                &mut slice,
                                &mut reasons,
                                "check by hand",
                                format!("prctl({a})"),
                            );
                        }
                    }
                }
                "fcntl" => {
                    for a in &info.fcntl_cmds {
                        if a.contains("SETLK") || a.contains("GETLK") || a.contains("OFD_") {
                            bump(&mut slice, &mut reasons, "7", "fcntl(lock)".to_owned());
                        } else if a.contains("F_SETPIPE_SZ")
                            || a.contains("F_GETPIPE_SZ")
                            || a.contains("F_DUPFD")
                            || a.contains("F_GETFD")
                            || a.contains("F_SETFD")
                            || a.contains("F_GETFL")
                            || a.contains("F_SETFL")
                        {
                            bump(&mut slice, &mut reasons, "2", "fcntl(fd/pipe)".to_owned());
                        } else {
                            bump(
                                &mut slice,
                                &mut reasons,
                                "check by hand",
                                format!("fcntl({a})"),
                            );
                        }
                    }
                }
                "socket" | "socketpair" => {
                    let mut decided = false;
                    for a in &info.socket_domains {
                        if a.contains("AF_UNIX") || a.contains("AF_LOCAL") {
                            bump(&mut slice, &mut reasons, "7", format!("{call}(AF_UNIX)"));
                            decided = true;
                        } else if a.contains("AF_INET") || a.contains("AF_INET6") {
                            bump(&mut slice, &mut reasons, "8", format!("{call}(AF_INET)"));
                            decided = true;
                        } else if a.contains("AF_NETLINK")
                            || a.contains("AF_PACKET")
                            || a.contains("AF_VSOCK")
                            || a.contains("AF_ALG")
                        {
                            bump(&mut slice, &mut reasons, "later", format!("{call}({a})"));
                            decided = true;
                        }
                    }
                    if !decided {
                        bump(
                            &mut slice,
                            &mut reasons,
                            "check by hand",
                            format!("{call} domain unclear"),
                        );
                    }
                }
                "bind" | "listen" | "accept" | "accept4" | "connect" | "sendto" | "recvfrom"
                | "sendmsg" | "recvmsg" | "getsockopt" | "setsockopt" | "getsockname"
                | "getpeername" | "shutdown" | "sendmmsg" | "recvmmsg" => {
                    if info.needs_net_inet {
                        bump(&mut slice, &mut reasons, "8", call.clone());
                    } else if info
                        .socket_domains
                        .iter()
                        .any(|a| a.contains("AF_UNIX") || a.contains("AF_LOCAL"))
                    {
                        bump(&mut slice, &mut reasons, "7", call.clone());
                    } else if info.needs_net_later {
                        bump(&mut slice, &mut reasons, "later", call.clone());
                    } else {
                        bump(
                            &mut slice,
                            &mut reasons,
                            "check by hand",
                            format!("{call} without socket domain"),
                        );
                    }
                }
                "ioctl" => {
                    for a in &info.ioctl_cmds {
                        if a.contains("TC") || a.contains("TIOC") {
                            bump(&mut slice, &mut reasons, "7", "ioctl(tty/pty)".to_owned());
                        } else if a.contains("FIONBIO") || a.contains("FIONREAD") {
                            bump(
                                &mut slice,
                                &mut reasons,
                                "2",
                                "ioctl(FIONBIO/FIONREAD)".to_owned(),
                            );
                        } else {
                            bump(
                                &mut slice,
                                &mut reasons,
                                "check by hand",
                                format!("ioctl({a})"),
                            );
                        }
                    }
                }
                "open" | "openat" | "openat2" => {
                    if info.open_writes {
                        bump(
                            &mut slice,
                            &mut reasons,
                            "6",
                            format!("{call}(write/create)"),
                        );
                    } else if info.needs_dev_pty {
                        bump(&mut slice, &mut reasons, "7", format!("{call}(/dev/pt*)"));
                    } else if info.needs_proc || info.needs_sys {
                        bump(
                            &mut slice,
                            &mut reasons,
                            "5",
                            format!("{call}(/proc or /sys)"),
                        );
                    } else {
                        bump(&mut slice, &mut reasons, "3", format!("{call}(read-only)"));
                    }
                }
                c if baseline.contains(c) => {}
                // Exact table from `docs/design/DESIGN.md` section 7 (plus musl x86-64 synonyms).
                "fork" | "wait4" | "waitid" | "waitpid" | "pipe" | "pipe2" | "read" | "getpid"
                | "getppid" | "gettid" | "dup" | "dup2" | "dup3" | "close" | "fstat" | "writev"
                | "set_robust_list" | "rseq" | "prlimit64" | "getrandom" | "uname"
                | "sched_yield" | "umask" => {
                    bump(&mut slice, &mut reasons, "2", call.clone());
                }
                "execveat" | "stat" | "lstat" | "newfstatat" | "access" | "faccessat"
                | "faccessat2" | "readlink" | "readlinkat" | "lseek" | "pread64" | "getdents"
                | "getdents64" | "getcwd" | "chdir" | "statx" | "readv" | "preadv"
                | "close_range" | "getuid" | "geteuid" | "getgid" | "getegid" | "sysinfo"
                | "clock_gettime" | "fadvise64" | "madvise" | "mremap" => {
                    bump(&mut slice, &mut reasons, "3", call.clone());
                }
                "vfork" | "futex" | "futex_waitv" | "clock_getres" | "clock_nanosleep"
                | "nanosleep" | "sched_getaffinity" | "sched_setaffinity" | "getrusage"
                | "restart_syscall" | "membarrier" => {
                    bump(&mut slice, &mut reasons, "4", call.clone());
                }
                "rt_sigreturn" | "rt_sigsuspend" | "rt_sigtimedwait" | "rt_sigpending"
                | "rt_sigqueueinfo" | "rt_tgsigqueueinfo" | "setitimer" | "getitimer" | "alarm"
                | "timerfd_create" | "timerfd_settime" | "timerfd_gettime" | "epoll_create"
                | "epoll_create1" | "epoll_ctl" | "epoll_wait" | "epoll_pwait" | "epoll_pwait2"
                | "select" | "pselect6" | "eventfd" | "eventfd2" | "signalfd" | "signalfd4"
                | "getrlimit" | "setrlimit" | "getpgid" | "setpgid" | "getpgrp" | "getsid"
                | "setsid" | "pidfd_open" | "pidfd_send_signal" | "pidfd_getfd" | "times"
                | "pause" => {
                    bump(&mut slice, &mut reasons, "5", call.clone());
                }
                "mkdir" | "mkdirat" | "rmdir" | "unlink" | "unlinkat" | "rename" | "renameat"
                | "renameat2" | "symlink" | "symlinkat" | "link" | "linkat" | "chmod"
                | "fchmod" | "fchmodat" | "fchmodat2" | "chown" | "lchown" | "fchown"
                | "fchownat" | "truncate" | "ftruncate" | "utime" | "utimes" | "utimensat"
                | "futimesat" | "fsync" | "fdatasync" | "sync" | "syncfs" | "statfs"
                | "fstatfs" | "mknod" | "mknodat" | "fallocate" | "copy_file_range" | "splice"
                | "vmsplice" | "tee" | "sendfile" | "memfd_create" | "setxattr" | "lsetxattr"
                | "fsetxattr" | "getxattr" | "lgetxattr" | "fgetxattr" | "listxattr"
                | "llistxattr" | "flistxattr" | "removexattr" | "lremovexattr" | "fremovexattr"
                | "pwrite64" | "pwritev" | "pwritev2" | "preadv2" | "creat" | "msync"
                | "mincore" | "mlock" | "munlock" | "mlockall" | "munlockall" | "mlock2"
                | "sync_file_range" | "chroot" | "fchdir" | "flock" => {
                    bump(&mut slice, &mut reasons, "6", call.clone());
                }
                "getpriority" | "setpriority" | "setuid" | "setgid" | "setreuid" | "setregid"
                | "setresuid" | "setresgid" | "getresuid" | "getresgid" | "getgroups"
                | "setgroups" | "capget" | "capset" | "setfsuid" | "setfsgid" => {
                    bump(&mut slice, &mut reasons, "7", call.clone());
                }
                "adjtimex"
                | "clock_adjtime"
                | "cachestat"
                | "inotify_init"
                | "inotify_init1"
                | "inotify_add_watch"
                | "inotify_rm_watch"
                | "fanotify_init"
                | "fanotify_mark"
                | "io_uring_setup"
                | "io_uring_enter"
                | "io_uring_register"
                | "msgget"
                | "msgctl"
                | "msgsnd"
                | "msgrcv"
                | "semget"
                | "semctl"
                | "semop"
                | "semtimedop"
                | "shmget"
                | "shmctl"
                | "shmat"
                | "shmdt"
                | "seccomp"
                | "pkey_alloc"
                | "pkey_free"
                | "pkey_mprotect"
                | "name_to_handle_at"
                | "open_by_handle_at"
                | "ptrace"
                | "unshare"
                | "setns"
                | "mount"
                | "umount2"
                | "pivot_root"
                | "timer_create"
                | "timer_settime"
                | "timer_gettime"
                | "timer_delete"
                | "timer_getoverrun"
                | "mq_open"
                | "mq_unlink"
                | "mq_timedsend"
                | "mq_timedreceive"
                | "mq_notify"
                | "mq_getsetattr"
                | "memfd_secret"
                | "process_vm_readv"
                | "process_vm_writev"
                | "kcmp"
                | "bpf"
                | "perf_event_open"
                | "userfaultfd"
                | "landlock_create_ruleset"
                | "landlock_add_rule"
                | "landlock_restrict_self"
                | "reboot"
                | "syslog"
                | "settimeofday"
                | "clock_settime"
                | "acct"
                | "quotactl"
                | "swapon"
                | "swapoff"
                | "personality"
                | "modify_ldt"
                | "ioperm"
                | "iopl"
                | "kexec_load"
                | "kexec_file_load"
                | "init_module"
                | "finit_module"
                | "delete_module"
                | "add_key"
                | "request_key"
                | "keyctl"
                | "setdomainname"
                | "sethostname"
                | "vhangup"
                | "migrate_pages"
                | "move_pages"
                | "mbind"
                | "set_mempolicy"
                | "get_mempolicy"
                | "open_tree"
                | "move_mount"
                | "fsopen"
                | "fsconfig"
                | "fsmount"
                | "fspick"
                | "mount_setattr"
                | "statmount"
                | "listmount"
                | "io_cancel"
                | "io_setup"
                | "io_submit"
                | "io_getevents"
                | "io_destroy"
                | "sched_setattr"
                | "sched_getattr"
                | "sched_setparam"
                | "sched_getparam"
                | "sched_setscheduler"
                | "sched_getscheduler"
                | "sched_get_priority_max"
                | "sched_get_priority_min"
                | "sched_rr_get_interval" => {
                    bump(&mut slice, &mut reasons, "later", call.clone());
                }
                other => {
                    bump(
                        &mut slice,
                        &mut reasons,
                        "check by hand",
                        format!("unclassified syscall {other}"),
                    );
                }
            }
        }
        if reasons.is_empty() {
            reasons.push("2: startup calls (DESIGN.md §7)".to_owned());
        }
        reasons.sort();
        reasons.dedup();
        (slice.to_owned(), reasons)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "passes precomputed paths and build errors per worker"
    )]
    fn evaluate_probe(
        name: &str,
        work_dir: &Path,
        bin_src_dir: &Path,
        musl_bin_dir: &Path,
        dyn_bin_dir: &Path,
        build_err: Option<&str>,
        dyn_err: Option<&str>,
        is_vdso: bool,
        runs: usize,
    ) -> ProbeRow {
        let src = fs::read_to_string(bin_src_dir.join(format!("{name}.rs"))).unwrap_or_default();
        let has_arm_code = src.contains("aarch64");
        let arm_only = has_arm_code && src.contains("requires aarch64");

        if let Some(err) = build_err {
            return ProbeRow {
                name: name.to_owned(),
                build_ok: false,
                build_err: err.to_owned(),
                calls: BTreeMap::new(),
                slice: "check by hand".to_owned(),
                slice_reasons: vec!["build failed".to_owned()],
                repeatable: false,
                exit_codes: Vec::new(),
                diff_lines: Vec::new(),
                dynamic_run: None,
                pid1_rc: None,
                pid1_diff: Vec::new(),
                needs: if arm_only {
                    vec!["aarch64".to_owned()]
                } else {
                    Vec::new()
                },
                action: if CARRICK_INTERNALS.contains(&name) {
                    "leave".to_owned()
                } else {
                    "change".to_owned()
                },
                reason: format!("build failed: {err}"),
                category: String::new(),
                note: String::new(),
                arm_only,
                has_arm_code,
                lines: 0,
                output_digest: String::new(),
            };
        }

        let exe = musl_bin_dir.join(name);
        let trace_cwd = unique_cwd(work_dir, "trace");
        let trace_file = trace_cwd.join("trace.log");
        let tr = run_with_timeout(
            isolated_cmd(&trace_cwd, &exe, Some(&trace_file), PidMode::Regular),
            STRACE_TIMEOUT,
        );
        let trace_text = fs::read_to_string(&trace_file).unwrap_or_else(|e| {
            panic!(
                "{name}: failed to read trace {} (exit={}, stderr={:?}): {e}",
                trace_file.display(),
                tr.code,
                tr.stderr.trim()
            )
        });
        let _ = fs::remove_dir_all(&trace_cwd);
        validate_trace(&trace_text).unwrap_or_else(|e| {
            panic!(
                "{name}: invalid trace (exit={}, stderr={:?}): {e}",
                tr.code,
                tr.stderr.trim()
            )
        });
        let info = parse_strace(&trace_text, tr.code == -999);

        let (mut slice, mut slice_reasons) = classify_slice(&info);
        if info.timed_out {
            slice = "check by hand".to_owned();
            slice_reasons.push("strace timed out".to_owned());
        }

        let (repeatable, exit_codes, diff_lines, lines, sample_err, digest, ref_stdout) =
            run_many(work_dir, &exe, runs);

        let (pid1_rc, pid1_diff) = if exit_codes != [-999] {
            let p1_cwd = unique_cwd(work_dir, "pid1");
            let p1 = run_with_timeout(
                isolated_cmd(&p1_cwd, &exe, None, PidMode::Pid1),
                RUN_TIMEOUT,
            );
            let _ = fs::remove_dir_all(&p1_cwd);
            let p1_diff = diff_stdout(&ref_stdout, &p1.stdout);
            if p1.code != exit_codes[0] || exit_codes.len() != 1 || !p1_diff.is_empty() {
                (Some(p1.code), p1_diff)
            } else {
                (None, Vec::new())
            }
        } else {
            (None, Vec::new())
        };

        let dynamic_run = if is_vdso {
            if let Some(err) = dyn_err {
                Some(DynamicResult {
                    exit_codes: Vec::new(),
                    repeatable: false,
                    diff_lines: Vec::new(),
                    lines: 0,
                    sample_err: format!("dynamic build failed: {err}"),
                })
            } else {
                let dexe = dyn_bin_dir.join(name);
                let (drep, dcodes, ddiff, dlines, derr, _, _) = run_many(work_dir, &dexe, runs);
                Some(DynamicResult {
                    exit_codes: dcodes,
                    repeatable: drep,
                    diff_lines: ddiff,
                    lines: dlines,
                    sample_err: derr,
                })
            }
        } else {
            None
        };

        let mut needs = Vec::new();
        if arm_only {
            needs.push("aarch64".to_owned());
        }
        if info.needs_proc {
            needs.push("/proc".to_owned());
        }
        if info.needs_sys {
            needs.push("/sys".to_owned());
        }
        if info.needs_dev_pty {
            needs.push("/dev/pts".to_owned());
        }
        if info.needs_net_inet {
            needs.push("network".to_owned());
        }
        if is_vdso {
            needs.push("dynamic libc (vDSO)".to_owned());
        }
        if sample_err.contains("non-loopback IPv4") {
            needs.push("non-loopback IPv4".to_owned());
        }
        if (info.counts.contains_key("clone") || info.counts.contains_key("clone3"))
            && info.clone_flags.iter().any(|a| a.contains("CLONE_THREAD"))
        {
            needs.push("multi-thread".to_owned());
        }

        let (action, reason) = if name.starts_with("perf_") {
            ("leave", "benchmark (perf_*)".to_owned())
        } else if CARRICK_INTERNALS.contains(&name) {
            ("leave", "old carrick internal (carrier window)".to_owned())
        } else if !repeatable {
            (
                "change",
                format!(
                    "output varies across {runs} isolated runs: {:?}",
                    diff_lines
                ),
            )
        } else if exit_codes != [0] {
            if sample_err.is_empty() {
                (
                    "change",
                    format!("exits {exit_codes:?} under isolated static musl"),
                )
            } else {
                ("change", format!("exits {exit_codes:?}: {sample_err}"))
            }
        } else if arm_only {
            ("keep", "aarch64-only probe".to_owned())
        } else {
            ("keep", String::new())
        };

        ProbeRow {
            name: name.to_owned(),
            build_ok: true,
            build_err: String::new(),
            calls: info.counts,
            slice,
            slice_reasons,
            repeatable,
            exit_codes,
            diff_lines,
            dynamic_run,
            pid1_rc,
            pid1_diff,
            needs,
            action: action.to_owned(),
            reason,
            category: String::new(),
            note: String::new(),
            arm_only,
            has_arm_code,
            lines,
            output_digest: digest,
        }
    }

    fn mark_exact_source_duplicates(bin_src_dir: &Path, rows: &mut [ProbeRow]) {
        let mut first_seen: BTreeMap<String, String> = BTreeMap::new();
        for row in rows.iter_mut() {
            if row.action == "leave" {
                continue;
            }
            let Ok(bytes) = fs::read(bin_src_dir.join(format!("{}.rs", row.name))) else {
                continue;
            };
            let sha = carrick_ladder::native::sha256_hex(&bytes);
            if let Some(orig) = first_seen.get(&sha) {
                row.action = "leave".to_owned();
                row.reason = format!("exact source duplicate of {orig}");
            } else {
                first_seen.insert(sha, row.name.clone());
            }
        }
    }

    fn render_markdown(report: &Report, path: &Path) {
        let out = render_markdown_string(report);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create markdown parent dir");
        }
        let mut f = fs::File::create(path).expect("create markdown");
        f.write_all(out.as_bytes()).expect("write markdown");
    }

    fn render_markdown_string(report: &Report) -> String {
        let baseline: BTreeSet<&str> = report.baseline_calls.iter().map(String::as_str).collect();
        let mut out = String::new();
        out.push_str("# Linux test programs (from `origin/main:conformance-probes/`)\n\n");
        out.push_str(&format!(
            "Generated by `cargo run -p carrick-ladder --bin sort_probes` on `{}` (kernel `{}`, paging `{}`), target `{}` (dynamic vDSO fallback `{}`), **{} runs per probe** ({} sequential + {} parallel, each in its own user/mount/network namespace with a fresh `/tmp`, fresh `/dev/shm`, and `lo` up), plus one PID-1 check (`--pid --fork --mount-proc`).\n\n",
            report.arch,
            if report.kernel.is_empty() {
                "unknown"
            } else {
                &report.kernel
            },
            if report.paging.is_empty() {
                "unknown"
            } else {
                &report.paging
            },
            report.target,
            report.dynamic_target,
            report.runs_per_probe,
            report.runs_per_probe / 2,
            report.runs_per_probe - report.runs_per_probe / 2
        ));
        out.push_str("Machine-readable data lives in `crates/carrick-ladder/native/linux-tests.json`; manual slice decisions and notes live in `crates/carrick-ladder/native/linux-tests-notes.json`; re-render with `--render-only`.\n\n");
        out.push_str(
            "Startup calls from static musl + Rust `std` (omitted from each row's `Extra calls`): ",
        );
        out.push_str(
            &report
                .baseline_calls
                .iter()
                .map(|c| format!("`{c}`"))
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push_str(".\n\n");

        let mut by_slice: BTreeMap<&str, usize> = BTreeMap::new();
        let mut by_action: BTreeMap<&str, usize> = BTreeMap::new();
        for p in &report.probes {
            *by_slice.entry(p.slice.as_str()).or_insert(0) += 1;
            *by_action.entry(p.action.as_str()).or_insert(0) += 1;
        }
        out.push_str("## Summary\n\n");
        out.push_str("Slice 1 answers only `write` and `exit_group` (`DESIGN.md` 7), so none of these programs fit there: programs making only static-musl startup calls start at slice 2. Every former `check by hand` row is resolved by `crates/carrick-ladder/native/linux-tests-notes.json`.\n\n");
        out.push_str("| Slice | Count |\n|---|---:|\n");
        for s in ["1", "2", "3", "4", "5", "6", "7", "8", "later"] {
            out.push_str(&format!(
                "| {s} | {} |\n",
                by_slice.get(s).copied().unwrap_or(0)
            ));
        }
        if let Some(&c) = by_slice.get("check by hand") {
            out.push_str(&format!("| check by hand | {c} |\n"));
        }
        out.push_str("\n| Action | Count |\n|---|---:|\n");
        for a in ["keep", "change", "leave"] {
            out.push_str(&format!(
                "| {a} | {} |\n",
                by_action.get(a).copied().unwrap_or(0)
            ));
        }

        let peer_rows: Vec<&ProbeRow> = report
            .probes
            .iter()
            .filter(|p| p.category == "peer")
            .collect();
        out.push_str(&format!(
            "\n## Needs a peer, second container, or harness ({} programs, moved to `later`)\n\n",
            peer_rows.len()
        ));
        out.push_str("| Program | Exit | Needs | Note |\n|---|---|---|---|\n");
        for p in peer_rows {
            let needs = if p.needs.is_empty() {
                "—".to_owned()
            } else {
                p.needs.join(", ")
            };
            out.push_str(&format!(
                "| `{}` | `{:?}` | {} | {} |\n",
                p.name,
                p.exit_codes,
                needs,
                p.note.replace('|', "\\|")
            ));
        }

        let linux_rows: Vec<&ProbeRow> = report
            .probes
            .iter()
            .filter(|p| p.category == "linux")
            .collect();
        out.push_str(&format!(
            "\n## Other non-zero exits and timeouts on real Linux ({} programs)\n\n",
            linux_rows.len()
        ));
        out.push_str(
            "| Program | Slice | Exit | What it does on real Linux |\n|---|---|---|---|\n",
        );
        for p in linux_rows {
            out.push_str(&format!(
                "| `{}` | {} | `{:?}` | {} |\n",
                p.name,
                p.slice,
                p.exit_codes,
                p.note.replace('|', "\\|")
            ));
        }

        let pid1_rows: Vec<&ProbeRow> = report
            .probes
            .iter()
            .filter(|p| p.pid1_rc.is_some())
            .collect();
        out.push_str(&format!(
            "\n## Differs when run as PID 1 (`--pid --fork --mount-proc`, {} programs)\n\n",
            pid1_rows.len()
        ));
        if pid1_rows.is_empty() {
            out.push_str("*(none)*\n");
        } else {
            out.push_str("| Program | Slice | Non-PID-1 exit | PID-1 exit | Diff keys |\n|---|---|---|---|---|\n");
            for p in pid1_rows {
                let diff = if p.pid1_diff.is_empty() {
                    "—".to_owned()
                } else {
                    p.pid1_diff.join(", ")
                };
                out.push_str(&format!(
                    "| `{}` | {} | `{:?}` | `{}` | {} |\n",
                    p.name,
                    p.slice,
                    p.exit_codes,
                    p.pid1_rc.unwrap_or_default(),
                    diff
                ));
            }
        }

        for sl in ["2", "3"] {
            let list: Vec<&str> = report
                .probes
                .iter()
                .filter(|p| p.slice == sl && p.action != "leave")
                .map(|p| p.name.as_str())
                .collect();
            out.push_str(&format!(
                "\n## Slice {sl} query ({} programs)\n\n",
                list.len()
            ));
            if list.is_empty() {
                out.push_str("*(none)*\n");
            } else {
                out.push_str(
                    &list
                        .iter()
                        .map(|n| format!("`{n}`"))
                        .collect::<Vec<_>>()
                        .join(", "),
                );
                out.push('\n');
            }
        }

        out.push_str("\n## All programs\n\n");
        out.push_str("| Program | Extra calls | Slice | Repeatable | Dynamic (vDSO) | PID 1 | Needs | Action | Reason |\n");
        out.push_str("|---|---|---|---|---|---|---|---|---|\n");
        for p in &report.probes {
            let extra: Vec<&str> = p
                .calls
                .keys()
                .map(String::as_str)
                .filter(|c| !baseline.contains(c))
                .collect();
            let calls = if extra.is_empty() {
                "*(baseline)*".to_owned()
            } else {
                extra
                    .iter()
                    .map(|c| format!("`{c}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let rep = if !p.build_ok {
                "build failed".to_owned()
            } else if p.repeatable {
                format!("yes (rc={:?})", p.exit_codes)
            } else {
                format!(
                    "no (rc={:?}; diff: {})",
                    p.exit_codes,
                    p.diff_lines.join(", ")
                )
            };
            let dyn_s = match &p.dynamic_run {
                None => "—".to_owned(),
                Some(d) if d.exit_codes.is_empty() => format!("build failed ({})", d.sample_err),
                Some(d) if d.repeatable => format!("yes (rc={:?})", d.exit_codes),
                Some(d) => format!(
                    "no (rc={:?}; diff: {})",
                    d.exit_codes,
                    d.diff_lines.join(", ")
                ),
            };
            let pid1_s = match p.pid1_rc {
                None if !p.build_ok || p.exit_codes == [-999] => "—".to_owned(),
                None => "same".to_owned(),
                Some(rc) if p.pid1_diff.is_empty() => format!("rc={rc}"),
                Some(rc) => format!("rc={rc}; diff: {}", p.pid1_diff.join(", ")),
            };
            let needs = if p.needs.is_empty() {
                "—".to_owned()
            } else {
                p.needs.join(", ")
            };
            let reason = if !p.note.is_empty() {
                p.note.replace('|', "\\|")
            } else if !p.reason.is_empty() {
                p.reason.replace('|', "\\|")
            } else if !p.slice_reasons.is_empty() && p.slice == "check by hand" {
                p.slice_reasons.join("; ")
            } else {
                "—".to_owned()
            };
            out.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                p.name, calls, p.slice, rep, dyn_s, pid1_s, needs, p.action, reason
            ));
        }
        out
    }

    fn print_summary(report: &Report) {
        let mut by_slice: BTreeMap<&str, usize> = BTreeMap::new();
        let mut by_action: BTreeMap<&str, usize> = BTreeMap::new();
        for p in &report.probes {
            *by_slice.entry(p.slice.as_str()).or_insert(0) += 1;
            *by_action.entry(p.action.as_str()).or_insert(0) += 1;
        }
        eprintln!("TOTAL={}", report.probes.len());
        eprintln!("SLICES={by_slice:?}");
        eprintln!("ACTIONS={by_action:?}");
    }

    #[test]
    fn empty_or_unexeced_trace_is_rejected() {
        assert!(validate_trace("").is_err());
        assert!(validate_trace("   \n").is_err());
        assert!(validate_trace("write(1, \"hi\", 2) = 2\n").is_err());
        assert!(validate_trace("execve(\"/bin/missing\", [\"x\"], 0) = -1 ENOENT\n").is_err());
        assert!(validate_trace("execve(\"/bin/ok\", [\"x\"], 0) = 0\nexit_group(0) = ?\n").is_ok());
        assert!(
            validate_trace(
                "execve(\"/bin/ok\", [\"x\"], 0 <unfinished ...>\n[pid 2] <... execve resumed>) = 0\n"
            )
            .is_ok()
        );
    }

    #[test]
    fn parse_strace_reads_mmap_poll_and_sigaction_arguments() {
        let base = concat!(
            "execve(\"/p\", [\"/p\"], 0) = 0\n",
            "poll([{fd=0, events=0}], 1, 0) = 0 (Timeout)\n",
            "rt_sigaction(SIGPIPE, {sa_handler=SIG_IGN, sa_mask=[]}, NULL, 8) = 0\n",
            "rt_sigaction(SIGSEGV, {sa_handler=0x1000, sa_mask=[]}, NULL, 8) = 0\n",
            "rt_sigaction(SIGBUS, {sa_handler=0x1000, sa_mask=[]}, NULL, 8) = 0\n",
            "execve(\"/p\", [\"/p\", \"2\"], 0) = 0\n",
            "poll([{fd=0, events=0}], 1, 0) = 0 (Timeout)\n",
            "rt_sigaction(SIGSEGV, {sa_handler=0x2000, sa_mask=[]}, NULL, 8) = 0\n",
            "rt_sigaction(SIGBUS, {sa_handler=0x2000, sa_mask=[]}, NULL, 8) = 0\n",
        );
        let (sl, _) = classify_slice(&parse_strace(base, false));
        assert_eq!(
            sl, "3",
            "two execves with startup poll/sigaction stay in slice 3"
        );

        let shared = format!(
            "{base}mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0) = 0x1000\n"
        );
        assert!(parse_strace(&shared, false).has_mmap_shared);

        let waits = format!("{base}poll([{{fd=3, events=POLLIN}}], 1, -1) = 1\n");
        assert_eq!(classify_slice(&parse_strace(&waits, false)).0, "5");

        let handler = format!(
            "{base}rt_sigaction(SIGUSR1, {{sa_handler=0x3000, sa_mask=[]}}, NULL, 8) = 0\n"
        );
        assert_eq!(classify_slice(&parse_strace(&handler, false)).0, "5");
    }

    #[test]
    fn checked_in_report_notes_and_page_hold_together() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let base = manifest.join("native");
        let text = fs::read_to_string(base.join("linux-tests.json")).expect("read data JSON");
        let raw: Report = serde_json::from_str(&text).expect("parse data JSON");
        assert_eq!(
            raw.probes.iter().filter(|p| p.slice == "1").count(),
            0,
            "checked-in linux-tests.json must have no slice 1 rows"
        );
        assert_eq!(
            raw.probes
                .iter()
                .filter(|p| p.slice == "check by hand")
                .count(),
            0,
            "checked-in linux-tests.json must have no check by hand rows"
        );
        let notes = load_notes(&base.join("linux-tests-notes.json"));
        let before: Vec<_> = raw
            .probes
            .iter()
            .map(|p| {
                (
                    p.name.as_str(),
                    p.slice.as_str(),
                    p.action.as_str(),
                    p.needs.clone(),
                )
            })
            .collect();
        let mut applied = raw.clone();
        apply_notes(&mut applied.probes, &notes, true);
        let after: Vec<_> = applied
            .probes
            .iter()
            .map(|p| {
                (
                    p.name.as_str(),
                    p.slice.as_str(),
                    p.action.as_str(),
                    p.needs.clone(),
                )
            })
            .collect();
        assert_eq!(
            before, after,
            "linux-tests.json disagrees with linux-tests-notes.json; re-run sort_probes --reapply-notes"
        );
        for p in &applied.probes {
            let overridden = notes.get(&p.name).is_some_and(|n| n.slice.is_some());
            if !overridden && !p.slice_reasons.is_empty() {
                let max_reason = p
                    .slice_reasons
                    .iter()
                    .filter_map(|r| r.split_once(':').map(|(s, _)| slice_rank(s.trim())))
                    .max()
                    .unwrap_or(2);
                assert_eq!(
                    slice_rank(&p.slice),
                    max_reason,
                    "{}: slice {:?} disagrees with slice_reasons {:?}",
                    p.name,
                    p.slice,
                    p.slice_reasons
                );
            }
            if matches!(p.slice.as_str(), "2" | "3") && p.action != "leave" {
                assert!(p.build_ok, "query row {} did not build", p.name);
                assert_eq!(
                    p.exit_codes,
                    vec![0],
                    "query row {} exited {:?}",
                    p.name,
                    p.exit_codes
                );
                assert!(
                    !p.name.contains("vdso") && !p.needs.iter().any(|n| n.contains("vDSO")),
                    "query row {} depends on vDSO",
                    p.name
                );
                if p.has_arm_code {
                    assert!(
                        !p.note.is_empty(),
                        "query row {} has arm64 code without a note confirming it was read",
                        p.name
                    );
                }
            }
        }
        let page_path = manifest.join("../../docs/design/linux-tests.md");
        let page = fs::read_to_string(&page_path).expect("read linux-tests.md");
        let rendered = render_markdown_string(&applied);
        assert_eq!(
            page, rendered,
            "docs/design/linux-tests.md is out of sync with data and notes; re-run sort_probes --render-only"
        );
    }

    #[test]
    fn run_with_timeout_kills_process_group_and_returns_on_grandchild_pipe() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 30 & wait"]);
        let start = Instant::now();
        let res = run_with_timeout(cmd, Duration::from_millis(200));
        let elapsed = start.elapsed();
        assert_eq!(res.code, -999, "expected timeout code, got {res:?}");
        assert!(
            elapsed < Duration::from_secs(5),
            "run_with_timeout waited on grandchild pipe for {elapsed:?}"
        );
    }
}
