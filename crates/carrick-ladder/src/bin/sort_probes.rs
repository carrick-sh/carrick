//! Sorts the test programs of the old carrick (`conformance-probes/` on `old`) by the first slice of
//! `docs/design/DESIGN.md` that has every call and every file they use.
//!
//! It builds each program, traces it once, and runs it many times in a container. What it measures goes to
//! `linux-tests.json`. What a person decided stays in `linux-tests-notes.json`. `docs/design/linux-tests.md` shows both.
//!
//! Linux only. It needs Docker, `strace`, and a clean checkout of `old` for `--probes`, not under `/tmp`:
//!
//! ```text
//! cargo run --release -p carrick-ladder --bin sort_probes -- --probes ../old/conformance-probes
//! ```
//!
//! | Option | |
//! |---|---|
//! | `--only NAME,NAME` | Measure only these again, and keep the other rows |
//! | `--render-only` | Write the page again, after a note or `DESIGN.md` has changed |
//! | `--compare-with COMMIT` | Say which programs have changed on `old` since the last run, and fail if any has |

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
    #[cfg(test)]
    use carrick_ladder::folder::Folder;
    use serde::{Deserialize, Serialize};
    use std::{
        collections::{BTreeMap, BTreeSet},
        env, fs,
        io::Read,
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
    /// The exit code of a run that we had to stop.
    const TIMED_OUT: i32 = -999;
    const STRACE_TIMEOUT: Duration = Duration::from_secs(20);
    const BUILD_BATCH: usize = 64;
    /// Maximum stdout size stored inline next to `output_digest` in `linux-tests.json`.
    const MAX_INLINE_OUTPUT_BYTES: usize = 64 * 1024;
    const FIXED_HOSTNAME: &str = "carrick";
    const FIXED_PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";
    const FIXED_GROUP: &str = "root:x:0:\nnogroup:x:65534:\n";
    const FIXED_HOSTS: &str = "127.0.0.1 localhost\n127.0.1.1 carrick\n::1 localhost\n";
    const FIXED_NSSWITCH: &str = "hosts: files dns\n";
    const FIXED_RESOLV_CONF: &str = "nameserver 192.0.2.1\n";
    /// An address that nobody has (RFC 5737).
    const FIXED_DNS: &str = "192.0.2.1";
    /// Docker would give its own daemon's limits.
    const LIMITS: [&str; 15] = [
        "core=0:-1",
        "cpu=-1",
        "data=-1",
        "fsize=-1",
        "locks=-1",
        "memlock=8388608",
        "msgqueue=819200",
        "nice=0",
        "nofile=1024:524288",
        "nproc=-1",
        "rss=-1",
        "rtprio=0",
        "rttime=-1",
        "sigpending=65536",
        "stack=8388608:-1",
    ];
    /// The table "The files under `/proc`, `/sys` and `/dev`" in it is what this sorts files by.
    const DESIGN: &str = include_str!("../../../../docs/design/DESIGN.md");
    const ROOTFS_HELPER_BINS: &[&str] = &["/bin/sh", "/bin/true", "/bin/sleep"];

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

    /// The slice of a program that a person has to look at.
    const BY_HAND: &str = "check by hand";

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

    /// What a person decided about a program.
    #[derive(Clone, Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ProbeNote {
        #[serde(default)]
        slice: Option<String>,
        /// Why `slice` may come before the slice that the trace asks for. Without this, that is an error.
        #[serde(default)]
        lowers: Option<String>,
        #[serde(default)]
        action: Option<String>,
        #[serde(default)]
        needs: Vec<String>,
        #[serde(default)]
        category: Option<String>,
        /// What it's called here, if a program of ours has its old name already.
        #[serde(default)]
        called: Option<String>,
        note: String,
    }

    /// What was measured of a program. No note changes it.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct ProbeRow {
        name: String,
        build_ok: bool,
        build_err: String,
        calls: BTreeMap<String, u64>,
        /// Those under `/proc`, `/sys` and `/dev` that a call of it named.
        files: Vec<String>,
        /// Which slice each of its calls asks for: `SLICE: call`.
        slice_reasons: Vec<String>,
        repeatable: bool,
        exit_codes: Vec<i32>,
        diff_lines: Vec<String>,
        dynamic_run: Option<DynamicResult>,
        needs: Vec<String>,
        action: String,
        reason: String,
        arm_only: bool,
        has_arm_code: bool,
        lines: usize,
        output_digest: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<String>,
    }

    /// A program as the page shows it: what was measured, with the note on top.
    #[derive(Clone, Debug)]
    struct Sorted<'a> {
        row: &'a ProbeRow,
        /// Its name here. On `old` it's the row's.
        name: &'a str,
        slice: &'a str,
        action: &'a str,
        needs: Vec<&'a str>,
        category: &'a str,
        note: &'a str,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct Report {
        /// The commit of `old` whose programs these are.
        commit: String,
        arch: String,
        kernel: String,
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
        ioctl_cmds: Vec<(String, bool)>,
        /// It opens files that aren't in [`Self::files`].
        opens: bool,
        open_writes: bool,
        has_mmap_shared: bool,
        poll_waits: bool,
        sigsegv_handlers: u64,
        sigbus_handlers: u64,
        other_signal_handler: bool,
        successful_execves: u64,
        files: BTreeSet<String>,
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
                opens: false,
                open_writes: false,
                has_mmap_shared: false,
                poll_waits: false,
                sigsegv_handlers: 0,
                sigbus_handlers: 0,
                other_signal_handler: false,
                successful_execves: 0,
                files: BTreeSet::new(),
                needs_net_inet: false,
                needs_net_later: false,
                timed_out: false,
            }
        }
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
        compare_with: Option<String>,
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
        let mut compare_with = None;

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
                "--compare-with" => compare_with = Some(it.next().expect("--compare-with value")),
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
            compare_with,
        }
    }

    fn resolve_with_ancestor(path: &Path) -> PathBuf {
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        };
        let mut tail = Vec::new();
        let mut cur = abs.as_path();
        while !cur.exists() {
            match (cur.file_name(), cur.parent()) {
                (Some(name), Some(parent)) => {
                    tail.push(name.to_os_string());
                    cur = parent;
                }
                _ => return abs,
            }
        }
        let mut base = fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
        for part in tail.into_iter().rev() {
            base.push(part);
        }
        base
    }

    fn check_outside_tmp(path: &Path, label: &str) -> Result<(), String> {
        let resolved = resolve_with_ancestor(path);
        if resolved.starts_with("/tmp") {
            return Err(format!(
                "{label} ({}) must not live under /tmp because the mount namespace replaces /tmp with an empty tmpfs",
                resolved.display()
            ));
        }
        Ok(())
    }

    fn assert_outside_tmp(path: &Path, label: &str) {
        if let Err(err) = check_outside_tmp(path, label) {
            panic!("{err}");
        }
    }

    fn load_notes(path: &Path) -> BTreeMap<String, ProbeNote> {
        let text = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("read notes {}: {e}", path.display()));
        serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("parse notes {}: {e}", path.display()))
    }

    /// Puts the notes on top of what was measured.
    fn sort<'a>(
        rows: &'a [ProbeRow],
        notes: &'a BTreeMap<String, ProbeNote>,
    ) -> Result<Vec<Sorted<'a>>, String> {
        let names: BTreeSet<&str> = rows.iter().map(|row| row.name.as_str()).collect();
        let mut new_names = BTreeSet::new();
        for (name, note) in notes {
            if !names.contains(name.as_str()) {
                return Err(format!("{name}: there is a note, and no such program"));
            }
            if let Some(called) = &note.called
                && (names.contains(called.as_str()) || !new_names.insert(called))
            {
                return Err(format!("{name}: another one is called {called} too"));
            }
        }
        let sorted = rows.iter().map(|row| sort_row(row, notes.get(&row.name)));
        let (sorted, wrong): (Vec<_>, Vec<_>) = sorted.partition(Result::is_ok);
        if !wrong.is_empty() {
            let wrong: Vec<String> = wrong.into_iter().filter_map(Result::err).collect();
            return Err(wrong.join("\n"));
        }
        Ok(sorted.into_iter().flatten().collect())
    }

    fn sort_row<'a>(row: &'a ProbeRow, note: Option<&'a ProbeNote>) -> Result<Sorted<'a>, String> {
        let name = &row.name;
        for file in &row.files {
            if slice_of_file(file).is_none() {
                return Err(format!(
                    "{name} uses {file}, and DESIGN.md's table of files doesn't have it"
                ));
            }
        }
        let calls = row
            .slice_reasons
            .iter()
            .filter_map(|reason| Some(reason.split_once(':')?.0));
        let files = row.files.iter().filter_map(|file| slice_of_file(file));
        let asked: Vec<&str> = calls.chain(files).collect();
        // What the tool couldn't decide, a note may. What it did decide is another matter.
        let needed = asked
            .iter()
            .copied()
            .filter(|slice| *slice != BY_HAND)
            .max_by_key(|slice| slice_rank(slice))
            .unwrap_or("2");
        let mut sorted = Sorted {
            row,
            name,
            slice: if asked.contains(&BY_HAND) {
                BY_HAND
            } else {
                needed
            },
            action: &row.action,
            needs: row.needs.iter().map(String::as_str).collect(),
            category: "",
            note: "",
        };
        if let Some(note) = note {
            if let Some(slice) = &note.slice {
                let lower = slice_rank(slice) < slice_rank(needed);
                match &note.lowers {
                    None if lower => {
                        return Err(format!(
                            "{name}: its note says slice {slice}, but it needs slice {needed}: {:?} {:?}. If the note is \
                             right, it has to say why in \"lowers\"",
                            row.slice_reasons, row.files
                        ));
                    }
                    Some(_) if !lower => {
                        return Err(format!(
                            "{name}: its note has \"lowers\", but slice {slice} is not before slice {needed}"
                        ));
                    }
                    _ => {}
                }
                sorted.slice = slice;
            }
            if let Some(action) = &note.action {
                sorted.action = action;
            }
            for need in &note.needs {
                if !sorted.needs.contains(&need.as_str()) {
                    sorted.needs.push(need);
                }
            }
            sorted.category = note.category.as_deref().unwrap_or_default();
            sorted.note = &note.note;
            sorted.name = note.called.as_deref().unwrap_or(name);
        }
        if sorted.slice == BY_HAND {
            return Err(format!(
                "{name}: somebody has to look, and write a note: {:?}",
                row.slice_reasons
            ));
        }
        if row.build_ok
            && sorted.action != "leave"
            && row.exit_codes != [0]
            && sorted.category.is_empty()
        {
            return Err(format!(
                "{name}: it ended with {:?}, so its note needs a category, \"peer\" or \"linux\"",
                row.exit_codes
            ));
        }
        Ok(sorted)
    }

    /// What a table says after the line that has `title`: the first column, without its stars, and the names in the last.
    fn table<'a>(text: &'a str, title: &str) -> Vec<(&'a str, Vec<&'a str>)> {
        let lines = text
            .lines()
            .skip_while(|line| !line.contains(title))
            .skip(1);
        let mut rows = lines
            .skip_while(|line| !line.starts_with('|'))
            .take_while(|line| line.starts_with('|'));
        // Its head, and the line under it.
        assert!(rows.nth(1).is_some(), "DESIGN.md has no table {title:?}");
        rows.map(|line| {
            let mut cells = line.trim_matches('|').split('|');
            let first = cells.next().unwrap_or_default().trim().trim_matches('*');
            let last = cells.next_back().unwrap_or_default();
            // What stands between two marks.
            (first, last.split('`').skip(1).step_by(2).collect())
        })
        .collect()
    }

    /// The slice that brings a file under `/proc`, `/sys` or `/dev`. `DESIGN.md` has the list.
    fn slice_of_file(file: &str) -> Option<&'static str> {
        table(DESIGN, "**The files under")
            .into_iter()
            .find_map(|(slice, files)| files.contains(&file).then_some(slice))
    }

    /// Which programs differ between two commits of `old`, with git's letter for what happened to each.
    fn changed_programs(repository: &Path, from: &str, to: &str) -> Result<String, String> {
        let out = Command::new("git")
            .arg("-C")
            .arg(repository)
            .args(["diff", "--name-status", "--no-renames", from, to, "--"])
            .args(
                ["src", "Cargo.toml", "Cargo.lock"]
                    .map(|part| format!(":/conformance-probes/{part}")),
            )
            .output()
            .map_err(|why| format!("git: {why}"))?;
        if !out.status.success() {
            return Err(format!(
                "git: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// The commit that `folder` has checked out. Its programs must be exactly that commit's.
    fn commit_of(folder: &Path) -> String {
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(folder)
                .args(args)
                .output();
            let out = out.unwrap_or_else(|why| panic!("run git: {why}"));
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        let changed = git(&[
            "status",
            "--porcelain",
            "--",
            "src",
            "Cargo.toml",
            "Cargo.lock",
        ]);
        assert_eq!(
            changed,
            "",
            "{} has changes that no commit has",
            folder.display()
        );
        git(&["rev-parse", "HEAD"])
    }

    fn read_report(path: &Path) -> Report {
        let text =
            fs::read_to_string(path).unwrap_or_else(|why| panic!("{}: {why}", path.display()));
        serde_json::from_str(&text).unwrap_or_else(|why| panic!("{}: {why}", path.display()))
    }

    pub fn main() {
        let args = parse_args();
        let notes = load_notes(&args.notes_path);
        if let Some(commit) = &args.compare_with {
            let sorted = read_report(&args.data_path).commit;
            match changed_programs(Path::new("."), &sorted, commit) {
                Ok(changed) if changed.is_empty() => {
                    println!("Nothing has changed since {sorted}.")
                }
                Ok(changed) => {
                    eprint!(
                        "These have changed since {sorted}, and must be sorted again:\n{changed}"
                    );
                    std::process::exit(1);
                }
                Err(why) => panic!("{why}"),
            }
            return;
        }
        if args.render_only {
            finish(&read_report(&args.data_path), &notes, &args.markdown_path);
            return;
        }

        assert_outside_tmp(&args.probes_dir, "probes directory");
        assert_outside_tmp(&args.work_dir, "work directory");
        fs::create_dir_all(&args.work_dir).expect("create work directory");
        let commit = commit_of(&args.probes_dir);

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
        // The rows that this run doesn't measure.
        let mut rows = Vec::new();
        if let Some(only) = &args.only {
            for name in only {
                assert!(names.contains(name), "there is no program {name}");
            }
            names.retain(|n| only.contains(n));
            let before = read_report(&args.data_path);
            assert_eq!(
                before.commit, commit,
                "the other rows are from another commit: sort them all"
            );
            rows = before.probes;
            rows.retain(|row| !only.contains(&row.name));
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
        let place = |folder: &str, bin_dir: &Path, names: &mut dyn Iterator<Item = &String>| {
            let bins: Vec<PathBuf> = names.map(|name| bin_dir.join(name)).collect();
            Linux::new(prepare_rootfs(&args.work_dir.join(folder), &bins))
        };
        let mut built = names.iter().filter(|name| !build_errs.contains_key(*name));
        let linux = Arc::new(place("rootfs-static", &musl_bin_dir, &mut built));
        let mut built = vdso_names
            .iter()
            .filter(|name| !dyn_errs.contains_key(*name));
        let dynamic = Arc::new(place("rootfs-dynamic", &dyn_bin_dir, &mut built));
        let vdso_set: BTreeSet<String> = vdso_names.into_iter().collect();

        let total = names.len();
        let names_arc = Arc::new(names);
        let workers = 4.min(total.max(1));
        let next_idx = Arc::new(AtomicU64::new(0));
        let work_dir_arc = Arc::new(args.work_dir.clone());
        let mut handles = Vec::new();
        for _ in 0..workers {
            let names = names_arc.clone();
            let next_idx = next_idx.clone();
            let work_dir = work_dir_arc.clone();
            let linux = linux.clone();
            let dynamic = dynamic.clone();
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
                        &linux,
                        &dynamic,
                        &bin_src_dir,
                        build_errs.get(name).map(String::as_str),
                        dyn_errs.get(name).map(String::as_str),
                        vdso_set.contains(name),
                        runs,
                    );
                    eprintln!(
                        "[{:3}/{total}] {:32} act={:<6} rep={} rc={:?}",
                        i + 1,
                        row.name,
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

        let kernel = carrick_ladder::native::linux_kernel_release()
            .unwrap_or_else(|e| format!("unknown ({e})"));
        let paging = detect_paging_label();
        let report = Report {
            commit,
            arch: env::consts::ARCH.to_owned(),
            kernel,
            paging,
            target: args.target,
            dynamic_target: args.dynamic_target,
            runs_per_probe: args.runs,
            baseline_calls: BASELINE_CALLS.iter().map(|s| (*s).to_owned()).collect(),
            probes: rows,
        };
        write_report(&report, &args.data_path);
        finish(&report, &notes, &args.markdown_path);
        let _ = fs::remove_dir_all(&args.work_dir);
    }

    /// Writes the page, if every program has its place.
    fn finish(report: &Report, notes: &BTreeMap<String, ProbeNote>, page: &Path) {
        let sorted = sort(&report.probes, notes).unwrap_or_else(|why| panic!("{why}"));
        let text = render_markdown_string(report, &sorted);
        fs::write(page, text).unwrap_or_else(|why| panic!("{}: {why}", page.display()));
        let mut slices: BTreeMap<&str, usize> = BTreeMap::new();
        for p in &sorted {
            *slices.entry(p.slice).or_default() += 1;
        }
        eprintln!("{} programs, by slice: {slices:?}", sorted.len());
    }

    /// Writes `report` as valid JSON with one compact line per probe so a changed row is a single
    /// diff line.
    fn serialize_report(report: &Report) -> String {
        #[derive(Serialize)]
        struct Header<'a> {
            commit: &'a str,
            arch: &'a str,
            kernel: &'a str,
            paging: &'a str,
            target: &'a str,
            dynamic_target: &'a str,
            runs_per_probe: usize,
            baseline_calls: &'a [String],
        }
        let header = serde_json::to_string(&Header {
            commit: &report.commit,
            arch: &report.arch,
            kernel: &report.kernel,
            paging: &report.paging,
            target: &report.target,
            dynamic_target: &report.dynamic_target,
            runs_per_probe: report.runs_per_probe,
            baseline_calls: &report.baseline_calls,
        })
        .expect("serialize report header");
        let mut out = String::with_capacity(header.len() + report.probes.len() * 512);
        out.push_str(&header[..header.len() - 1]);
        out.push_str(",\"probes\":[\n");
        for (i, probe) in report.probes.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str(&serde_json::to_string(probe).expect("serialize probe row"));
        }
        out.push_str("\n]}\n");
        out
    }

    fn write_report(report: &Report, path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create data parent dir");
        }
        fs::write(path, serialize_report(report)).expect("write data JSON");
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

    fn collect_descendants(pid: u32, out: &mut Vec<u32>, seen: &mut BTreeSet<u32>) {
        let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) else {
            return;
        };
        for task in tasks.flatten() {
            let Ok(children) = fs::read_to_string(task.path().join("children")) else {
                continue;
            };
            for tok in children.split_whitespace() {
                let Ok(child) = tok.parse::<u32>() else {
                    continue;
                };
                if seen.insert(child) {
                    out.push(child);
                    collect_descendants(child, out, seen);
                }
            }
        }
    }

    fn kill_process_tree(root: u32) {
        let mut seen = BTreeSet::new();
        seen.insert(root);
        let mut descendants = Vec::new();
        collect_descendants(root, &mut descendants, &mut seen);
        if !descendants.is_empty() {
            let mut cmd = Command::new("/usr/bin/kill");
            cmd.args(["-KILL", "--"]);
            cmd.arg(root.to_string());
            for pid in descendants {
                cmd.arg(pid.to_string());
            }
            let _ = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = Command::new("/usr/bin/kill")
            .args(["-KILL", "--", &format!("-{root}")])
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
                    kill_process_tree(pid);
                    timed_out = true;
                    break;
                }
            }
        }
        let code = if timed_out {
            TIMED_OUT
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

    fn set_mode(path: &Path, mode: u32) {
        let status = Command::new("/usr/bin/chmod")
            .arg(format!("{mode:o}"))
            .arg(path)
            .status()
            .unwrap_or_else(|e| panic!("run chmod {mode:o} {}: {e}", path.display()));
        assert!(
            status.success(),
            "chmod {mode:o} {} failed: {status}",
            path.display()
        );
    }

    fn write_rootfs_file(root: &Path, rel: &str, contents: &str, mode: u32) {
        let dst = root.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).expect("create rootfs file parent");
        }
        fs::write(&dst, contents)
            .unwrap_or_else(|e| panic!("write rootfs file {}: {e}", dst.display()));
        set_mode(&dst, mode);
    }

    fn copy_with_mode(src: &Path, dst: &Path, mode: u32) {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).expect("create rootfs copy parent");
        }
        fs::copy(src, dst)
            .unwrap_or_else(|e| panic!("copy {} -> {}: {e}", src.display(), dst.display()));
        set_mode(dst, mode);
    }

    fn parse_ldd_libs(ldd_stdout: &str) -> Vec<PathBuf> {
        let mut libs = Vec::new();
        for line in ldd_stdout.lines() {
            let line = line.trim();
            if line.is_empty() || line.contains("not a dynamic executable") {
                continue;
            }
            let path = if let Some((_, rhs)) = line.split_once("=>") {
                rhs.split_whitespace().next()
            } else {
                line.split_whitespace().next()
            };
            if let Some(p) = path
                && p.starts_with('/')
            {
                libs.push(PathBuf::from(p));
            }
        }
        libs
    }

    fn copy_ldd_libs(root: &Path, bin: &Path, copied: &mut BTreeSet<PathBuf>) {
        let out = Command::new("ldd")
            .arg(bin)
            .output()
            .unwrap_or_else(|e| panic!("run ldd on {}: {e}", bin.display()));
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("not a dynamic executable") {
                return;
            }
            panic!(
                "ldd failed on {}: status={} stderr={}",
                bin.display(),
                out.status,
                stderr.trim()
            );
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        for lib in parse_ldd_libs(&stdout) {
            if !copied.insert(lib.clone()) {
                continue;
            }
            let rel = lib.strip_prefix("/").expect("absolute lib path");
            copy_with_mode(&lib, &root.join(rel), 0o755);
        }
    }

    /// The root folder of every run: a few fixed files, three helpers, and `programs`, each as `/NAME`.
    fn prepare_rootfs(root: &Path, programs: &[PathBuf]) -> PathBuf {
        assert_outside_tmp(root, "rootfs directory");
        let _ = fs::remove_dir_all(root);
        for (rel, mode) in [
            ("bin", 0o755),
            ("dev", 0o755),
            ("dev/pts", 0o755),
            ("dev/shm", 0o1777),
            ("etc", 0o755),
            ("lib", 0o755),
            ("lib64", 0o755),
            ("proc", 0o555),
            ("root", 0o700),
            ("sys", 0o555),
            ("tmp", 0o1777),
            ("usr", 0o755),
            ("usr/bin", 0o755),
            ("usr/lib", 0o755),
            ("var", 0o755),
            ("var/cache", 0o755),
            ("var/cache/apt", 0o755),
            ("work", 0o755),
        ] {
            let p = root.join(rel);
            fs::create_dir_all(&p).unwrap_or_else(|e| panic!("mkdir {}: {e}", p.display()));
            set_mode(&p, mode);
        }
        for dev in ["null", "zero", "random", "urandom", "tty"] {
            write_rootfs_file(root, &format!("dev/{dev}"), "", 0o644);
        }
        std::os::unix::fs::symlink("pts/ptmx", root.join("dev/ptmx"))
            .expect("symlink /dev/ptmx -> pts/ptmx");
        write_rootfs_file(root, "etc/passwd", FIXED_PASSWD, 0o644);
        write_rootfs_file(root, "etc/group", FIXED_GROUP, 0o644);
        write_rootfs_file(root, "etc/hostname", &format!("{FIXED_HOSTNAME}\n"), 0o644);
        write_rootfs_file(root, "etc/hosts", FIXED_HOSTS, 0o644);
        write_rootfs_file(root, "etc/nsswitch.conf", FIXED_NSSWITCH, 0o644);
        write_rootfs_file(root, "etc/resolv.conf", FIXED_RESOLV_CONF, 0o644);

        let mut copied_libs = BTreeSet::new();
        for helper in ROOTFS_HELPER_BINS {
            let src = Path::new(helper);
            let rel = src.strip_prefix("/").expect("absolute helper path");
            copy_with_mode(src, &root.join(rel), 0o755);
            copy_ldd_libs(root, src, &mut copied_libs);
        }
        for program in programs {
            let name = program.file_name().expect("a program has a name");
            copy_with_mode(program, &root.join(name), 0o755);
            copy_ldd_libs(root, program, &mut copied_libs);
        }
        root.to_path_buf()
    }

    /// Real Linux, as carrick runs a program: process 1 of a container of its own, whose root is the real one.
    struct Linux {
        rootfs: PathBuf,
        image: String,
    }
    impl Linux {
        fn new(rootfs: PathBuf) -> Linux {
            assert_outside_tmp(&rootfs, "rootfs directory");
            let mut tar = Command::new("tar")
                .args([
                    "--create",
                    "--owner=0",
                    "--group=0",
                    "--numeric-owner",
                    "--directory",
                ])
                .arg(&rootfs)
                .arg(".")
                .stdout(Stdio::piped())
                .spawn()
                .expect("run tar");
            let archive = tar.stdout.take().expect("tar's output");
            let out = Command::new("docker")
                .args(["import", "-"])
                .stdin(archive)
                .output()
                .expect("run docker");
            let tar = tar.wait().expect("wait for tar");
            assert!(tar.success(), "tar: {tar}");
            assert!(
                out.status.success(),
                "docker import: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let image = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            Linux { rootfs, image }
        }

        fn run(&self, name: &str) -> RunOut {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let number = NEXT.fetch_add(1, Ordering::Relaxed);
            let container = format!("carrick-sort-{}-{number}-{name}", std::process::id());
            let mut command = Command::new("docker");
            command
                .args(["run", "--rm", "--log-driver", "none", "--name", &container])
                .args([
                    "--hostname",
                    FIXED_HOSTNAME,
                    "--network",
                    "none",
                    "--dns",
                    FIXED_DNS,
                ])
                .args(["--read-only", "--tmpfs", "/tmp:mode=1777"])
                .args(["--tmpfs", "/work:mode=0755", "--workdir", "/work"])
                // Linux has to answer, and not what Docker puts before it.
                .args(["--security-opt", "seccomp=unconfined"])
                .args(["--security-opt", "apparmor=unconfined"]);
            for limit in LIMITS {
                command.args(["--ulimit", limit]);
            }
            command.arg(&self.image).arg(format!("/{name}"));
            let mut run = run_with_timeout(command, RUN_TIMEOUT);
            match run.code {
                TIMED_OUT => {
                    // It may end by itself just now.
                    let _ = Command::new("docker").args(["kill", &container]).output();
                }
                // Docker's own way to say that a signal killed it.
                code @ 129..=192 => run.code = 128 - code,
                125..=127 => panic!("{name}: Docker didn't run it: {}", run.stderr),
                _ => {}
            }
            run
        }
    }
    impl Drop for Linux {
        fn drop(&mut self) {
            let out = Command::new("docker").args(["rmi", &self.image]).output();
            if !out.is_ok_and(|out| out.status.success()) {
                eprintln!("the image {} stays behind", self.image);
            }
        }
    }

    /// A copy of a program that finds no vDSO. Only [`hide_vdso`] makes one, and [`traced_cmd`] takes nothing else.
    struct NoVdso<'a>(&'a Path);

    /// Writes a copy of `program` that finds no vDSO, because it looks for names that aren't there. So it makes a real call
    /// to read a clock, and the trace shows it.
    fn hide_vdso<'a>(program: &Path, copy: &'a Path) -> NoVdso<'a> {
        let mut bytes =
            fs::read(program).unwrap_or_else(|why| panic!("{}: {why}", program.display()));
        // What the names begin with on x86-64 and on arm64.
        for (name, other) in [
            (b"__vdso_".as_slice(), b"__none_".as_slice()),
            (b"__kernel_", b"__absent_"),
        ] {
            let mut from = 0;
            while let Some(at) = bytes[from..]
                .windows(name.len())
                .position(|part| part == name)
            {
                from += at + name.len();
                bytes[from - name.len()..from].copy_from_slice(other);
            }
        }
        fs::write(copy, bytes).unwrap_or_else(|why| panic!("{}: {why}", copy.display()));
        set_mode(copy, 0o755);
        NoVdso(copy)
    }

    /// The program under `strace`, as process 1 of namespaces of its own. Its root is only mapped, because the trace says
    /// which calls and files a program uses and is no record of its answers. Those come from [`Linux::run`].
    fn traced_cmd(
        cwd: &Path,
        rootfs: &Path,
        name: &str,
        NoVdso(exe): &NoVdso,
        trace: &Path,
    ) -> Command {
        let rootfs = fs::canonicalize(rootfs).unwrap_or_else(|_| rootfs.to_path_buf());
        let exe = fs::canonicalize(exe).unwrap_or_else(|_| (*exe).to_path_buf());
        let trace = resolve_with_ancestor(trace);
        assert_outside_tmp(&rootfs, "rootfs directory");
        assert_outside_tmp(&exe, "probe binary");
        assert_outside_tmp(&trace, "trace file");
        let setup = concat!(
            "set -e; ",
            "r=\"$1\"; exe=\"$2\"; name=\"$4\"; umask 022; ",
            "mount --bind \"$r\" \"$r\"; ",
            "mount -o remount,bind,ro \"$r\"; ",
            "mount -t tmpfs -o mode=1777 tmpfs \"$r/tmp\"; ",
            "mount -t tmpfs -o mode=1777 tmpfs \"$r/dev/shm\"; ",
            "mount -t tmpfs -o mode=0755 tmpfs \"$r/work\"; ",
            "for d in null zero random urandom tty; do mount --bind \"/dev/$d\" \"$r/dev/$d\"; done; ",
            "mount -t devpts -o newinstance,ptmxmode=0666 devpts \"$r/dev/pts\"; ",
            "mount --rbind /sys \"$r/sys\"; ",
            "mount --bind \"$exe\" \"$r/$name\"; ",
            "mount -o remount,bind,ro \"$r/$name\"; ",
            "ip link set lo up; ",
            "hostname carrick; ",
            "ulimit -Sn 1024; ulimit -Hn 524288; ",
            "ulimit -Ss 8192; ulimit -Hs unlimited; ",
            "ulimit -Sc 0; ulimit -Hc unlimited; ",
            "ulimit -Sd unlimited; ulimit -Hd unlimited; ",
            "ulimit -Sv unlimited; ulimit -Hv unlimited; ",
            "ulimit -Sf unlimited; ulimit -Hf unlimited; ",
            "ulimit -St unlimited; ulimit -Ht unlimited; ",
        );
        let mut cmd = Command::new("unshare");
        cmd.args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--uts",
            "sh",
            "-c",
        ]);
        cmd.arg(format!(
            "{setup} exec strace -f -y -qq -s 64 -e trace=all -o \"$3\" unshare --pid --fork sh -c 'set -e; mount -t proc proc \"$1/proc\" && cd \"$1/work\" && exec /usr/bin/setsid /usr/sbin/chroot \"$1\" \"/$2\"' sh \"$r\" \"$name\""
        ));
        cmd.arg("sh").arg(&rootfs).arg(&exe).arg(&trace).arg(name);
        cmd.current_dir(cwd);
        cmd
    }

    /// Strips `unshare`, inner `sh`, `mount`, and `chroot` setup syscalls from a trace recorded
    /// outside `--pid --fork`, returning only lines starting at the program's own `execve` and
    /// excluding lines emitted by the outer `unshare` parent process.
    fn slice_probe_trace(raw: &str, name: &str) -> Result<String, &'static str> {
        let first = format!("execve(\"/{name}\",");
        let mut saw_first_line = false;
        let mut outer_pid: Option<String> = None;
        let mut probe_start: Option<usize> = None;
        let lines: Vec<&str> = raw.lines().collect();
        for (i, raw_line) in lines.iter().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with("---") || line.starts_with("+++") {
                continue;
            }
            let (pid, rest) = split_pid_prefix(line);
            if rest.starts_with("---") || rest.starts_with("+++") {
                continue;
            }
            if !saw_first_line {
                saw_first_line = true;
                outer_pid = pid.map(str::to_owned);
            }
            if rest.starts_with(&first) {
                probe_start = Some(i);
                break;
            }
        }
        let start = probe_start.ok_or("the trace never starts the program")?;
        let mut out = String::new();
        for raw_line in &lines[start..] {
            let line = raw_line.trim();
            if let Some(op) = outer_pid.as_deref() {
                let (pid, _) = split_pid_prefix(line);
                if pid == Some(op) {
                    continue;
                }
            }
            out.push_str(raw_line);
            out.push('\n');
        }
        Ok(out)
    }

    fn split_pid_prefix(line: &str) -> (Option<&str>, &str) {
        if let Some(after) = line.strip_prefix("[pid ")
            && let Some((pid, rest)) = after.split_once(']')
        {
            return (Some(pid.trim()), rest.trim_start());
        }
        if let Some((head, tail)) = line.split_once(char::is_whitespace)
            && !head.is_empty()
            && head.chars().all(|c| c.is_ascii_digit())
        {
            return (Some(head), tail.trim_start());
        }
        (None, line)
    }

    fn strip_pid_prefix(line: &str) -> &str {
        split_pid_prefix(line).1
    }

    fn validate_trace(text: &str) -> Result<(), &'static str> {
        if text.trim().is_empty() {
            return Err("strace produced an empty trace");
        }
        let mut first_pid: Option<Option<String>> = None;
        let mut waiting_resume = false;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with("---") || line.starts_with("+++") {
                continue;
            }
            let (pid, rest) = split_pid_prefix(line);
            if rest.starts_with("---") || rest.starts_with("+++") {
                continue;
            }
            if first_pid.is_none() {
                if rest.starts_with('<') {
                    return Err("trace does not start with execve");
                }
                if !rest.starts_with("execve(") {
                    return Err("trace does not start with execve");
                }
                if rest.contains("<unfinished ...>") {
                    first_pid = Some(pid.map(str::to_owned));
                    waiting_resume = true;
                    continue;
                }
                return if rest.rsplit_once('=').map(|(_, rc)| rc.trim()) == Some("0") {
                    Ok(())
                } else {
                    Err("initial execve did not succeed (= 0)")
                };
            }
            if waiting_resume
                && first_pid.as_ref().and_then(Option::as_deref) == pid
                && rest.starts_with("<... execve resumed>")
            {
                return if rest.rsplit_once('=').map(|(_, rc)| rc.trim()) == Some("0") {
                    Ok(())
                } else {
                    Err("initial execve did not succeed (= 0)")
                };
            }
        }
        if waiting_resume {
            Err("initial execve never resumed with = 0")
        } else {
            Err("trace does not start with execve")
        }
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

    /// Which arguments of a call are paths. Where a path may be relative to a descriptor, that comes just before it.
    fn path_args(call: &str) -> &'static [usize] {
        match call {
            "open" | "creat" | "stat" | "lstat" | "access" | "readlink" | "chdir" | "truncate"
            | "statfs" | "mkdir" | "rmdir" | "unlink" | "chmod" | "chown" | "lchown" | "utime"
            | "utimes" | "mknod" | "acct" | "chroot" | "swapon" | "swapoff" | "execve"
            | "umount2" | "getxattr" | "lgetxattr" | "setxattr" | "lsetxattr" | "listxattr"
            | "llistxattr" | "removexattr" | "lremovexattr" => &[0],
            "openat" | "openat2" | "newfstatat" | "statx" | "faccessat" | "faccessat2"
            | "readlinkat" | "mkdirat" | "unlinkat" | "fchmodat" | "fchmodat2" | "fchownat"
            | "utimensat" | "futimesat" | "mknodat" | "execveat" | "name_to_handle_at"
            | "inotify_add_watch" | "fspick" | "open_tree" | "mount_setattr" | "quotactl" => &[1],
            // What a symbolic link holds is only words.
            "symlink" => &[1],
            "symlinkat" => &[2],
            "rename" | "link" | "mount" | "pivot_root" => &[0, 1],
            "renameat" | "renameat2" | "linkat" | "move_mount" => &[1, 3],
            "fanotify_mark" => &[4],
            _ => &[],
        }
    }

    /// The whole path of an argument in a trace that `strace -y` wrote. `root` is where the program's root is for `strace`.
    fn path_of(args: &[&str], index: usize, root: &str) -> Option<String> {
        let path = args.get(index)?.strip_prefix('"')?;
        let path = &path[..path.rfind('"')?];
        if path.starts_with('/') {
            return Some(path.to_owned());
        }
        // `5</the/folder>`, or `AT_FDCWD</the/folder>`.
        let folder = args
            .get(index.checked_sub(1)?)?
            .split_once('<')?
            .1
            .strip_suffix('>')?;
        Some(format!(
            "{}/{path}",
            folder.strip_prefix(root).unwrap_or(folder)
        ))
    }

    /// The arguments without what `strace -y` adds to each descriptor: `3</a/path>` is `3`.
    fn without_paths(args: &str) -> String {
        let mut out = String::new();
        let (mut quoted, mut escaped, mut depth) = (false, false, 0);
        for ch in args.chars() {
            let after_descriptor =
                out.ends_with(|c: char| c.is_ascii_digit()) || out.ends_with("AT_FDCWD");
            match ch {
                '<' if !quoted && (depth > 0 || after_descriptor) => depth += 1,
                '>' if depth > 0 => depth -= 1,
                _ if depth > 0 => {}
                _ => {
                    quoted ^= ch == '"' && !escaped;
                    escaped = ch == '\\' && !escaped;
                    out.push(ch);
                }
            }
        }
        out
    }

    /// The name by which `DESIGN.md` calls a file under `/proc`, `/sys` or `/dev`, or `None` for any other.
    fn special_file(path: &str) -> Option<String> {
        let mut parts: Vec<&str> = Vec::new();
        for part in path.strip_prefix('/')?.split('/') {
            match part {
                "" | "." => {}
                ".." => drop(parts.pop()),
                part => parts.push(part),
            }
        }
        if !["proc", "sys", "dev"].contains(parts.first()?) {
            return None;
        }
        match parts[..] {
            ["dev", "shm", _, ..] => return Some("/dev/shm/<name>".to_owned()),
            // Which groups there are depends on the machine.
            ["sys", "fs", "cgroup", .., file] => {
                return Some(format!("/sys/fs/cgroup/<group>/{file}"));
            }
            ["proc", _, "ns", _] => return Some("/proc/<pid>/ns/<name>".to_owned()),
            _ => {}
        }
        let mut name = String::new();
        for (index, part) in parts.iter().enumerate() {
            let number = part.bytes().all(|byte| byte.is_ascii_digit());
            let before = index.checked_sub(1).map(|before| parts[before]);
            name.push('/');
            name.push_str(match *part {
                "self" if index == 1 && before == Some("proc") => "<pid>",
                "thread-self" if index == 1 && before == Some("proc") => "<pid>/task/<tid>",
                _ if number && index == 1 && before == Some("proc") => "<pid>",
                _ if number && before == Some("task") => "<tid>",
                _ if number => "<n>",
                part => part,
            });
        }
        Some(name)
    }

    fn parse_strace(text: &str, root: &str, timed_out: bool) -> TraceInfo {
        let mut info = TraceInfo::empty();
        info.timed_out = timed_out;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with("---") || line.starts_with("+++") {
                continue;
            }
            let rest = strip_pid_prefix(line);
            if rest.starts_with("---") || rest.starts_with("+++") {
                continue;
            }
            if rest.starts_with("<... execve resumed>") {
                if rest.rsplit_once('=').map(|(_, rc)| rc.trim()) == Some("0") {
                    info.successful_execves += 1;
                }
                continue;
            }
            if rest.starts_with('<') {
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
            let mut plain_path = false;
            let parts = top_level_args(args);
            for index in path_args(name) {
                match path_of(&parts, *index, root).as_deref().map(special_file) {
                    Some(Some(file)) => drop(info.files.insert(file)),
                    _ => plain_path = true,
                }
            }
            let args = &without_paths(args);
            match name {
                "execve" => {
                    if !unfinished && rest.rsplit_once('=').map(|(_, rc)| rc.trim()) == Some("0") {
                        info.successful_execves += 1;
                    }
                }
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
                    let installs_fn = (act.contains("sa_sigaction=")
                        && !act.contains("sa_sigaction=SIG_DFL")
                        && !act.contains("sa_sigaction=SIG_IGN"))
                        || (act.contains("sa_handler=")
                            && !act.contains("sa_handler=SIG_DFL")
                            && !act.contains("sa_handler=SIG_IGN"));
                    if (unfinished && parts.len() < 2) || installs_fn {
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
                "ioctl" => {
                    let is_ebadf = !unfinished
                        && rest
                            .rsplit_once('=')
                            .is_some_and(|(_, rc)| rc.trim().starts_with("-1 EBADF"));
                    info.ioctl_cmds.push((args.to_owned(), is_ebadf));
                }
                "open" | "openat" | "openat2" if plain_path => {
                    info.opens = true;
                    if ["O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"]
                        .iter()
                        .any(|flag| args.contains(flag))
                    {
                        info.open_writes = true;
                    }
                }
                _ => {}
            }
        }
        info
    }

    fn run_many(
        linux: &Arc<Linux>,
        name: &str,
        runs: usize,
    ) -> (
        bool,
        Vec<i32>,
        Vec<String>,
        usize,
        String,
        String,
        Option<String>,
    ) {
        let seq = runs / 2;
        let par = runs - seq;
        let mut outs = Vec::with_capacity(runs);
        let mut timeouts = 0usize;
        for _ in 0..seq {
            let r = linux.run(name);
            if r.code == TIMED_OUT {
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
                let linux = linux.clone();
                let name = name.to_owned();
                hs.push(thread::spawn(move || linux.run(&name)));
            }
            for h in hs {
                outs.push(h.join().expect("run thread panicked"));
            }
        }
        let mut codes: Vec<i32> = outs.iter().map(|o| o.code).collect();
        codes.sort_unstable();
        codes.dedup();
        let ref_lines: Vec<&str> = outs[0].stdout.lines().collect();
        let mut diff = BTreeSet::new();
        for o in &outs[1..] {
            let cur: Vec<&str> = o.stdout.lines().collect();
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
        }
        let repeatable = diff.is_empty() && codes.len() == 1;
        let sample_err = outs
            .iter()
            .find(|o| o.code != 0)
            .map(|o| o.stderr.lines().next().unwrap_or("").trim().to_owned())
            .unwrap_or_default();
        let lines = ref_lines.len();
        let digest = carrick_ladder::native::sha256_hex(outs[0].stdout.as_bytes());
        let saved_output = if outs[0].stdout.len() <= MAX_INLINE_OUTPUT_BYTES {
            Some(outs.swap_remove(0).stdout)
        } else {
            None
        };
        (
            repeatable,
            codes,
            diff.into_iter().collect(),
            lines,
            sample_err,
            digest,
            saved_output,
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
            _ => 10,
        }
    }

    fn bump(reasons: &mut Vec<String>, slice: &str, why: String) {
        reasons.push(format!("{slice}: {why}"));
    }

    /// Maps each traced syscall (and its arguments for staged calls) to the earliest slice in
    /// `DESIGN.md §7` and `SLICES.md`. What it can't decide is [`BY_HAND`].
    fn classify_slice(info: &TraceInfo) -> Vec<String> {
        let baseline: BTreeSet<&str> = BASELINE_CALLS.iter().copied().collect();
        let mut reasons = Vec::new();

        let execve_ok = info.successful_execves.max(1);
        for (call, &count) in &info.counts {
            match call.as_str() {
                "execve" => {
                    if count > 1 {
                        bump(&mut reasons, "3", format!("execve x{count}"));
                    }
                }
                "mmap" => {
                    if info.has_mmap_shared {
                        bump(&mut reasons, "3", "mmap(MAP_SHARED)".to_owned());
                    }
                }
                "poll" | "ppoll" => {
                    if info.poll_waits {
                        bump(&mut reasons, "5", format!("{call} (waits)"));
                    }
                }
                "rt_sigaction" => {
                    if info.other_signal_handler
                        || info.sigsegv_handlers > execve_ok
                        || info.sigbus_handlers > execve_ok
                    {
                        bump(&mut reasons, "5", "rt_sigaction (handler)".to_owned());
                    }
                }
                "rt_sigprocmask" => {
                    if count > 1
                        && !info.counts.contains_key("fork")
                        && !info.counts.contains_key("clone")
                        && !info.counts.contains_key("clone3")
                    {
                        bump(&mut reasons, "5", format!("rt_sigprocmask x{count}"));
                    }
                }
                "clone" | "clone3" => {
                    let mut decided = false;
                    for a in &info.clone_flags {
                        if a.contains("CLONE_THREAD") || a.contains("CLONE_VFORK") {
                            bump(&mut reasons, "4", format!("{call} (thread/vfork)"));
                            decided = true;
                        } else if a.contains("SIGCHLD") || a.contains("flags=") {
                            let brings = if call == "clone" { "2" } else { "4" };
                            bump(&mut reasons, brings, format!("{call} (fork-like)"));
                            decided = true;
                        }
                    }
                    if !decided {
                        bump(&mut reasons, BY_HAND, format!("{call} args unclear"));
                    }
                }
                "kill" | "tgkill" | "tkill" => {
                    for a in &info.kill_sigs {
                        if a.contains("SIGKILL") && call == "kill" {
                            bump(&mut reasons, "2", "kill(SIGKILL)".to_owned());
                        } else {
                            bump(&mut reasons, "5", format!("{call} (non-SIGKILL)"));
                        }
                    }
                }
                "prctl" => {
                    for a in &info.prctl_ops {
                        if a.contains("PR_SET_CHILD_SUBREAPER")
                            || a.contains("PR_GET_CHILD_SUBREAPER")
                        {
                            bump(&mut reasons, "3", "prctl(subreaper)".to_owned());
                        } else if a.contains("PR_SET_NAME") || a.contains("PR_GET_NAME") {
                            bump(&mut reasons, "3", "prctl(name)".to_owned());
                        } else if a.contains("PR_SET_SECCOMP")
                            || a.contains("PR_CAPBSET")
                            || a.contains("PR_SET_NO_NEW_PRIVS")
                            || a.contains("PR_CAP_")
                        {
                            bump(&mut reasons, "later", format!("prctl({a})"));
                        } else {
                            bump(&mut reasons, BY_HAND, format!("prctl({a})"));
                        }
                    }
                }
                "fcntl" => {
                    for a in &info.fcntl_cmds {
                        if a.contains("SETLK") || a.contains("GETLK") || a.contains("OFD_") {
                            bump(&mut reasons, "7", "fcntl(lock)".to_owned());
                        } else if a.contains("F_SETPIPE_SZ")
                            || a.contains("F_GETPIPE_SZ")
                            || a.contains("F_DUPFD")
                            || a.contains("F_GETFD")
                            || a.contains("F_SETFD")
                            || a.contains("F_GETFL")
                            || a.contains("F_SETFL")
                        {
                            bump(&mut reasons, "2", "fcntl(fd/pipe)".to_owned());
                        } else {
                            bump(&mut reasons, BY_HAND, format!("fcntl({a})"));
                        }
                    }
                }
                "socket" | "socketpair" => {
                    let mut decided = false;
                    for a in &info.socket_domains {
                        if a.contains("AF_UNIX") || a.contains("AF_LOCAL") {
                            bump(&mut reasons, "7", format!("{call}(AF_UNIX)"));
                            decided = true;
                        } else if a.contains("AF_INET") || a.contains("AF_INET6") {
                            bump(&mut reasons, "8", format!("{call}(AF_INET)"));
                            decided = true;
                        } else if a.contains("AF_NETLINK")
                            || a.contains("AF_PACKET")
                            || a.contains("AF_VSOCK")
                            || a.contains("AF_ALG")
                        {
                            bump(&mut reasons, "later", format!("{call}({a})"));
                            decided = true;
                        }
                    }
                    if !decided {
                        bump(&mut reasons, BY_HAND, format!("{call} domain unclear"));
                    }
                }
                "bind" | "listen" | "accept" | "accept4" | "connect" | "sendto" | "recvfrom"
                | "sendmsg" | "recvmsg" | "getsockopt" | "setsockopt" | "getsockname"
                | "getpeername" | "shutdown" | "sendmmsg" | "recvmmsg" => {
                    if info.needs_net_inet {
                        bump(&mut reasons, "8", call.clone());
                    } else if info
                        .socket_domains
                        .iter()
                        .any(|a| a.contains("AF_UNIX") || a.contains("AF_LOCAL"))
                    {
                        bump(&mut reasons, "7", call.clone());
                    } else if info.needs_net_later {
                        bump(&mut reasons, "later", call.clone());
                    } else {
                        bump(
                            &mut reasons,
                            BY_HAND,
                            format!("{call} without socket domain"),
                        );
                    }
                }
                "ioctl" => {
                    for (a, is_ebadf) in &info.ioctl_cmds {
                        if *is_ebadf {
                            bump(&mut reasons, "3", "ioctl(EBADF)".to_owned());
                        } else if a.contains("TC") || a.contains("TIOC") {
                            bump(&mut reasons, "7", "ioctl(tty/pty)".to_owned());
                        } else if a.contains("FIONBIO") || a.contains("FIONREAD") {
                            bump(&mut reasons, "3", "ioctl(FIONBIO/FIONREAD)".to_owned());
                        } else {
                            bump(&mut reasons, BY_HAND, format!("ioctl({a})"));
                        }
                    }
                }
                "open" | "openat" | "openat2" => {
                    if info.open_writes {
                        bump(&mut reasons, "6", format!("{call}(write/create)"));
                    } else if info.opens {
                        bump(&mut reasons, "3", format!("{call}(read-only)"));
                    }
                }
                c if baseline.contains(c) => {}
                // Exact table from `docs/design/DESIGN.md` section 7 (plus musl x86-64 synonyms).
                "fork" | "wait4" | "waitid" | "waitpid" | "pipe" | "pipe2" | "read" | "getpid"
                | "getppid" | "gettid" | "dup" | "dup2" | "dup3" | "close" | "fstat" | "writev"
                | "set_robust_list" | "prlimit64" | "getrandom" | "uname" | "sched_yield"
                | "umask" => {
                    bump(&mut reasons, "2", call.clone());
                }
                "execveat" | "stat" | "lstat" | "newfstatat" | "access" | "faccessat"
                | "faccessat2" | "readlink" | "readlinkat" | "lseek" | "pread64" | "getdents"
                | "getdents64" | "getcwd" | "chdir" | "statx" | "readv" | "preadv"
                | "close_range" | "getuid" | "geteuid" | "getgid" | "getegid" | "sysinfo"
                | "clock_gettime" | "fadvise64" | "madvise" | "mremap" => {
                    bump(&mut reasons, "3", call.clone());
                }
                "vfork" | "futex" | "rseq" | "futex_waitv" | "clock_getres" | "clock_nanosleep"
                | "nanosleep" | "sched_getaffinity" | "sched_setaffinity" | "getrusage"
                | "restart_syscall" | "membarrier" => {
                    bump(&mut reasons, "4", call.clone());
                }
                "rt_sigreturn" | "rt_sigsuspend" | "rt_sigtimedwait" | "rt_sigpending"
                | "rt_sigqueueinfo" | "rt_tgsigqueueinfo" | "setitimer" | "getitimer" | "alarm"
                | "timerfd_create" | "timerfd_settime" | "timerfd_gettime" | "epoll_create"
                | "epoll_create1" | "epoll_ctl" | "epoll_wait" | "epoll_pwait" | "epoll_pwait2"
                | "select" | "pselect6" | "eventfd" | "eventfd2" | "signalfd" | "signalfd4"
                | "getrlimit" | "setrlimit" | "getpgid" | "setpgid" | "getpgrp" | "getsid"
                | "setsid" | "pidfd_open" | "pidfd_send_signal" | "pidfd_getfd" | "times"
                | "pause" => {
                    bump(&mut reasons, "5", call.clone());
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
                    bump(&mut reasons, "6", call.clone());
                }
                "getpriority" | "setpriority" | "setuid" | "setgid" | "setreuid" | "setregid"
                | "setresuid" | "setresgid" | "getresuid" | "getresgid" | "getgroups"
                | "setgroups" | "capget" | "capset" | "setfsuid" | "setfsgid" => {
                    bump(&mut reasons, "7", call.clone());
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
                    bump(&mut reasons, "later", call.clone());
                }
                other => {
                    bump(
                        &mut reasons,
                        BY_HAND,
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
        reasons
    }

    fn source_has_arm_code(src: &str) -> bool {
        src.contains("aarch64") || src.contains("svc #0") || src.contains("mrs ")
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "passes precomputed paths and build errors per worker"
    )]
    fn evaluate_probe(
        name: &str,
        work_dir: &Path,
        linux: &Arc<Linux>,
        dynamic: &Arc<Linux>,
        bin_src_dir: &Path,
        build_err: Option<&str>,
        dyn_err: Option<&str>,
        is_vdso: bool,
        runs: usize,
    ) -> ProbeRow {
        let src = fs::read_to_string(bin_src_dir.join(format!("{name}.rs"))).unwrap_or_default();
        let has_arm_code = source_has_arm_code(&src);
        let arm_only = has_arm_code && src.contains("requires aarch64");

        if let Some(err) = build_err {
            return ProbeRow {
                name: name.to_owned(),
                build_ok: false,
                build_err: err.to_owned(),
                calls: BTreeMap::new(),
                files: Vec::new(),
                slice_reasons: vec![format!("{BY_HAND}: it doesn't build")],
                repeatable: false,
                exit_codes: Vec::new(),
                diff_lines: Vec::new(),
                dynamic_run: None,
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
                arm_only,
                has_arm_code,
                lines: 0,
                output_digest: String::new(),
                output: None,
            };
        }

        let trace_cwd = unique_cwd(work_dir, "trace");
        let trace_file = trace_cwd.join("trace.log");
        let copy = trace_cwd.join(name);
        let exe = hide_vdso(&linux.rootfs.join(name), &copy);
        let tr = run_with_timeout(
            traced_cmd(&trace_cwd, &linux.rootfs, name, &exe, &trace_file),
            STRACE_TIMEOUT,
        );
        let raw_trace = fs::read_to_string(&trace_file).unwrap_or_else(|e| {
            panic!(
                "{name}: failed to read trace {} (exit={}, stderr={:?}): {e}",
                trace_file.display(),
                tr.code,
                tr.stderr.trim()
            )
        });
        let _ = fs::remove_dir_all(&trace_cwd);
        let trace_text = slice_probe_trace(&raw_trace, name).unwrap_or_else(|e| {
            panic!(
                "{name}: failed to locate it in the trace (exit={}, stderr={:?}): {e}",
                tr.code,
                tr.stderr.trim()
            )
        });
        validate_trace(&trace_text).unwrap_or_else(|e| {
            panic!(
                "{name}: invalid trace (exit={}, stderr={:?}): {e}",
                tr.code,
                tr.stderr.trim()
            )
        });
        let root = linux.rootfs.to_str().expect("a root folder in UTF-8");
        let info = parse_strace(&trace_text, root, tr.code == TIMED_OUT);

        let mut slice_reasons = classify_slice(&info);
        if info.timed_out {
            slice_reasons.push(format!("{BY_HAND}: strace timed out"));
        }

        let (repeatable, exit_codes, diff_lines, lines, sample_err, digest, output) =
            run_many(linux, name, runs);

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
                let (drep, dcodes, ddiff, dlines, derr, _, _) = run_many(dynamic, name, runs);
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
            files: info.files.into_iter().collect(),
            slice_reasons,
            repeatable,
            exit_codes,
            diff_lines,
            dynamic_run,
            needs,
            action: action.to_owned(),
            reason,
            arm_only,
            has_arm_code,
            lines,
            output_digest: digest,
            output,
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

    /// The slices, with what `DESIGN.md` calls them.
    const SLICES: [(&str, &str); 8] = [
        (
            "2",
            "Children: a program forks, and waits for its children. Memory, pipes",
        ),
        (
            "3",
            "Programs from an image: `execve`, and files that nobody can change",
        ),
        ("4", "Threads, futexes and clocks"),
        ("5", "Signals, job control, timers, `poll` and `epoll`"),
        ("6", "Files that a program can change"),
        ("7", "Terminals, Unix sockets, and installing packages"),
        ("8", "The network"),
        ("later", "Nothing that a slice brings is enough"),
    ];

    /// Words for a cell of a table.
    fn cell(words: &str) -> String {
        if words.is_empty() {
            "—".to_owned()
        } else {
            words.replace('|', "\\|")
        }
    }

    fn code_list<S: AsRef<str>>(names: impl IntoIterator<Item = S>) -> String {
        let names: Vec<String> = names
            .into_iter()
            .map(|name| format!("`{}`", name.as_ref()))
            .collect();
        names.join(", ")
    }

    fn render_markdown_string(report: &Report, sorted: &[Sorted]) -> String {
        let mut out = String::new();
        let mut say = |words: &str| {
            out.push_str(words);
            out.push('\n');
        };
        let count = |of: &dyn Fn(&Sorted) -> bool| sorted.iter().filter(|p| of(p)).count();
        say("# The old carrick's Linux programs, and when carrick next must run them\n");
        say(&format!(
            "**carrick runs Linux programs in a virtual machine of their own.** The old carrick is on the branch `old`. *carrick next* is \
             the new one, written from the start on the branch `main`. It is built in steps, and `DESIGN.md` calls them *slices*. Each slice \
             can run more programs than the one before.\n\n\
             The old carrick has {} small programs in `conformance-probes/`. Each tries one thing that Linux does, such as a fork or a signal, \
             and prints what it saw. We take them along, because they already know where Linux is surprising. **This page says which slice each \
             program belongs to.** A slice is finished when all its programs print the same on carrick next as on real Linux.\n",
            sorted.len()
        ));
        say("## How many there are\n");
        say("| Slice | What it brings | Programs |\n|---|---|---:|");
        for (slice, brings) in SLICES {
            say(&format!(
                "| **{slice}** | {brings} | {} |",
                count(&|p| p.slice == slice)
            ));
        }
        say(
            "\nSlice 1 only writes and exits, and every one of these programs does more than that before its `main` begins.\n",
        );
        say("| What we do with it | | Programs |\n|---|---|---:|");
        for (action, meaning) in [
            (
                "keep",
                "It gives the same answer every time on real Linux, so it can judge carrick as it is",
            ),
            (
                "change",
                "It doesn't, or it fails there. Somebody has to change it before it can judge anything",
            ),
            (
                "leave",
                "It stays behind: a benchmark, a test of the old carrick's inside, a copy of another program, or one that is written anew",
            ),
        ] {
            say(&format!(
                "| **{action}** | {meaning} | {} |",
                count(&|p| p.action == action)
            ));
        }
        say(&format!(
            "\n## How a program gets its slice\n\n\
             A tool, `sort_probes`, runs it on real Linux under `strace`, which writes down every system call. `DESIGN.md` section 7 says which \
             slice brings each call, and which slice brings each file under `/proc`, `/sys` and `/dev`. A program belongs to the last slice that it needs \
             something from. The tool stops at a call or a file that it doesn't know.\n\n\
             A trace doesn't show everything. For example, no call is made for what a program does only on arm64. So a person can write a note, in \
             `crates/carrick-ladder/native/linux-tests-notes.json`, and the note decides. If it puts a program into an earlier slice than the \
             trace does, it must say why.\n\n\
             The programs are those of `old` at `{}`. Before a slice takes its list from here, this says which have changed since:\n\n\
             ```text\n\
             git fetch origin old\n\
             cargo run -p carrick-ladder --bin sort_probes -- --compare-with origin/old\n\
             ```\n",
            report.commit
        ));
        for (slice, _) in SLICES.iter().filter(|(slice, _)| *slice != "later") {
            let list: Vec<String> = sorted
                .iter()
                .filter(|p| p.slice == *slice && p.action != "leave")
                .map(|p| {
                    let mut marks = Vec::new();
                    if p.needs.contains(&"aarch64") {
                        marks.push("arm64 only");
                    }
                    if p.action == "change" {
                        marks.push("change it first");
                    }
                    if marks.is_empty() {
                        format!("`{}`", p.name)
                    } else {
                        format!("`{}` ({})", p.name, marks.join(", "))
                    }
                })
                .collect();
            say(&format!(
                "## Programs that slice {slice} must pass ({})\n",
                list.len()
            ));
            say(&format!("{}\n", list.join(", ")));
        }
        for (category, title) in [
            (
                "peer",
                "Programs that need another container, or somebody outside",
            ),
            ("linux", "Programs that fail or never end on real Linux"),
        ] {
            let rows: Vec<&Sorted> = sorted.iter().filter(|p| p.category == category).collect();
            say(&format!("## {title} ({})\n", rows.len()));
            say(
                "An exit of `-11` means that signal 11 ended the program, and `-999` that we stopped it after ten seconds.\n",
            );
            say("| Program | Slice | Exit | Needs | |\n|---|---|---|---|---|");
            for p in rows {
                say(&format!(
                    "| `{}` | {} | `{:?}` | {} | {} |",
                    p.name,
                    p.slice,
                    p.row.exit_codes,
                    cell(&p.needs.join(", ")),
                    cell(p.note)
                ));
            }
            say("");
        }

        say("## What nobody has checked\n");
        let unread = |p: &&Sorted| {
            p.row.has_arm_code
                && p.row.build_ok
                && p.action != "leave"
                && !p.note.contains("Arm64 code read")
        };
        let unread: Vec<&str> = sorted.iter().filter(unread).map(|p| p.name).collect();
        say(&format!(
            "- **Nothing here ran on arm64.** These have code of their own for it that nobody has read, so they may need a later slice there: {}.",
            code_list(unread)
        ));
        let unbuilt = sorted
            .iter()
            .filter(|p| !p.row.build_ok && p.action != "leave");
        say(&format!(
            "- **These don't build on x86-64,** so they were never traced. Their slices rest on notes alone: {}.\n",
            code_list(unbuilt.map(|p| p.name))
        ));

        say("## How they were measured\n");
        let half = report.runs_per_probe / 2;
        say(&format!(
            "| | |\n|---|---|\n\
             | Machine | `{}`, Linux `{}`, paging {} |\n\
             | Built as | `{}`, static. Those that look for a vDSO were also built as `{}` |\n\
             | Runs | {}: {half} one after the other, then {} at once. An answer counts as the same only if all of them agree |\n\
             | In each run | The program is process 1 of a container of its own (Docker), and is root there with Docker's usual capabilities. No seccomp or AppArmor filter. Records are asked for in another way since 2026-12-28: only a program whose answer depends on the container has one (`crates/carrick-ladder/src/directly.rs`) |\n\
             | Input | `/dev/null` |\n\
             | Limits | {} |\n\
             | Files | A read-only root folder that root owns, with the programs, `/bin/sh`, `/bin/true`, `/bin/sleep` and a few files in `/etc`. `/tmp`, `/work` and `/dev/shm` are empty and writable, and `/work` is the working folder |\n\
             | Network | Only loopback. The host is called `{FIXED_HOSTNAME}` |\n\
             | The trace | One more run in a user namespace, with a copy of the program that can't find the vDSO. So reading a clock is a call that `strace` sees |\n",
            report.arch,
            report.kernel,
            report.paging,
            report.target,
            report.dynamic_target,
            report.runs_per_probe,
            report.runs_per_probe - half,
            code_list(LIMITS),
        ));
        say(
            "The numbers and answers are in `crates/carrick-ladder/native/linux-tests.json`, one line for each program. The tool writes that file and this page.\n",
        );

        say("## All programs\n");
        say(&format!(
            "Every program also makes the calls with which a static program in Rust begins, and they aren't in the table: {}.\n",
            code_list(&report.baseline_calls)
        ));
        say(
            "| Program | Slice | Its calls | Its files | Same every time? | With glibc and a vDSO | Needs | Do | Why |\n|---|---|---|---|---|---|---|---|---|",
        );
        let runs = |same: bool, codes: &[i32], diff: &[String]| {
            let same = if same { "yes" } else { "no" };
            let diff = if diff.is_empty() {
                String::new()
            } else {
                format!(": {}", diff.join(", "))
            };
            format!("{same}, exit {codes:?}{diff}")
        };
        for p in sorted {
            let row = p.row;
            let calls = row
                .calls
                .keys()
                .filter(|call| !report.baseline_calls.contains(call));
            let same = if row.build_ok {
                runs(row.repeatable, &row.exit_codes, &row.diff_lines)
            } else {
                "doesn't build".to_owned()
            };
            let dynamic = match &row.dynamic_run {
                None => String::new(),
                Some(run) if run.exit_codes.is_empty() => run.sample_err.clone(),
                Some(run) => runs(run.repeatable, &run.exit_codes, &run.diff_lines),
            };
            let why = if p.note.is_empty() {
                &row.reason
            } else {
                p.note
            };
            say(&format!(
                "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} |",
                p.name,
                p.slice,
                cell(&code_list(calls)),
                cell(&code_list(&row.files)),
                cell(&same),
                cell(&dynamic),
                cell(&p.needs.join(", ")),
                p.action,
                cell(why)
            ));
        }
        out
    }

    #[test]
    fn empty_or_unexeced_trace_is_rejected() {
        assert!(validate_trace("").is_err());
        assert!(validate_trace("   \n").is_err());
        assert!(validate_trace("write(1, \"hi\", 2) = 2\n").is_err());
        assert!(validate_trace("execve(\"/bin/missing\", [\"x\"], 0) = -1 ENOENT\n").is_err());
        assert!(
            validate_trace(
                "execve(\"/bin/missing\", [\"x\"], 0) = -1 ENOENT\nexecve(\"/bin/ok\", [\"x\"], 0) = 0\n"
            )
            .is_err()
        );
        assert!(validate_trace("execve(\"/bin/ok\", [\"x\"], 0) = 0\nexit_group(0) = ?\n").is_ok());
        assert!(
            validate_trace(
                "10 execve(\"/bin/ok\", [\"x\"], 0 <unfinished ...>\n10 <... execve resumed>) = 0\n"
            )
            .is_ok()
        );
        assert!(
            validate_trace(
                "10 execve(\"/bin/bad\", [\"x\"], 0 <unfinished ...>\n10 <... execve resumed>) = -1 ENOENT\n"
            )
            .is_err()
        );
    }

    #[test]
    fn path_under_tmp_is_rejected() {
        assert!(check_outside_tmp(Path::new("/tmp"), "test").is_err());
        assert!(check_outside_tmp(Path::new("/tmp/nonexistent-subdir/trace.log"), "test").is_err());
        assert!(check_outside_tmp(Path::new("/usr/nonexistent/sort-probes-tmp"), "test").is_ok());
    }

    #[test]
    fn slice_probe_trace_keeps_only_probe_and_drops_outer_unshare() {
        let raw = concat!(
            "100 execve(\"/usr/bin/unshare\", [\"unshare\"], 0) = 0\n",
            "100 clone(child_stack=NULL, flags=CLONE_NEWPID|SIGCHLD) = 101\n",
            "101 execve(\"/usr/sbin/chroot\", [\"chroot\"], 0) = 0\n",
            "101 execve(\"/its_name\", [\"/its_name\"], 0) = 0\n",
            "101 getpid() = 1\n",
            "101 exit_group(0) = ?\n",
            "100 wait4(101, [{WIFEXITED(s)}], 0, NULL) = 101\n",
            "100 exit_group(0) = ?\n",
        );
        let sliced = slice_probe_trace(raw, "its_name").expect("slice probe trace");
        assert!(validate_trace(&sliced).is_ok());
        assert!(!sliced.contains("unshare"));
        assert!(!sliced.contains("chroot"));
        assert!(!sliced.contains("wait4"));
        assert!(sliced.contains("getpid()"));
        assert!(
            slice_probe_trace("100 execve(\"/usr/bin/unshare\", [], 0) = 0\n", "its_name").is_err()
        );

        // When strace omits the pid prefix on the initial execve, the child's pid must not be
        // mistaken for outer_pid.
        let mixed_prefix = concat!(
            "execve(\"/usr/bin/unshare\", [\"unshare\"], 0) = 0\n",
            "[pid 101] execve(\"/its_name\", [\"/its_name\"], 0) = 0\n",
            "[pid 101] getpid() = 1\n",
            "[pid 101] exit_group(0) = ?\n",
        );
        let sliced_mixed =
            slice_probe_trace(mixed_prefix, "its_name").expect("slice mixed prefix trace");
        assert!(validate_trace(&sliced_mixed).is_ok());
        assert!(sliced_mixed.contains("getpid()"));
    }

    /// The slice that a trace asks for, without a note.
    #[cfg(test)]
    fn slice_of_trace(trace: &str) -> Result<String, String> {
        let info = parse_strace(trace, "/the/root", false);
        let row = ProbeRow {
            slice_reasons: classify_slice(&info),
            files: info.files.into_iter().collect(),
            ..row("it")
        };
        sort_row(&row, None).map(|sorted| sorted.slice.to_owned())
    }

    #[cfg(test)]
    fn row(name: &str) -> ProbeRow {
        ProbeRow {
            name: name.to_owned(),
            build_ok: true,
            build_err: String::new(),
            calls: BTreeMap::new(),
            files: Vec::new(),
            slice_reasons: Vec::new(),
            repeatable: true,
            exit_codes: vec![0],
            diff_lines: Vec::new(),
            dynamic_run: None,
            needs: Vec::new(),
            action: "keep".to_owned(),
            reason: String::new(),
            arm_only: false,
            has_arm_code: false,
            lines: 0,
            output_digest: String::new(),
            output: None,
        }
    }

    #[test]
    fn a_file_decides_the_slice_whatever_the_call() {
        for (trace, slice) in [
            ("open(\"/dev/null\", O_RDWR) = 3</dev/null>\n", "3"),
            (
                "open(\"/etc/passwd\", O_RDONLY) = 3</the/root/etc/passwd>\n",
                "3",
            ),
            (
                "open(\"/etc/passwd\", O_RDWR) = 3</the/root/etc/passwd>\n",
                "6",
            ),
            // A write to a file under /proc needs no files that can change.
            (
                "openat(AT_FDCWD</the/root/work>, \"/proc/self/task/12/stat\", O_WRONLY) = 3\n",
                "5",
            ),
            ("open(\"/dev/zero\", O_RDONLY) = 3</dev/zero>\n", "6"),
            ("stat(\"/proc/self/status\", {st_mode=S_IFREG}) = 0\n", "7"),
            ("access(\"/proc//self/./status\", R_OK) = 0\n", "7"),
            ("readlink(\"/proc/self/exe\", \"/its_name\", 64) = 9\n", "7"),
            (
                "openat(3</the/root/proc/17>, \"status\", O_RDONLY) = 4</the/root/proc/17/status>\n",
                "7",
            ),
            (
                "execveat(3</the/root/proc>, \"self/exe\", [\"x\"], NULL, 0 <unfinished ...>\n",
                "7",
            ),
            ("rename(\"/tmp/a\", \"/dev/shm/a\") = -1 EXDEV\n", "6"),
            ("open(\"/proc/config.gz\", O_RDONLY) = -1 ENOENT\n", "later"),
            ("open(\"/dev/fd/63\", O_RDONLY) = 3<pipe:[5]>\n", "7"),
            ("ioctl(3<pipe:[5]>, FIONREAD, [0]) = 0\n", "3"),
            ("prctl(PR_SET_CHILD_SUBREAPER, 1) = 0\n", "3"),
            ("clone(child_stack=NULL, flags=SIGCHLD) = 17\n", "2"),
            (
                "clone3({flags=0, exit_signal=SIGCHLD, stack=NULL, stack_size=0}, 88) = 17\n",
                "4",
            ),
            // Only words: nobody opens that.
            ("write(1</dev/null>, \"/proc/config.gz\", 15) = 15\n", "2"),
        ] {
            assert_eq!(slice_of_trace(trace).as_deref(), Ok(slice), "{trace}");
        }
        let unknown = slice_of_trace("stat(\"/proc/self/sessionid\", 0) = 0\n");
        let why = unknown.expect_err("DESIGN.md doesn't have it");
        assert!(why.contains("/proc/<pid>/sessionid"), "{why}");
    }

    #[test]
    fn no_call_is_counted_before_the_slice_that_brings_it() {
        let report = Path::new(env!("CARGO_MANIFEST_DIR")).join("native/linux-tests.json");
        let calls = table(DESIGN, "**The new calls of each slice,**");
        let mut looked_up = 0;
        for row in &read_report(&report).probes {
            for reason in &row.slice_reasons {
                let (slice, what) = reason.split_once(": ").expect("a slice and a call");
                let call = what.split(['(', ' ']).next().unwrap_or(what);
                let brings = calls.iter().find(|(_, names)| names.contains(&call));
                if let Some((first, _)) = brings
                    && slice != BY_HAND
                {
                    looked_up += 1;
                    assert!(
                        slice_rank(slice) >= slice_rank(first),
                        "{}: \"{reason}\", but slice {first} brings `{call}`",
                        row.name
                    );
                }
            }
        }
        assert!(looked_up > 1000, "only {looked_up} calls are in the table");
    }

    #[test]
    fn what_a_descriptor_is_called_decides_nothing() {
        let args = r#"3</tmp/AF_INET>, "a <3> \"4</b>", 5<socket:[6]>, <unfinished ...>"#;
        assert_eq!(
            without_paths(args),
            r#"3, "a <3> \"4</b>", 5, <unfinished ...>"#
        );
    }

    #[test]
    fn a_note_may_not_lower_a_slice_without_a_word() {
        let measured = ProbeRow {
            slice_reasons: vec!["6: mkdir".to_owned()],
            ..row("it")
        };
        let note = |slice: &str, lowers: Option<&str>| ProbeNote {
            slice: Some(slice.to_owned()),
            lowers: lowers.map(str::to_owned),
            ..ProbeNote::default()
        };
        let slice = |note: &ProbeNote| {
            sort_row(&measured, Some(note)).map(|sorted| sorted.slice.to_owned())
        };
        assert_eq!(slice(&note("7", None)).as_deref(), Ok("7"));
        assert_eq!(slice(&note("3", Some("because"))).as_deref(), Ok("3"));
        let why = slice(&note("3", None)).expect_err("it needs `mkdir`");
        assert!(why.contains("needs slice 6"), "{why}");
        // The trace has caught up, so the word is out of date.
        slice(&note("6", Some("because"))).expect_err("it doesn't lower anything");

        // What the tool can't decide, somebody has to.
        let open = ProbeRow {
            slice_reasons: vec![format!("{BY_HAND}: ioctl(3, 7)")],
            ..row("it")
        };
        sort_row(&open, None).expect_err("nobody has decided");
        assert!(sort_row(&open, Some(&note("2", None))).is_ok());
    }

    #[test]
    fn a_traced_program_finds_no_vdso() {
        let folder = Folder::new("vdso").expect("a folder");
        let (from, to) = (folder.join("from"), folder.join("to"));
        fs::write(
            &from,
            b"..__vdso_clock_gettime\0__vdso_time\0__kernel_clock_gettime\0vdso",
        )
        .expect("write it");
        let NoVdso(copy) = hide_vdso(&from, &to);
        let hidden = fs::read(copy).expect("read it");
        assert_eq!(
            hidden,
            b"..__none_clock_gettime\0__none_time\0__absent_clock_gettime\0vdso"
        );
    }

    #[test]
    fn a_program_that_changed_on_main_is_named() {
        let folder = Folder::new("changed").expect("a folder");
        let programs = folder.join("conformance-probes/src/bin");
        fs::create_dir_all(&programs).expect("make a folder");
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&*folder)
                .args(["-c", "user.name=a", "-c", "user.email=a@b"])
                .args(args)
                .output()
                .expect("run git");
            assert!(out.status.success(), "git {args:?}: {out:?}");
        };
        let commit = |name: &str, text: &str, tag: &str| {
            fs::write(folder.join(name), text).expect("write it");
            git(&["add", name]);
            git(&["commit", "--quiet", "--no-gpg-sign", "--message", tag]);
            git(&["tag", tag]);
        };
        git(&["init", "--quiet"]);
        commit("conformance-probes/src/bin/a.rs", "1", "sorted");
        commit("elsewhere", "1", "same");
        commit("conformance-probes/src/bin/b.rs", "1", "new");
        assert_eq!(
            changed_programs(&folder, "sorted", "same").as_deref(),
            Ok("")
        );
        let changed = changed_programs(&folder, "sorted", "new");
        changed_programs(&folder, "sorted", "nowhere").expect_err("there is no such commit");
        assert_eq!(
            changed.as_deref(),
            Ok("A\tconformance-probes/src/bin/b.rs\n")
        );
    }

    /// `carrick-linux-abi` has the list. If this fails, put the lines that it prints into `DESIGN.md`.
    #[test]
    fn the_design_has_every_feature() {
        use carrick_linux_abi::{Errno, Feature, Flag};
        let says = |refusal: Option<Errno>| match refusal {
            None => "open",
            Some(Errno::EINVAL) => "EINVAL",
            Some(Errno::EAFNOSUPPORT) => "EAFNOSUPPORT",
            Some(other) => panic!("write down what {other:?} is called"),
        };
        let lines = Feature::ALL.iter().map(|feature| {
            let entry = feature.entry();
            let calls = entry.calls.iter().map(|call| call.name);
            let needs = entry.needs.iter().map(|one| one.entry().name);
            // Those of one call that have one answer stand together.
            let alike = |a: &Flag, b: &Flag| (a.call, a.refusal) == (b.call, b.refusal);
            let flags = entry.flags.chunk_by(alike).map(|flags| {
                let names = code_list(flags.iter().map(|flag| flag.name));
                format!("{names} in `{}`: {}", flags[0].call, says(flags[0].refusal))
            });
            let cells = [
                code_list([entry.name]),
                entry.what.trim_end_matches('.').to_owned(),
                code_list(needs),
                code_list(calls),
                flags.collect::<Vec<_>>().join("; "),
                code_list(entry.files),
            ];
            format!("| {} |\n", cells.join(" | "))
        });
        let lines: String = lines.collect();
        assert!(DESIGN.contains(&lines), "DESIGN.md should say:\n{lines}");
    }

    /// What `docs/linux.md` should say of the calls and the features, and doesn't.
    #[cfg(test)]
    fn not_on_the_page(page: &str) -> Vec<String> {
        use carrick_arch::UserVa;
        use carrick_guest_linux::{STACK, first_limit};
        use carrick_kernel::{COMMAND_ROOM, WHOLE};
        use carrick_ladder::programs::WRITTEN;
        use carrick_linux_abi::{Call, Feature, MOST_SEGMENTS, Resource, aarch64};
        let name = |call: &Call| {
            let mut name = String::new();
            for c in format!("{call:?}").chars() {
                if c.is_ascii_uppercase() && !name.is_empty() {
                    name.push('_');
                }
                name.push(c.to_ascii_lowercase());
            }
            name
        };
        let on_arm = |call: &Call| aarch64::CALLS.iter().any(|(_, one)| one == call);
        let mut wrong = Vec::new();

        const OTHERS: &str = "\n**Every other call answers ENOSYS.**\n";
        let calls = page.split_once("\n## System calls\n");
        let calls = calls.and_then(|(_, calls)| calls.split_once(OTHERS));
        if calls.is_none() {
            wrong.push(format!("behind the calls that work, say: {OTHERS}"));
        }
        let calls = calls.map_or("", |(calls, _)| calls);
        let mut entries: Vec<_> = calls.lines().filter(|it| it.starts_with("- ")).collect();
        for call in WRITTEN.iter() {
            let only = if on_arm(call) { "" } else { ", only on x86-64" };
            let start = format!("- **`{}`{only}:** ", name(call));
            let says = |entry: &&str| entry.strip_prefix(&start).is_some_and(|it| !it.is_empty());
            match entries.iter().position(says) {
                Some(at) => drop(entries.remove(at)),
                None => wrong.push(format!(
                    "add to the calls that work, beside its relatives: {start}<its limits>"
                )),
            }
        }
        wrong.extend(
            entries
                .iter()
                .map(|entry| format!("no such call works: {entry}")),
        );
        // Git takes two changes for a conflict if they touch. So the empty line is what lets two branches change two neighbours.
        let touch = page.lines().zip(page.lines().skip(1));
        let touch = touch.filter(|(before, entry)| !before.is_empty() && entry.starts_with("- **"));
        wrong.extend(touch.map(|(_, entry)| format!("an empty line belongs before: {entry}")));

        const FEATURES: &str = "| Feature | What it is | Needs | Its calls |\n|---|---|---|---|\n";
        let table = page.split_once(FEATURES).map_or("", |(_, table)| table);
        let table = table.split_once("\n\n").map_or(table, |(table, _)| table);
        let lines = Feature::ALL.iter().map(|feature| {
            let entry = feature.entry();
            let cells = [
                code_list([entry.name]),
                entry.what.trim_end_matches('.').to_owned(),
                code_list(entry.needs.iter().map(|one| one.entry().name)),
                code_list(entry.calls.iter().map(|call| call.name)),
            ];
            format!("| {} |", cells.join(" | "))
        });
        let lines = lines.collect::<Vec<_>>().join("\n");
        if table != lines {
            wrong.push(format!("the table of features should be:\n{lines}"));
        }

        let kib = |bytes: u64| {
            assert_eq!(bytes % 1024, 0, "write {bytes} in another unit");
            match bytes / 1024 {
                kib if kib % 1024 == 0 => format!("{} MiB", kib / 1024),
                kib => format!("{kib} KiB"),
            }
        };
        let files = first_limit(Resource::OpenFiles);
        let bits = UserVa::END.next_power_of_two().ilog2();
        for (what, much) in [
            (
                "The arguments of a launch, its environment and the folder that it begins in, together, less a few bytes",
                kib(COMMAND_ROOM as u64),
            ),
            ("Stack, with what is on it at the start", kib(STACK as u64)),
            ("Open files of a program", files.soft.0.to_string()),
            (
                "Open files, if it asks for more with `prlimit64`",
                files.hard.0.to_string(),
            ),
            ("Segments in the program's file", MOST_SEGMENTS.to_string()),
            ("Addresses", format!("{bits} bits")),
            (
                "Lowest address that a program may have",
                kib(UserVa::LOWEST.get()),
            ),
            (
                "A `write` or `writev` that nobody else's bytes can split, at most",
                kib(WHOLE as u64),
            ),
        ] {
            let line = format!("| {what} | {much} |");
            if !page.lines().any(|one| one == line) {
                wrong.push(format!("the limits should say: {line}"));
            }
        }
        wrong
    }
    #[cfg(test)]
    const LINUX: &str = include_str!("../../../../docs/linux.md");

    /// The page for whoever runs programs has an entry for each call and a row for each feature. What a call can't do yet is for its
    /// author to say, in the same entry.
    #[test]
    fn the_page_has_every_call_and_every_feature() {
        let wrong = not_on_the_page(LINUX);
        assert!(wrong.is_empty(), "docs/linux.md: {}", wrong.join("\n"));
    }
    #[test]
    fn a_line_that_the_page_lacks_is_named() {
        let line = |start: &str| {
            let line = LINUX.lines().find(|line| line.starts_with(start));
            format!("{}\n", line.expect("the page has it"))
        };
        let write = line("- **`write`:** ");
        for (from, to, says) in [
            (
                write.clone(),
                String::new(),
                "add to the calls that work, beside its relatives: - **`write`:** <its limits>",
            ),
            (
                write.clone(),
                "- **`write`:** \n".into(),
                "add to the calls that work, beside its relatives: - **`write`:**",
            ),
            (
                write.clone(),
                write.replace("`:**", "`, only on x86-64:**"),
                "add to the calls that work, beside its relatives: - **`write`:**",
            ),
            (
                write.clone(),
                format!("{write}\n- **`ptrace`:** All of it.\n"),
                "no such call works: - **`ptrace`:**",
            ),
            (
                format!("\n{write}"),
                write.clone(),
                "an empty line belongs before: - **`write`:**",
            ),
            (
                line("**Every other call"),
                String::new(),
                "behind the calls that work, say: ",
            ),
            (
                line("| `epoll` | "),
                String::new(),
                "the table of features should be:",
            ),
            (
                "| 73 |".to_owned(),
                "| 74 |".to_owned(),
                "the limits should say: | Segments in the program's file | 73 |",
            ),
        ] {
            let wrong = not_on_the_page(&LINUX.replacen(&from, &to, 1));
            assert!(
                wrong.iter().any(|one| one.starts_with(says)),
                "{says}: {wrong:?}"
            );
        }
    }

    /// The numbers after each "row" or "rows": "rows 2 to 4, 6 and 9" are five.
    #[cfg(test)]
    fn rows_in(text: &str) -> Vec<u32> {
        let mut rows = Vec::new();
        for list in text.split("row").skip(1) {
            let mut to = false;
            for word in list.trim_start_matches('s').split_whitespace() {
                match (word.trim_matches([',', '.', ';']).parse::<u32>(), word) {
                    (Ok(row), _) if to => {
                        rows.extend(rows.last().map_or(row, |last| last + 1)..=row)
                    }
                    (Ok(row), _) => rows.push(row),
                    (_, "to" | "and") => {}
                    _ => break,
                }
                to = word == "to";
            }
        }
        rows
    }

    /// A slice of `DESIGN.md` must pass rows of `lessons.md`, and those name programs. This page may have one of them in a later
    /// slice, and then `DESIGN.md` has to say so.
    #[test]
    fn the_design_and_the_page_agree() {
        const LESSONS: &str = include_str!("../../../../docs/design/lessons.md");
        let native = Path::new(env!("CARGO_MANIFEST_DIR")).join("native");
        let report = read_report(&native.join("linux-tests.json"));
        let notes = load_notes(&native.join("linux-tests-notes.json"));
        let sorted = sort(&report.probes, &notes).expect("every program has a slice");
        let slice_of = |name: &str| sorted.iter().find(|p| p.row.name == name).map(|p| p.slice);

        let must_pass = |text: &'static str| {
            let after = text
                .split_once("*Must pass:*")
                .expect("what it must pass")
                .1;
            after.split(" *Parallel:*").next().unwrap_or(after)
        };
        let paragraph = |title: &str| {
            let from = DESIGN
                .find(title)
                .unwrap_or_else(|| panic!("DESIGN.md has no {title:?}"));
            &DESIGN[from..]
        };
        let line = |text: &'static str| text.lines().next().unwrap_or(text);
        let mut slices: Vec<(&str, &str)> = ["2", "3", "4", "5"]
            .iter()
            .map(|slice| {
                (
                    *slice,
                    line(must_pass(paragraph(&format!("**Slice {slice}.")))),
                )
            })
            .collect();
        // Three slices in one sentence: "6: rows 9, 25. 7: rows 26 and 28. 8: ...".
        let last = line(must_pass(paragraph("**Slices 6 to 8.")));
        let (six, rest) = last.split_once(" 7: ").expect("what slice 7 must pass");
        let (seven, eight) = rest.split_once(" 8: ").expect("what slice 8 must pass");
        slices.extend([("6", six), ("7", seven), ("8", eight)]);

        let mut later: BTreeSet<(&str, &str)> = BTreeSet::new();
        let mut seen = 0;
        for (slice, text) in slices {
            let named = text.split('`').skip(1).step_by(2);
            let rows = rows_in(text);
            assert!(!rows.is_empty(), "slice {slice} must pass no row: {text}");
            let in_rows = rows.iter().flat_map(|row| {
                let row = row.to_string();
                let found = LESSONS.lines().find(|line| {
                    line.starts_with(&format!("| {row} |"))
                        || line.starts_with(&format!("| **{row}** |"))
                });
                let cell = found.and_then(|line| line.split('|').nth(2));
                cell.unwrap_or_else(|| panic!("lessons.md has no row {row}"))
                    .split('`')
                    .skip(1)
                    .step_by(2)
            });
            for name in named.chain(in_rows) {
                if let Some(its) = slice_of(name) {
                    seen += 1;
                    if slice_rank(its) > slice_rank(slice) {
                        later.insert((its, name));
                    }
                }
            }
        }
        assert!(
            seen > 30,
            "only {seen} of the ladder's programs are in the table"
        );
        let said: BTreeSet<(&str, &str)> = table(DESIGN, "come later than their row")
            .into_iter()
            .flat_map(|(slice, names)| names.into_iter().map(move |name| (slice, name)))
            .collect();
        assert_eq!(
            said, later,
            "left is what DESIGN.md says, right is what the page says"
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
            "mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x1000\n",
            "execve(\"/p\", [\"/p\", \"2\"], 0) = 0\n",
            "poll([{fd=0, events=0}], 1, 0) = 0 (Timeout)\n",
            "rt_sigaction(SIGSEGV, {sa_handler=0x2000, sa_mask=[]}, NULL, 8) = 0\n",
            "rt_sigaction(SIGBUS, {sa_handler=0x2000, sa_mask=[]}, NULL, 8) = 0\n",
            "ppoll([{fd=0, events=0}], 1, {tv_sec=0, tv_nsec=0}, NULL, 8) = 0\n",
            "rt_sigaction(SIGUSR1, NULL, {sa_handler=SIG_DFL}, 8) = 0\n",
        );
        assert_eq!(
            slice_of_trace(base).as_deref(),
            Ok("3"),
            "two successful execves with startup poll/ppoll/sigaction and MAP_PRIVATE stay in slice 3"
        );

        let failed_exec = format!(
            "{base}execve(\"/missing\", [\"/missing\"], 0) = -1 ENOENT\nrt_sigaction(SIGSEGV, {{sa_handler=0x3000, sa_mask=[]}}, NULL, 8) = 0\n"
        );
        assert_eq!(
            slice_of_trace(&failed_exec).as_deref(),
            Ok("5"),
            "a failed execve does not grant an extra baseline SIGSEGV handler"
        );

        let shared = format!(
            "{base}mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0) = 0x1000\n"
        );
        assert!(parse_strace(&shared, "/the/root", false).has_mmap_shared);

        let waits = format!("{base}poll([{{fd=3, events=POLLIN}}], 1, -1) = 1\n");
        assert_eq!(slice_of_trace(&waits).as_deref(), Ok("5"));

        let ppoll_waits = format!(
            "{base}ppoll([{{fd=3, events=POLLIN}}], 1, {{tv_sec=1, tv_nsec=0}}, NULL, 8) = 0\n"
        );
        assert_eq!(slice_of_trace(&ppoll_waits).as_deref(), Ok("5"));

        let handler = format!(
            "{base}rt_sigaction(SIGUSR1, {{sa_handler=0x3000, sa_mask=[]}}, NULL, 8) = 0\n"
        );
        assert_eq!(slice_of_trace(&handler).as_deref(), Ok("5"));

        let siginfo_handler = format!(
            "{base}rt_sigaction(SIGSEGV, {{sa_sigaction=0x3000, sa_flags=SA_SIGINFO}}, NULL, 8) = 0\n"
        );
        assert_eq!(slice_of_trace(&siginfo_handler).as_deref(), Ok("5"));

        let siginfo_ign = format!(
            "{base}rt_sigaction(SIGUSR1, {{sa_sigaction=SIG_IGN, sa_flags=SA_SIGINFO}}, NULL, 8) = 0\n"
        );
        assert_eq!(slice_of_trace(&siginfo_ign).as_deref(), Ok("3"));

        let closed_tty_ioctl =
            format!("{base}ioctl(0, TIOCGWINSZ, 0x7fff0000) = -1 EBADF (Bad file descriptor)\n");
        assert_eq!(
            slice_of_trace(&closed_tty_ioctl).as_deref(),
            Ok("3"),
            "isatty on a closed fd returns EBADF and stays in slice 3"
        );
    }

    /// `old` keeps a program's name, and the page has ours. It has to be a new one.
    #[test]
    fn a_new_name_is_only_for_one() {
        let native = Path::new(env!("CARGO_MANIFEST_DIR")).join("native");
        let text = fs::read_to_string(native.join("linux-tests.json")).expect("read data JSON");
        let report: Report = serde_json::from_str(&text).expect("parse data JSON");
        let mut notes = load_notes(&native.join("linux-tests-notes.json"));
        let sorted = sort(&report.probes, &notes).unwrap_or_else(|why| panic!("{why}"));
        let ours = sorted.iter().find(|p| p.row.name == "signals");
        assert_eq!(ours.expect("the old carrick has it").name, "signalcalls");
        drop(sorted);
        for taken in ["sigchld", "signals", "signalcalls"] {
            let note = ProbeNote {
                called: Some(taken.to_owned()),
                ..ProbeNote::default()
            };
            notes.insert("itimer".to_owned(), note);
            let why = sort(&report.probes, &notes).expect_err("the name is taken");
            assert!(why.contains(&format!("is called {taken} too")), "{why}");
        }
    }

    #[test]
    fn checked_in_report_notes_and_page_hold_together() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let base = manifest.join("native");
        let text = fs::read_to_string(base.join("linux-tests.json")).expect("read data JSON");
        let report: Report = serde_json::from_str(&text).expect("parse data JSON");
        assert_eq!(
            text.lines().count(),
            report.probes.len() + 2,
            "linux-tests.json must keep one line per program"
        );
        let notes = load_notes(&base.join("linux-tests-notes.json"));
        let sorted = sort(&report.probes, &notes).unwrap_or_else(|why| panic!("{why}"));
        for p in &sorted {
            let row = p.row;
            if !matches!(p.slice, "2" | "3") || p.action == "leave" {
                continue;
            }
            let arm_only = p.needs.contains(&"aarch64");
            assert!(
                (!row.build_ok && arm_only) || (row.build_ok && row.exit_codes == [0]),
                "{} is on a list, and it neither ended with 0 nor is it for arm64 only: {row:?}",
                row.name
            );
            assert!(
                !row.name.contains("vdso")
                    && row.dynamic_run.is_none()
                    && !p
                        .needs
                        .iter()
                        .any(|need| need.to_ascii_lowercase().contains("vdso")),
                "{} depends on a vDSO",
                row.name
            );
            if row.has_arm_code || arm_only {
                assert!(
                    p.note.contains("Arm64 code read"),
                    "{} has arm64 code, and no note says that somebody read it: {:?}",
                    row.name,
                    p.note
                );
            }
        }
        let page = fs::read_to_string(manifest.join("../../docs/design/linux-tests.md"))
            .expect("read the page");
        assert_eq!(
            page,
            render_markdown_string(&report, &sorted),
            "docs/design/linux-tests.md isn't what the data and the notes say: run sort_probes --render-only"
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

    #[test]
    fn run_with_timeout_kills_setsid_descendant() {
        let folder = Folder::new("setsid").expect("a folder");
        let fifo = folder.join("fifo");
        let mk = Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(mk.success(), "mkfifo failed: {mk}");

        let (started_tx, started_rx) = mpsc::channel();
        let (closed_tx, closed_rx) = mpsc::channel();
        let fifo_reader = fifo.clone();
        let reader = thread::spawn(move || {
            let mut f = fs::File::open(&fifo_reader).expect("open fifo for read");
            let mut buf = [0u8; 6];
            let _ = f.read_exact(&mut buf);
            let _ = started_tx.send(buf);
            let mut rest = Vec::new();
            let _ = f.read_to_end(&mut rest);
            let _ = closed_tx.send(());
        });

        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            &format!(
                "exec /usr/bin/setsid --wait sh -c 'exec 3>{}; echo ready >&3; sleep 30'",
                fifo.display()
            ),
        ]);
        let start = Instant::now();
        let res = run_with_timeout(cmd, Duration::from_millis(500));
        let elapsed = start.elapsed();
        assert_eq!(res.code, -999, "expected timeout code, got {res:?}");
        assert!(
            elapsed < Duration::from_secs(5),
            "run_with_timeout waited on setsid child for {elapsed:?}"
        );
        let started = started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("setsid child never signalled readiness");
        assert_eq!(&started, b"ready\n");
        closed_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("setsid child survived timeout (fifo write end stayed open)");
        reader.join().expect("fifo reader panicked");
        let _ = fs::remove_file(&fifo);
    }
}
