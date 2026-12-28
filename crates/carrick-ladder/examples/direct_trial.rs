//! **A trial, and not for `main` (#5143).** Which cases say on a real Linux without a container what their records say? It runs them as
//! root, so it does so only on a machine of GitHub's, which nobody needs afterwards. Anywhere else it refuses.
//!
//! `scripts/ask-linux.sh --here` starts it on this branch.
#[cfg(not(target_os = "linux"))]
fn main() {
    panic!("it needs Linux")
}
#[cfg(target_os = "linux")]
fn main() {
    trial::main()
}
#[cfg(target_os = "linux")]
mod trial {
    use carrick_ladder::{
        early::{self, Image},
        facts::{self, Facts},
        native::{
            Conversation, Linux, NativeRecord, RecordStatus, RunDigest, compare_run,
            early_record_path, hash_stream, linux_kernel_release, record_in, record_of_on_linux,
            write_beside,
        },
        programs::{self, Case, Files, Form, Input, PLAIN, ProgramKind, TargetArch},
    };
    use std::{
        collections::BTreeMap,
        env,
        ffi::OsStr,
        fs, io,
        os::unix::{
            fs::{PermissionsExt, chroot},
            process::{CommandExt, ExitStatusExt},
        },
        path::{Path, PathBuf},
        process::{Command, Stdio},
        sync::{
            Mutex,
            atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed},
            mpsc,
        },
        thread,
        time::{Duration, Instant},
    };

    /// Whatever could touch the machine that it runs on. [`run`] refuses each of these.
    const NEVER: &[(&str, &str)] = &[
        ("kill_everyone", "a signal to everybody"),
        ("kill_everyone-init", "a signal to number 1"),
        ("kill_everyone-threads", "a signal to everybody"),
        ("strikes", "a signal to everybody"),
        ("packs", "a signal to everybody"),
        ("targets", "a signal to everybody"),
        ("kills", "a signal to number 1"),
        ("orphans-crowd", "its children fork until process 1 ends"),
        ("init", "its children go on until process 1 ends"),
        ("clone3-rights", "it would get new namespaces"),
        ("clones", "it asks for new namespaces"),
        ("refusedforks", "more memory than the machine has"),
    ];
    /// They say that they have to be process 1 and do nothing else, or they ask about the host's name. The others that ask about process 1
    /// have a record as its child, and that is what they are compared with here.
    const ASKS_ABOUT_THE_CONTAINER: &[&str] = &[
        "after_echild",
        "pidnsroot",
        "pidnsinitreap",
        "pidnsorphanreap",
        "another",
        "cuts-orphans",
        "cuts-last-signal",
        "getrusage-children",
        "groups",
        "orphaned_group",
        "regroup",
        "regroup-ignored",
        "wait4-last-signals",
        "etchostnamefile",
        "selfhostnameresolve",
    ];
    /// Programs that come near a limit of the machine: many processes or threads, much memory, many files, or every CPU. They come last, one
    /// after the other.
    const HEAVY: &[&str] = &[
        "bigallocfree",
        "contended",
        "cpu_limit",
        "crowd",
        "execve_crowd",
        "exitfork",
        "forks_busy",
        "forkstackstorm",
        "last_memory",
        "manyfiles",
        "manythreads",
        "mappings",
        "rewrite",
        "storm",
        "thousand",
        "too_few_cpus",
        "worked",
    ];
    /// As `LIMITS` in `src/native.rs`: soft, and hard.
    const NONE: u64 = libc::RLIM_INFINITY;
    const LIMITS: [(u32, u64, u64); 15] = [
        (libc::RLIMIT_CORE as u32, 0, NONE),
        (libc::RLIMIT_CPU as u32, NONE, NONE),
        (libc::RLIMIT_DATA as u32, NONE, NONE),
        (libc::RLIMIT_FSIZE as u32, NONE, NONE),
        (libc::RLIMIT_LOCKS as u32, NONE, NONE),
        (libc::RLIMIT_MEMLOCK as u32, 8_388_608, 8_388_608),
        (libc::RLIMIT_MSGQUEUE as u32, 819_200, 819_200),
        (libc::RLIMIT_NICE as u32, 0, 0),
        (libc::RLIMIT_NOFILE as u32, 1024, 524_288),
        (libc::RLIMIT_NPROC as u32, NONE, NONE),
        (libc::RLIMIT_RSS as u32, NONE, NONE),
        (libc::RLIMIT_RTPRIO as u32, 0, 0),
        (libc::RLIMIT_RTTIME as u32, NONE, NONE),
        (libc::RLIMIT_SIGPENDING as u32, 65_536, 65_536),
        (libc::RLIMIT_STACK as u32, 8_388_608, NONE),
    ];
    /// The capabilities that Docker leaves to root: capabilities(7) has the numbers, and Docker's manual the list. So nobody in there can
    /// mount, reboot, set a clock or the host's name, or load a module.
    const KEEPS: [u64; 14] = [0, 1, 3, 4, 5, 6, 7, 8, 10, 13, 18, 27, 29, 31];
    const MOST: Duration = Duration::from_secs(60);
    const ALL: Duration = Duration::from_secs(420);
    const RUNS: usize = 10;
    /// In a folder of its own, which `lists` leaves out as something that isn't the image's.
    const RUNS_IT: &str = "/carrick/runs_it";
    const GROUPS: &str = "/sys/fs/cgroup";

    pub fn main() {
        let is = |name: &str, value: &str| env::var(name).as_deref() == Ok(value);
        assert!(
            is("GITHUB_ACTIONS", "true") && is("RUNNER_ENVIRONMENT", "github-hosted"),
            "this runs programs as root, without a container. So it does that only on a machine of GitHub's"
        );
        // SAFETY: it only answers.
        assert_eq!(unsafe { libc::geteuid() }, 0, "it needs root");
        let arch = TargetArch::host().expect("one of our two CPUs");
        let kernel = linux_kernel_release().expect("its release");
        for name in (NEVER.iter().map(|(name, _)| name)).chain(ASKS_ABOUT_THE_CONTAINER) {
            assert!(
                facts::programs().any(|its| its.cases.iter().any(|its| its.case.name == *name)),
                "there is no case {name}"
            );
        }
        let own = |whose: &str| fs::read_link(format!("/proc/{whose}/ns/mnt")).expect("its mounts");
        assert_ne!(
            own("self"),
            own("1"),
            "it needs mounts of its own: unshare(1)"
        );
        let target = env::current_dir().expect("a folder").join("target");
        let folders = Folders {
            small: target.join("trial-small"),
            yardstick: target.join("trial-yardstick"),
        };
        for folder in [&folders.small, &folders.yardstick] {
            fs::create_dir(folder).expect("a new folder")
        }
        unpack(&folders.yardstick, arch).expect("the image");
        fill(&folders.small, arch).expect("the folder");
        for folder in [&folders.small, &folders.yardstick] {
            starter(folder, arch).expect("the starter");
            is_ready(folder).expect("its mounts")
        }
        let groups = Path::new(GROUPS).join("carrick-trial");
        let on = |at: &Path| fs::write(at.join("cgroup.subtree_control"), "+memory +pids");
        on(Path::new(GROUPS)).expect("the controllers");
        fs::create_dir_all(&groups).expect("a cgroup");
        on(&groups).expect("the controllers");

        surroundings(&folders, &groups);
        let its = |facts: &&Facts| {
            facts.case.spec().is_for(arch)
                && !ASKS_ABOUT_THE_CONTAINER.contains(&facts.case.name)
                && NEVER.iter().all(|(name, _)| *name != facts.case.name)
        };
        let ours = facts::programs().flat_map(|program| program.cases);
        let cases: Vec<Case> = ours.filter(its).map(|facts| facts.case).collect();
        let (heavy, light): (Vec<_>, Vec<_>) =
            (cases.iter()).partition(|case| HEAVY.contains(&case.program));
        let workers = thread::available_parallelism().map_or(2, usize::from);
        println!(
            "TRIAL {} {kernel}: {} cases, {RUNS} runs in turn and {RUNS} at once, {workers} cases at a time",
            arch.name(),
            cases.len()
        );
        let (next, begin) = (AtomicUsize::new(0), Instant::now());
        let found = Mutex::new(BTreeMap::new());
        let goes = |case: &Case| {
            if begin.elapsed() > ALL {
                return;
            }
            let since = Instant::now();
            let said = asks(case, arch, &kernel, &folders, &groups);
            found
                .lock()
                .expect("nobody panics")
                .insert(case.name, (said, since.elapsed()));
        };
        thread::scope(|all| {
            for _ in 0..workers {
                all.spawn(|| {
                    while let Some(case) = light.get(next.fetch_add(1, Relaxed)) {
                        goes(case)
                    }
                });
            }
        });
        println!(
            "LIGHT {} {} of them in {:.1?}",
            arch.name(),
            light.len(),
            begin.elapsed()
        );
        for case in heavy {
            goes(&case)
        }
        let found = found.into_inner().expect("nobody panics");
        planted(arch, &kernel, &folders, &groups);
        let same = found.values().filter(|(said, _)| said.is_ok()).count();
        for (name, (said, time)) in &found {
            if let Err(why) = said {
                println!(
                    "OTHERWISE {} {name} ({time:.1?}): {}",
                    arch.name(),
                    why.replace('\n', " / ")
                );
            }
        }
        for case in cases.iter().filter(|case| !found.contains_key(case.name)) {
            println!("NOT TRIED {} {}", arch.name(), case.name)
        }
        let mut slow: Vec<_> = found
            .iter()
            .map(|(name, (_, time))| (*time, *name))
            .collect();
        slow.sort();
        slow.reverse();
        slow.truncate(8);
        println!("SLOWEST {} {slow:.1?}", arch.name());
        println!(
            "SAME {} {same} of {} in {:.1?}",
            arch.name(),
            cases.len(),
            begin.elapsed()
        );
    }

    /// Every program at its path, and the few files of the small image.
    fn fill(root: &Path, arch: TargetArch) -> io::Result<()> {
        let write = |path: &str, runs: bool, bytes: &[u8]| {
            let path = root.join(path);
            fs::write(&path, bytes)?;
            let mode = if runs { 0o755 } else { 0o644 };
            #[expect(clippy::disallowed_methods, reason = "it stands for an image")]
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
        };
        for folder in early::FOLDERS {
            fs::create_dir_all(root.join(folder))?
        }
        for spec in programs::all().chain(early::all()) {
            match spec.kind {
                // One case asks for a file of this name because no image has one.
                ProgramKind::Linux if spec.name == "nothing" => {}
                ProgramKind::Linux | ProgramKind::Std(_) if spec.is_for(arch) => {
                    write(spec.name, true, &programs::committed_bytes(spec, arch)?)?
                }
                ProgramKind::Linux
                | ProgramKind::Std(_)
                | ProgramKind::Toy
                | ProgramKind::Front => {}
            }
        }
        for plain in PLAIN {
            write(plain.name, plain.runs, plain.bytes)?
        }
        for (path, program) in early::PROGRAMS {
            write(
                path,
                true,
                &programs::committed_bytes(programs::named(program), arch)?,
            )?
        }
        for (path, text) in early::TEXTS {
            write(path, true, text.as_bytes())?
        }
        Ok(())
    }
    /// Where the programs are.
    struct Folders {
        /// Our programs and the few files of the small image.
        small: PathBuf,
        /// The image with our own files, as Docker puts it together.
        yardstick: PathBuf,
    }
    impl Folders {
        fn of(&self, case: &Case) -> &Path {
            match case.files {
                Files::NotAsked | Files::Of(Image::Small) => &self.small,
                Files::Of(Image::Yardstick) => &self.yardstick,
                Files::Of(Image::Official(_)) => panic!("{} stays in Docker", case.name),
            }
        }
    }
    fn does(program: &str, args: &[&dyn AsRef<OsStr>]) -> io::Result<()> {
        let mut command = Command::new(program);
        args.iter().for_each(|arg| _ = command.arg(arg));
        let done = command.status()?;
        if !done.success() {
            return Err(io::Error::other(format!("{command:?}: {done}")));
        }
        Ok(())
    }
    /// Docker only puts the layers together. It starts nothing.
    fn unpack(root: &Path, arch: TargetArch) -> io::Result<()> {
        let early = (early::SLICES.iter()).find(|early| early.image == Image::Yardstick);
        let linux = Linux::early(arch, early.expect("slice 3"))?;
        let archive = root.with_extension("tar");
        linux.export(&archive)?;
        does(
            "tar",
            &[
                &"--extract",
                &"--numeric-owner",
                &"--same-permissions",
                &"--directory",
                &root,
                &"--file",
                &archive,
            ],
        )
    }
    fn starter(root: &Path, arch: TargetArch) -> io::Result<()> {
        let path = root.join(RUNS_IT.trim_start_matches('/'));
        fs::create_dir_all(root.join("carrick"))?;
        fs::write(
            &path,
            programs::committed_bytes(programs::named("runs_it"), arch)?,
        )?;
        #[expect(clippy::disallowed_methods, reason = "it stands for an image")]
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
    }
    /// Nobody can write to it, but for `/dev/shm`. `/dev` has a null device and nothing else.
    fn is_ready(root: &Path) -> io::Result<()> {
        for folder in ["proc", "dev", "dev/shm", "etc"] {
            fs::create_dir_all(root.join(folder))?
        }
        // Docker adds these to every image.
        let hostname = format!("{}\n", early::HOSTNAME);
        let hosts = format!(
            "127.0.0.1\tlocalhost\n{}\t{}\n",
            "127.0.1.1",
            early::HOSTNAME
        );
        let resolv = format!("nameserver {}\n", early::DNS);
        for (path, text) in [
            ("etc/hostname", hostname),
            ("etc/hosts", hosts),
            ("etc/resolv.conf", resolv),
        ] {
            fs::write(root.join(path), text)?
        }
        let null = root.join("dev/null");
        if null.symlink_metadata().is_ok() {
            fs::remove_file(&null)?
        }
        does("mknod", &[&"--mode=666", &null, &"c", &"1", &"3"])?;
        does("mount", &[&"--bind", &root, &root])?;
        does("mount", &[&"--options", &"remount,bind,ro", &root])?;
        does(
            "mount",
            &[
                &"--types",
                &"proc",
                &"--options",
                &"ro",
                &"proc",
                &root.join("proc"),
            ],
        )?;
        does(
            "mount",
            &[&"--types", &"tmpfs", &"tmpfs", &root.join("dev/shm")],
        )
    }
    /// The starter itself: what a program finds is what it finds in Docker, but for the numbers of processes.
    fn surroundings(folders: &Folders, groups: &Path) {
        let case = Case::plain("surroundings").as_a(Form::Execed);
        let found = run(&case, folders, groups)
            .expect("it runs")
            .stdout
            .expect("text");
        let source = include_str!("../tests/native.rs");
        let (_, want) = source
            .split_once("const SURROUNDINGS: &str = \"\\\n")
            .expect("it's there");
        let (want, _) = want.split_once("\";").expect("its end");
        assert_eq!(found.lines().count(), want.lines().count(), "{found}");
        let mut wrong = 0;
        for (found, want) in found
            .lines()
            .zip(want.lines())
            .filter(|(found, want)| found != want)
        {
            let is_a_number = ["pid ", "parent ", "group ", "session "]
                .iter()
                .any(|word| want.starts_with(word));
            println!("SURROUNDINGS {found:?}, and in Docker {want:?}");
            wrong += u32::from(!is_a_number);
        }
        assert_eq!(
            wrong, 0,
            "the starter gives a program something else than Docker does"
        );
    }
    /// A record that is wrong has to be noticed, or no answer here says anything.
    fn planted(arch: TargetArch, kernel: &str, folders: &Folders, groups: &Path) {
        let case = Case::plain("getppid").as_a(Form::Execed);
        let record = record_of_on_linux(&case.recorded_as(), arch, kernel).expect("its record");
        let run = run(&case, folders, groups).expect("it runs");
        compare_run(&record, &record.kernel, &run).expect("the right record");
        let mut text = record.stdout.expect("text");
        let last = text.pop().zip(text.pop()).expect("a last line").1;
        text.push(if last == '0' { '1' } else { '0' });
        text.push('\n');
        let (stdout_bytes, stdout_sha256, stdout) = hash_stream(text.as_bytes()).expect("bytes");
        let wrong = NativeRecord {
            stdout_bytes,
            stdout_sha256,
            stdout,
            ..record
        };
        let why = compare_run(&wrong, &wrong.kernel, &run).expect_err("a wrong record is noticed");
        println!("PLANTED a wrong record of getppid, and it's noticed: {why:?}");
    }
    /// So often, and each time it has to say what its record says.
    fn asks(
        case: &Case,
        arch: TargetArch,
        kernel: &str,
        folders: &Folders,
        groups: &Path,
    ) -> Result<(), String> {
        let case = case.as_a(Form::Execed);
        let says = |why: &dyn std::fmt::Debug| format!("{why:?}");
        let recorded = case.recorded_as();
        let record = match record_of_on_linux(&recorded, arch, kernel) {
            Err(why) if why.is_a_gap() => {
                let json = fs::read_to_string(early_record_path(recorded.name, arch))
                    .map_err(|why| format!("no record: {why}"))?;
                record_in(&json, &recorded, arch)
            }
            record => record,
        };
        let record = record.map_err(|why| says(&why))?;
        let once = |n: usize| {
            let run = run(&case, folders, groups).map_err(|why| format!("run {n}: {why}"))?;
            compare_run(&record, &record.kernel, &run)
                .map_err(|why| format!("run {n}: {}", says(&why)))
        };
        // As for a record: so often in turn, and then so many at once.
        (1..=RUNS).try_for_each(once)?;
        if HEAVY.contains(&case.program) {
            return Ok(());
        }
        thread::scope(|all| {
            let all = [(); RUNS].map(|()| all.spawn(|| once(RUNS + 1)));
            all.map(|one| one.join().expect("it answers"))
                .into_iter()
                .collect()
        })
    }

    /// A cgroup with a limit for memory. Whoever is in it when the case is over is ended.
    struct Group(PathBuf);
    impl Group {
        fn new(groups: &Path) -> io::Result<Group> {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let path = groups.join(NEXT.fetch_add(1, Relaxed).to_string());
            fs::create_dir(&path)?;
            let group = Group(path);
            fs::write(group.0.join("memory.max"), "1G")?;
            fs::write(group.0.join("memory.swap.max"), "0")?;
            // No case makes more than some 2,000.
            fs::write(group.0.join("pids.max"), "8000")?;
            Ok(group)
        }
        /// Everybody in it, and it can't be missed by whoever forks just then: cgroups(7).
        fn kill(&self) {
            fs::write(self.0.join("cgroup.kill"), "1").expect("root may do so");
        }
        fn ran_out(&self) -> io::Result<bool> {
            let events = fs::read_to_string(self.0.join("memory.events"))?;
            Ok(events
                .lines()
                .any(|line| line.starts_with("oom_kill ") && line != "oom_kill 0"))
        }
    }
    impl Drop for Group {
        fn drop(&mut self) {
            self.kill();
            // A trial may look again and again. What comes after it waits for `cgroup.events`.
            let since = Instant::now();
            while let Err(why) = fs::remove_dir(&self.0) {
                assert!(since.elapsed() < MOST, "somebody is still there: {why}");
                thread::sleep(Duration::from_millis(1))
            }
        }
    }
    fn run(case: &Case, folders: &Folders, groups: &Path) -> io::Result<RunDigest> {
        // The last look before anything runs.
        if NEVER.iter().any(|(name, _)| *name == case.name) {
            panic!("{} may touch the machine", case.name)
        }
        let group = Group::new(groups)?;
        let procs = fs::OpenOptions::new()
            .write(true)
            .open(group.0.join("cgroup.procs"))?;
        let mut command = match case.input {
            Input::Nothing => {
                let mut command = Command::new("/start");
                command.args(case.env);
                command
            }
            // As `run_in` in `src/native.rs`: the letters come through number 3.
            Input::Letters => {
                let mut command = Command::new("/keeps_input");
                command.arg("/start").args(case.env);
                command
            }
            Input::Counted(_) | Input::Sequences { .. } => {
                let mut command = Command::new(RUNS_IT);
                command.env_clear();
                command.envs(case.env.iter().filter_map(|one| one.split_once('=')));
                command
            }
        };
        let mut started = case.started();
        started[0] = RUNS_IT.to_owned();
        // With `start` in front, `runs_it` is what that one becomes. Else it's the first program.
        command.args(match case.input {
            Input::Nothing | Input::Letters => &started[..],
            Input::Counted(_) | Input::Sequences { .. } => &started[1..],
        });
        if matches!(case.input, Input::Nothing | Input::Letters) {
            command.env_clear();
        }
        let root = folders.of(case).to_owned();
        let (piped, input) = (Stdio::piped, case.input.bytes());
        command
            .stdin(if case.input == Input::Nothing {
                Stdio::null()
            } else {
                piped()
            })
            .stdout(piped())
            .stderr(piped());
        // SAFETY: between the fork and the `execve` it only makes system calls, and allocates nothing but what `chroot` needs for the path.
        // Other threads of this trial hold no lock that these need: glibc's own `fork` sees to its allocator.
        unsafe {
            command.pre_exec(move || {
                io::Write::write_all(&mut &procs, b"0")?;
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                chroot(&root)?;
                env::set_current_dir("/")?;
                becomes()
            });
        }
        let mut child = command.spawn()?;
        if let Some(input) = input {
            write_beside(child.stdin.take().expect("a pipe"), input)
        }
        let (out, err) = (
            child.stdout.take().expect("a pipe"),
            child.stderr.take().expect("a pipe"),
        );
        let hears = (case.input == Input::Letters).then(|| child.stdin.take().expect("a pipe"));
        let out = thread::spawn(move || match hears {
            Some(hears) => hash_stream(Conversation::new(out, hears)),
            None => hash_stream(out),
        });
        let err = thread::spawn(move || hash_stream(err));
        let (tell, ended) = mpsc::channel();
        thread::spawn(move || tell.send(child.wait()));
        let end = ended.recv_timeout(MOST);
        let ran_out = group.ran_out()?;
        let left = fs::read_to_string(group.0.join("pids.current"))?;
        if end.is_ok() && left.trim() != "0" {
            println!("LEFT BEHIND {}: {}", case.name, left.trim())
        }
        // Whoever is left behind also holds the pipes.
        group.kill();
        let (out, err) = (
            out.join().expect("it only reads")?,
            err.join().expect("it only reads")?,
        );
        let end = end.map_err(|_| {
            io::Error::other(format!(
                "it hasn't ended, and has said {:?}",
                tail(out.2.as_deref())
            ))
        })??;
        if ran_out {
            return Err(io::Error::other("its memory ran out"));
        }
        let status = match (end.code(), end.signal()) {
            (Some(code @ 0..125), _) => RecordStatus::Exited(code as u8),
            (Some(code @ 129..=192), _) => RecordStatus::Signalled(code - 128),
            other => {
                return Err(io::Error::other(format!(
                    "whoever waited for it ended with {other:?}, and it has said {:?}",
                    tail(err.2.as_deref())
                )));
            }
        };
        Ok(RunDigest {
            status,
            stdout_bytes: out.0,
            stdout_sha256: out.1,
            stdout: out.2,
            stderr_bytes: err.0,
            stderr_sha256: err.1,
            stderr: err.2,
        })
    }
    fn tail(text: Option<&str>) -> String {
        let mut last: Vec<_> = text.unwrap_or_default().lines().rev().take(3).collect();
        last.reverse();
        last.join(" / ")
    }
    /// What Docker gives a program: no descriptor but the first three, no handler, no blocked signal, root's group alone, these limits, and
    /// few capabilities.
    fn becomes() -> io::Result<()> {
        let must = |answer: i64| match answer {
            0.. => Ok(()),
            _ => Err(io::Error::last_os_error()),
        };
        // SAFETY: each only changes this process, which is about to become another program. What they read is on this stack.
        unsafe {
            // Not closed now: the standard library tells through one of them if the `execve` fails.
            const CLOEXEC: libc::c_uint = 4;
            must(libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                CLOEXEC,
            ))?;
            for signal in 1..=64 {
                // SIGKILL, SIGSTOP and the C library's own two can't be set, and nobody can have changed them.
                libc::signal(signal, libc::SIG_DFL);
            }
            let none = 0u64;
            must(libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_SETMASK,
                &raw const none,
                0usize,
                8usize,
            ))?;
            libc::umask(0o022);
            for (which, soft, hard) in LIMITS {
                let limit = libc::rlimit {
                    rlim_cur: soft,
                    rlim_max: hard,
                };
                must(i64::from(libc::setrlimit(which as _, &raw const limit)))?;
            }
            must(i64::from(libc::setgroups(1, [0].as_ptr())))?;
            // There are 41 of them now, and EINVAL says that there are no more.
            for capability in (0..64).filter(|one| !KEEPS.contains(one)) {
                if libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) < 0 {
                    break;
                }
            }
        }
        Ok(())
    }
}
