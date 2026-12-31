//! Starts a program on a real Linux without a container, for `src/directly.rs`, which says why. It has to be root for that, and nothing
//! else of ours ever is.
//!
//! **Only on a machine of GitHub's.** Our programs send signals and use up memory, and here they are root of the whole machine. GitHub's
//! last for one job. Anywhere else this refuses, and real Linux is asked in Docker.
//!
//! - `on-linux run NAME FOLDER EAR PROGRAM [ARGUMENT]...` runs a program of that folder. It ends as the program did. `EAR` is a socket that
//!   the program finds as `/listener`, or `-`.
//! - `on-linux end NAME` ends such a run, with everybody in it.
//! - `on-linux kill NAME PID` ends one process of such a run, if it is in the run's cgroup and not below 2.
//! - `on-linux unpack ARCHIVE FOLDER RUNS_IT` makes a folder out of an image, and `on-linux remove FOLDER` removes it.
//!
//! `on-linux holds FOLDER run …` and `on-linux holds FOLDER end …` stop at two places until a test lets them go on: `waits_at`.
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("it needs Linux");
    std::process::exit(2)
}
#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}
#[cfg(target_os = "linux")]
mod linux {
    use carrick_ladder::directly::{self, FAILED, NO_MEMORY, REFUSED};
    use std::{
        env,
        ffi::{CString, OsStr, OsString},
        fs::{self, File},
        io::{self, Read, Seek, Write},
        os::{
            fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd},
            unix::{
                ffi::OsStrExt,
                fs::{FileTypeExt, PermissionsExt, chroot, fchown},
                net::UnixStream,
                process::{CommandExt, ExitStatusExt},
            },
        },
        path::{Path, PathBuf},
        process::{Command, ExitCode},
        ptr,
    };

    pub fn main() -> ExitCode {
        // Nothing of all this may happen by mistake, so this looks before it reads a word.
        assert!(
            directly::is_possible(),
            "this runs programs as root, without a container. So it does that only on a machine of GitHub's"
        );
        // SAFETY: it only answers.
        assert_eq!(unsafe { libc::geteuid() }, 0, "it needs root");
        let args: Vec<OsString> = env::args_os().skip(1).collect();
        let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        let (holds, args) = match args[..] {
            [holds, folder, ref rest @ ..] if holds == "holds" => (Some(Path::new(folder)), rest),
            _ => (None, &args[..]),
        };
        let done = match *args {
            [does, name, folder, ear, program, ref rest @ ..] if does == "run" => {
                let ear = (ear != "-").then(|| Path::new(ear));
                run(name, Path::new(folder), ear, holds, program, rest)
            }
            [does, name, folder] if does == "end" => end(name, &ours(folder), holds).map(|()| 0),
            [does, name, pid] if does == "kill" => kill_one(name, pid).map(|()| 0),
            [does, archive, folder, runs_it] if does == "unpack" => {
                unpack(archive, &ours(folder), Path::new(runs_it)).map(|()| 0)
            }
            [does, folder] if does == "remove" => remove(&ours(folder)).map(|()| 0),
            _ => panic!("what is {args:?}?"),
        };
        match done {
            Ok(code) => ExitCode::from(code),
            Err(why) => {
                eprintln!("on-linux: {why}");
                ExitCode::from(FAILED)
            }
        }
    }
    /// Stops here if a test has a socket for this place, until the test lets go of the connection.
    fn waits_at(place: &str, holds: Option<&Path>) -> io::Result<()> {
        let Some(holds) = holds else { return Ok(()) };
        let mut test = UnixStream::connect(holds.join(place))?;
        test.read_to_end(&mut Vec::new()).map(drop)
    }
    /// Root removes and fills only what `src/directly.rs` has named.
    fn ours(folder: &OsStr) -> PathBuf {
        let folder = PathBuf::from(folder);
        let name = folder.file_name().and_then(OsStr::to_str);
        assert!(
            folder.is_absolute() && name.is_some_and(|name| name.starts_with(directly::FOLDER)),
            "{} is none of our folders",
            folder.display()
        );
        folder
    }
    fn does(program: &str, args: &[&OsStr]) -> io::Result<()> {
        let done = Command::new(program).args(args).status()?;
        if !done.success() {
            return Err(io::Error::other(format!("{program} {args:?}: {done}")));
        }
        Ok(())
    }
    fn remove(root: &Path) -> io::Result<()> {
        match fs::remove_dir_all(papers(root)) {
            // Nobody has run there.
            Err(why) if why.kind() == io::ErrorKind::NotFound => {}
            gone => gone?,
        }
        fs::remove_dir_all(root)
    }
    fn unpack(archive: &OsStr, root: &Path, runs_it: &Path) -> io::Result<()> {
        fs::create_dir(root)?;
        let to = [
            "--extract",
            "--numeric-owner",
            "--same-permissions",
            "--directory",
        ];
        let mut args: Vec<&OsStr> = to.iter().map(OsStr::new).collect();
        args.extend([root.as_os_str(), OsStr::new("--file"), archive]);
        does("tar", &args)?;
        // What Docker adds when it starts a container. The image has empty files in their place.
        for folder in ["proc", "dev", "dev/shm", "etc"] {
            fs::create_dir_all(root.join(folder))?
        }
        for (path, text) in directly::added() {
            let path = root.join(path);
            fs::write(&path, text)?;
            #[expect(
                clippy::disallowed_methods,
                reason = "it stands for a file of Docker's, and nobody runs it"
            )]
            fs::set_permissions(path, fs::Permissions::from_mode(0o644))?
        }
        let null = root.join("dev/null");
        if null.symlink_metadata().is_ok() {
            fs::remove_file(&null)?
        }
        let args = [OsStr::new("--mode=666"), null.as_os_str()];
        does(
            "mknod",
            &[args[0], args[1], "c".as_ref(), "1".as_ref(), "3".as_ref()],
        )?;
        // The listener's socket comes to lie over this one.
        fs::write(inside(root, directly::LISTENER), "")?;
        let starter = inside(root, directly::RUNS_IT);
        fs::create_dir_all(starter.parent().expect("a folder of its own"))?;
        fs::copy(runs_it, &starter)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "it stands for an image, and nobody runs it from here"
        )]
        fs::set_permissions(starter, fs::Permissions::from_mode(0o755))?;
        // Flush unpacked regular files so delayed-allocation block counts settle before any test runs.
        sync_files(root)
    }
    fn sync_files(dir: &Path) -> io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let path = entry.path();
            if kind.is_dir() {
                sync_files(&path)?;
            } else if kind.is_file() {
                File::open(&path)?.sync_all()?;
            }
        }
        Ok(())
    }
    fn inside(root: &Path, path: &str) -> PathBuf {
        root.join(path.trim_start_matches('/'))
    }

    /// The file that stands for one run, beside the image. Its starter has the lock on it from the first moment to the last.
    ///
    /// Whoever ends the run writes into it **before** the kill, and the starter's child looks at it **after** it has moved into the cgroup.
    /// So either the kill meets that child, or the child sees the word, and a run that has been ended never begins.
    fn paper(name: &OsStr, root: &Path) -> io::Result<File> {
        assert!(
            !name.is_empty() && !name.as_bytes().contains(&b'/'),
            "a name"
        );
        let runs = papers(root);
        fs::create_dir_all(&runs)?;
        let mut paper = File::options();
        paper.read(true).append(true).create(true);
        paper.open(runs.join(name))
    }
    fn papers(root: &Path) -> PathBuf {
        let mut folder = root.as_os_str().to_owned();
        folder.push(".runs");
        folder.into()
    }
    /// Ends one process of a run by sending it SIGKILL. Refuses any number below 2 or outside the run's cgroup.
    fn kill_one(name: &OsStr, pid: &OsStr) -> io::Result<()> {
        let pid = directly::check_kill_args(name, pid)?;
        // SAFETY: opens a descriptor for the process, which doesn't touch memory.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pidfd_open` returned a fresh descriptor owned by us.
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
        let procs = fs::read_to_string(Group::path(name).join("cgroup.procs"))?;
        if !directly::is_in_group(&procs, pid) {
            return Err(io::Error::other(format!(
                "{pid} is not in cgroup {}",
                name.to_string_lossy()
            )));
        }
        // SAFETY: `pidfd` is open and no siginfo is passed.
        must(unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                libc::SIGKILL,
                ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        })
    }
    /// Ends a run of another process of ours, and comes back once its starter has gone, and nobody of it is left.
    fn end(name: &OsStr, root: &Path, holds: Option<&Path>) -> io::Result<()> {
        let mut paper = paper(name, root)?;
        paper.write_all(b"ended")?;
        // The starter removes the cgroup once nobody is left, and maybe it hasn't made one yet. ENODEV is what an open file of it says when
        // it has gone.
        let if_there = |file: &str, what: &str| match fs::write(Group::path(name).join(file), what)
        {
            Err(why)
                if why.kind() == io::ErrorKind::NotFound
                    || why.raw_os_error() == Some(libc::ENODEV) =>
            {
                Ok(())
            }
            done => done,
        };
        if_there("cgroup.kill", "1")?;
        waits_at(directly::ENDER, holds)?;
        // Now its starter has gone. It has cleared up, unless something went wrong with it.
        paper.lock()?;
        let group = Group(Group::path(name));
        if group.0.exists() {
            group.ends()
        } else {
            Ok(())
        }
    }

    /// A cgroup for one run: cgroups(7). Its starter alone makes and removes it.
    struct Group(PathBuf);
    impl Group {
        const ALL: &str = "/sys/fs/cgroup/carrick-ladder";
        fn path(name: &OsStr) -> PathBuf {
            Path::new(Group::ALL).join(name)
        }
        fn new(name: &OsStr) -> io::Result<Group> {
            let path = Group::path(name);
            fs::create_dir_all(Group::ALL)?;
            for above in ["/sys/fs/cgroup", Group::ALL] {
                fs::write(
                    Path::new(above).join("cgroup.subtree_control"),
                    "+memory +pids",
                )?
            }
            fs::create_dir(&path)?;
            for (limit, value) in [
                ("memory.max", directly::MEMORY),
                ("memory.swap.max", "0"),
                ("pids.max", directly::PROCESSES),
            ] {
                fs::write(path.join(limit), value)?
            }
            Ok(Group(path))
        }
        fn ran_out(&self) -> io::Result<bool> {
            let events = fs::read_to_string(self.0.join("memory.events"))?;
            let kills = events
                .lines()
                .find_map(|line| line.strip_prefix("oom_kill "));
            Ok(kills.is_some_and(|kills| kills != "0"))
        }
        /// Kills everybody in it, also whoever forks just then, and comes back once nobody is left. If that takes too long it's an error.
        fn ends(&self) -> io::Result<()> {
            let mut events = File::open(self.0.join("cgroup.events"))?;
            fs::write(self.0.join("cgroup.kill"), "1")?;
            loop {
                let mut text = String::new();
                events.rewind()?;
                events.read_to_string(&mut text)?;
                if text.lines().any(|line| line == "populated 0") {
                    break;
                }
                // It comes back when the file says something else than what was read.
                let mut poll = libc::pollfd {
                    fd: events.as_raw_fd(),
                    events: libc::POLLPRI,
                    revents: 0,
                };
                // SAFETY: it is one `pollfd`, and it outlives the call.
                match unsafe { libc::poll(&raw mut poll, 1, directly::GONE_BY.as_millis() as i32) }
                {
                    0 => return Err(io::Error::other("somebody of this run is still there")),
                    1.. => {}
                    _ => return Err(io::Error::last_os_error()),
                }
            }
            fs::remove_dir(&self.0)
        }
    }

    /// What the starter's child says if somebody has ended the run: ECANCELED. No call that it makes there says that.
    const ENDED: i32 = libc::ECANCELED;
    fn run(
        name: &OsStr,
        root: &Path,
        ear: Option<&Path>,
        holds: Option<&Path>,
        program: &OsStr,
        args: &[&OsStr],
    ) -> io::Result<u8> {
        pipes_are_roots()?;
        stands_alone()?;
        mounts(root, ear)?;
        let ended = || io::Error::other("somebody has ended it before it began");
        // `command` has it below, and the lock with it, until this function ends.
        let paper = paper(name, root)?;
        paper.try_lock().map_err(|_| ended())?;
        let group = Group::new(name)?;
        let procs = File::options()
            .write(true)
            .open(group.0.join("cgroup.procs"))?;
        let within = root.to_owned();
        let holds = holds.map(Path::to_owned);
        let mut command = Command::new(program);
        command.args(args).env_clear();
        // SAFETY: nobody else is in this process, so whatever its `fork` leaves behind is as it was.
        unsafe {
            command.pre_exec(move || {
                waits_at(directly::STARTER, holds.as_deref())?;
                (&procs).write_all(b"0")?;
                // Only now, because a move is no fork, and nothing refuses it. A kill from here on ends this process. One that came
                // before has met nobody, and then its word is in the file.
                if directly::is_ended(&paper)? {
                    return Err(io::Error::from_raw_os_error(ENDED));
                }
                must(libc::setsid().into())?;
                chroot(&within)?;
                #[expect(
                    clippy::disallowed_methods,
                    reason = "this process is a child that becomes the program in a moment"
                )]
                env::set_current_dir("/")?;
                becomes()
            });
        }
        let end = command.spawn().and_then(|mut child| child.wait());
        let ran_out = group.ran_out();
        // Also if nothing has begun. Whoever is left behind has the pipes too, and somebody waits for the end of those.
        group.ends()?;
        // The number is all that a child can say here.
        let end = end.map_err(|why| match why.raw_os_error() {
            Some(ENDED) => ended(),
            _ => why,
        })?;
        if ran_out? {
            return Ok(NO_MEMORY);
        }
        match (end.code(), end.signal()) {
            (Some(code), _) => u8::try_from(code).map_err(io::Error::other),
            (None, signal) => Err(io::Error::other(format!(
                "signal {signal:?} ended the starter"
            ))),
        }
    }
    /// Docker makes the pipes for the input and the output, so they belong to root. Here somebody else has made them.
    fn pipes_are_roots() -> io::Result<()> {
        let (input, output, errors) = (io::stdin(), io::stdout(), io::stderr());
        for fd in [input.as_fd(), output.as_fd(), errors.as_fd()] {
            let its = File::from(fd.try_clone_to_owned()?);
            // Nothing else changes its owner: the null device is the machine's.
            if its.metadata()?.file_type().is_fifo() {
                fchown(its, Some(0), Some(0))?
            }
        }
        Ok(())
    }
    /// It has a network of its own with nobody in it, as with Docker's `--network=none`, and also its own name for the machine and its own
    /// System V IPC. So two runs never meet, and none of them meets the machine's own programs. Only the numbers of processes are shared.
    fn stands_alone() -> io::Result<()> {
        let all = libc::CLONE_NEWNET | libc::CLONE_NEWUTS | libc::CLONE_NEWIPC;
        // SAFETY: it's about this process alone.
        must(unsafe { libc::unshare(all) }.into())?;
        let name = carrick_ladder::early::HOSTNAME;
        // SAFETY: the name is there, and so long.
        must(unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) }.into())?;
        // Docker switches on the one device of such a network: netdevice(7).
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        // SAFETY: all of it may be 0.
        let mut its: libc::ifreq = unsafe { std::mem::zeroed() };
        for (to, from) in its.ifr_name.iter_mut().zip(b"lo") {
            *to = *from as libc::c_char
        }
        its.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        // SAFETY: the kernel reads one `ifreq`, and it outlives the call.
        must(
            unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS as _, &raw const its) }
                .into(),
        )
    }
    /// What the program finds as its files. This process has mounts of its own for that, and they go with it: mount_namespaces(7).
    ///
    /// Nobody can write to the folder. As in Docker, `/proc` is there, and an empty `/dev/shm` that they can write to.
    fn mounts(root: &Path, ear: Option<&Path>) -> io::Result<()> {
        // SAFETY: it's about this process alone.
        must(unsafe { libc::unshare(libc::CLONE_NEWNS) }.into())?;
        const NOTHING: &str = "";
        mount(
            NOTHING,
            Path::new("/"),
            NOTHING,
            libc::MS_REC | libc::MS_PRIVATE,
        )?;
        mount(root, root, NOTHING, libc::MS_BIND)?;
        if let Some(ear) = ear {
            let to = inside(root, directly::LISTENER);
            mount(ear, &to, NOTHING, libc::MS_BIND)?
        }
        mount("proc", &root.join("proc"), "proc", libc::MS_RDONLY)?;
        mount("tmpfs", &root.join("dev/shm"), "tmpfs", 0)?;
        let how = libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY;
        mount(NOTHING, root, NOTHING, how)
    }
    fn mount(what: impl AsRef<OsStr>, to: &Path, kind: &str, how: libc::c_ulong) -> io::Result<()> {
        let text = |text: &OsStr| CString::new(text.as_bytes()).map_err(io::Error::other);
        let (what, at, kind) = (
            text(what.as_ref())?,
            text(to.as_os_str())?,
            text(kind.as_ref())?,
        );
        // SAFETY: the three strings outlive the call, and it wants no data.
        let done =
            unsafe { libc::mount(what.as_ptr(), at.as_ptr(), kind.as_ptr(), how, ptr::null()) };
        must(done.into())
            .map_err(|why| io::Error::other(format!("mount at {}: {why}", to.display())))
    }
    fn must(answer: i64) -> io::Result<()> {
        match answer {
            0.. => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Soft and hard, in the order of `LIMITS` in `src/native.rs`.
    fn limit(name: &str) -> libc::c_int {
        let which = match name {
            "core" => libc::RLIMIT_CORE,
            "cpu" => libc::RLIMIT_CPU,
            "data" => libc::RLIMIT_DATA,
            "fsize" => libc::RLIMIT_FSIZE,
            "locks" => libc::RLIMIT_LOCKS,
            "memlock" => libc::RLIMIT_MEMLOCK,
            "msgqueue" => libc::RLIMIT_MSGQUEUE,
            "nice" => libc::RLIMIT_NICE,
            "nofile" => libc::RLIMIT_NOFILE,
            "nproc" => libc::RLIMIT_NPROC,
            "rss" => libc::RLIMIT_RSS,
            "rtprio" => libc::RLIMIT_RTPRIO,
            "rttime" => libc::RLIMIT_RTTIME,
            "sigpending" => libc::RLIMIT_SIGPENDING,
            "stack" => libc::RLIMIT_STACK,
            other => panic!("no limit is called {other}"),
        };
        which as libc::c_int
    }
    /// This process is about to become a program. It gives that one what Docker does: three descriptors, no handler and no blocked signal,
    /// these limits, root's group alone, and few capabilities.
    fn becomes() -> io::Result<()> {
        // SAFETY: each only changes this process, and what they read is on this stack.
        unsafe {
            // They close at the `execve`. The standard library tells through one of them if that fails.
            const CLOEXEC: libc::c_uint = 1 << 2;
            must(libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                CLOEXEC,
            ))?;
            for signal in 1..=64 {
                // SIGKILL, SIGSTOP and two of the C library's own can't be set. So nobody has changed them.
                libc::signal(signal, libc::SIG_DFL);
            }
            let none = 0u64;
            let how = libc::SIG_SETMASK;
            must(libc::syscall(
                libc::SYS_rt_sigprocmask,
                how,
                &raw const none,
                0usize,
                size_of_val(&none),
            ))?;
            libc::umask(0o022);
            for (name, soft, hard) in directly::limits() {
                let both = libc::rlimit {
                    rlim_cur: soft,
                    rlim_max: hard,
                };
                must(libc::setrlimit(limit(name) as _, &raw const both).into())?
            }
            must(libc::setgroups(1, [0].as_ptr()).into())?;
            refuse_some_signals()?;
            for capability in 0.. {
                let keeps = directly::CAPABILITIES >> capability & 1 == 1;
                // EINVAL says that there are no more.
                if !keeps
                    && libc::prctl(libc::PR_CAPBSET_DROP, capability as libc::c_ulong, 0, 0, 0) < 0
                {
                    break;
                }
            }
        }
        Ok(())
    }
    /// From here on these calls send no signal to everybody or to number 1. In a container that is the program itself, and here it is the
    /// machine's own init. They answer [`REFUSED`], which Linux never does.
    ///
    /// **These are the calls that our programs know, and not every way to reach number 1.** A descriptor could have a signal sent for it
    /// (`F_SETOWN` in fcntl(2)), for one. So this tells whoever writes a program that it needs a container, and is no wall.
    fn refuse_some_signals() -> io::Result<()> {
        // seccomp(2) has these: first the kind of CPU, then the number of the call, and its arguments from 16 on, 8 bytes each.
        const NUMBER: u32 = 0;
        const CPU: u32 = 4;
        const fn argument(n: u32) -> u32 {
            16 + 8 * n
        }
        const OURS: u32 = if cfg!(target_arch = "x86_64") {
            0xc000_003e
        } else {
            0xc000_00b7
        };
        const LOAD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
        const IS: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
        const ANSWER: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
        let step = |code, k, jt, jf| libc::sock_filter { code, jt, jf, k };
        let mut filter = vec![
            step(LOAD, CPU, 0, 0),
            // Whoever makes a call of an older kind of CPU knows no such call: only `asks` does.
            step(IS, OURS, 1, 0),
            step(ANSWER, libc::SECCOMP_RET_ALLOW, 0, 0),
        ];
        const INIT: u32 = 1;
        const EVERYBODY: u32 = u32::MAX;
        // Which argument of which call says whom. To all but kill(2), -1 is only a wrong number.
        for (call, whom, is) in [
            (libc::SYS_kill, 0, EVERYBODY),
            (libc::SYS_kill, 0, INIT),
            (libc::SYS_tkill, 0, INIT),
            (libc::SYS_tgkill, 0, INIT),
            (libc::SYS_tgkill, 1, INIT),
            (libc::SYS_rt_sigqueueinfo, 0, INIT),
            (libc::SYS_rt_tgsigqueueinfo, 0, INIT),
            (libc::SYS_rt_tgsigqueueinfo, 1, INIT),
            (libc::SYS_pidfd_open, 0, INIT),
        ] {
            filter.extend([
                step(LOAD, NUMBER, 0, 0),
                step(IS, call as u32, 0, 3),
                step(LOAD, argument(whom), 0, 0),
                step(IS, is, 0, 1),
                step(ANSWER, libc::SECCOMP_RET_ERRNO | REFUSED, 0, 0),
            ])
        }
        filter.push(step(ANSWER, libc::SECCOMP_RET_ALLOW, 0, 0));
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: the filter outlives the call, which copies it.
        must(unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                0,
                &raw const program,
            )
        })
    }
}
