//! Runs the nightly real-image shell session on unmodified Debian and Alpine images in Docker
//! (twice, to prove determinism) and on carrick (unmodified packed image, no writable layer).
//!
//! Usage:
//!   cargo run -q --locked -p carrick-ladder --bin shell-session -- \
//!     --key crates/carrick-ladder/night-seed.pub.pem \
//!     [--previous PATH] [--write PATH] [--timeout-secs 15] [--image debian|alpine]
#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use carrick::{LaunchSpec, Machine, Stdin, Stdio, System};
    use carrick_bare::{GUEST_PROFILE, build_kernel_as};
    use carrick_ladder::{
        images::Official,
        programs::TargetArch,
        shell_session::{
            ImageName, LineId, LineRun, NightReport, RunStatus, SessionLine,
            check_docker_consistency, diff_nights, extract_unknown_calls, format_public_log,
            lines_for, should_write_kept, snapshot_trace_marks, summarize, timeout_status,
        },
    };
    use carrick_linux::Container;
    use carrick_wire::Count;
    use std::{
        collections::BTreeMap,
        env, fs,
        io::{Read, Write},
        path::PathBuf,
        process::{Child, Command, ExitCode, Stdio as OsStdio},
        sync::mpsc::{self, Receiver, RecvTimeoutError},
        thread,
        time::{Duration, Instant},
    };

    let mut previous_path: Option<PathBuf> = None;
    let mut write_path: Option<PathBuf> = None;
    let mut key_path: Option<PathBuf> = None;
    let mut timeout_secs: u64 = 15;
    let mut only_image: Option<ImageName> = None;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--previous" => {
                let Some(p) = args.next() else {
                    eprintln!("--previous requires a path");
                    return ExitCode::from(2);
                };
                previous_path = Some(PathBuf::from(p));
            }
            "--write" => {
                let Some(p) = args.next() else {
                    eprintln!("--write requires a path");
                    return ExitCode::from(2);
                };
                write_path = Some(PathBuf::from(p));
            }
            "--key" => {
                let Some(p) = args.next() else {
                    eprintln!("--key requires a path");
                    return ExitCode::from(2);
                };
                key_path = Some(PathBuf::from(p));
            }
            "--timeout-secs" => {
                let Some(s) = args.next() else {
                    eprintln!("--timeout-secs requires a number");
                    return ExitCode::from(2);
                };
                match s.parse::<u64>() {
                    Ok(n) if n > 0 => timeout_secs = n,
                    _ => {
                        eprintln!("invalid --timeout-secs: {s}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--image" => {
                let Some(img) = args.next() else {
                    eprintln!("--image requires debian or alpine");
                    return ExitCode::from(2);
                };
                match img.as_str() {
                    "debian" => only_image = Some(ImageName::Debian),
                    "alpine" => only_image = Some(ImageName::Alpine),
                    _ => {
                        eprintln!("unknown --image: {img}");
                        return ExitCode::from(2);
                    }
                }
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let previous: Option<NightReport> = match &previous_path {
        Some(path) if path.exists() => match fs::read_to_string(path) {
            Ok(text) => match serde_json::from_str(&text) {
                Ok(report) => Some(report),
                Err(why) => {
                    eprintln!(
                        "shell-session: could not parse previous list {}: {why}",
                        path.display()
                    );
                    None
                }
            },
            Err(why) => {
                eprintln!(
                    "shell-session: could not read previous list {}: {why}",
                    path.display()
                );
                None
            }
        },
        _ => None,
    };

    let arch = match TargetArch::host() {
        Some(a) => a,
        None => {
            eprintln!("shell-session: unsupported host architecture");
            return ExitCode::FAILURE;
        }
    };
    let images: Vec<ImageName> = match only_image {
        Some(img) => vec![img],
        None => ImageName::ALL.to_vec(),
    };
    let line_timeout = Duration::from_secs(timeout_secs);

    enum Chunk {
        Out(Vec<u8>),
        Err(Vec<u8>),
        OutEof,
        ErrEof,
    }

    fn spawn_readers<R1: Read + Send + 'static, R2: Read + Send + 'static>(
        mut out: R1,
        mut err: R2,
    ) -> Receiver<Chunk> {
        let (tx, rx) = mpsc::channel();
        let tx_out = tx.clone();
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match out.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = tx_out.send(Chunk::OutEof);
                        break;
                    }
                    Ok(n) => {
                        if tx_out.send(Chunk::Out(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match err.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = tx.send(Chunk::ErrEof);
                        break;
                    }
                    Ok(n) => {
                        if tx.send(Chunk::Err(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        rx
    }

    fn write_wrapped_line(stdin: &mut impl Write, line: SessionLine) -> std::io::Result<()> {
        let payload = format!(
            "cd /\n(\n{}\n)\n__carrick_rc=$?\nprintf '\\n__CARRICK_OUT_END_{}_%d__\\n' \"$__carrick_rc\"\nprintf '\\n__CARRICK_ERR_END_{}_%d__\\n' \"$__carrick_rc\" >&2\n",
            line.script, line.id, line.id
        );
        stdin.write_all(payload.as_bytes())?;
        stdin.flush()
    }

    fn extract_sentinel(buf: &mut String, prefix: &str) -> Option<(String, i32)> {
        let start = buf.find(prefix)?;
        let after_prefix = &buf[start + prefix.len()..];
        let end_rel = after_prefix.find("__\n")?;
        let rc_str = &after_prefix[..end_rel];
        let rc = rc_str.parse::<i32>().ok()?;
        let mut body = buf[..start].to_owned();
        if body.ends_with('\n') {
            body.pop();
        }
        let consumed = start + prefix.len() + end_rel + 3;
        buf.drain(..consumed);
        Some((body, rc))
    }

    fn read_until_sentinels(
        rx: &Receiver<Chunk>,
        out_buf: &mut String,
        err_buf: &mut String,
        id: &str,
        timeout: Duration,
    ) -> Result<(i32, String, String), RunStatus> {
        let out_prefix = format!("__CARRICK_OUT_END_{id}_");
        let err_prefix = format!("__CARRICK_ERR_END_{id}_");
        let deadline = Instant::now() + timeout;
        let mut out_done: Option<(String, i32)> = None;
        let mut err_done: Option<(String, i32)> = None;
        let mut out_eof = false;
        let mut err_eof = false;

        loop {
            if out_done.is_none() {
                out_done = extract_sentinel(out_buf, &out_prefix);
            }
            if err_done.is_none() {
                err_done = extract_sentinel(err_buf, &err_prefix);
            }
            if let (Some((stdout, rc)), Some((stderr, _))) = (&out_done, &err_done) {
                return Ok((*rc, stdout.clone(), stderr.clone()));
            }
            if out_eof && err_eof {
                return Err(RunStatus::EndedEarly);
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(RunStatus::Timeout);
            };
            match rx.recv_timeout(remaining) {
                Ok(Chunk::Out(bytes)) => out_buf.push_str(&String::from_utf8_lossy(&bytes)),
                Ok(Chunk::Err(bytes)) => err_buf.push_str(&String::from_utf8_lossy(&bytes)),
                Ok(Chunk::OutEof) => out_eof = true,
                Ok(Chunk::ErrEof) => err_eof = true,
                Err(RecvTimeoutError::Timeout) => return Err(RunStatus::Timeout),
                Err(RecvTimeoutError::Disconnected) => return Err(RunStatus::EndedEarly),
            }
        }
    }

    struct DockerSession {
        child: Child,
        stdin: std::process::ChildStdin,
        rx: Receiver<Chunk>,
        out_buf: String,
        err_buf: String,
    }

    impl DockerSession {
        fn start(image_ref: &str) -> Result<Self, String> {
            let mut child = Command::new("docker")
                .args(["run", "-i", "--rm", "--network=none", image_ref, "sh"])
                .stdin(OsStdio::piped())
                .stdout(OsStdio::piped())
                .stderr(OsStdio::piped())
                .spawn()
                .map_err(|why| format!("docker run {image_ref}: {why}"))?;
            let stdin = child.stdin.take().ok_or("docker stdin")?;
            let stdout = child.stdout.take().ok_or("docker stdout")?;
            let stderr = child.stderr.take().ok_or("docker stderr")?;
            let rx = spawn_readers(stdout, stderr);
            Ok(Self {
                child,
                stdin,
                rx,
                out_buf: String::new(),
                err_buf: String::new(),
            })
        }

        fn kill(mut self) {
            drop(self.stdin);
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    let run_docker = |image: ImageName,
                      image_ref: &str|
     -> Result<BTreeMap<LineId, LineRun>, String> {
        let lines = lines_for(image);
        let mut results = BTreeMap::new();
        let mut session = Some(DockerSession::start(image_ref)?);
        for line in lines {
            if session.is_none() {
                session = Some(DockerSession::start(image_ref)?);
            }
            let s = session.as_mut().expect("session started");
            if write_wrapped_line(&mut s.stdin, line).is_err() {
                if let Some(old) = session.take() {
                    old.kill();
                }
                results.insert(
                    LineId::new(image, line.id),
                    LineRun {
                        status: RunStatus::EndedEarly,
                        stdout: String::new(),
                        stderr: String::new(),
                        unknown_calls: 0,
                        unknown_by_call: BTreeMap::new(),
                        unknown_missing_from_ring: 0,
                    },
                );
                continue;
            }
            match read_until_sentinels(&s.rx, &mut s.out_buf, &mut s.err_buf, line.id, line_timeout)
            {
                Ok((rc, stdout, stderr)) => {
                    results.insert(
                        LineId::new(image, line.id),
                        LineRun {
                            status: RunStatus::Exited(rc),
                            stdout,
                            stderr,
                            unknown_calls: 0,
                            unknown_by_call: BTreeMap::new(),
                            unknown_missing_from_ring: 0,
                        },
                    );
                }
                Err(status) => {
                    let stdout = std::mem::take(&mut s.out_buf);
                    let stderr = std::mem::take(&mut s.err_buf);
                    if let Some(old) = session.take() {
                        old.kill();
                    }
                    results.insert(
                        LineId::new(image, line.id),
                        LineRun {
                            status,
                            stdout,
                            stderr,
                            unknown_calls: 0,
                            unknown_by_call: BTreeMap::new(),
                            unknown_missing_from_ring: 0,
                        },
                    );
                }
            }
        }
        if let Some(old) = session {
            old.kill();
        }
        Ok(results)
    };

    let official_of = |img: ImageName| match img {
        ImageName::Debian => Official::Debian,
        ImageName::Alpine => Official::Alpine,
    };

    // 1. Ensure Docker has each image locally (so `docker run` never prints pull progress to stderr),
    //    then run Docker TWICE for each image; any disagreement is a fault of our session list.
    let mut docker_first = BTreeMap::new();
    let mut docker_second = BTreeMap::new();
    for &img in &images {
        let image_ref = match official_of(img).name(arch) {
            Ok(r) => r.to_string(),
            Err(why) => {
                eprintln!("shell-session: {img} image ref: {why}");
                return ExitCode::FAILURE;
            }
        };
        let have_image = Command::new("docker")
            .args(["image", "inspect", &image_ref])
            .stdout(OsStdio::null())
            .stderr(OsStdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !have_image {
            let pulled = Command::new("docker")
                .args(["pull", "-q", &image_ref])
                .stdout(OsStdio::null())
                .status();
            if !pulled.is_ok_and(|s| s.success()) {
                eprintln!("shell-session: docker pull {image_ref} failed");
                return ExitCode::FAILURE;
            }
        }
        let r1 = match run_docker(img, &image_ref) {
            Ok(r) => r,
            Err(why) => {
                eprintln!("shell-session: docker run 1 ({img}): {why}");
                return ExitCode::FAILURE;
            }
        };
        let r2 = match run_docker(img, &image_ref) {
            Ok(r) => r,
            Err(why) => {
                eprintln!("shell-session: docker run 2 ({img}): {why}");
                return ExitCode::FAILURE;
            }
        };
        docker_first.extend(r1);
        docker_second.extend(r2);
    }

    let flakes = check_docker_consistency(&docker_first, &docker_second);
    if !flakes.is_empty() {
        eprintln!(
            "shell-session: Docker disagreed with itself on {} line(s) (list defect):",
            flakes.len()
        );
        for f in &flakes {
            eprintln!(
                "  {}:\n    run 1: {:?} out={:?} err={:?}\n    run 2: {:?} out={:?} err={:?}",
                f.line,
                f.first.status,
                f.first.stdout,
                f.first.stderr,
                f.second.status,
                f.second.stdout,
                f.second.stderr
            );
        }
        return ExitCode::FAILURE;
    }

    // 2. Build kernel once and run each image's session on carrick (unmodified packed image).
    let kernel_bytes = build_kernel_as(GUEST_PROFILE, "carrick-ladder", "kernel-test");
    let start_machine = || -> Result<Machine, String> {
        let kernel = System::from_kernel_file(kernel_bytes.clone());
        Machine::builder(kernel)
            .cpus(2)
            .memory(256 << 20)
            .start(Duration::from_secs(120))
            .map_err(|why| format!("start machine: {why}"))
    };

    let mut carrick_results = BTreeMap::new();
    for &img in &images {
        let packed = match official_of(img).packed(arch) {
            Ok(p) => p,
            Err(why) => {
                eprintln!("shell-session: pack {img}: {why}");
                return ExitCode::FAILURE;
            }
        };
        let lines = lines_for(img);
        let mut machine = match start_machine() {
            Ok(m) => Some(m),
            Err(why) => {
                eprintln!("shell-session: {why}");
                return ExitCode::FAILURE;
            }
        };

        let start_sh = |m: &Machine| -> Result<
            (
                carrick::Running,
                std::io::PipeWriter,
                Receiver<Chunk>,
                String,
                String,
            ),
            String,
        > {
            let container = Container::new(packed.clone()).command(["sh"]);
            let spec = LaunchSpec {
                stdin: Stdin::Piped,
                stdout: Stdio::Piped,
                stderr: Stdio::Piped,
                ..container
                    .launch()
                    .map_err(|why| format!("launch sh: {why}"))?
            };
            let mut running = m.run(spec).map_err(|why| format!("run sh: {why}"))?;
            let stdin = running.take_stdin().ok_or("take stdin")?;
            let stdout = running.take_stdout().ok_or("take stdout")?;
            let stderr = running.take_stderr().ok_or("take stderr")?;
            let rx = spawn_readers(stdout, stderr);
            Ok((running, stdin, rx, String::new(), String::new()))
        };

        let mut sh_state = None;
        for line in lines {
            if machine.is_none() {
                machine = match start_machine() {
                    Ok(m) => Some(m),
                    Err(why) => {
                        eprintln!("shell-session: restart machine: {why}");
                        return ExitCode::FAILURE;
                    }
                };
            }
            if sh_state.is_none() {
                let m = machine.as_ref().expect("machine started");
                match start_sh(m) {
                    Ok(s) => sh_state = Some(s),
                    Err(_) => {
                        // Starting sh failed on this machine; treat as kernel stop and restart.
                        machine = None;
                        carrick_results.insert(
                            LineId::new(img, line.id),
                            LineRun {
                                status: RunStatus::KernelStop,
                                stdout: String::new(),
                                stderr: String::new(),
                                unknown_calls: 0,
                                unknown_by_call: BTreeMap::new(),
                                unknown_missing_from_ring: 0,
                            },
                        );
                        continue;
                    }
                }
            }

            let m = machine.as_ref().expect("machine");
            let before_unknown = m.count_so_far(Count::UnknownCall);
            let before_marks = snapshot_trace_marks(&m.trace());
            let (_, stdin, rx, out_buf, err_buf) = sh_state.as_mut().expect("sh started");
            let write_ok = write_wrapped_line(stdin, line).is_ok();
            let outcome = if write_ok {
                read_until_sentinels(rx, out_buf, err_buf, line.id, line_timeout)
            } else {
                Err(RunStatus::EndedEarly)
            };
            let after_unknown = m.count_so_far(Count::UnknownCall);
            let unknown_calls = after_unknown.saturating_sub(before_unknown);
            let (unknown_by_call, unknown_missing_from_ring) = if unknown_calls > 0 {
                extract_unknown_calls(&before_marks, &m.trace(), unknown_calls, arch)
            } else {
                (BTreeMap::new(), 0)
            };

            match outcome {
                Ok((rc, stdout, stderr)) => {
                    carrick_results.insert(
                        LineId::new(img, line.id),
                        LineRun {
                            status: RunStatus::Exited(rc),
                            stdout,
                            stderr,
                            unknown_calls,
                            unknown_by_call,
                            unknown_missing_from_ring,
                        },
                    );
                }
                Err(RunStatus::Timeout) => {
                    let (running, stdin, _, out_buf, err_buf) = sh_state.take().expect("sh state");
                    drop(stdin);
                    let kill_answered =
                        running.kill(Duration::from_secs(10)).is_ok() && running.wait().is_ok();
                    if !kill_answered {
                        machine = None;
                    }
                    carrick_results.insert(
                        LineId::new(img, line.id),
                        LineRun {
                            status: timeout_status(kill_answered),
                            stdout: out_buf,
                            stderr: err_buf,
                            unknown_calls,
                            unknown_by_call,
                            unknown_missing_from_ring,
                        },
                    );
                }
                Err(_) => {
                    let (running, stdin, _, out_buf, err_buf) = sh_state.take().expect("sh state");
                    drop(stdin);
                    let status = match running.wait() {
                        Ok(_) => RunStatus::EndedEarly,
                        Err(_) => {
                            // Kernel stopped/crashed — do not log details publicly; restart machine.
                            machine = None;
                            RunStatus::KernelStop
                        }
                    };
                    carrick_results.insert(
                        LineId::new(img, line.id),
                        LineRun {
                            status,
                            stdout: out_buf,
                            stderr: err_buf,
                            unknown_calls,
                            unknown_by_call,
                            unknown_missing_from_ring,
                        },
                    );
                }
            }
        }
        drop(sh_state);
        if let Some(m) = machine {
            let _ = m.shutdown_counted(Duration::ZERO, Duration::from_secs(10));
        }
    }

    let (report, stopped_lines) = summarize(&docker_first, &carrick_results);
    let diff = diff_nights(previous.as_ref(), &report);
    let log = match format_public_log(&diff, &report, &stopped_lines, key_path.as_deref()) {
        Ok(text) => text,
        Err(why) => {
            eprintln!("shell-session: {why}");
            return ExitCode::FAILURE;
        }
    };
    print!("{log}");

    if let Some(path) = &write_path
        && should_write_kept(&stopped_lines)
    {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        match serde_json::to_string_pretty(&report) {
            Ok(json) => {
                if let Err(why) = fs::write(path, json) {
                    eprintln!("shell-session: write {}: {why}", path.display());
                    return ExitCode::FAILURE;
                }
            }
            Err(why) => {
                eprintln!("shell-session: serialize report: {why}");
                return ExitCode::FAILURE;
            }
        }
    }

    if !stopped_lines.is_empty() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("shell-session runs only on Linux");
    std::process::ExitCode::FAILURE
}
