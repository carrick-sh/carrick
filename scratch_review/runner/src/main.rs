use carrick::{End, How, LaunchSpec, Machine, Stdio, System};
use carrick_linux::{Features, File, Program};
use carrick_wire::Count;
use std::{
    env,
    ffi::CString,
    fs,
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

fn count(arr: &[u64; Count::ALL], c: Count) -> u64 {
    arr[c as usize]
}

fn check_counts(counts: &[u64; Count::ALL]) -> (i64, i64, i64) {
    let f = count(counts, Count::FrameOut) as i64 - count(counts, Count::FrameBack) as i64;
    let p = count(counts, Count::PieceOut) as i64 - count(counts, Count::PieceBack) as i64;
    let s = count(counts, Count::StackOut) as i64 - count(counts, Count::StackBack) as i64;
    (f, p, s)
}

fn load_prog(path: &str, args: &[String], brings: &[String]) -> LaunchSpec {
    let bytes = fs::read(path).expect("read prog");
    let mut cargs = vec![CString::new(path).unwrap()];
    for a in args {
        cargs.push(CString::new(a.as_str()).unwrap());
    }
    let mut bfiles = Vec::new();
    for b in brings {
        let (guest_path, host_path) = b.split_once('=').expect("bring guest=host");
        bfiles.push(File {
            path: CString::new(guest_path).unwrap(),
            runs: true,
            bytes: fs::read(host_path).expect("read bring"),
        });
    }
    let prog = Program {
        path: CString::new(path).unwrap(),
        file: bytes,
        args: cargs,
        env: vec![],
        features: Features::default(),
        brings: bfiles,
    };
    LaunchSpec {
        stdout: Stdio::Captured { most: 1 << 20 },
        stderr: Stdio::Captured { most: 1 << 20 },
        ..prog.into()
    }
}

#[derive(Default)]
struct Tally {
    runs: u32,
    passed: u32,
    killed: u32,
    enomem: u32,
    hung: u32,
    crashed: u32,
    bad_counts: u32,
    other: u32,
    sum_ms: u64,
    max_ms: u64,
    min_ms: u64,
}

impl Tally {
    fn new() -> Self {
        Self {
            min_ms: u64::MAX,
            ..Default::default()
        }
    }
    fn record(&mut self, cls: Cls, bad_count: bool, dt_ms: u64) {
        self.runs += 1;
        if bad_count {
            self.bad_counts += 1;
        }
        self.sum_ms += dt_ms;
        self.max_ms = self.max_ms.max(dt_ms);
        self.min_ms = self.min_ms.min(dt_ms);
        match cls {
            Cls::Passed => self.passed += 1,
            Cls::Killed => self.killed += 1,
            Cls::Enomem => self.enomem += 1,
            Cls::Hung => self.hung += 1,
            Cls::Crashed => self.crashed += 1,
            Cls::Other => self.other += 1,
        }
    }
    fn fmt(&self, tag: &str) -> String {
        let avg = if self.runs > 0 { self.sum_ms / self.runs as u64 } else { 0 };
        let min = if self.runs > 0 { self.min_ms } else { 0 };
        format!(
            "SUMMARY[{tag}] runs={} passed={} killed={} enomem={} hung={} crashed={} bad_counts={} other={} dt_ms(min/avg/max)={}/{}/{}",
            self.runs, self.passed, self.killed, self.enomem, self.hung, self.crashed, self.bad_counts, self.other, min, avg, self.max_ms
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cls {
    Passed,
    Killed,
    Enomem,
    Hung,
    Crashed,
    Other,
}

fn run_one(
    system: &System,
    cpus: u32,
    mem_mb: u64,
    timeout_ms: u64,
    spec: LaunchSpec,
    spec2: Option<LaunchSpec>,
    kill_after_ms: Option<u64>,
) -> (Cls, bool, u64, String) {
    let t0 = Instant::now();
    let machine = match Machine::builder(system.clone())
        .cpus(cpus)
        .memory(mem_mb << 20)
        .start(Duration::from_secs(30))
    {
        Ok(m) => m,
        Err(e) => return (Cls::Crashed, false, t0.elapsed().as_millis() as u64, format!("BOOT_ERR {e:?}")),
    };
    let done = Arc::new(AtomicBool::new(false));
    let timed_out = Arc::new(AtomicBool::new(false));
    let done_w = done.clone();
    let to_w = timed_out.clone();
    let watched = machine.watched();
    let wd = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        while !done_w.load(Ordering::Acquire) {
            let now = Instant::now();
            if now >= deadline {
                to_w.store(true, Ordering::Release);
                let mut lines = Vec::new();
                watched.gives_up(|s| lines.push(s));
                eprintln!("WATCHDOG_TIMEOUT: {}", lines.join(" | "));
                break;
            }
            let rem = (deadline - now).min(Duration::from_millis(50));
            thread::sleep(rem);
        }
    });

    let r1 = machine.run(spec);
    let r2 = spec2.map(|s2| machine.run(s2));

    match (r1, r2) {
        (Ok(run1), None) => {
            if let Some(kms) = kill_after_ms {
                thread::sleep(Duration::from_millis(kms));
                let _ = run1.kill();
            }
            let o1 = run1.wait_with_output();
            let dt = t0.elapsed().as_millis() as u64;
            done.store(true, Ordering::Release);
            let _ = wd.join();
            let was_to = timed_out.load(Ordering::Acquire);
            match o1 {
                Ok(out) => {
                    let s1 = String::from_utf8_lossy(&out.stdout.bytes).replace('\n', ";");
                    let e1 = String::from_utf8_lossy(&out.stderr.bytes).replace('\n', ";");
                    let (bad_count, sd_msg, sd_err) = match machine.shutdown_counted(Duration::from_secs(5)) {
                        Ok(c) => {
                            let (df, dp, ds) = check_counts(&c.kernel);
                            let bad = df != 0 || dp != 0 || ds != 0;
                            (bad, format!("counts=({df},{dp},{ds})"), false)
                        }
                        Err(se) => (false, format!("SHUTDOWN_ERR={se:?}"), true),
                    };
                    let cls = if was_to {
                        Cls::Hung
                    } else if sd_err {
                        Cls::Crashed
                    } else if out.end == (End { how: How::Exited, code: 0 }) {
                        Cls::Passed
                    } else if out.end.how == How::OutOfMemory {
                        Cls::Killed
                    } else if s1.contains("enomems=") && !s1.contains("enomems=0") && s1.contains("kills=0") {
                        Cls::Enomem
                    } else if s1.contains("kills=") && !s1.contains("kills=0") {
                        Cls::Killed
                    } else if s1.contains("child_killed=") && !s1.contains("child_killed=0") {
                        Cls::Killed
                    } else if out.end.how == How::Killed {
                        Cls::Killed
                    } else {
                        Cls::Other
                    };
                    (cls, bad_count, dt, format!("END={:?} dt={}ms {} out={} err={}", out.end, dt, sd_msg, s1, e1))
                }
                Err(e) => {
                    let _ = machine.shutdown(Duration::from_secs(2));
                    let cls = if was_to { Cls::Hung } else { Cls::Crashed };
                    (cls, false, dt, format!("WAIT_ERR={e:?} dt={dt}ms"))
                }
            }
        }
        (Ok(run1), Some(Ok(run2))) => {
            let h2 = thread::spawn(move || (run2.wait_with_output(), t0.elapsed().as_millis() as u64));
            if let Some(kms) = kill_after_ms {
                thread::sleep(Duration::from_millis(kms));
                let _ = run1.kill();
            }
            let o1 = run1.wait_with_output();
            let dt1 = t0.elapsed().as_millis() as u64;
            let (o2, dt2) = h2.join().unwrap();
            done.store(true, Ordering::Release);
            let _ = wd.join();
            let was_to = timed_out.load(Ordering::Acquire);
            let (bad_count, sd_msg, sd_err) = match machine.shutdown_counted(Duration::from_secs(5)) {
                Ok(c) => {
                    let (df, dp, ds) = check_counts(&c.kernel);
                    (df != 0 || dp != 0 || ds != 0, format!("counts=({df},{dp},{ds})"), false)
                }
                Err(se) => (false, format!("SHUTDOWN_ERR={se:?}"), true),
            };
            let ok1 = matches!(&o1, Ok(out) if out.end == End { how: How::Exited, code: 0 });
            let ok2 = matches!(&o2, Ok(out) if out.end == End { how: How::Exited, code: 0 });
            let cls = if was_to { Cls::Hung } else if sd_err { Cls::Crashed } else if ok1 && ok2 { Cls::Passed } else { Cls::Killed };
            let f1 = match &o1 {
                Ok(out) => format!("{:?}({}ms):{}", out.end, dt1, String::from_utf8_lossy(&out.stdout.bytes).replace('\n', ";")),
                Err(e) => format!("ERR({e:?})"),
            };
            let f2 = match &o2 {
                Ok(out) => format!("{:?}({}ms):{}", out.end, dt2, String::from_utf8_lossy(&out.stdout.bytes).replace('\n', ";")),
                Err(e) => format!("ERR({e:?})"),
            };
            (cls, bad_count, dt1.max(dt2), format!("P1=[{f1}] P2=[{f2}] {sd_msg}"))
        }
        (e1, e2) => {
            done.store(true, Ordering::Release);
            let _ = wd.join();
            let _ = machine.shutdown(Duration::from_secs(2));
            (Cls::Crashed, false, t0.elapsed().as_millis() as u64, format!("LAUNCH_ERR r1={:?} r2={:?}", e1.err(), e2.and_then(|r| r.err())))
        }
    }
}

/// Two containers in one machine: container 1 loops `oom_prog` continuously while container 2 runs `steady_prog` `steady_runs` times.
fn run_two_containers(
    system: &System,
    cpus: u32,
    mem_mb: u64,
    timeout_ms: u64,
    oom_prog: &str,
    oom_args: &[String],
    steady_prog: &str,
    steady_args: &[String],
    steady_iters: u32,
    with_oom: bool,
) {
    let t0 = Instant::now();
    let machine = Machine::builder(system.clone())
        .cpus(cpus)
        .memory(mem_mb << 20)
        .start(Duration::from_secs(30))
        .expect("boot");
    let done = Arc::new(AtomicBool::new(false));
    let done_w = done.clone();
    let watched = machine.watched();
    let wd = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        while !done_w.load(Ordering::Acquire) {
            let now = Instant::now();
            if now >= deadline {
                let mut lines = Vec::new();
                watched.gives_up(|s| lines.push(s));
                eprintln!("WATCHDOG_TIMEOUT: {}", lines.join(" | "));
                break;
            }
            thread::sleep((deadline - now).min(Duration::from_millis(50)));
        }
    });

    let oom_ok = Arc::new(AtomicU64::new(0));
    let oom_kill = Arc::new(AtomicU64::new(0));
    let oom_err = Arc::new(AtomicU64::new(0));
    let stop_oom = Arc::new(AtomicBool::new(false));
    let oom_h = if with_oom {
        let m = machine.clone();
        let stop = stop_oom.clone();
        let p = oom_prog.to_string();
        let pa = oom_args.to_vec();
        let oo = oom_ok.clone();
        let ok = oom_kill.clone();
        let oe = oom_err.clone();
        Some(thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                let spec = load_prog(&p, &pa, &[]);
                match m.run(spec) {
                    Ok(run) => match run.wait_with_output() {
                        Ok(out) => {
                            if out.end.how == How::Exited && out.end.code == 0 {
                                oo.fetch_add(1, Ordering::Relaxed);
                            } else {
                                ok.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            oe.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                    },
                    Err(_) => {
                        oe.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                }
            }
        }))
    } else {
        None
    };

    // Give OOM loop a brief head start
    if with_oom {
        thread::sleep(Duration::from_millis(50));
    }

    let mut steady_ok = 0u32;
    let mut steady_fail = 0u32;
    let mut steady_ms = Vec::new();
    for i in 0..steady_iters {
        let ti = Instant::now();
        let spec = load_prog(steady_prog, steady_args, &[]);
        match machine.run(spec) {
            Ok(run) => match run.wait_with_output() {
                Ok(out) => {
                    let dt = ti.elapsed().as_millis() as u64;
                    steady_ms.push(dt);
                    if out.end == (End { how: How::Exited, code: 0 }) {
                        steady_ok += 1;
                    } else {
                        steady_fail += 1;
                        println!("STEADY_FAIL iter={i} end={:?} dt={dt}ms out={} err={}",
                            out.end,
                            String::from_utf8_lossy(&out.stdout.bytes).replace('\n', ";"),
                            String::from_utf8_lossy(&out.stderr.bytes).replace('\n', ";"));
                    }
                }
                Err(e) => {
                    steady_fail += 1;
                    println!("STEADY_WAIT_ERR iter={i} {e:?}");
                }
            },
            Err(e) => {
                steady_fail += 1;
                println!("STEADY_LAUNCH_ERR iter={i} {e:?}");
            }
        }
    }

    stop_oom.store(true, Ordering::Release);
    if let Some(h) = oom_h {
        let _ = h.join();
    }
    done.store(true, Ordering::Release);
    let _ = wd.join();
    let total_ms = t0.elapsed().as_millis();
    let avg_ms = if !steady_ms.is_empty() {
        steady_ms.iter().sum::<u64>() / steady_ms.len() as u64
    } else {
        0
    };
    let max_ms = steady_ms.iter().copied().max().unwrap_or(0);
    let min_ms = steady_ms.iter().copied().min().unwrap_or(0);
    let sd = match machine.shutdown_counted(Duration::from_secs(5)) {
        Ok(c) => {
            let (df, dp, ds) = check_counts(&c.kernel);
            format!("counts=({df},{dp},{ds})")
        }
        Err(se) => format!("SHUTDOWN_ERR={se:?}"),
    };
    println!(
        "TWO_CONT with_oom={with_oom} steady={steady_ok}/{steady_iters} fail={steady_fail} steady_ms(min/avg/max)={min_ms}/{avg_ms}/{max_ms} oom_c(ok/kill/err)={}/{}/{} total_ms={total_ms} {sd}",
        oom_ok.load(Ordering::Relaxed),
        oom_kill.load(Ordering::Relaxed),
        oom_err.load(Ordering::Relaxed),
    );
}

fn main() {
    let mut args = env::args().skip(1);
    let mut kernel = String::new();
    let mut kernel2: Option<String> = None;
    let mut cpus = 2u32;
    let mut mem_mb = 256u64;
    let mut runs = 1u32;
    let mut timeout_ms = 30000u64;
    let mut prog = String::new();
    let mut pargs: Vec<String> = Vec::new();
    let mut brings: Vec<String> = Vec::new();
    let mut prog2: Option<String> = None;
    let mut p2args: Vec<String> = Vec::new();
    let mut kill_after_ms: Option<u64> = None;
    let mut quiet = false;
    let mut in_p2 = false;
    let mut two_cont = false;
    let mut two_cont_no_oom = false;
    let mut steady_iters = 10u32;

    while let Some(a) = args.next() {
        match a.as_str() {
            "--kernel" => kernel = args.next().unwrap(),
            "--kernel2" => kernel2 = Some(args.next().unwrap()),
            "--cpus" => cpus = args.next().unwrap().parse().unwrap(),
            "--mem-mb" => mem_mb = args.next().unwrap().parse().unwrap(),
            "--runs" => runs = args.next().unwrap().parse().unwrap(),
            "--timeout-ms" => timeout_ms = args.next().unwrap().parse().unwrap(),
            "--bring" => brings.push(args.next().unwrap()),
            "--prog" => { prog = args.next().unwrap(); in_p2 = false; }
            "--prog2" => { prog2 = Some(args.next().unwrap()); in_p2 = true; }
            "--arg" => {
                let v = args.next().unwrap();
                if in_p2 { p2args.push(v); } else { pargs.push(v); }
            }
            "--kill-after-ms" => kill_after_ms = Some(args.next().unwrap().parse().unwrap()),
            "--quiet" => quiet = true,
            "--two-cont" => two_cont = true,
            "--two-cont-no-oom" => { two_cont = true; two_cont_no_oom = true; }
            "--steady-iters" => steady_iters = args.next().unwrap().parse().unwrap(),
            "--" => {
                let rest: Vec<String> = args.collect();
                if in_p2 { p2args = rest; } else { pargs = rest; }
                break;
            }
            other => panic!("unknown arg: {other}"),
        }
    }

    let sys1 = System::from_kernel_file(fs::read(&kernel).expect("read kernel"));
    if two_cont {
        let p2 = prog2.as_deref().expect("--prog2");
        run_two_containers(&sys1, cpus, mem_mb, timeout_ms, &prog, &pargs, p2, &p2args, steady_iters, !two_cont_no_oom);
        return;
    }

    let sys2 = kernel2.as_ref().map(|k| System::from_kernel_file(fs::read(k).expect("read kernel2")));
    let mut t1 = Tally::new();
    let mut t2 = Tally::new();

    for i in 0..runs {
        let targets: Vec<(&str, &System, &mut Tally)> = match &sys2 {
            Some(s2) => vec![("A", &sys1, &mut t1), ("B", s2, &mut t2)],
            None => vec![("A", &sys1, &mut t1)],
        };
        for (tag, sys, tally) in targets {
            let s1 = load_prog(&prog, &pargs, &brings);
            let s2 = prog2.as_ref().map(|p| load_prog(p, &p2args, &brings));
            let (cls, bad, dt, line) = run_one(sys, cpus, mem_mb, timeout_ms, s1, s2, kill_after_ms);
            tally.record(cls, bad, dt);
            let noteworthy = bad || cls == Cls::Hung || cls == Cls::Crashed || cls == Cls::Other;
            if !quiet || noteworthy {
                let _ = writeln!(std::io::stdout(), "run {i}[{tag}]: {line}");
            }
        }
    }
    println!("{}", t1.fmt("A"));
    if sys2.is_some() {
        println!("{}", t2.fmt("B"));
    }
}
