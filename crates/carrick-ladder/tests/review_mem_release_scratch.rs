//! Release-kernel scratch review suite (no debug_assertions poison `0xf4`).
//! Never pushed.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use carrick::{LaunchSpec, Machine, Output, Stdio, System};
use carrick_bare::{HangLimit, build_kernel_as};
use carrick_ladder::run::watched;
use carrick_linux::{Features, File, Program};
use carrick_wire::{Count, End};
use std::{ffi::CString, fs, sync::LazyLock, time::Duration};

static KERNEL_REL: LazyLock<Vec<u8>> =
    LazyLock::new(|| build_kernel_as("release", "carrick-ladder", "kernel-test"));
const LIMIT: HangLimit = HangLimit::secs(240);
const ALL: Stdio = Stdio::Captured { most: 1 << 20 };

fn machine(cpus: u32, memory: u64) -> Machine {
    let kernel = System::from_kernel_file(KERNEL_REL.clone());
    let m = Machine::builder(kernel).cpus(cpus).memory(memory);
    watched(m.start(LIMIT.time() / 2).expect("machine starts"))
}

fn load_bin(name: &str) -> Vec<u8> {
    let path = format!("../../scratch_review/{name}");
    fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn spec(name: &str, args: &[&str], with_small: bool) -> LaunchSpec {
    let file = load_bin(name);
    let mut av = vec![CString::new(format!("/{name}")).unwrap()];
    for a in args {
        av.push(CString::new(*a).unwrap());
    }
    let mut brings = Vec::new();
    if with_small {
        brings.push(File {
            path: CString::new("/small").unwrap(),
            runs: true,
            bytes: load_bin("small_exec"),
        });
    }
    LaunchSpec {
        stdout: ALL,
        stderr: ALL,
        ..LaunchSpec::from(Program {
            path: av[0].clone(),
            file,
            args: av,
            env: Vec::new(),
            features: Features::default(),
            brings,
        })
    }
}

fn run_one(m: &Machine, name: &str, args: &[&str], with_small: bool) -> Output {
    m.run(spec(name, args, with_small))
        .expect("run launched")
        .wait_with_output()
        .expect("wait_with_output")
}

fn print_out(label: &str, out: &Output) {
    let stdout = String::from_utf8_lossy(&out.stdout.bytes);
    let stderr = String::from_utf8_lossy(&out.stderr.bytes);
    println!("=== REL {label} end={:?} ===\nstdout:\n{stdout}", out.end);
    if !stderr.is_empty() {
        println!("stderr:\n{stderr}");
    }
}

fn check_balanced(label: &str, m: Machine) {
    let counts = m.shutdown_counted(Duration::ZERO).expect("shutdown_counted");
    let c = |w: Count| counts.kernel[w as usize];
    let (fo, fb) = (c(Count::FrameOut), c(Count::FrameBack));
    let (po, pb) = (c(Count::PieceOut), c(Count::PieceBack));
    let (so, sb) = (c(Count::StackOut), c(Count::StackBack));
    println!(
        "[REL {label}] frames {fo}/{fb} (diff={}), pieces {po}/{pb} (diff={}), stacks {so}/{sb} (diff={}), flushes={}, faults={}, cow_copies={}",
        fo as i64 - fb as i64,
        po as i64 - pb as i64,
        so as i64 - sb as i64,
        c(Count::Flush),
        c(Count::Fault),
        c(Count::PageCopied),
    );
    assert_eq!(fo, fb, "{label}: frame leak");
    assert_eq!(po, pb, "{label}: piece leak");
    assert_eq!(so, sb, "{label}: stack leak");
}

#[test]
fn t_rel_cross_container_leak() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(4, 20 << 20);
        for round in 1..=2000u64 {
            let rs = round.to_string();
            let o1 = run_one(&m, "leak_fill", &["18", &rs], false);
            if o1.end.how != carrick_wire::How::Exited {
                print_out(&format!("leak_fill round {round}"), &o1);
                check_balanced(&format!("after_oom_round_{round}"), m);
                panic!("fill round {round}: {:?}", o1.end);
            }
            let o2 = run_one(&m, "leak_scan", &["10"], false);
            if o2.end.how != carrick_wire::How::Exited || o2.end.code != 0 {
                print_out(&format!("leak_scan round {round}"), &o2);
                panic!("LEAK detected in release kernel at round {round}");
            }
        }
        println!("REL cross_container_leak: 2000 rounds clean!");
        check_balanced("cross_container_leak", m);
    });
}

#[test]
fn t_rel_cross_container_leak_24m() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(4, 24 << 20);
        for round in 1..=2000u64 {
            let rs = round.to_string();
            let o1 = run_one(&m, "leak_fill", &["22", &rs], false);
            if o1.end.how != carrick_wire::How::Exited {
                print_out(&format!("leak_fill_24m round {round}"), &o1);
                check_balanced(&format!("after_oom_24m_round_{round}"), m);
                panic!("fill_24m round {round}: {:?}", o1.end);
            }
            let o2 = run_one(&m, "leak_scan", &["12"], false);
            if o2.end.how != carrick_wire::How::Exited || o2.end.code != 0 {
                print_out(&format!("leak_scan_24m round {round}"), &o2);
                panic!("LEAK detected in release kernel (24m) at round {round}");
            }
        }
        println!("REL cross_container_leak_24m: 2000 rounds clean!");
        check_balanced("cross_container_leak_24m", m);
    });
}

#[test]
fn t_rel_intra_leak() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 24 << 20);
        let out = run_one(&m, "leak_intra", &["2000"], false);
        print_out("intra_leak", &out);
        check_balanced("intra_leak", m);
        assert_eq!(out.end, End { how: carrick_wire::How::Exited, code: 0 });
    });
}

#[test]
fn t_rel_oom_race() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 256 << 20);
        let o0 = run_one(&m, "oom_race", &["236", "48", "50", "0"], false);
        print_out("oom_race_256m_d0", &o0);
        let od = run_one(&m, "oom_race", &["236", "48", "50", "500000"], false);
        print_out("oom_race_256m_d500k", &od);
        check_balanced("oom_race_256m", m);
    });
}

#[test]
fn t_rel_pipe_exec_and_exit_oom() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 256 << 20);
        for need in ["24", "32", "48", "64"] {
            let o = run_one(&m, "pipe_exec_oom", &["236", need, "100"], true);
            print_out(&format!("pipe_exec_need{need}"), &o);
        }
        for need in ["24", "32", "48"] {
            let oe = run_one(&m, "pipe_exit_oom", &["236", need, "100"], false);
            print_out(&format!("pipe_exit_need{need}"), &oe);
        }
        check_balanced("pipe_exec_and_exit", m);
    });
}

#[test]
fn t_rel_multi_cpu_and_orphan2() {
    carrick_bare::alone(LIMIT, || {
        let m8 = machine(8, 512 << 20);
        let o1 = run_one(&m8, "cow_stress", &["5"], false);
        print_out("cow_stress_8cpus", &o1);
        assert_eq!(o1.end, End { how: carrick_wire::How::Exited, code: 0 });
        let o2 = run_one(&m8, "cow_hammer", &["100"], false);
        print_out("cow_hammer_8cpus", &o2);
        assert_eq!(o2.end, End { how: carrick_wire::How::Exited, code: 0 });
        let o3 = run_one(&m8, "fork_race", &["500"], true);
        print_out("fork_race_8cpus", &o3);
        assert_eq!(o3.end, End { how: carrick_wire::How::Exited, code: 0 });
        check_balanced("multi_cpu_8", m8);

        let m2 = machine(2, 24 << 20);
        for leave in [0, 1, 2] {
            for mode in [0, 1] {
                let ls = leave.to_string();
                let ms = mode.to_string();
                let o = run_one(&m2, "oom_orphan2", &["1800", &ls, &ms], false);
                print_out(&format!("oom_orphan2 leave={leave} mode={mode}"), &o);
                assert!(
                    o.end == End { how: carrick_wire::How::Exited, code: 0 }
                        || o.end == End { how: carrick_wire::How::Exited, code: 10 },
                    "leave={leave} mode={mode}: {:?}", o.end
                );
            }
        }
        check_balanced("oom_orphan2", m2);
    });
}
