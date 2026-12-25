#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use carrick::{LaunchSpec, Machine, Stdio, System};
use carrick_bare::{HangLimit, build_kernel};
use carrick_ladder::run::watched;
use carrick_linux::Program;
use carrick_wire::{Count, End, How};
use std::{ffi::CString, fs, sync::LazyLock, time::Duration};

static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
const LIMIT: HangLimit = HangLimit::secs(120);
const ALL: Stdio = Stdio::Captured { most: 4 << 20 };

fn machine(cpus: u32, memory: u64) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(memory);
    watched(machine.start(LIMIT.time() / 2).expect("a machine"))
}

fn spec(path: &str, bytes: Vec<u8>, args: &[&str]) -> LaunchSpec {
    let mut full = vec![CString::new(path).unwrap()];
    full.extend(args.iter().map(|s| CString::new(*s).unwrap()));
    LaunchSpec {
        stdout: ALL,
        stderr: ALL,
        ..Program {
            path: CString::new(path).unwrap(),
            file: bytes,
            args: full,
            ..Program::default()
        }
        .into()
    }
}

#[test]
fn run_probe_4395() {
    let bin_path = std::env::var("PROBE_BIN")
        .unwrap_or_else(|_| "../../review_4395/probe.elf".to_owned());
    let guest_path = std::env::var("PROBE_GUEST")
        .unwrap_or_else(|_| "/probe".to_owned());
    let bytes = fs::read(&bin_path).expect("probe binary");
    let args = match std::env::var("PROBE_ARGS") {
        Ok(s) => s.split_whitespace().map(str::to_owned).collect::<Vec<_>>(),
        Err(_) => vec!["all".to_owned()],
    };
    let cpus: u32 = std::env::var("PROBE_CPUS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let limit_secs: u64 = std::env::var("PROBE_LIMIT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(120);
    let out_path = std::env::var("PROBE_OUT")
        .unwrap_or_else(|_| "../../review_4395/carrick.out".to_owned());

    carrick_bare::alone(HangLimit::secs(limit_secs), move || {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let m = machine(cpus, 128 << 20);
        let got = m
            .run(spec(&guest_path, bytes, &arg_refs))
            .expect("launch")
            .wait_with_output()
            .expect("wait");
        let counts = m.shutdown_counted(Duration::ZERO).expect("halt");
        fs::write(&out_path, &got.stdout.bytes).expect("write out");
        eprintln!(
            "END={:?} stdout={}B (cut={}) stderr={}B (cut={}) unknown_calls={} missed_handlers={} frames={}/{} pieces={}/{} stacks={}/{}",
            got.end,
            got.stdout.bytes.len(),
            got.stdout.cut,
            got.stderr.bytes.len(),
            got.stderr.cut,
            counts.kernel[Count::UnknownCall as usize],
            counts.kernel[Count::HandlerMissed as usize],
            counts.kernel[Count::FrameOut as usize],
            counts.kernel[Count::FrameBack as usize],
            counts.kernel[Count::PieceOut as usize],
            counts.kernel[Count::PieceBack as usize],
            counts.kernel[Count::StackOut as usize],
            counts.kernel[Count::StackBack as usize],
        );
        if !got.stderr.bytes.is_empty() {
            eprintln!("STDERR:\n{}", String::from_utf8_lossy(&got.stderr.bytes));
        }
        assert_eq!(got.end, End { how: How::Exited, code: 0 });
    });
}

#[test]
fn run_race_4395() {
    let bin_path = std::env::var("RACE_BIN")
        .unwrap_or_else(|_| "../../review_4395/race.elf".to_owned());
    let guest_path = std::env::var("RACE_GUEST")
        .unwrap_or_else(|_| "/race".to_owned());
    let bytes = fs::read(&bin_path).expect("race binary");
    let args = match std::env::var("RACE_ARGS") {
        Ok(s) => s.split_whitespace().map(str::to_owned).collect::<Vec<_>>(),
        Err(_) => vec!["all".to_owned(), "200".to_owned()],
    };
    let cpus: u32 = std::env::var("RACE_CPUS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let busy: usize = std::env::var("RACE_BUSY")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let out_path = std::env::var("RACE_OUT")
        .unwrap_or_else(|_| "../../review_4395/race_carrick.out".to_owned());

    carrick_bare::alone(LIMIT, move || {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let stop = Arc::new(AtomicBool::new(false));
        let spinners: Vec<_> = (0..busy)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let mut x = 1u64;
                    while !stop.load(Ordering::Relaxed) {
                        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                        std::hint::black_box(x);
                    }
                })
            })
            .collect();

        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let m = machine(cpus, 128 << 20);
        let got = m
            .run(spec(&guest_path, bytes, &arg_refs))
            .expect("launch")
            .wait_with_output()
            .expect("wait");
        let counts = m.shutdown_counted(Duration::ZERO).expect("halt");
        stop.store(true, Ordering::Relaxed);
        for h in spinners {
            h.join().unwrap();
        }
        fs::write(&out_path, &got.stdout.bytes).expect("write out");
        let text = String::from_utf8_lossy(&got.stdout.bytes);
        eprintln!(
            "RACE cpus={cpus} busy={busy} END={:?} cut={}/{} unknown={} missed={} frames={}/{} pieces={}/{} stacks={}/{}\n{text}",
            got.end,
            got.stdout.cut,
            got.stderr.cut,
            counts.kernel[Count::UnknownCall as usize],
            counts.kernel[Count::HandlerMissed as usize],
            counts.kernel[Count::FrameOut as usize],
            counts.kernel[Count::FrameBack as usize],
            counts.kernel[Count::PieceOut as usize],
            counts.kernel[Count::PieceBack as usize],
            counts.kernel[Count::StackOut as usize],
            counts.kernel[Count::StackBack as usize],
        );
        assert_eq!(got.end, End { how: How::Exited, code: 0 });
    });
}

#[test]
fn run_isolation_4395() {
    let bytes = fs::read("../../review_4395/iso.elf").expect("iso.elf");
    let b2 = bytes.clone();
    // 1. Sequential pipe st_ino counter check across containers
    carrick_bare::alone(HangLimit::secs(60), move || {
        let m = machine(4, 128 << 20);
        let a = m
            .run(spec("/iso", bytes.clone(), &["pipe_a"]))
            .expect("launch pipe_a")
            .wait_with_output()
            .expect("wait pipe_a");
        let b = m
            .run(spec("/iso", bytes.clone(), &["pipe_b"]))
            .expect("launch pipe_b")
            .wait_with_output()
            .expect("wait pipe_b");
        eprintln!(
            "ISO_PIPE_A:\n{}ISO_PIPE_B:\n{}",
            String::from_utf8_lossy(&a.stdout.bytes),
            String::from_utf8_lossy(&b.stdout.bytes),
        );
        // 2. Concurrent PID / signal / pgid / sid / prlimit / robust_list / wait / kill(-1) isolation
        let ca = m
            .run(spec("/iso", b2.clone(), &["a"]))
            .expect("launch a");
        let cb = m
            .run(spec("/iso", b2, &["b"]))
            .expect("launch b");
        let ob = cb.wait_with_output().expect("wait b");
        let oa = ca.wait_with_output().expect("wait a");
        let counts = m.shutdown_counted(Duration::ZERO).expect("halt");
        eprintln!(
            "ISO_A ({:?}):\n{}ISO_B ({:?}):\n{}unknown={} missed={} frames={}/{} pieces={}/{} stacks={}/{}",
            oa.end,
            String::from_utf8_lossy(&oa.stdout.bytes),
            ob.end,
            String::from_utf8_lossy(&ob.stdout.bytes),
            counts.kernel[Count::UnknownCall as usize],
            counts.kernel[Count::HandlerMissed as usize],
            counts.kernel[Count::FrameOut as usize],
            counts.kernel[Count::FrameBack as usize],
            counts.kernel[Count::PieceOut as usize],
            counts.kernel[Count::PieceBack as usize],
            counts.kernel[Count::StackOut as usize],
            counts.kernel[Count::StackBack as usize],
        );
        assert_eq!(oa.end, End { how: How::Exited, code: 0 });
        assert_eq!(ob.end, End { how: How::Exited, code: 0 });
    });
}

#[test]
fn run_leak_4395() {
    let bytes = fs::read("../../review_4395/leak.elf").expect("leak.elf");
    let rounds = std::env::var("LEAK_ROUNDS").unwrap_or_else(|_| "1000".to_owned());
    let mem_mb: u64 = std::env::var("LEAK_MEM_MB")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(16);
    carrick_bare::alone(HangLimit::secs(120), move || {
        let m = machine(2, mem_mb << 20);
        let got = m
            .run(spec("/leak", bytes, &[&rounds]))
            .expect("launch leak")
            .wait_with_output()
            .expect("wait leak");
        let counts = m.shutdown_counted(Duration::ZERO).expect("halt");
        eprintln!(
            "LEAK rounds={rounds} mem={mem_mb}MiB END={:?} out={}\nunknown={} missed={} frames={}/{} pieces={}/{} stacks={}/{}",
            got.end,
            String::from_utf8_lossy(&got.stdout.bytes).trim(),
            counts.kernel[Count::UnknownCall as usize],
            counts.kernel[Count::HandlerMissed as usize],
            counts.kernel[Count::FrameOut as usize],
            counts.kernel[Count::FrameBack as usize],
            counts.kernel[Count::PieceOut as usize],
            counts.kernel[Count::PieceBack as usize],
            counts.kernel[Count::StackOut as usize],
            counts.kernel[Count::StackBack as usize],
        );
        assert_eq!(got.end, End { how: How::Exited, code: 0 });
    });
}
