//! Scratch review test suite for memory (#4964 and broader review).
//! Never pushed. Runs static x86-64 binaries from `scratch_review/` on carrick KVM.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use carrick::{LaunchSpec, Machine, Output, Stdio, System};
use carrick_bare::{HangLimit, build_kernel};
use carrick_ladder::run::watched;
use carrick_linux::{Features, File, Program};
use carrick_wire::{Count, End};
use std::{
    ffi::CString,
    fs,
    sync::LazyLock,
    time::Duration,
};

static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));
const LIMIT: HangLimit = HangLimit::secs(180);
const ALL: Stdio = Stdio::Captured { most: 1 << 20 };

fn machine(cpus: u32, memory: u64) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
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
    println!("=== {label} end={:?} ===\nstdout:\n{stdout}", out.end);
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
    let fl = c(Count::Flush);
    let fa = c(Count::Fault);
    let cp = c(Count::PageCopied);
    println!(
        "[{label}] frames {fo}/{fb} (diff={}), pieces {po}/{pb} (diff={}), stacks {so}/{sb} (diff={}), flushes={fl}, faults={fa}, cow_copies={cp}",
        fo as i64 - fb as i64,
        po as i64 - pb as i64,
        so as i64 - sb as i64,
    );
    assert_eq!(fo, fb, "{label}: frame leak");
    assert_eq!(po, pb, "{label}: piece leak");
    assert_eq!(so, sb, "{label}: stack leak");
}

#[test]
fn t1_cow_stress_4cpus() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(4, 512 << 20);
        let out = run_one(&m, "cow_stress", &["5"], false);
        print_out("cow_stress_4cpus", &out);
        check_balanced("cow_stress_4cpus", m);
        assert_eq!(out.end, End { how: carrick_wire::How::Exited, code: 0 });
    });
}

#[test]
fn t1_cow_stress_8cpus() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(8, 512 << 20);
        let out = run_one(&m, "cow_stress", &["5"], false);
        print_out("cow_stress_8cpus", &out);
        check_balanced("cow_stress_8cpus", m);
        assert_eq!(out.end, End { how: carrick_wire::How::Exited, code: 0 });
    });
}

#[test]
fn t1_fork_race_4cpus() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(4, 256 << 20);
        let out = run_one(&m, "fork_race", &["200"], true);
        print_out("fork_race_4cpus", &out);
        check_balanced("fork_race_4cpus", m);
        assert_eq!(out.end, End { how: carrick_wire::How::Exited, code: 0 });
    });
}

#[test]
fn t1_edges_mem_vs_linux() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 128 << 20);
        let out = run_one(&m, "edges_mem", &[], false);
        print_out("edges_mem", &out);
        let linux_txt = fs::read_to_string("../../scratch_review/edges_linux.txt")
            .expect("read edges_linux.txt");
        let carrick_txt = String::from_utf8_lossy(&out.stdout.bytes);
        println!("=== DIFF (linux vs carrick) ===");
        let llines: Vec<&str> = linux_txt.lines().collect();
        let clines: Vec<&str> = carrick_txt.lines().collect();
        for i in 0..llines.len().max(clines.len()) {
            let l = llines.get(i).copied().unwrap_or("<missing>");
            let c = clines.get(i).copied().unwrap_or("<missing>");
            if l != c {
                println!("  line {i}: LINUX='{l}' | CARRICK='{c}'");
            }
        }
        check_balanced("edges_mem", m);
    });
}

#[test]
fn t1_more_edges_vs_linux() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(4, 128 << 20);
        let out = run_one(&m, "more_edges", &["80"], false);
        print_out("more_edges", &out);
        let linux_txt = fs::read_to_string("../../scratch_review/more_edges_linux.txt")
            .expect("read more_edges_linux.txt");
        let carrick_txt = String::from_utf8_lossy(&out.stdout.bytes);
        println!("=== DIFF more_edges (linux vs carrick) ===");
        let llines: Vec<&str> = linux_txt.lines().collect();
        let clines: Vec<&str> = carrick_txt.lines().collect();
        for i in 0..llines.len().max(clines.len()) {
            let l = llines.get(i).copied().unwrap_or("<missing>");
            let c = clines.get(i).copied().unwrap_or("<missing>");
            if l != c {
                println!("  line {i}: LINUX='{l}' | CARRICK='{c}'");
            }
        }
        check_balanced("more_edges", m);
    });
}

#[test]
fn t2_cross_container_leak_tight() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(4, 20 << 20);
        for round in 1..=2000u64 {
            let rs = round.to_string();
            let o1 = run_one(&m, "leak_fill", &["18", &rs], false);
            assert_eq!(o1.end.how, carrick_wire::How::Exited, "fill round {round}: {:?}", o1.end);
            let o2 = run_one(&m, "leak_scan", &["10"], false);
            if o2.end.how != carrick_wire::How::Exited || o2.end.code != 0 {
                print_out(&format!("leak_scan round {round}"), &o2);
                panic!("leak detected or scan failed at round {round}");
            }
        }
        println!("cross_container_leak: 2000 rounds clean!");
        check_balanced("cross_container_leak", m);
    });
}

#[test]
fn t2_intra_leak() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 24 << 20);
        let out = run_one(&m, "leak_intra", &["2000"], false);
        print_out("leak_intra", &out);
        check_balanced("leak_intra", m);
        assert_eq!(out.end, End { how: carrick_wire::How::Exited, code: 0 });
    });
}

#[test]
fn t3_oom_race_munmap_vs_touch() {
    carrick_bare::alone(LIMIT, || {
        // 128 MiB RAM, 2 CPUs. A holds 108 MiB, signals B, immediately calls munmap(108 MiB).
        // B wakes on CPU 1 and touches 40 MiB (fits if freed, OOM if still on CPU 0 drain list).
        let m = machine(2, 128 << 20);
        let out = run_one(&m, "oom_race", &["108", "40", "30", "0"], false);
        print_out("oom_race_128m_d0", &out);
        let out_d = run_one(&m, "oom_race", &["108", "40", "30", "100000"], false);
        print_out("oom_race_128m_d100k", &out_d);
        check_balanced("oom_race_128m", m);

        let m2 = machine(2, 256 << 20);
        let out2 = run_one(&m2, "oom_race", &["236", "48", "30", "0"], false);
        print_out("oom_race_256m_d0", &out2);
        let out2_d = run_one(&m2, "oom_race", &["236", "48", "30", "500000"], false);
        print_out("oom_race_256m_d500k", &out2_d);
        check_balanced("oom_race_256m", m2);
    });
}

#[test]
fn t3_pipe_exec_oom_race() {
    carrick_bare::alone(LIMIT, || {
        // 256 MiB RAM, 2 CPUs. A holds 236 MiB with O_CLOEXEC pipe to B, calls execve("/small").
        // B wakes on EOF and immediately touches 48 MiB (or 120 MiB)!
        let m = machine(2, 256 << 20);
        let out = run_one(&m, "pipe_exec_oom", &["236", "48", "30"], true);
        print_out("pipe_exec_oom_256m_48m", &out);
        let out2 = run_one(&m, "pipe_exec_oom", &["236", "120", "30"], true);
        print_out("pipe_exec_oom_256m_120m", &out2);
        check_balanced("pipe_exec_oom", m);
    });
}

#[test]
fn t3_pipe_exit_oom_race() {
    carrick_bare::alone(LIMIT, || {
        // 256 MiB RAM, 2 CPUs. A holds 236 MiB with pipe to B, exits via exit_group(0).
        // B wakes on EOF and immediately touches 48 MiB / 120 MiB!
        let m = machine(2, 256 << 20);
        let out = run_one(&m, "pipe_exit_oom", &["236", "48", "30"], false);
        print_out("pipe_exit_oom_256m_48m", &out);
        let out2 = run_one(&m, "pipe_exit_oom", &["236", "120", "30"], false);
        print_out("pipe_exit_oom_256m_120m", &out2);
        check_balanced("pipe_exit_oom", m);
    });
}

#[test]
fn t3_oom_shared_watermarks() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 24 << 20);
        for leave in [0, 1, 2, 4, 8, 16, 32, 64, 128] {
            let ls = leave.to_string();
            let out = run_one(&m, "oom_shared", &["8192", &ls], true);
            print_out(&format!("oom_shared leave={leave}"), &out);
            assert_eq!(out.end, End { how: carrick_wire::How::Exited, code: 0 }, "leave={leave}");
        }
        check_balanced("oom_shared", m);
    });
}

#[test]
fn t4_churn_counts() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(4, 64 << 20);
        let out = run_one(&m, "churn", &["2500", "2000", "4000"], true);
        print_out("churn", &out);
        check_balanced("churn", m);
        assert_eq!(out.end, End { how: carrick_wire::How::Exited, code: 0 });
    });
}

#[test]
fn t1_more_edges2_vs_linux() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 128 << 20);
        let out = run_one(&m, "more_edges2", &[], true);
        print_out("more_edges2", &out);
        let linux_txt = fs::read_to_string("../../scratch_review/more_edges2_linux.txt")
            .expect("read more_edges2_linux.txt");
        let carrick_txt = String::from_utf8_lossy(&out.stdout.bytes);
        println!("=== DIFF more_edges2 (linux vs carrick) ===");
        let llines: Vec<&str> = linux_txt.lines().collect();
        let clines: Vec<&str> = carrick_txt.lines().collect();
        for i in 0..llines.len().max(clines.len()) {
            let l = llines.get(i).copied().unwrap_or("<missing>");
            let c = clines.get(i).copied().unwrap_or("<missing>");
            if l != c {
                println!("  line {i}: LINUX='{l}' | CARRICK='{c}'");
            }
        }
        check_balanced("more_edges2", m);
    });
}

#[test]
fn t1_cow_hammer_8cpus() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(8, 256 << 20);
        let out = run_one(&m, "cow_hammer", &["80"], false);
        print_out("cow_hammer_8cpus", &out);
        check_balanced("cow_hammer_8cpus", m);
        assert_eq!(out.end, End { how: carrick_wire::How::Exited, code: 0 });
    });
}

#[test]
fn t3_oom_exact_watermarks() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 24 << 20);
        for leave in [0, 1, 2, 3, 4, 8, 16, 32, 64] {
            let ls = leave.to_string();
            let out = run_one(&m, "oom_exact", &["8192", &ls], true);
            print_out(&format!("oom_exact leave={leave}"), &out);
        }
        check_balanced("oom_exact", m);
    });
}

#[test]
fn t3_oom_variants() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 256 << 20);
        let o0 = run_one(&m, "oom_variants", &["0", "236", "48", "30"], false);
        print_out("oom_variants_brk_256m", &o0);
        let o1 = run_one(&m, "oom_variants", &["1", "236", "48", "30"], false);
        print_out("oom_variants_mapfixed_256m", &o1);
        let o2 = run_one(&m, "oom_variants", &["2", "236", "48", "30"], false);
        print_out("oom_variants_fork_256m", &o2);
        check_balanced("oom_variants", m);
    });
}

#[test]
fn t3_pipe_exec_oom_ext() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 256 << 20);
        for need in ["16", "24", "32", "48", "64"] {
            let o = run_one(&m, "pipe_exec_oom_ext", &["236", need, "100", "0"], true);
            print_out(&format!("pipe_exec_ext_2cpu_need{need}_f0"), &o);
        }
        let o_fds = run_one(&m, "pipe_exec_oom_ext", &["236", "48", "100", "200"], true);
        print_out("pipe_exec_ext_2cpu_need48_f200", &o_fds);
        check_balanced("pipe_exec_ext_2cpu", m);

        let m4 = machine(4, 256 << 20);
        let o4 = run_one(&m4, "pipe_exec_oom_ext", &["236", "48", "100", "0"], true);
        print_out("pipe_exec_ext_4cpu_need48_f0", &o4);
        check_balanced("pipe_exec_ext_4cpu", m4);
    });
}

fn push_ehdr(buf: &mut Vec<u8>, entry: u64, phnum: u16) {
    buf.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    buf.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf.extend_from_slice(&0x3eu16.to_le_bytes()); // EM_X86_64
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&entry.to_le_bytes());
    buf.extend_from_slice(&64u64.to_le_bytes()); // phoff
    buf.extend_from_slice(&0u64.to_le_bytes()); // shoff
    buf.extend_from_slice(&0u32.to_le_bytes()); // flags
    buf.extend_from_slice(&64u16.to_le_bytes()); // ehsize
    buf.extend_from_slice(&56u16.to_le_bytes()); // phentsize
    buf.extend_from_slice(&phnum.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
}

fn push_phdr(buf: &mut Vec<u8>, flags: u32, off: u64, vaddr: u64, filesz: u64, memsz: u64) {
    buf.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&off.to_le_bytes());
    buf.extend_from_slice(&vaddr.to_le_bytes());
    buf.extend_from_slice(&vaddr.to_le_bytes());
    buf.extend_from_slice(&filesz.to_le_bytes());
    buf.extend_from_slice(&memsz.to_le_bytes());
    buf.extend_from_slice(&0x1000u64.to_le_bytes());
}

fn run_raw_elf(m: &Machine, file: Vec<u8>, brings: Vec<File>) -> Output {
    m.run(LaunchSpec {
        stdout: ALL,
        stderr: ALL,
        ..LaunchSpec::from(Program {
            path: CString::new("/craft").unwrap(),
            file,
            args: vec![CString::new("/craft").unwrap()],
            env: Vec::new(),
            features: Features::default(),
            brings,
        })
    })
    .expect("run launched")
    .wait_with_output()
    .expect("wait")
}

#[test]
fn t1_crafted_elfs() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 128 << 20);

        // ELF 1: PT_LOAD starts mid-page (0x400180, off=0x180, filesz=0x200, memsz=0xe80).
        // Verify [0x400000..0x400180) and [0x400380..0x401000) are all zero.
        let mut e1 = Vec::new();
        push_ehdr(&mut e1, 0x400180, 1);
        push_phdr(&mut e1, 5, 0x180, 0x400180, 0x200, 0xe80);
        // Non-zero garbage right before 0x180 and right after 0x380 in the file!
        e1.resize(0x180, 0xaa);
        let code1: &[u8] = &[
            0x31, 0xc0, // xor eax, eax
            0xbf, 0x00, 0x00, 0x40, 0x00, // mov edi, 0x400000
            0xb9, 0x80, 0x01, 0x00, 0x00, // mov ecx, 0x180
            0xf3, 0xae, // repe scasb
            0x75, 0x17, // jne fail (+23)
            0xbf, 0x80, 0x03, 0x40, 0x00, // mov edi, 0x400380
            0xb9, 0x80, 0x0c, 0x00, 0x00, // mov ecx, 0xc80
            0xf3, 0xae, // repe scasb
            0x75, 0x09, // jne fail (+9)
            0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231 (exit_group)
            0x31, 0xff, // xor edi, edi
            0x0f, 0x05, // syscall
            // fail:
            0xb8, 0xe7, 0x00, 0x00, 0x00,
            0xbf, 0x01, 0x00, 0x00, 0x00,
            0x0f, 0x05,
        ];
        e1.extend_from_slice(code1);
        e1.resize(0x1000, 0xbb);
        let o1 = run_raw_elf(&m, e1, vec![]);
        println!("crafted_elf1 (mid-page zeros): {:?}", o1.end);
        assert_eq!(o1.end, End { how: carrick_wire::How::Exited, code: 0 });

        // ELF 2: p_flags=0 (PROT_NONE) with p_filesz=0x100; child reads it -> must SIGSEGV (11)!
        let mut e2 = Vec::new();
        push_ehdr(&mut e2, 0x400000, 2);
        push_phdr(&mut e2, 5, 0x1000, 0x400000, 0x100, 0x100);
        push_phdr(&mut e2, 0, 0x2000, 0x500000, 0x100, 0x100);
        e2.resize(0x1000, 0);
        let code2: &[u8] = &[
            0xb8, 0x39, 0x00, 0x00, 0x00, // fork (57)
            0x0f, 0x05,
            0x85, 0xc0, // test eax, eax
            0x75, 0x0e, // jnz parent
            // child: read 0x500000
            0xa0, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, // mov al, [0x500000]
            0xb8, 0xe7, 0x00, 0x00, 0x00,
            0xbf, 0x02, 0x00, 0x00, 0x00,
            0x0f, 0x05,
            // parent: wait4(-1, rsp-8, 0, 0)
            0x48, 0x89, 0xc7, // mov rdi, rax
            0x48, 0x8d, 0x74, 0x24, 0xf8, // lea rsi, [rsp-8]
            0x31, 0xd2, // xor edx, edx
            0x45, 0x31, 0xd2, // xor r10d, r10d
            0xb8, 0x3d, 0x00, 0x00, 0x00, // wait4 (61)
            0x0f, 0x05,
            0x8b, 0x7c, 0x24, 0xf8, // mov edi, [rsp-8]
            0x83, 0xef, 0x0b, // sub edi, 11 (SIGSEGV)
            0xb8, 0xe7, 0x00, 0x00, 0x00,
            0x0f, 0x05,
        ];
        // Fix jnz offset: child is 21 bytes (a0 + 8 = 9, b8 + 4 = 5, bf + 4 = 5, 0f05 = 2 => 21 = 0x15)
        let mut c2 = code2.to_vec();
        c2[10] = 0x15;
        e2.extend_from_slice(&c2);
        e2.resize(0x2100, 0x42);
        let o2 = run_raw_elf(&m, e2, vec![]);
        println!("crafted_elf2 (p_flags=0 filesz>0): {:?}", o2.end);
        assert_eq!(o2.end, End { how: carrick_wire::How::Exited, code: 0 });

        // ELF 3: /big has 900 KiB non-zero PF_R|PF_W PT_LOAD with 16 MiB memsz; exec_big runs with RLIMIT_DATA=1 MiB
        // -> new_program allocates & copies before fits() returns ENOMEM!
        let mut big = Vec::new();
        push_ehdr(&mut big, 0x400000, 2);
        push_phdr(&mut big, 5, 0x1000, 0x400000, 0x100, 0x100);
        push_phdr(&mut big, 6, 0x2000, 0x600000, 900 << 10, 16 << 20);
        big.resize(0x1000, 0);
        big.extend_from_slice(&[0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05]);
        big.resize(0x2000 + (900 << 10), 0x55);
        let o3 = m
            .run(LaunchSpec {
                stdout: ALL,
                stderr: ALL,
                ..LaunchSpec::from(Program {
                    path: CString::new("/exec_big").unwrap(),
                    file: load_bin("exec_big"),
                    args: vec![CString::new("/exec_big").unwrap(), CString::new("1").unwrap()],
                    env: Vec::new(),
                    features: Features::default(),
                    brings: vec![File {
                        path: CString::new("/big").unwrap(),
                        runs: true,
                        bytes: big,
                    }],
                })
            })
            .expect("run")
            .wait_with_output()
            .expect("wait");
        print_out("crafted_elf3 (exec_big 900k/16m under data=1m)", &o3);
        assert_eq!(o3.end, End { how: carrick_wire::How::Exited, code: 0 });
        assert!(String::from_utf8_lossy(&o3.stdout.bytes).contains("exec_big_ret=-12"));
        assert!(String::from_utf8_lossy(&o3.stdout.bytes).contains("exec_big_old_ok=1"));

        // ELF 4: PT_LOAD right below guard (0x7fffff6fe000, memsz=0x1000) -> brk(0) is 0x7fffff6ff000;
        // brk(brk0 + 0x1000) and brk(USER_END) must refuse and keep old brk!
        let mut e4 = Vec::new();
        push_ehdr(&mut e4, 0x400000, 2);
        push_phdr(&mut e4, 5, 0x1000, 0x400000, 0x100, 0x100);
        push_phdr(&mut e4, 6, 0x2000, 0x7fffff6fe000, 0x100, 0x1000);
        e4.resize(0x1000, 0);
        let c4: &[u8] = &[
            0xb8, 0x0c, 0x00, 0x00, 0x00, // mov eax, 12 (brk)
            0x31, 0xff, // xor edi, edi
            0x0f, 0x05, // syscall
            0x49, 0x89, 0xc4, // mov r12, rax
            0x4c, 0x89, 0xe7, // mov rdi, r12
            0x48, 0x81, 0xc7, 0x00, 0x10, 0x00, 0x00, // add rdi, 0x1000
            0xb8, 0x0c, 0x00, 0x00, 0x00, // mov eax, 12 (brk)
            0x0f, 0x05, // syscall
            0x4c, 0x39, 0xe0, // cmp rax, r12
            0x75, 0x1f, // jne fail (+31)
            0x48, 0xbf, 0x00, 0xf0, 0xff, 0xff, 0xff, 0x7f, 0x00, 0x00, // mov rdi, 0x7ffffffff000
            0xb8, 0x0c, 0x00, 0x00, 0x00, // mov eax, 12 (brk)
            0x0f, 0x05, // syscall
            0x4c, 0x39, 0xe0, // cmp rax, r12
            0x75, 0x09, // jne fail (+9)
            0xb8, 0xe7, 0x00, 0x00, 0x00, // exit_group(0)
            0x31, 0xff,
            0x0f, 0x05,
            // fail:
            0xb8, 0xe7, 0x00, 0x00, 0x00, // exit_group(1)
            0xbf, 0x01, 0x00, 0x00, 0x00,
            0x0f, 0x05,
        ];
        e4.extend_from_slice(c4);
        e4.resize(0x2100, 0);
        let o4 = run_raw_elf(&m, e4, vec![]);
        println!("crafted_elf4 (PT_LOAD below guard, brk stop): {:?}", o4.end);
        assert_eq!(o4.end, End { how: carrick_wire::How::Exited, code: 0 });

        check_balanced("crafted_elfs", m);
    });
}

#[test]
fn t3_oom_orphan() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 24 << 20);
        for leave in [0, 1, 2, 3, 4, 8, 16] {
            for mode in [0, 1] {
                let ls = leave.to_string();
                let ms = mode.to_string();
                let out = run_one(&m, "oom_orphan", &["1800", &ls, &ms], true);
                print_out(&format!("oom_orphan leave={leave} mode={mode}"), &out);
                // Note: leave=0 may OOM-kill parent cleanly; check balanced!
            }
        }
        check_balanced("oom_orphan", m);
    });
}

#[test]
fn t3_pipe_exit_oom_100() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 256 << 20);
        for need in ["24", "32", "48"] {
            let out = run_one(&m, "pipe_exit_oom", &["236", need, "100"], false);
            print_out(&format!("pipe_exit_2cpu_need{need}"), &out);
        }
        check_balanced("pipe_exit_2cpu", m);
    });
}

#[test]
fn t3_pipe_exec_oom_100() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 256 << 20);
        for need in ["24", "32", "48", "64"] {
            let out = run_one(&m, "pipe_exec_oom", &["236", need, "100"], true);
            print_out(&format!("pipe_exec_orig_2cpu_need{need}"), &out);
        }
        check_balanced("pipe_exec_orig_2cpu", m);

        let m4 = machine(4, 256 << 20);
        let out4 = run_one(&m4, "pipe_exec_oom", &["236", "48", "100"], true);
        print_out("pipe_exec_orig_4cpu_need48", &out4);
        check_balanced("pipe_exec_orig_4cpu", m4);
    });
}

#[test]
fn t3_two_container_oom() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 64 << 20);
        // Launch holder A in background occupying ~44 MiB on 64 MiB VM while spinning.
        let holder = m.run(spec("holder_wait", &["44", "1500000000", "0"], false)).expect("holder");
        std::thread::sleep(Duration::from_millis(200));
        // Fire 20 containers requesting 8 MiB each (must fail cleanly without harming holder!).
        let mut ooms = 0;
        let mut oks = 0;
        for _ in 0..20 {
            let o = run_one(&m, "oom_touch", &["8"], false);
            match o.end.how {
                carrick_wire::How::OutOfMemory => ooms += 1,
                carrick_wire::How::Exited if o.end.code == 0 => oks += 1,
                other => println!("unexpected probe end: {other:?}"),
            }
        }
        let ho = holder.wait_with_output().expect("holder wait");
        print_out("two_container_holder", &ho);
        println!("two_container probes: oks={oks} ooms={ooms}");
        assert_eq!(ho.end, End { how: carrick_wire::How::Exited, code: 0 });
        check_balanced("two_container_oom", m);
    });
}

#[test]
fn t1_edges_more3_vs_linux() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(4, 128 << 20);
        let out = run_one(&m, "edges_more3", &[], false);
        print_out("edges_more3", &out);
        let linux_txt = fs::read_to_string("../../scratch_review/edges_more3_linux.txt")
            .expect("read edges_more3_linux.txt");
        let carrick_txt = String::from_utf8_lossy(&out.stdout.bytes);
        println!("=== DIFF edges_more3 (linux vs carrick) ===");
        let llines: Vec<&str> = linux_txt.lines().collect();
        let clines: Vec<&str> = carrick_txt.lines().collect();
        for i in 0..llines.len().max(clines.len()) {
            let l = llines.get(i).copied().unwrap_or("<missing>");
            let c = clines.get(i).copied().unwrap_or("<missing>");
            if l != c {
                println!("  line {i}: LINUX='{l}' | CARRICK='{c}'");
            }
        }
        check_balanced("edges_more3", m);
    });
}

#[test]
fn t3_oom_orphan2() {
    carrick_bare::alone(LIMIT, || {
        let m = machine(2, 24 << 20);
        for leave in [0, 1, 2, 4] {
            for mode in [0, 1] {
                let ls = leave.to_string();
                let ms = mode.to_string();
                let out = run_one(&m, "oom_orphan2", &["1800", &ls, &ms], false);
                print_out(&format!("oom_orphan2 leave={leave} mode={mode}"), &out);
                // code 10 only means `holder` died of OOM on its own stack COW fault when parent held 0 free frames.
                assert!(
                    out.end == End { how: carrick_wire::How::Exited, code: 0 }
                        || out.end == End { how: carrick_wire::How::Exited, code: 10 },
                    "leave={leave} mode={mode}: {:?}", out.end
                );
            }
        }
        check_balanced("oom_orphan2", m);
    });
}
