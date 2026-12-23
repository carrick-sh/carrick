//! #4397: is the soft x86-64 engine correct with two CPUs, apart from the old
//! carrier? Two `SoftMachine`s share one guest RAM and one `ExtentTable`; the
//! same guest bytes also run on two KVM vCPUs. Throwaway prototype.
//!
//! `cargo run --release -- [--backend soft|kvm] [--load N] [--rounds N]
//!  [--reps N] [--sabotage NAME] [--fixes BITS] [--limit SECONDS] [row ...]`

mod soft;

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

std::arch::global_asm!(include_str!("guest.s"), options(att_syntax, raw));

pub const RAM: usize = 0x400_0000;
/// Fresh pages for `first_run`: the most rounds one run of that row can do.
const POOL: u64 = 0x40_0000;
pub const PML4: u64 = 0x1000;
pub const GDT: u64 = 0x8000;
pub const IDT: u64 = 0x9000;
pub const SH: u64 = 0x1_0000;
pub const BLOB: u64 = 0x2_0000;
pub const D0: u64 = 0x3_2000;
pub const PTE_DATA: u64 = 0x5008;
pub const LAPIC: u64 = 0xfee0_0000;
pub const POISON: u32 = 0xdead_0000;
pub const DONE: u64 = 0x90;
pub const FAIL_A: u64 = 0x100;
pub const FAIL_B: u64 = 0x104;
pub const CHECKS: u64 = 0x110;
pub const PANIC: u64 = 0x118;
pub const FAIL_C: u64 = 0x120;
pub const CNT: u64 = 0x240;

/// One megabyte of guest RAM, identity-mapped by the guest's page tables.
pub struct Ram(pub *mut u8);
// SAFETY: every host access while CPUs run goes through the atomics below.
unsafe impl Send for Ram {}
unsafe impl Sync for Ram {}
impl Ram {
    fn new() -> Self {
        let (rw, anon) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_ANONYMOUS);
        let p = unsafe { libc::mmap(std::ptr::null_mut(), RAM, rw, anon, -1, 0) };
        assert_ne!(p, libc::MAP_FAILED);
        Self(p.cast())
    }
    pub fn u32(&self, gpa: u64) -> &AtomicU32 {
        assert!(gpa as usize + 4 <= RAM && gpa % 4 == 0);
        unsafe { &*self.0.add(gpa as usize).cast() }
    }
    fn get(&self, gpa: u64) -> u64 {
        u64::from(self.u32(gpa).load(SeqCst))
    }
    /// Before the CPUs start or after they stop only.
    fn put(&self, gpa: u64, bytes: &[u8]) {
        assert!(gpa as usize + bytes.len() <= RAM);
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.0.add(gpa as usize), bytes.len()) }
    }
    fn put64(&self, gpa: u64, v: u64) {
        self.put(gpa, &v.to_le_bytes());
    }
}
impl Drop for Ram {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.0.cast(), RAM) };
    }
}

macro_rules! at {
    ($sym:ident) => {{
        unsafe extern "C" {
            static guest_start: u8;
            static $sym: u8;
        }
        BLOB + (&raw const $sym as u64 - &raw const guest_start as u64)
    }};
}

fn load_guest(ram: &Ram, rounds: u32, cpus: u32, noflush: bool) {
    unsafe extern "C" {
        static guest_start: u8;
    }
    let len = (at!(guest_end) - BLOB) as usize;
    assert!(len <= 0x1_0000);
    ram.put(BLOB, unsafe { std::slice::from_raw_parts(&raw const guest_start, len) });
    // PML4 -> PDPT -> PD0 -> { PT0: the first 1 MiB, PT1: the CODE/DATA window,
    //                          then the pool of fresh pages }
    //                PD3 -> PT with the local APIC page.
    ram.put64(PML4, 0x2000 | 3);
    ram.put64(0x2000, 0x3000 | 3);
    ram.put64(0x2000 + 3 * 8, 0x6000 | 3);
    ram.put64(0x3000, 0x4000 | 3);
    ram.put64(0x3008, 0x5000 | 3);
    for page in 0..256 {
        ram.put64(0x4000 + page * 8, (page << 12) | 3);
    }
    for big in (POOL >> 21)..(RAM as u64 >> 21) {
        ram.put64(0x3000 + big * 8, (0x10_0000 + big * 4096) | 3);
        for page in 0..512 {
            let gpa = (big << 21) | (page << 12);
            ram.put64(0x10_0000 + big * 4096 + page * 8, gpa | 3);
            ram.put(gpa + 0x43, &[0xb8, 0, 0, 0, 0, 0xc3]);
        }
    }
    ram.put64(0x5000, 0x3_0000 | 3);
    ram.put64(PTE_DATA, D0 | 3);
    ram.put64(0x6000 + ((LAPIC >> 21) & 0x1ff) * 8, 0x7000 | 3);
    ram.put64(0x7000 + ((LAPIC >> 12) & 0x1ff) * 8, LAPIC | 0x1b); // P, W, PWT, PCD
    ram.put64(GDT + 8, 0x00af_9b00_0000_ffff);
    ram.put64(GDT + 16, 0x00cf_9300_0000_ffff);
    for vec in 0..256u64 {
        let h = match vec {
            14 => at!(isr_pf),
            0x41 => at!(isr_ipi),
            _ => at!(isr_panic),
        };
        ram.put64(IDT + vec * 16, (h & 0xffff) | (8 << 16) | (0x8e00 << 32) | ((h >> 16) << 48));
        ram.put64(IDT + vec * 16 + 8, h >> 32);
    }
    // `mov $imm32, %eax; ret` wherever a row calls.
    for (page, imm) in [(0x3_0000, 0), (0x3_1000, 0), (0x3_4000, 0), (0x3_5000, 0), (0x3_6000, 0),
        (0x3_8000, 0), (0x3_9000, 0), (0x3_a000, 0)] {
        for slot in [0x43, 0x143] {
            ram.put(page + slot, &[0xb8, imm, 0, 0, 0, 0xc3]);
        }
    }
    ram.u32(SH + 0x84).store(cpus, SeqCst);
    ram.u32(SH + 0x88).store(rounds, SeqCst);
    ram.u32(SH + 0x8c).store(u32::from(noflush), SeqCst);
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Sabotage {
    None,
    /// The guest's IPI handler acknowledges without INVLPG (both backends).
    NoFlush,
    /// The embedder's memory hides that a page holds translated code (soft).
    BlindCode,
    /// The embedder keeps the trait's default, empty split lock (soft).
    NoSplitLock,
    /// The host reuses a retired frame without waiting for the CPUs (soft).
    NoWait,
}

#[derive(Debug, PartialEq)]
pub enum End {
    Done,
    Panic,
    Hang(u64),
    Error(String),
}

/// A row: its two entry points, how many times the base round count it runs,
/// and what is still wrong in memory once both CPUs have finished.
struct Row {
    name: &'static str,
    cpus: Vec<u64>,
    scale: u32,
    wrong: fn(&Ram, u64) -> u64,
}

fn rows() -> Vec<Row> {
    const LINE: u64 = 0x4_4000;
    const SPLIT: u64 = 0x4_2000;
    fn none(_: &Ram, _: u64) -> u64 {
        0
    }
    fn wide(r: &Ram, gpa: u64) -> u64 {
        r.get(gpa) | r.get(gpa + 4) << 32
    }
    macro_rules! row {
        ($name:literal, $a:ident, $b:ident, $scale:expr, $wrong:expr) => {
            Row { name: $name, cpus: vec![at!($a), at!($b)], scale: $scale, wrong: $wrong }
        };
    }
    vec![
        row!("smc_flag", smc_flag_0, smc_flag_1, 1, none),
        row!("smc_self", smc_self_0, smc_self_1, 1, none),
        row!("smc_ipi", smc_ipi_0, smc_ipi_1, 1, none),
        row!("smc_nobar", smc_nobar_0, smc_nobar_1, 1, none),
        row!("smc_rep", smc_rep_0, smc_rep_1, 1, none),
        row!("smc_mutual", smc_mutual_0, smc_mutual_1, 1, none),
        Row { name: "first_run", cpus: vec![at!(first_run_0), at!(first_run_n), at!(first_run_n)], scale: 1, wrong: none },
        row!("code_remap", code_remap_0, code_remap_1, 1, none),
        row!("pte_flip", pte_flip_0, pte_flip_1, 1, none),
        row!("data_remap", data_remap_0, data_remap_1, 1, none),
        row!("unmap", unmap_0, unmap_1, 1, none),
        row!("lock_line", inc_line, inc_line, 100, |r, n| 2 * n - r.get(LINE)),
        row!("lock_neighbour", inc_line, store_line_hi, 100, |r, n| {
            (n - r.get(LINE)) + n.abs_diff(r.get(LINE + 4))
        }),
        row!("lock_two_words", inc_line, inc_line_hi, 100, |r, n| {
            (n - r.get(LINE)) + (n - r.get(LINE + 4))
        }),
        row!("lock_cross_line", inc_cross_line, inc_cross_line, 10, |r, n| 2 * n - wide(r, LINE + 60)),
        row!("split_vs_split", inc_cross_page, inc_cross_page, 10, |r, n| 2 * n - wide(r, SPLIT - 4)),
        row!("split_vs_lock", inc_cross_page, inc_upper_page, 10, |r, n| {
            n.abs_diff(r.get(SPLIT - 4)) + n.abs_diff(r.get(SPLIT))
        }),
        row!("split_vs_store", inc_cross_page, store_upper_page, 10, |r, n| {
            n.abs_diff(r.get(SPLIT - 4))
        }),
        row!("xchg_line", xchg_line, xchg_line, 10, |r, n| 2 * n - r.get(SH + CNT)),
        row!("xchg_split", xchg_page, xchg_page, 10, |r, n| 2 * n - r.get(SH + CNT)),
        row!("lock_code_page", inc_code_page, inc_code_page, 1, |r, n| 2 * n - r.get(0x3_0800)),
        row!("turns_stos", turns_stos_0, turns_1, 100, none),
        row!("turns_pop", turns_pop_0, turns_1, 100, none),
        row!("turns_avx", turns_avx_0, turns_1, 100, none),
        row!("turns_x87", turns_x87_0, turns_1, 100, none),
        row!("turns_split", turns_split_0, turns_split_1, 100, none),
        row!("tear16", tear16_0, tear16_1, 10, none),
        row!("sb_cpuid", sb_cpuid_0, sb_cpuid_1, 10, none),
        row!("sb_invlpg", sb_invlpg_0, sb_invlpg_1, 10, none),
        row!("mp", mp_0, mp_1, 100, none),
        row!("sb_fence", sb_fence_0, sb_fence_1, 10, none),
        row!("sb_plain", sb_plain_0, sb_plain_1, 10, none),
        row!("retire", retire, retire, 1, none),
        row!("inc_plain", inc_plain, inc_plain, 100, |r, n| 2 * n - r.get(LINE)),
    ]
}

/// Ends a run that stops making progress, and reports it as a hang.
fn with_watchdog<R>(limit: Duration, stop: &AtomicBool, kick: impl Fn() + Sync, f: impl FnOnce() -> R) -> R {
    let over = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            let start = Instant::now();
            while !over.load(SeqCst) {
                std::thread::sleep(Duration::from_millis(2));
                if start.elapsed() > limit {
                    stop.store(true, SeqCst);
                    kick();
                }
            }
        });
        let r = f();
        over.store(true, SeqCst);
        r
    })
}

pub struct Run<'a> {
    pub ram: &'a Ram,
    pub entries: Vec<u64>,
    pub stop: &'a AtomicBool,
    pub sabotage: Sabotage,
    /// Frames the host retires under the running guest (soft only).
    pub retire: u32,
}

struct Out {
    ends: Vec<End>,
    time: Duration,
    note: String,
}

fn run(backend: &str, ram: &Ram, entries: &[u64], rounds: u32, sab: Sabotage, retire: bool, limit: Duration) -> Out {
    load_guest(ram, rounds, entries.len() as u32, sab == Sabotage::NoFlush);
    let stop = AtomicBool::new(false);
    let r = Run { ram, entries: entries.to_vec(), stop: &stop, sabotage: sab, retire: if retire { rounds } else { 0 } };
    let (ends, time, note) = with_watchdog(limit, &stop, || (), || soft::run(&r));
    Out { ends, time, note }
}

fn speed(backend: &str, limit: Duration, only: &[String]) {
    let one = |name: &str, entries: &[u64], iters: u32, insns: u64| {
        let ram = Ram::new();
        let out = run(backend, &ram, entries, iters, Sabotage::None, false, limit);
        let ok = out.ends.iter().all(|e| *e == End::Done);
        let total = u64::from(iters) * insns * entries.len() as u64;
        println!("speed\t{backend}\t{name}\tcpus={}\t{:.1} Minsn/s\t{:.2} ns/iteration\t{:?}\tok={ok}",
            entries.len(), total as f64 / out.time.as_secs_f64() / 1e6,
            out.time.as_nanos() as f64 / f64::from(iters), out.time);
    };
    let k = if backend == "kvm" { 20 } else { 1 };
    for (name, entry, iters, insns) in [
        ("alu", at!(p_alu), 20_000_000 * k, 10),
        ("mem", at!(p_mem), 20_000_000 * k, 10),
        ("call_ret", at!(p_call), 2_000_000 * k, 5),
        ("store", at!(p_store), 50_000_000 * k / 4, 3),
        ("store_to_executed_page", at!(p_store_code), 1_000_000 * k, 3),
        ("lock_inc_shared", at!(p_lock), 5_000_000 * k, 3),
    ] {
        if !only.is_empty() && !only.iter().any(|o| o == name) {
            continue;
        }
        one(name, &[entry], iters, insns);
        one(name, &[entry, entry], iters, insns);
    }
}

fn main() {
    let (mut backend, mut load, mut rounds, mut reps, mut only) = ("soft".to_string(), 0, 10_000u32, 1, vec![]);
    let (mut sab, mut limit, mut do_speed) = (Sabotage::None, Duration::from_secs(60), false);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().expect("a value");
        match a.as_str() {
            "--backend" => backend = val(),
            "--load" => load = val().parse().unwrap(),
            "--rounds" => rounds = val().parse().unwrap(),
            "--reps" => reps = val().parse().unwrap(),
            "--limit" => limit = Duration::from_secs(val().parse().unwrap()),
            "--speed" => do_speed = true,
            // Bits of `carrick_softmmu::SPIKE_FIXES`.
            "--fixes" => carrick_softmmu::SPIKE_FIXES.store(val().parse().unwrap(), SeqCst),
            "--sabotage" => {
                sab = match val().as_str() {
                    "noflush" => Sabotage::NoFlush,
                    "blindcode" => Sabotage::BlindCode,
                    "nosplitlock" => Sabotage::NoSplitLock,
                    "nowait" => Sabotage::NoWait,
                    other => panic!("sabotage {other}"),
                }
            }
            "--scan" => { soft::scan(&val()); return; }
            "--probe" => return probes(),
            "--encodings" => return soft::encodings(val().parse().unwrap()),
            "--kick" => return soft::kick_before_entry(at!(p_alu)),
            row => only.push(row.to_string()),
        }
    }
    static QUIT: AtomicBool = AtomicBool::new(false);
    for _ in 0..load {
        std::thread::spawn(|| while !QUIT.load(SeqCst) { std::hint::spin_loop() });
    }
    if do_speed {
        return speed(&backend, limit, &only);
    }
    println!("backend\trow\tload\trounds\tchecks\tA\tB\tC\twrong_in_memory\tms\tend\tnote");
    for row in rows() {
        if !only.is_empty() && !only.iter().any(|o| o == row.name) || (row.name == "retire" && backend == "kvm") {
            continue;
        }
        for _ in 0..reps {
            let ram = Ram::new();
            let mut n = rounds * row.scale;
            if row.name == "first_run" {
                n = n.min(((RAM as u64 - POOL) >> 12) as u32);
            }
            let cpus = if row.name == "retire" { &row.cpus[..1] } else { &row.cpus[..] };
            let out = run(&backend, &ram, cpus, n, sab, row.name == "retire", limit);
            let done = out.ends.iter().all(|e| *e == End::Done);
            let wrong = if done { (row.wrong)(&ram, u64::from(n)).to_string() } else { "-".into() };
            println!("{backend}\t{}\t{load}\t{n}\t{}\t{}\t{}\t{}\t{wrong}\t{}\t{}\t{}{}", row.name,
                ram.get(SH + CHECKS), ram.get(SH + FAIL_A), ram.get(SH + FAIL_B), ram.get(SH + FAIL_C),
                out.time.as_millis(), if done { "done".into() } else { format!("{:?} panic_rip={:#x}", out.ends, ram.get(SH + PANIC)) },
                if ram.get(SH + FAIL_A) + ram.get(SH + FAIL_B) > 0 {
                    format!("last bad value {:#x} against {:#x} ", ram.get(SH + 0x108), ram.get(SH + 0x10c))
                } else { String::new() }, out.note);
        }
    }
}

fn probes() {
    use soft::probe;
    let none = |_: &mut carrick_softcpu_x86::SoftCpuContext| {};
    for cpl in [0, 3] {
        probe("lldt ax", &[0x31, 0xc0, 0x0f, 0x00, 0xd0], cpl, none);
        probe("mov ds, eax", &[0x31, 0xc0, 0x8e, 0xd8], cpl, none);
        probe("mov eax, ds", &[0x8c, 0xd8], cpl, none);
        probe("mov eax, fs", &[0x8c, 0xe0], cpl, none);
        probe("rdgsbase rax", &[0xf3, 0x48, 0x0f, 0xae, 0xc8], cpl, none);
        probe("wrfsbase rax", &[0xf3, 0x48, 0x0f, 0xae, 0xd0], cpl, none);
        probe("lsl eax, eax", &[0x0f, 0x03, 0xc0], cpl, none);
        probe("lar eax, eax", &[0x0f, 0x02, 0xc0], cpl, none);
        probe("verr ax", &[0x0f, 0x00, 0xe0], cpl, none);
    }
    probe("pxor mm0, mm0", &[0x0f, 0xef, 0xc0], 3, none);
    probe("movd mm0, eax", &[0x0f, 0x6e, 0xc0], 3, none);
    probe("paddb mm0, mm0 (served)", &[0x0f, 0xfc, 0xc0], 3, none);
    probe("push fs", &[0x0f, 0xa0], 3, none);
    probe("lodsb fs:", &[0x64, 0xac], 3, none);
    probe("addr32 rep stosb", &[0x67, 0xf3, 0xaa], 3, none);
    // mov dword [rbx], 0x9fc0; ldmxcsr [rbx]
    probe("ldmxcsr with DAZ and FTZ", &[0xc7, 0x03, 0xc0, 0x9f, 0, 0, 0x0f, 0xae, 0x13], 3, none);
    probe("ldmxcsr with FTZ alone", &[0xc7, 0x03, 0x80, 0x9f, 0, 0, 0x0f, 0xae, 0x13], 3, none);
    // push ss, rsp = non-canonical, rflags, cs, rip; iretq
    let frame = |rsp: u64| {
        let mut c = vec![0x6a, 0x10, 0x48, 0xb8];
        c.extend(rsp.to_le_bytes());
        c.extend([0x50, 0x6a, 0x02, 0x6a, 0x08, 0x68, 0, 0, 0x05, 0, 0x48, 0xcf]);
        c
    };
    probe("iretq to a good rsp", &frame(0x7000), 0, none);
    probe("iretq to a non-canonical rsp", &frame(0x8000_0000_0000_0000), 0, none);
    // A store through a non-canonical stack pointer
    probe("push with rsp non-canonical", &[0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x48, 0x89, 0xc4, 0x50], 3, none);
    // A frame outside RAM: present, writable, and nothing behind it.
    probe("load through a present PTE that points past RAM", &[0x8b, 0x04, 0x25, 0x43, 0x20, 0x20, 0], 0, none);
}
