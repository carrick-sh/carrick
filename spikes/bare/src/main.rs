//! Spike #4400: what real hypervisors do, measured with a bare guest.
//! Prints one line per row and never hangs: a row that overruns its limit
//! prints TIMEOUT with every CPU's state and ends the run.
mod abi;
#[cfg(target_os = "macos")]
#[path = "hvf.rs"]
mod host;
#[cfg(target_os = "linux")]
#[path = "kvm.rs"]
mod host;
mod rows;

use abi::*;
use host::{Vm, now};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};
use std::sync::{Barrier, Mutex, OnceLock, RwLock};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

static GUEST: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/guest.bin"));

pub enum Exit {
    Call(u64),
    Kicked,
    /// The guest touched flat memory that the host has taken away for now.
    #[allow(dead_code)] // KVM waits inside the kernel instead
    Unmapped,
    /// The guest wrote to read-only memory; the write is skipped.
    Refused,
    Broken(String),
}

pub fn map_anonymous(len: u64) -> *mut u8 {
    // SAFETY: a fresh private mapping, 2 MiB aligned by hand, never unmapped.
    unsafe {
        let flags = libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE;
        let rw = libc::PROT_READ | libc::PROT_WRITE;
        let at = libc::mmap(std::ptr::null_mut(), (len + BLOCK) as usize, rw, flags, -1, 0);
        assert_ne!(at, libc::MAP_FAILED);
        at.cast::<u8>().add(at.cast::<u8>().align_offset(BLOCK as usize))
    }
}

/// Replace part of such a mapping with new, empty memory.
pub fn remap(at: *mut u8, len: u64) {
    let flags = libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE | libc::MAP_FIXED;
    // SAFETY: callers pass a range of a mapping made above that nothing uses.
    let got = unsafe { libc::mmap(at.cast(), len as usize, libc::PROT_READ | libc::PROT_WRITE, flags, -1, 0) };
    assert_eq!(got, at.cast());
}

/// What a block of guest memory is for.
pub enum Holds {
    Data,
    Code,
    /// The mapped file: kernel code the guest's own tables would let it write,
    /// so that only the hypervisor stands in the way.
    Image,
}

/// The guest's page tables: everything identity-mapped in 2 MiB blocks except
/// the flush test's window, whose one page entry starts empty.
pub fn tables(low: *mut u8, flat_len: u64, table: fn(u64) -> u64, leaf: fn(u64, Holds) -> u64) {
    let at = |page: u64, i: u64| {
        // SAFETY: inside the table area of the low region.
        unsafe { low.add((TABLES - LOW + page * 4096 + i * 8) as usize).cast::<u64>() }
    };
    let set = |page, i, entry| unsafe { at(page, i).write(entry) };
    let next = |page: u64| table(TABLES + page * 4096);
    set(0, 1, next(1));
    for i in 0..LOW_SIZE / BLOCK {
        set(1, i, leaf(LOW + i * BLOCK, if i == 0 { Holds::Code } else { Holds::Data }));
    }
    set(0, IMAGE >> 30, next(3));
    for i in 0..IMAGE_LEN / BLOCK {
        set(3, i, leaf(IMAGE + i * BLOCK, Holds::Image));
    }
    set(0, 2, next(2));
    set(2, 0, next(4)); // the window's own table: WINDOW_PTE is its entry 0
    for i in 0..flat_len / BLOCK {
        set(0, FLAT >> 30 | i >> 9, next(5 + (i >> 9)));
        set(5 + (i >> 9), i & 511, leaf(FLAT + i * BLOCK, Holds::Data));
    }
}

/// The host's side of one CPU.
#[derive(Default)]
pub struct Ctl {
    go: AtomicBool,
    done: AtomicBool,
    pub kick_want: AtomicU64,
    pub kick_seen: AtomicU64,
    /// Returns from the hypervisor to this process, whatever the reason.
    pub exits: AtomicU64,
    /// Those that found their memory taken away, waited, and tried again.
    pub unmapped: AtomicU64,
    pub refused: AtomicU64,
    /// After a kick, stay outside the hypervisor for up to this many ticks.
    pub linger: AtomicU64,
    thread: OnceLock<Thread>,
}

pub struct Bench {
    pub vm: Vm,
    pub cpus: usize,
    pub ctl: Vec<Ctl>,
    main: Thread,
    /// The thread that serves host requests, for the exit-and-hand-off path.
    pub server: Mutex<Option<Thread>>,
    /// Held for writing while part of the flat memory is missing.
    pub remapping: RwLock<()>,
    limit: Mutex<(Instant, String)>,
    /// Every CPU exists before any runs: HVF fixes its set of CPUs then.
    created: Barrier,
}

impl Bench {
    pub fn shared(&self) -> &'static Shared {
        // SAFETY: mapped for the process's life; all fields but `id` are atomic.
        unsafe { &*self.vm.low.add((SHARED - LOW) as usize).cast::<Shared>() }
    }
    pub fn slot(&self, cpu: usize) -> &'static Slot {
        &self.shared().cpu[cpu]
    }
    /// The row that is running, and how long it may take.
    pub fn limit(&self, row: &str, seconds: u64) {
        *self.limit.lock().unwrap() = (Instant::now() + Duration::from_secs(seconds), row.into());
    }
    /// Set every shared word a test uses back to zero. All CPUs are parked.
    pub fn reset(&self) {
        let s = self.shared();
        for word in [&s.stop, &s.published, &s.flush_want, &s.ready] {
            word.store(0, SeqCst);
        }
        for c in &s.cpu {
            let lines = [&c.want, &c.taken, &c.seen, &c.post, &c.done, &c.picked_up, &c.token];
            let more = [&c.idle_at, &c.sleeping, &c.flushed, &c.alarm, &c.idle_since, &c.window_faults];
            lines.iter().chain(&more).for_each(|l| l.store(0, SeqCst));
            c.out.iter().chain(&c.landed).for_each(|w| w.store(0, SeqCst));
        }
    }
    pub fn start(&self, cpu: usize, cmd: u64, args: &[u64]) {
        let slot = self.slot(cpu);
        slot.arg.iter().zip(args).for_each(|(a, v)| a.store(*v, SeqCst));
        slot.cmd.store(cmd, SeqCst);
        self.ctl[cpu].done.store(false, SeqCst);
        self.ctl[cpu].go.store(true, SeqCst);
        self.ctl[cpu].thread.get().unwrap().unpark();
    }
    pub fn is_done(&self, cpu: usize) -> bool {
        self.ctl[cpu].done.load(SeqCst)
    }
    pub fn join(&self, cpus: std::ops::Range<usize>) {
        while !cpus.clone().all(|c| self.is_done(c)) {
            thread::park_timeout(Duration::from_millis(10));
        }
    }
    /// End a test whose CPUs run until told to stop, waking any that idle.
    pub fn stop(&self, cpus: std::ops::Range<usize>) {
        self.shared().stop.store(1, SeqCst);
        while !cpus.clone().all(|c| self.is_done(c)) {
            cpus.clone().filter(|&c| !self.is_done(c)).for_each(|c| self.vm.raise(c, 0));
            thread::sleep(Duration::from_millis(1));
        }
    }
    pub fn samples(&self, cpu: usize) -> Vec<u64> {
        self.column(cpu, self.slot(cpu).out[7].load(Acquire))
    }
    pub fn column(&self, column: usize, n: u64) -> Vec<u64> {
        let at = SAMPLES - LOW + column as u64 * SAMPLE_MAX * 8;
        // SAFETY: inside the sample area; the guest has finished writing.
        (0..n).map(|i| unsafe { self.vm.low.add((at + i * 8) as usize).cast::<u64>().read_volatile() }).collect()
    }
    pub fn exits(&self) -> u64 {
        self.ctl.iter().map(|c| c.exits.load(SeqCst)).sum()
    }

    fn give_up(&self, why: &str) -> ! {
        println!("ROW {} {why}", self.limit.lock().unwrap().1);
        for (i, (c, s)) in self.ctl.iter().zip(&self.shared().cpu).enumerate() {
            let v = |a: &AtomicU64| a.load(SeqCst);
            let out: Vec<_> = s.out.iter().map(|w| format!("{:x}", v(w))).collect();
            println!(
                "  cpu{i} cmd={} done={} exits={} kick={}/{} want={} taken={} seen={} idle_since={} flushed={} out={}",
                v(&s.cmd),
                c.done.load(SeqCst),
                v(&c.exits),
                v(&c.kick_seen),
                v(&c.kick_want),
                v(&s.want),
                v(&s.taken),
                v(&s.seen),
                v(&s.idle_since),
                v(&s.flushed),
                out.join(",")
            );
        }
        std::process::exit(2)
    }

    fn run_cpu(&self, id: usize) {
        let mut cpu = self.vm.attach(id);
        let ctl = &self.ctl[id];
        self.created.wait();
        loop {
            let exit = cpu.run();
            ctl.exits.fetch_add(1, SeqCst);
            match exit {
                Exit::Kicked | Exit::Call(CALL_NOP) => {}
                Exit::Refused => _ = ctl.refused.fetch_add(1, SeqCst),
                Exit::Unmapped => {
                    ctl.unmapped.fetch_add(1, SeqCst);
                    drop(self.remapping.read().unwrap());
                }
                Exit::Call(CALL_BELL) => {
                    self.server.lock().unwrap().as_ref().unwrap().unpark();
                }
                Exit::Call(CALL_DONE) => {
                    ctl.done.store(true, SeqCst);
                    self.main.unpark();
                    while !ctl.go.swap(false, SeqCst) {
                        thread::park();
                    }
                }
                Exit::Call(_) => self.give_up(&format!("CRASH cpu{id}: out = vector, code, pc, address")),
                Exit::Broken(why) => self.give_up(&format!("BROKEN cpu{id}: {why}")),
            }
            // Whatever ended the run, this thread has the CPU back.
            ctl.kick_seen.store(ctl.kick_want.load(SeqCst), SeqCst);
            rows::pause(now() % ctl.linger.load(SeqCst).max(1));
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let value = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned());
    let number = |name, default| value(name).map_or(default, |v| v.parse::<u64>().unwrap());
    if args.iter().any(|a| a == "--neighbour") {
        return rows::neighbour(number("--neighbour", 1000));
    }
    let cpus = number("--cpus", 8) as usize;
    let vm = Vm::new(cpus, GUEST, number("--gib", 8) << 30);
    let bench: &'static Bench = Box::leak(Box::new(Bench {
        vm,
        cpus,
        ctl: (0..cpus).map(|_| Ctl::default()).collect(),
        main: thread::current(),
        server: Mutex::new(None),
        remapping: RwLock::new(()),
        limit: Mutex::new((Instant::now(), String::new())),
        created: Barrier::new(cpus),
    }));
    for id in 0..cpus {
        // SAFETY: no guest CPU runs yet; `id` is plain memory until then.
        unsafe { (&raw const bench.slot(id).id).cast_mut().write(id as u64) };
    }
    bench.shared().ticks_per_us.store(bench.vm.ticks_per_us, SeqCst);
    bench.limit("start", 10);
    let end = Instant::now() + Duration::from_secs(number("--seconds", 300));
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_millis(100));
            let late = bench.limit.lock().unwrap().0 < Instant::now();
            if late || end < Instant::now() {
                bench.give_up(if late { "TIMEOUT" } else { "OUT OF TIME for this run" });
            }
        }
    });
    for _ in 0..number("--load", 0) {
        thread::spawn(|| {
            loop {
                std::hint::black_box(now());
            }
        });
    }
    for id in 0..cpus {
        let handle = thread::spawn(move || bench.run_cpu(id));
        bench.ctl[id].thread.set(handle.thread().clone()).unwrap();
    }
    bench.join(0..cpus);
    let setting = value("--setting").map(|s| s.parse().unwrap());
    rows::all(bench, &value("--only").unwrap_or_default(), number("--percent", 100), setting);
}
