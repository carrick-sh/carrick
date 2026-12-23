//! A bare two-CPU machine over the engine: one shared RAM, one rendezvous,
//! nothing else. Guest addresses equal physical and host addresses, so the
//! same arguments work natively.
use crate::programs::{self as p, Prog};
use carrick_guest_arch::FrameGpa;
use carrick_mem::arch_sysregs::{MAIR_EL1_BOOTSTRAP, SCTLR_EL1_BOOTSTRAP, TCR_EL1_BOOTSTRAP};
use carrick_softcpu_aarch64::dispatch::{
    Controls, DispatchCache, HandoffRule, Report, RunControl, Stop, Tenure, run_controlled,
};
use carrick_softcpu_aarch64::exception::ProviderExit;
use carrick_softcpu_aarch64::handler::{
    AtomicOrdering, AtomicWidth, CodeGeneration, Event, ExclusiveGranuleTable, ExclusiveMonitor,
    ExclusiveShape, ExclusiveToken, ExclusiveValue, GuestMemory, InlineRunMemory, MemoryFault,
    apply_atomic_rmw,
};
use carrick_softcpu_aarch64::state::{
    CpuState, ExceptionLevel, ProgramCounter, RegisterValue, Sctlr, StackSelect, SystemValue,
    VirtualAddress,
};
use carrick_softcpu_aarch64::translate::BlockLimits;
use carrick_softcpu_aarch64::{AtomicRmwOp, Gpr, Immediate16, OperandRegister};
use carrick_softcpu_aarch64_host::{HostBlockRunner, HostError, SoftMemory};
use carrick_softmmu::{ExclusiveFrame, ExtentTable, ExtentTableId, InlineRamPage};
use std::ptr::NonNull;
use std::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering::SeqCst, fence,
};
use std::sync::{Barrier, OnceLock};
use std::time::{Duration, Instant};

pub const PAGE: u64 = 4096;
pub const BASE: u64 = 0x10_0000_0000;
pub const NOWHERE: u64 = BASE + SIZE;
const SIZE: u64 = 4 << 20;
const L3: u64 = BASE + 3 * PAGE;
const VECTORS: u64 = BASE + 0x1_1000;
const STUB: u64 = BASE + 0x1_2000;
const CODE: u64 = BASE + 0x1_4000;
type Args = Vec<u64>;
type Regs = [u64; 3];

/// Guest RAM: one memfd, mapped at the guest's own addresses.
pub struct Ram(i32);

impl Ram {
    pub fn the() -> &'static Self {
        static RAM: OnceLock<Ram> = OnceLock::new();
        RAM.get_or_init(|| {
            // SAFETY: a fresh memfd, mapped at an unused fixed address.
            let fd = unsafe { libc::memfd_create(c"spike".as_ptr(), 0) };
            assert_eq!(unsafe { libc::ftruncate(fd, SIZE as i64) }, 0);
            let ram = Self(fd);
            ram.map_host(BASE, 0, SIZE);
            ram
        })
    }

    /// Map `len` bytes of the memfd from `offset` at host address `at`.
    fn map_host(&self, at: u64, offset: u64, len: u64) {
        // SAFETY: only this harness owns `BASE..BASE + SIZE`.
        let got = unsafe {
            libc::mmap(
                at as *mut _,
                len as usize,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                libc::MAP_SHARED | libc::MAP_FIXED,
                self.0,
                offset as i64,
            )
        };
        assert_eq!(got as u64, at, "mmap: {}", std::io::Error::last_os_error());
    }

    fn cell(&self, at: u64) -> &AtomicU64 {
        assert!(at >= BASE && at + 8 <= BASE + SIZE && at.is_multiple_of(8));
        // SAFETY: in bounds and aligned; every access is atomic.
        unsafe { &*(at as *const AtomicU64) }
    }

    pub fn get(&self, at: u64) -> u64 {
        self.cell(at).load(SeqCst)
    }

    pub fn put(&self, at: u64, v: u64) {
        self.cell(at).store(v, SeqCst);
    }

    pub fn put32(&self, at: u64, v: u32) {
        // SAFETY: as `cell`; callers pass aligned RAM addresses.
        unsafe { &*(at as *const AtomicU32) }.store(v, SeqCst);
    }

    /// A normal, inner-shareable, EL1 read/write page descriptor.
    pub fn leaf(pa: u64) -> u64 {
        pa | (1 << 10) | (0b11 << 8) | 0b11
    }

    pub fn pte_at(&self, va: u64) -> u64 {
        L3 + 8 * ((va - BASE) / PAGE)
    }

    pub fn map(&self, va: u64, pa: Option<u64>) {
        self.put(self.pte_at(va), pa.map_or(0, Self::leaf));
    }

    /// Fresh memory, identity tables, the fault vector and the exit stub.
    pub fn zero(&self) {
        for at in (BASE..BASE + SIZE).step_by(8) {
            self.put(at, 0);
        }
        self.put(BASE, (BASE + PAGE) | 3);
        self.put(BASE + PAGE + 8 * (BASE >> 30), (BASE + 2 * PAGE) | 3);
        for i in 0..SIZE >> 21 {
            self.put(BASE + 2 * PAGE + 8 * i, (L3 + PAGE * i) | 3);
        }
        for va in (BASE..BASE + SIZE).step_by(PAGE as usize) {
            self.map(va, Some(va));
        }
        self.load(VECTORS + 0x200, p::FAULT_VECTOR.words());
        self.load(STUB, &[0xd400_0042]); // hvc #2
    }

    /// Writes code, and does what the host's own CPUs need to run it.
    pub fn load(&self, at: u64, words: &[u32]) {
        for (i, w) in words.iter().enumerate() {
            self.put32(at + 4 * i as u64, *w);
        }
        // SAFETY: the range was just written.
        unsafe { clear_cache(at, at + 4 * words.len() as u64) };
    }
}

unsafe extern "C" {
    #[link_name = "__clear_cache"]
    fn clear_cache(start: u64, end: u64);
}

pub trait Runner {
    fn name(&self) -> &'static str;
    fn ram(&self) -> &'static Ram {
        Ram::the()
    }
    /// Times the last run stopped the other CPU, and times an entering CPU
    /// met a stop and backed out.
    fn stops(&self) -> String {
        "stops=0".into()
    }
    fn one(&self, prog: &Prog, args: Args) -> Regs;
    /// One CPU for each program, at most `CPUS`.
    fn team(&self, work: &[(&Prog, Args)]) -> Vec<Regs>;
    fn pair(&self, work: [(&Prog, Args); 2]) -> [Regs; 2] {
        self.team(&work).try_into().unwrap()
    }
    /// Stale reads, good reads and faults.
    fn unmap_race(&self, va: u64, frame: u64, flag: u64, n: u64) -> (u64, u64, u64);
}

/// End the process if one run hangs: a hang is a result, not a wait.
fn watchdog() -> impl Drop {
    static STARTED: OnceLock<(Instant, AtomicU64)> = OnceLock::new();
    let (epoch, since) = STARTED.get_or_init(|| {
        std::thread::spawn(|| {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let (epoch, since) = STARTED.get().unwrap();
                let at = since.load(SeqCst);
                if at != 0 && epoch.elapsed().as_secs() + 1 > at + 120 {
                    println!("SPIKE HUNG: one run took 120 s");
                    std::process::exit(102);
                }
            }
        });
        (Instant::now(), AtomicU64::new(0))
    });
    since.store(epoch.elapsed().as_secs() + 1, SeqCst);
    struct Done(&'static AtomicU64);
    impl Drop for Done {
        fn drop(&mut self) {
            self.0.store(0, SeqCst);
        }
    }
    Done(since)
}

fn all<T: Send>(cpus: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let _hung = watchdog();
    let start = Barrier::new(cpus);
    let run = |i| {
        start.wait();
        f(i)
    };
    std::thread::scope(|s| {
        let run = &run;
        let cpus: Vec<_> = (0..cpus).map(|i| s.spawn(move || run(i))).collect();
        cpus.into_iter().map(|cpu| cpu.join().unwrap()).collect()
    })
}

// ---------------------------------------------------------------- native

pub struct Native;

impl Native {
    pub fn new() -> Self {
        Self
    }

    fn call(prog: &Prog, args: &Args) -> Regs {
        let a: [u64; 6] = std::array::from_fn(|i| args.get(i).copied().unwrap_or(0));
        let (mut x0, mut x1, mut x2) = (a[0], a[1], a[2]);
        // SAFETY: each program is an AAPCS64 leaf over the harness RAM.
        unsafe {
            core::arch::asm!("blr {f}", f = in(reg) prog.entry(),
                inout("x0") x0, inout("x1") x1, inout("x2") x2,
                in("x3") a[3], in("x4") a[4], in("x5") a[5], clobber_abi("C"));
        }
        [x0, x1, x2]
    }
}

/// Count the fault in x16 and step over the instruction, as the guest's vector
/// does, or die if this program expects no fault.
extern "C" fn skip_fault(_: i32, _: *mut libc::siginfo_t, context: *mut libc::c_void) {
    // SAFETY: the kernel passes this thread's context to an SA_SIGINFO handler.
    let m = unsafe { &mut (*context.cast::<libc::ucontext_t>()).uc_mcontext };
    if m.regs[16] == 0 {
        // SAFETY: always allowed.
        unsafe { libc::abort() }
    }
    m.pc += 4;
    m.regs[16] += 1;
}

/// Run `f` with [`skip_fault`] in place.
fn skipping_faults<T>(f: impl FnOnce() -> T) -> T {
    // SAFETY: the handler only edits the interrupted context.
    let old = unsafe {
        let mut new: libc::sigaction = std::mem::zeroed();
        let mut old = std::mem::zeroed();
        new.sa_sigaction = skip_fault as *const () as usize;
        new.sa_flags = libc::SA_SIGINFO;
        assert_eq!(libc::sigaction(libc::SIGSEGV, &new, &mut old), 0);
        old
    };
    let out = f();
    // SAFETY: restores the previous disposition.
    unsafe { libc::sigaction(libc::SIGSEGV, &old, std::ptr::null_mut()) };
    out
}

impl Runner for Native {
    fn name(&self) -> &'static str {
        "native"
    }

    fn one(&self, prog: &Prog, args: Args) -> Regs {
        let _hung = watchdog();
        skipping_faults(|| Self::call(prog, &args))
    }

    fn team(&self, work: &[(&Prog, Args)]) -> Vec<Regs> {
        all(work.len(), |i| Self::call(work[i].0, &work[i].1))
    }

    /// `mprotect` is what a process has for TLBI + DSB.
    fn unmap_race(&self, va: u64, frame: u64, flag: u64, n: u64) -> (u64, u64, u64) {
        let ram = self.ram();
        // SAFETY: sysconf has no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        ram.map_host(va, frame - BASE, page);
        let protect = |prot| {
            // SAFETY: `va` is one harness-owned host page.
            assert_eq!(
                unsafe { libc::mprotect(va as *mut _, page as usize, prot) },
                0
            );
        };
        let advance = |at| {
            let from = ram.get(at);
            while ram.get(at) < from + 2 {
                std::hint::spin_loop();
            }
        };
        let cpus = |i| {
            if i == 1 {
                return Self::call(&p::READER, &vec![va, flag]);
            }
            for _ in 0..n {
                protect(libc::PROT_READ);
                advance(flag + 64);
                protect(libc::PROT_NONE);
                ram.put(frame, 1);
                advance(flag + 128);
                ram.put(frame, 0);
            }
            ram.put(flag, 1);
            [0; 3]
        };
        let out = skipping_faults(|| all(2, cpus));
        ram.map_host(va, va - BASE, page);
        (out[1][0], out[1][1], out[1][2])
    }
}

// ---------------------------------------------------------------- rendezvous

/// What a TLBI or IC does about the other CPUs.
#[derive(Clone, Copy, PartialEq)]
pub enum Flush {
    /// Stop them at a block boundary, change the generations, let them go.
    Rendezvous,
    /// A deliberate bug: change the generations and kick, but don't wait.
    NoWait,
    /// A deliberate bug: tell nobody.
    Skip,
    /// A deliberate bug: an entering CPU doesn't look at the gate again.
    NoLook,
}

/// How exclusives and LSE atomics run.
#[derive(Clone, Copy, PartialEq)]
pub enum Atomics {
    /// As host atomics; a window that can't be copied stops the other CPUs.
    Native,
    /// A deliberate bug: today's reservation table without today's lock.
    Table,
    /// A deliberate bug: a store-exclusive is a value compare-and-swap.
    ValueCas,
    /// Today's engine and memory owner, unchanged. One CPU only.
    Today,
}

pub const CPUS: usize = 3;

#[derive(Default)]
struct Seat {
    /// Announced: about to be in the engine, or in it.
    running: AtomicBool,
    /// Past the gate.
    inside: AtomicBool,
    control: RunControl,
}

/// Everything two CPUs share besides RAM.
struct World {
    /// 0, or 1 + the CPU that stopped the others.
    gate: AtomicUsize,
    seats: [Seat; CPUS],
    tlb: AtomicU64,
    code: AtomicU64,
    /// Each frame's code generation, and whether it is tracked as code.
    frames: Vec<AtomicU64>,
    table: ExclusiveGranuleTable,
    stops: AtomicU64,
    marks: AtomicU64,
    backed_out: AtomicU64,
    /// Stops that found another CPU past the gate. Must be 0.
    intruded: AtomicU64,
    look: bool,
    /// Widen the entry and stop windows, so that they meet.
    slow: bool,
}

impl World {
    fn new(flush: Flush, slow: bool) -> Self {
        Self {
            gate: AtomicUsize::new(0),
            seats: Default::default(),
            tlb: AtomicU64::new(1),
            code: AtomicU64::new(1),
            frames: (0..SIZE / PAGE).map(|_| AtomicU64::new(2)).collect(),
            table: ExclusiveGranuleTable::new(),
            stops: AtomicU64::new(0),
            marks: AtomicU64::new(0),
            backed_out: AtomicU64::new(0),
            intruded: AtomicU64::new(0),
            look: flush != Flush::NoLook,
            slow,
        }
    }

    fn until(mut done: impl FnMut() -> bool) {
        let mut spins = 0u32;
        while !done() {
            spins += 1;
            if spins > 200 {
                std::thread::yield_now();
            } else {
                std::hint::spin_loop();
            }
        }
    }

    fn dawdle(&self, spins: u64) {
        (0..if self.slow { spins } else { 0 }).for_each(|_| std::hint::spin_loop());
    }

    /// Announce, then look: a stopper either sees this CPU running and waits
    /// for it, or this CPU sees the gate and backs out.
    fn enter(&self, me: usize) {
        loop {
            Self::until(|| matches!(self.gate.load(SeqCst), g if g == 0 || g == me + 1));
            self.dawdle(500);
            self.seats[me].running.store(true, SeqCst);
            fence(SeqCst);
            if !self.look || matches!(self.gate.load(SeqCst), g if g == 0 || g == me + 1) {
                self.seats[me].inside.store(true, SeqCst);
                return;
            }
            self.backed_out.fetch_add(1, SeqCst);
            self.seats[me].running.store(false, SeqCst);
        }
    }

    fn leave(&self, me: usize) {
        self.seats[me].inside.store(false, SeqCst);
        self.seats[me].running.store(false, SeqCst);
    }

    /// Returns once no other CPU is in the engine. The caller isn't either,
    /// so two stoppers never wait for each other.
    fn stop(&self, me: usize) {
        Self::until(|| {
            self.gate
                .compare_exchange(0, me + 1, SeqCst, SeqCst)
                .is_ok()
        });
        fence(SeqCst);
        self.stops.fetch_add(1, SeqCst);
        for peer in self.peers(me) {
            if peer.running.load(SeqCst) {
                peer.control.kick();
                Self::until(|| !peer.running.load(SeqCst));
            }
        }
    }

    fn peers(&self, me: usize) -> impl Iterator<Item = &Seat> {
        let others = self.seats.iter().enumerate().filter(move |(i, _)| *i != me);
        others.map(|(_, seat)| seat)
    }

    /// Cancel every translation of one frame. It holds data again.
    fn cancel(&self, frame: u64) {
        let _ = self.frames[((frame - BASE) / PAGE) as usize]
            .fetch_update(SeqCst, SeqCst, |v| Some((v & !IS_CODE) + 2));
        self.code.fetch_add(1, SeqCst);
    }

    fn resume(&self) {
        self.gate.store(0, SeqCst);
    }
}

// ---------------------------------------------------------------- memory

/// Low bit of a frame's generation.
const IS_CODE: u64 = 1;

/// Parts of today's engine and memory owner to put back, for a test.
#[derive(Clone, Copy, Default)]
pub struct Today {
    /// Mark a page as code when it first runs, without waiting for the other
    /// CPUs, and lend no marked page for writing.
    pub marks: bool,
    /// Read a block's code generation after its fetch.
    pub late_tag: bool,
    /// Slow stores use `memcpy`.
    pub memcpy: bool,
    /// A planted bug: store the number 1,000 again once the peer answered it.
    pub twice: bool,
    /// Never lend this page for writing: every store to it is a slow one.
    pub slow_page: u64,
}

/// One CPU's view of the shared RAM.
struct Mem<'w> {
    world: &'w World,
    today: Today,
    me: usize,
    atomics: Atomics,
    domain: ExtentTableId,
    tlbi: bool,
    ic: Vec<u64>,
    /// A load-exclusive asked for the other CPUs to be stopped.
    want: bool,
    held: bool,
    last: u64,
}

fn at(a: VirtualAddress, len: usize) -> Result<u64, MemoryFault> {
    let ok = a.0 >= BASE && a.0 + len as u64 <= BASE + SIZE;
    ok.then_some(a.0).ok_or(MemoryFault { address: a })
}

/// Run `$body` with `$c` as the host atomic of the access's own width.
macro_rules! cell {
    ($width:expr, $at:expr, |$c:ident, $t:ident| $body:expr) => {
        // SAFETY: `at` checked the range; the engine checked alignment.
        unsafe {
            match $width {
                AtomicWidth::U8 => {
                    type $t = u8;
                    let $c = &*($at as *const AtomicU8);
                    $body
                }
                AtomicWidth::U16 => {
                    type $t = u16;
                    let $c = &*($at as *const AtomicU16);
                    $body
                }
                AtomicWidth::U32 => {
                    type $t = u32;
                    let $c = &*($at as *const AtomicU32);
                    $body
                }
                AtomicWidth::U64 => {
                    type $t = u64;
                    let $c = &*($at as *const AtomicU64);
                    $body
                }
            }
        }
    };
}

fn width_of(at: u64, len: usize) -> Option<AtomicWidth> {
    let width = match len {
        1 => AtomicWidth::U8,
        2 => AtomicWidth::U16,
        4 => AtomicWidth::U32,
        8 => AtomicWidth::U64,
        _ => return None,
    };
    at.is_multiple_of(len as u64).then_some(width)
}

impl Mem<'_> {
    fn kick_self(&self) {
        self.world.seats[self.me].control.kick();
    }

    fn rd(&mut self, a: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        let from = at(a, bytes.len())?;
        if let Some(width) = width_of(from, bytes.len()) {
            let v = cell!(width, from, |c, T| u64::from(c.load(SeqCst) as T));
            bytes.copy_from_slice(&v.to_le_bytes()[..bytes.len()]);
        } else {
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = cell!(AtomicWidth::U8, from + i as u64, |c, T| c.load(SeqCst) as T
                    as u8);
            }
        }
        Ok(())
    }

    fn wr(&mut self, a: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
        let to = at(a, bytes.len())?;
        let frame = &self.world.frames[((to - BASE) / PAGE) as usize];
        if frame.load(SeqCst) & IS_CODE != 0 {
            frame.fetch_add(2, SeqCst);
            self.world.code.fetch_add(1, SeqCst);
        }
        if self.today.memcpy {
            // SAFETY: in range. Racing with other CPUs is the bug under test.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), to as *mut u8, bytes.len()) };
        } else if let Some(width) = width_of(to, bytes.len()) {
            let mut v = [0; 8];
            v[..bytes.len()].copy_from_slice(bytes);
            cell!(width, to, |c, T| c
                .store(u64::from_le_bytes(v) as T, SeqCst));
        } else {
            for (i, b) in bytes.iter().enumerate() {
                cell!(AtomicWidth::U8, to + i as u64, |c, T| c
                    .store(*b as T as _, SeqCst));
            }
        }
        if self.today.twice && bytes == 1_000u64.to_le_bytes() {
            while Ram::the().get(to) == 1_000 {
                std::hint::spin_loop();
            }
            // The host took this thread off its CPU between the two writes.
            std::thread::sleep(Duration::from_millis(5));
            Ram::the().put(to, 1_000);
        }
        if self.atomics == Atomics::Table {
            self.world.table.bump_write_range(to, bytes.len());
        }
        Ok(())
    }

    fn cas(
        &mut self,
        a: VirtualAddress,
        w: AtomicWidth,
        old: u64,
        new: u64,
    ) -> Result<u64, MemoryFault> {
        let to = at(a, w.bytes())?;
        Ok(cell!(w, to, |c, T| {
            let (Ok(v) | Err(v)) = c.compare_exchange(old as T, new as T, SeqCst, SeqCst);
            u64::from(v)
        }))
    }

    fn rmw(
        &mut self,
        a: VirtualAddress,
        w: AtomicWidth,
        op: AtomicRmwOp,
        v: u64,
    ) -> Result<u64, MemoryFault> {
        let to = at(a, w.bytes())?;
        Ok(cell!(w, to, |c, T| {
            let next = |old| Some(apply_atomic_rmw(w, op, u64::from(old), v) as T);
            let (Ok(old) | Err(old)) = c.fetch_update(SeqCst, SeqCst, next);
            u64::from(old)
        }))
    }

    fn ldx(
        &mut self,
        a: VirtualAddress,
        shape: ExclusiveShape,
    ) -> Result<(ExclusiveValue, ExclusiveToken), MemoryFault> {
        let from = at(a, shape.bytes())?;
        if self.atomics == Atomics::Native && !self.held {
            self.want = true;
            return Err(MemoryFault { address: a });
        }
        let page = from & !(PAGE - 1);
        // SAFETY: `page` is RAM for the process's life; every writer is atomic.
        let frame = unsafe {
            ExclusiveFrame::new(FrameGpa::new(page), NonNull::new_unchecked(page as *mut _))
        };
        let got = self
            .world
            .table
            .exclusive_load(from, &frame, shape)
            .unwrap();
        if let ExclusiveValue::Scalar(v) = got.0 {
            self.last = v;
        }
        Ok(got)
    }

    fn stx(
        &mut self,
        a: VirtualAddress,
        token: ExclusiveToken,
        shape: ExclusiveShape,
        value: ExclusiveValue,
    ) -> Result<bool, MemoryFault> {
        let to = at(a, shape.bytes())?;
        let (ExclusiveShape::Scalar(w), ExclusiveValue::Scalar(v)) = (shape, value) else {
            return Err(MemoryFault { address: a }); // no program here uses pairs
        };
        let store = || {
            cell!(w, to, |c, T| c.store(v as T, SeqCst));
            Ok(())
        };
        match self.atomics {
            Atomics::Native if !self.held => Ok(false),
            Atomics::ValueCas => {
                let old = self.last;
                Ok(self.cas(a, w, old, v)? == old)
            }
            _ => Ok(self
                .world
                .table
                .try_exclusive_commit(to, token, store)?
                .is_some()),
        }
    }

    fn frame(&self, frame: FrameGpa) -> Option<&AtomicU64> {
        self.world
            .frames
            .get((frame.raw().checked_sub(BASE)? / PAGE) as usize)
    }

    fn page<'r>(&self, frame: FrameGpa, writable: bool) -> Option<InlineRamPage<'r>> {
        let marked = self.frame(frame)?.load(SeqCst) & IS_CODE != 0;
        if writable && (marked || frame.raw() == self.today.slow_page) {
            return None;
        }
        let ptr = NonNull::new(frame.raw() as *mut _)?;
        // SAFETY: RAM stays mapped for the process's life. Other CPUs do write
        // it: the engine only ever touches it with guest-width host accesses.
        Some(unsafe {
            if writable {
                InlineRamPage::from_pinned_read_write(ptr)
            } else {
                InlineRamPage::from_pinned_read_only(ptr)
            }
        })
    }
}

/// Both memory traits have the same methods; serve them from one place.
macro_rules! serve {
    () => {
        fn read(&mut self, a: VirtualAddress, b: &mut [u8]) -> Result<(), MemoryFault> {
            self.rd(a, b)
        }
        fn write(&mut self, a: VirtualAddress, b: &[u8]) -> Result<(), MemoryFault> {
            self.wr(a, b)
        }
        fn atomic_compare_exchange_value(
            &mut self,
            a: VirtualAddress,
            w: AtomicWidth,
            old: u64,
            new: u64,
            _: AtomicOrdering,
            _: AtomicOrdering,
        ) -> Result<u64, MemoryFault> {
            self.cas(a, w, old, new)
        }
        fn atomic_rmw(
            &mut self,
            a: VirtualAddress,
            w: AtomicWidth,
            op: AtomicRmwOp,
            v: u64,
            _: AtomicOrdering,
        ) -> Result<u64, MemoryFault> {
            self.rmw(a, w, op, v)
        }
        fn exclusive_load(
            &mut self,
            a: VirtualAddress,
            s: ExclusiveShape,
            _: AtomicOrdering,
        ) -> Result<(ExclusiveValue, ExclusiveToken), MemoryFault> {
            self.ldx(a, s)
        }
        fn exclusive_store(
            &mut self,
            a: VirtualAddress,
            t: ExclusiveToken,
            s: ExclusiveShape,
            v: ExclusiveValue,
            _: AtomicOrdering,
        ) -> Result<bool, MemoryFault> {
            self.stx(a, t, s, v)
        }
        fn code_cache_domain(&self) -> Option<ExtentTableId> {
            Some(self.domain)
        }
        fn code_epoch(&self) -> u64 {
            self.world.code.load(SeqCst)
        }
        fn tlb_generation(&self) -> u64 {
            self.world.tlb.load(SeqCst)
        }
        fn record_tlbi(&mut self) {
            self.tlbi = true;
            self.kick_self();
        }
        fn code_generation(&self, f: FrameGpa) -> Option<CodeGeneration> {
            let v = self.frame(f)?.load(SeqCst);
            (!self.today.marks || v & IS_CODE != 0).then_some(CodeGeneration(v))
        }
        fn invalidate_code_frame(&mut self, f: FrameGpa) -> Result<bool, MemoryFault> {
            self.ic.push(f.raw());
            self.kick_self();
            Ok(true)
        }
        fn stage1_is_local(&self) -> bool {
            true
        }
    };
}

struct View<'a, 'w>(&'a mut Mem<'w>);

impl<'w> std::ops::Deref for View<'_, 'w> {
    type Target = Mem<'w>;
    fn deref(&self) -> &Mem<'w> {
        self.0
    }
}

impl<'w> std::ops::DerefMut for View<'_, 'w> {
    fn deref_mut(&mut self) -> &mut Mem<'w> {
        self.0
    }
}

impl<'run> InlineRunMemory<'run> for View<'_, '_> {
    serve!();
    fn inline_ram_page_for_run(&self, f: FrameGpa, w: bool) -> Option<InlineRamPage<'run>> {
        self.0.page(f, w)
    }
}

impl GuestMemory for Mem<'_> {
    serve!();
    fn mark_code_page(&mut self, f: FrameGpa) -> Option<CodeGeneration> {
        let v = self.frame(f)?.fetch_or(IS_CODE, SeqCst);
        self.world.marks.fetch_add(1, SeqCst);
        Some(CodeGeneration(v | IS_CODE))
    }
    fn enter_inline_run<R>(
        &mut self,
        f: impl for<'a, 'run> FnOnce(&'a mut (dyn InlineRunMemory<'run> + 'a)) -> R,
    ) -> R {
        f(&mut View(self))
    }
}

// ---------------------------------------------------------------- engine

pub struct Engine {
    atomics: Atomics,
    flush: Flush,
    /// CPU 1 leaves and enters again after every block.
    bounce: bool,
    today: Today,
    stops: [AtomicU64; 4],
}

/// Blocks a stopped-world window may run before the others go on and its
/// store-exclusive fails.
const WINDOW_BLOCKS: u32 = 64;

fn boot(prog_at: u64, args: &Args) -> CpuState {
    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pc = ProgramCounter(prog_at);
    cpu.el1.vbar = VirtualAddress(VECTORS);
    cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
    cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
    cpu.named.ttbr0 = SystemValue(BASE);
    cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
    for (i, v) in args.iter().chain([&STUB]).enumerate() {
        let n = if i == args.len() { 30 } else { i as u8 };
        cpu.write_operand(
            OperandRegister::Gpr(Gpr::new(n).unwrap()),
            RegisterValue(*v),
        );
    }
    cpu
}

fn finish(cpu: &CpuState, report: &Report<HostError>) -> Regs {
    let ended = |exit: ProviderExit| exit.immediate == Immediate16::new(2);
    if !matches!(report.stop, Stop::Event { event: Event::ProviderExit(e), .. } if ended(e)) {
        let (at, why) = (cpu.el1.elr, cpu.el1.esr);
        println!("SPIKE UNEXPECTED STOP: {report}; last exception {why:?} at {at:?}");
        std::process::exit(103);
    }
    std::array::from_fn(|i| {
        cpu.read_operand(OperandRegister::Gpr(Gpr::new(i as u8).unwrap()))
            .0
    })
}

impl Engine {
    pub fn new(atomics: Atomics, flush: Flush) -> Self {
        Self {
            atomics,
            flush,
            bounce: false,
            today: Today::default(),
            stops: Default::default(),
        }
    }

    pub fn like_today(mut self, today: Today) -> Self {
        self.today = today;
        self
    }

    pub fn bouncing(mut self) -> Self {
        self.bounce = true;
        self
    }

    fn cpu(&self, world: &World, me: usize, args: &Args, first_only: bool) -> (Regs, u64) {
        let mut cpu = boot(CODE + PAGE * me as u64, args);
        let mut mem = Mem {
            world,
            today: self.today,
            me,
            atomics: self.atomics,
            domain: ExtentTable::new().unwrap().identity(),
            tlbi: false,
            ic: Vec::new(),
            want: false,
            held: false,
            last: 0,
        };
        let mut runner = HostBlockRunner::new()
            .unwrap()
            .with_native_atomics(self.atomics == Atomics::Native)
            .with_late_code_tag(self.today.late_tag);
        let mut cache = DispatchCache::default();
        let mut monitor = ExclusiveMonitor::default();
        let mut tenure = Tenure::new(HandoffRule::default());
        let mut held_for = 0;
        loop {
            world.enter(me);
            let budget = if mem.held || (self.bounce && me == 1) {
                1
            } else {
                u64::MAX / 2
            };
            let report = run_controlled(
                &mut cpu,
                &mut monitor,
                &mut mem,
                &mut runner,
                BlockLimits::default(),
                budget,
                Controls {
                    control: &world.seats[me].control,
                    tenure: &mut tenure,
                },
                &mut cache,
            );
            world.leave(me);
            if first_only {
                return ([0; 3], report.blocks);
            }
            // A kick left over from the other CPU's stop can end a run before
            // its first block: the window hasn't begun, so keep the gate.
            if mem.held && report.blocks > 0 {
                held_for += 1;
                if !monitor.is_open() || held_for >= WINDOW_BLOCKS {
                    mem.held = false;
                    world.resume();
                }
            }
            if mem.tlbi || !mem.ic.is_empty() {
                self.shoot_down(world, me, &mut mem);
            }
            if core::mem::take(&mut mem.want) {
                world.stop(me);
                (mem.held, held_for) = (true, 0);
                continue;
            }
            if !matches!(report.stop, Stop::Kicked | Stop::Budget) {
                if mem.held {
                    world.resume();
                }
                return (finish(&cpu, &report), report.blocks);
            }
        }
    }

    /// Finish the TLBI and IC this CPU ran, before its next instruction: that
    /// is earlier than the DSB that must wait for them.
    fn shoot_down(&self, world: &World, me: usize, mem: &mut Mem<'_>) {
        let bump = |mem: &mut Mem<'_>| {
            if core::mem::take(&mut mem.tlbi) {
                world.tlb.fetch_add(1, SeqCst);
            }
            for frame in mem.ic.drain(..) {
                world.cancel(frame);
            }
            let intruder = world.peers(me).any(|peer| peer.inside.load(SeqCst));
            world.intruded.fetch_add(u64::from(intruder), SeqCst);
        };
        match self.flush {
            // An open stopped-world window already holds the gate.
            Flush::Rendezvous if mem.held => bump(mem),
            Flush::Rendezvous | Flush::NoLook => {
                // Vary where in its cycle the stop meets the other CPU.
                world.dawdle(world.stops.load(SeqCst) * 7919 % 2048);
                world.stop(me);
                world.dawdle(500);
                bump(mem);
                world.resume();
            }
            Flush::NoWait => {
                bump(mem);
                world.peers(me).for_each(|peer| peer.control.kick());
            }
            Flush::Skip => (mem.tlbi, mem.ic) = (false, Vec::new()),
        }
    }

    /// Today's engine over today's memory owner, one CPU, no shared anything.
    fn today(&self, prog: &Prog, args: &Args) -> Regs {
        let ram = Ram::the();
        ram.load(CODE, prog.words());
        let mut mem = SoftMemory::new().unwrap();
        for page in (BASE..BASE + SIZE).step_by(PAGE as usize) {
            mem.map_zero(FrameGpa::new(page)).unwrap();
            // SAFETY: a whole page of harness RAM, with no CPU running.
            let bytes = unsafe { std::slice::from_raw_parts(page as *const u8, PAGE as usize) };
            mem.stage2_mut().write_gpa_bytes(page, bytes).unwrap();
        }
        let mut cpu = boot(CODE, args);
        let report = run_controlled(
            &mut cpu,
            &mut ExclusiveMonitor::default(),
            &mut mem,
            &mut HostBlockRunner::new().unwrap(),
            BlockLimits::default(),
            u64::MAX / 2,
            Controls {
                control: &RunControl::default(),
                tenure: &mut Tenure::new(HandoffRule::default()),
            },
            &mut DispatchCache::default(),
        );
        finish(&cpu, &report)
    }

    pub fn kick_then_run(&self, prog: &Prog, args: Args) -> u64 {
        let world = World::new(self.flush, self.bounce);
        self.ram().load(CODE, prog.words());
        world.seats[0].control.kick();
        self.cpu(&world, 0, &args, true).1
    }
}

impl Runner for Engine {
    fn name(&self) -> &'static str {
        "engine"
    }

    fn stops(&self) -> String {
        let [marks, stops, out, inside] = [3, 0, 1, 2].map(|i| self.stops[i].load(SeqCst));
        format!("marks={marks} stops={stops} backed_out={out} intruded={inside}")
    }

    fn one(&self, prog: &Prog, args: Args) -> Regs {
        let _hung = watchdog();
        if self.atomics == Atomics::Today {
            return self.today(prog, &args);
        }
        self.ram().load(CODE, prog.words());
        self.cpu(&World::new(self.flush, self.bounce), 0, &args, false)
            .0
    }

    fn team(&self, work: &[(&Prog, Args)]) -> Vec<Regs> {
        for (i, (prog, _)) in work.iter().enumerate() {
            self.ram().load(CODE + PAGE * i as u64, prog.words());
        }
        let world = World::new(self.flush, self.bounce);
        let out = all(work.len(), |i| self.cpu(&world, i, &work[i].1, false).0);
        self.stops[0].store(world.stops.load(SeqCst), SeqCst);
        self.stops[1].store(world.backed_out.load(SeqCst), SeqCst);
        self.stops[2].store(world.intruded.load(SeqCst), SeqCst);
        self.stops[3].store(world.marks.load(SeqCst), SeqCst);
        out
    }

    fn unmap_race(&self, va: u64, frame: u64, flag: u64, n: u64) -> (u64, u64, u64) {
        let pte = self.ram().pte_at(va);
        let out = self.pair([
            (&p::UNMAP, vec![va, pte, Ram::leaf(frame), frame, flag, n]),
            (&p::READER, vec![va, flag]),
        ]);
        (out[1][0], out[1][1], out[1][2])
    }
}
