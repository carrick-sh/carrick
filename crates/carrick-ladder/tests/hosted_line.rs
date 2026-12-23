//! REVIEW ONLY: the shipped `carrick-kernel` on CPUs made of host threads, with a fake host that is slow, takes
//! parts, refuses and answers in any order.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(clippy::all, clippy::pedantic, clippy::restriction, dead_code)]
use carrick_arch::*;
use carrick_kernel::*;
use carrick_mem::*;
use carrick_sync::{Alerts, At, Drain, Top, Until};
use carrick_wire::{
    BootRecord, Command, Count, CrashRecord, End, HostError, How, JobId, News, Offer,
    PersonalityName, Racy, Reply, Request, SlotId, SlotTable, Span, StartError, TraceRing, Verb,
    bytes_of,
};
use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap},
    ptr::NonNull,
    sync::{
        Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::*},
    },
    thread,
    time::{Duration, Instant},
};

const NAME: PersonalityName = PersonalityName::of(b"host");
const BASE: u64 = 1 << 30;

// ---------------------------------------------------------------- the machine

struct Mach {
    ram: *mut u8,
    record: BootRecord,
    heads: Vec<CpuHead>,
    threads: Vec<OnceLock<thread::Thread>>,
    stacks: *mut u8,
    halted: Mutex<Vec<(u32, u32)>>,
    halted_changed: Condvar,
    host: Host,
    start: Instant,
}
unsafe impl Send for Mach {}
unsafe impl Sync for Mach {}
struct Me {
    m: &'static Mach,
    id: usize,
}
thread_local!(static ME: Cell<*const Me> = const { Cell::new(std::ptr::null()) });
#[inline(never)]
fn me() -> &'static Me {
    let p = std::hint::black_box(ME.with(|me| me.get()));
    assert!(!p.is_null());
    unsafe { &*p }
}
const PLACE: usize = 256 << 10;
const PLACES: usize = 4096;

fn mmap(len: usize) -> *mut u8 {
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    assert!(p != libc::MAP_FAILED);
    p.cast()
}

std::arch::global_asm!(
    ".globl rv_switch",
    "rv_switch:",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov [rdi], rsp",
    "mov rsp, rsi",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbp",
    "pop rbx",
    "ret",
    ".globl rv_start",
    "rv_start:",
    "and rsp, -16",
    "mov rdi, r12",
    "call rbx",
    "ud2",
);
unsafe extern "C" {
    fn rv_switch(from: *mut SavedSp, to: usize);
    fn rv_start();
}

struct Cpu;
#[derive(Clone)]
struct Regs {
    pc: u64,
    sp: u64,
    call: [u64; 3],
    prog: Prog,
    who: u64,
    step: u32,
    done: [u64; 2],
}
impl UserRegs for Regs {
    fn start(pc: UserVa, sp: UserVa) -> Self {
        Regs {
            pc: pc.get(),
            sp: sp.get(),
            call: [0; 3],
            prog: Prog::default(),
            who: 0,
            step: 0,
            done: [0; 2],
        }
    }
    fn pc(&self) -> u64 {
        self.pc
    }
}
struct Pte;
impl PteFormat for Pte {
    fn encode(e: Entry) -> u64 {
        match e {
            Entry::Absent => 0,
            Entry::Table(f) => f.0 << 12 | 1,
            Entry::Page(f, _) => f.0 << 12 | 3,
        }
    }
    fn decode(raw: u64) -> Entry {
        match raw & 3 {
            0 => Entry::Absent,
            1 => Entry::Table(Frame(raw >> 12)),
            _ => Entry::Page(
                Frame(raw >> 12),
                Rights {
                    write: false,
                    execute: false,
                },
            ),
        }
    }
}
struct Root(#[allow(unused)] Frame);
struct NoFlush;
impl Flush for NoFlush {
    fn wait(self) {}
}
unsafe impl Arch for Cpu {
    type Regs = Regs;
    type Extra = ();
    type Pte = Pte;
    type Root = Root;
    type Flush = NoFlush;
    fn enter_user(regs: &mut Regs) -> Trap {
        if Self::cpu().pending.load(SeqCst) != 0 {
            return Trap::Pending;
        }
        run_program(regs);
        Trap::Syscall { imm: 0 }
    }
    fn save_extra(_: &mut ()) {}
    fn load_extra(_: &()) {}
    unsafe fn switch(from: *mut SavedSp, to: SavedSp) {
        unsafe { rv_switch(from, to.0) }
    }
    fn prepare_stack(s: &mut KernelStack, entry: extern "C" fn(usize) -> !, arg: usize) -> SavedSp {
        let saved = [
            0,
            0,
            0,
            arg,
            0,
            entry as usize,
            rv_start as *const () as usize,
            0,
        ];
        unsafe {
            let top = s.lowest().as_ptr().add(PLACE).cast::<[usize; 8]>().sub(1);
            top.write(saved);
            SavedSp(top as usize)
        }
    }
    const STACKS: usize = PLACES;
    unsafe fn map_stack(
        place: usize,
        _: [Frame; KernelStack::PAGES],
        table: Frame,
    ) -> (KernelStack, Option<Frame>) {
        (
            unsafe { KernelStack::new(Self::stack_at(place)) },
            Some(table),
        )
    }
    fn stack_at(place: usize) -> NonNull<u8> {
        NonNull::new(unsafe { me().m.stacks.add(place * PLACE) }).unwrap()
    }
    unsafe fn new_root(table: Frame) -> Root {
        Root(table)
    }
    unsafe fn activate(_: &Root) {}
    fn activate_kernel() {}
    fn publish_entries() {}
    fn flush(_: &Root, _: VaRange) -> NoFlush {
        NoFlush
    }
    fn publish_code(_: Frame) {}
    fn window(frame: Frame) -> NonNull<u8> {
        me().m.window(frame.start().0)
    }
    unsafe fn read_user(to: *mut u8, from: UserVa, len: usize) -> usize {
        for i in 0..len {
            // The top bit of the offset is a hole.
            let va = from.get() + i as u64;
            if va & HOLE == HOLE {
                return len - i;
            }
            unsafe {
                (*to.add(i).cast::<std::sync::atomic::AtomicU8>()).store(content(va), Relaxed)
            }
        }
        0
    }
    unsafe fn write_user(_: UserVa, _: *const u8, _: usize) -> usize {
        unimplemented!()
    }
    fn user_u32(_: UserVa, _: UserOp) -> Result<u32, Refused> {
        unimplemented!()
    }
    fn cpu() -> &'static CpuHead {
        let me = me();
        &me.m.heads[me.id]
    }
    fn now() -> Ticks {
        Ticks(me().m.start.elapsed().as_nanos() as u64)
    }
    fn alarm(_: Option<Ticks>) {}
    fn idle() {
        while Self::cpu().pending.load(SeqCst) == 0 {
            thread::park()
        }
    }
    fn wake(cpu: CpuId) {
        me().m.interrupt(cpu.0 as usize, CpuHead::WAKE)
    }
    fn doorbell() {
        let me = me();
        me.m.ring(me.id)
    }
    fn halt(code: HaltCode) -> ! {
        let me = me();
        me.m.halted.lock().unwrap().push((me.id as u32, code.0));
        me.m.halted_changed.notify_all();
        loop {
            thread::park()
        }
    }
}
impl Mach {
    fn window(&self, gpa: u64) -> NonNull<u8> {
        NonNull::new(
            self.ram
                .wrapping_offset(gpa as i64 as isize - BASE as isize),
        )
        .unwrap()
    }
    fn interrupt(&self, cpu: usize, why: u32) {
        if self.heads[cpu].pending.fetch_or(why, SeqCst) == 0 {
            if let Some(t) = self.threads[cpu].get() {
                t.unpark()
            }
        }
    }
    fn table(&self) -> &'static SlotTable {
        unsafe { self.window(self.record.slots).cast().as_ref() }
    }
    fn total(&self, what: Count) -> u64 {
        (0..self.record.cpus as usize)
            .map(|n| unsafe {
                let ring = self.window(self.record.trace).cast::<TraceRing>().add(n);
                ring.as_ref().counts[what as usize].load(SeqCst)
            })
            .sum()
    }
}

// ---------------------------------------------------------------- programs

/// In the user half. Bits: offset 0..32, stream 32..33, who 34..46.
const HOLE: u64 = 1 << 31;
fn va(who: u64, stream: usize, offset: u64) -> u64 {
    assert!(offset < HOLE && who < 1 << 11);
    1 << 46 | who << 34 | (stream as u64) << 32 | offset
}
fn content(va: u64) -> u8 {
    let mut x = va.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    x ^= x >> 29;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    // The lowest bit says whether a child wrote it.
    ((x >> 40) as u8 & 0xfe) | (va >> 44 & 1) as u8
}
/// Children have this one set in `who`.
const CHILD: u64 = 1 << 10;

#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct Prog {
    seed: u64,
    writes: u32,
    max: u32,
    /// 0: goes on after an error. 1: ends at the first.
    ends: u32,
    /// 1: starts a child with the same streams, and doesn't wait for it.
    child: u32,
    /// 1: the load fails. 2: the last write runs into a hole.
    bad: u32,
    /// Both streams, or only the first.
    both: u32,
}
impl Prog {
    fn bytes(&self) -> Vec<u8> {
        let mut v = self.seed.to_le_bytes().to_vec();
        for n in [
            self.writes,
            self.max,
            self.ends,
            self.child,
            self.bad,
            self.both,
        ] {
            v.extend(n.to_le_bytes())
        }
        v
    }
    fn of(b: &[u8]) -> Option<Prog> {
        if b.len() != 32 {
            return None;
        }
        let w = |n: usize| u32::from_le_bytes(b[8 + 4 * n..][..4].try_into().unwrap());
        Some(Prog {
            seed: u64::from_le_bytes(b[..8].try_into().unwrap()),
            writes: w(0),
            max: w(1),
            ends: w(2),
            child: w(3),
            bad: w(4),
            both: w(5),
        })
    }
    fn write(&self, step: u32) -> (usize, u64) {
        let mut r = Rng(self.seed ^ (step as u64 + 1).wrapping_mul(0x9e3779b97f4a7c15));
        r.next();
        let stream = if self.both != 0 {
            r.below(2) as usize
        } else {
            0
        };
        let len = if self.ends & 2 != 0 { self.max as u64 } else { 1 + r.below(self.max as u64) };
        (stream, len)
    }
    fn lens(&self) -> [u64; 2] {
        let mut all = [0; 2];
        for n in 0..self.writes {
            let (s, len) = self.write(n);
            all[s] += len
        }
        all
    }
}
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}
const FAILED: u64 = u64::MAX;
/// "Runs" until the next call.
fn run_program(r: &mut Regs) {
    if r.step > 0 && r.call[0] == FAILED && r.prog.ends & 1 == 1 {
        r.call = [2, 7, 0];
        return;
    }
    if r.step >= r.prog.writes {
        r.call = [2, 0, 0];
        return;
    }
    let (stream, len) = r.prog.write(r.step);
    r.call = [
        10 + stream as u64,
        va(r.who, stream, r.done[stream]),
        len,
    ];
    r.done[stream] += len;
    r.step += 1;
}

type S = Real<Cpu>;
struct Pers {
    threads: Pool<T>,
    processes: Pool<P>,
    /// The program that failed to be launched, and why.
    _x: (),
}
struct P {
    stdio: [Option<Ref<Stream<S>>>; 3],
}
struct T {
    process: Ref<P>,
}
impl Pooled for P {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl Pooled for T {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl Personality<S> for Pers {
    fn name(&self) -> PersonalityName {
        NAME
    }
    fn admit(&'static self, at: &mut At<'_, Top>, what: &Launch<S>) -> Result<Roles<S>, StartError> {
        let process = Ref::new(
            at,
            &self.processes,
            P {
                stdio: what.stdio.clone(),
            },
        )?;
        let thread = Ref::new(
            at,
            &self.threads,
            T {
                process: process.clone(),
            },
        )?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<S>),
            thread: as_dyn!(thread, dyn ThreadRole<S>),
        })
    }
    fn load(&self, cx: &mut Cx<'_, S>, what: &Launch<S>) -> Result<(), StartError> {
        let (who, rest) = what
            .payload
            .split_first_chunk::<8>()
            .ok_or(StartError::BadProgram)?;
        let prog = Prog::of(rest).ok_or(StartError::BadProgram)?;
        if prog.bad == 1 {
            return Err(StartError::BadProgram);
        }
        let who = u64::from_le_bytes(*who);
        if prog.child != 0 {
            let child = Prog {
                child: 0,
                seed: prog.seed ^ 0x55,
                ..prog
            };
            let mut code = (who | CHILD).to_le_bytes().to_vec();
            code.extend(child.bytes());
            let payload = Bytes::new(&mut cx.at, &code)?;
            let stdio = what.stdio.clone();
            drop(cx.kernel().launch(
                &mut cx.at,
                Launch {
                    personality: NAME,
                    payload,
                    stdio,
                },
            )?);
        }
        cx.regs().prog = prog;
        cx.regs().who = who;
        Ok(())
    }
}
impl ThreadRole<S> for T {
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let [call, a, b] = cx.regs().call;
        if call == 2 {
            return cx.end_process(End {
                how: How::Exited,
                code: a as u32,
            });
        }
        let Some(out) = self.process.stdio[(call - 10) as usize + 1].as_ref() else {
            cx.regs().call[0] = FAILED;
            return;
        };
        let mut from = Transfer::new(&cx.space, UserRange::new(a, b as usize).unwrap());
        let mut done = 0;
        while from.left() > 0 {
            match out.write(&mut cx.at, &cx.me, &mut from, Until::default()) {
                Ok(n) => {
                    assert!(n > 0, "a write of nothing");
                    done += n
                }
                Err(StreamEnd::Host(_) | StreamEnd::Fault) => {
                    cx.regs().call[0] = FAILED;
                    return;
                }
                Err(StreamEnd::Ended(_)) => panic!("nobody ends it"),
            }
        }
        cx.regs().call[0] = done as u64;
    }
    fn trouble(&self, _: &mut Cx<'_, S>, _: Trouble) {
        unreachable!()
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        unreachable!()
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}
impl ProcessRole<S> for P {
    fn ending(&self, _: &mut LastOut<'_, S>, _: End) {}
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, _: &mut StallReport) {}
}

// ---------------------------------------------------------------- the host

#[derive(Clone, Copy, Debug)]
struct Policy {
    seed: u64,
    /// How many host threads answer. 0: the CPU's own, at once, as the shipped library does.
    workers: usize,
    /// Percent of `Send`s that take only a part.
    parts: u64,
    /// Percent of `Open`s that are refused.
    refuse: u64,
    /// Percent of streams that close at some length.
    closes: u64,
    /// Longest wait before an answer, in us.
    slow: u64,
    /// A mistake of the host's own. See `Lie`.
    lie: u32,
}
struct Out {
    job: u32,
    n: usize,
    bytes: Vec<u8>,
    /// Closes after so many.
    most: u64,
    sending: u32,
    cut: bool,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum JobState {
    Launched,
    Loaded,
    NotStarted(StartError),
    Ended(End),
}
struct Job {
    state: JobState,
    prog: Prog,
    who: u64,
    got: [Option<(Vec<u8>, bool)>; 2],
    refused: [bool; 2],
    hurt: bool,
}
#[derive(Default)]
struct Board {
    asking: Option<(Span, usize, SlotId)>,
    jobs: BTreeMap<u32, Job>,
    offers: HashMap<u32, (u32, usize, bool)>,
    streams: HashMap<u32, Out>,
    last_offer: u32,
    queue: Vec<(usize, SlotId, Request)>,
    lied: bool,
    all_replies: u64,
}
struct Host {
    policy: Policy,
    board: Mutex<Board>,
    changed: Condvar,
    senders: Vec<Mutex<()>>,
    rng: Mutex<Rng>,
    doorbells: AtomicU64,
    empty_bells: AtomicU64,
    out: Vec<AtomicBool>,
}
fn die(why: String) -> ! {
    eprintln!("HOST: {why}");
    std::process::exit(3)
}
impl Mach {
    /// On the CPU's own thread.
    fn ring(&'static self, cpu: usize) {
        self.host.doorbells.fetch_add(1, Relaxed);
        let mut any = false;
        while let Some(slot) = self.table().cpus[cpu].outbox.pop().expect("a good slot") {
            any = true;
            if self.host.out[slot.0 as usize].swap(true, SeqCst) {
                die(format!("slot {} is out already", slot.0))
            }
            let asked = self.table().slots[slot.0 as usize].asked().expect("sense");
            if self.host.policy.workers == 0 || matches!(asked, Request::NextCommand { .. }) {
                self.serve(cpu, slot, asked)
            } else {
                self.host.board.lock().unwrap().queue.push((cpu, slot, asked));
                self.host.changed.notify_all();
            }
        }
        if !any {
            self.host.empty_bells.fetch_add(1, Relaxed);
        }
    }
    fn worker(&'static self) {
        loop {
            let (next, wait) = {
                let mut board = self.host.board.lock().unwrap();
                while board.queue.is_empty() {
                    board = self.host.changed.wait(board).unwrap()
                }
                let mut rng = self.host.rng.lock().unwrap();
                let n = rng.below(board.queue.len() as u64) as usize;
                let wait = rng.below(self.host.policy.slow + 1);
                (board.queue.swap_remove(n), wait)
            };
            if wait > 0 {
                thread::sleep(Duration::from_micros(wait));
            }
            self.serve(next.0, next.1, next.2)
        }
    }
    fn answer(&self, cpu: usize, slot: SlotId, count: u64, error: Option<HostError>) {
        self.table().slots[slot.0 as usize].answer(Reply { count, error });
        self.host.out[slot.0 as usize].store(false, SeqCst);
        let asleep = {
            let _one = self.host.senders[cpu].lock().unwrap();
            self.table().cpus[cpu].replies.push(slot)
        };
        if asleep {
            self.interrupt(cpu, CpuHead::HOST)
        }
    }
    fn serve(&self, cpu: usize, slot: SlotId, r: Request) {
        let p = &self.host.policy;
        let mut board = self.host.board.lock().unwrap();
        let board = &mut *board;
        let mut roll = |percent| self.host.rng.lock().unwrap().chance(percent);
        let (mut count, mut error) = (0, None);
        match r {
            Request::NextCommand { into } => {
                if board.asking.is_some() {
                    die("two commands at once".into())
                }
                board.asking = Some((into, cpu, slot));
                self.host.changed.notify_all();
                return;
            }
            Request::Open { stream, offer } => {
                let Some((job, n, closes)) = board.offers.remove(&offer.0) else {
                    die(format!("opens {}, which nobody offers", offer.0))
                };
                if roll(p.refuse) {
                    error = Some(HostError::Denied);
                    { let j = board.jobs.get_mut(&job).unwrap(); j.refused[n] = true; j.hurt = true }
                } else {
                    let most = if closes {
                        self.host.rng.lock().unwrap().below(20_000)
                    } else {
                        u64::MAX
                    };
                    let new = Out {
                        job,
                        n,
                        bytes: vec![],
                        most,
                        sending: 0,
                        cut: false,
                    };
                    if board.streams.insert(stream.0, new).is_some() {
                        die("open already".into())
                    }
                }
            }
            Request::Close { stream } => {
                let Some(out) = board.streams.remove(&stream.0) else {
                    die(format!("closes {}, which isn't open", stream.0))
                };
                board.jobs.get_mut(&out.job).unwrap().got[out.n] = Some((out.bytes, out.cut));
            }
            Request::Recv { .. } => die("reads".into()),
            Request::Send { stream, from } => {
                let Some(out) = board.streams.get_mut(&stream.0) else {
                    die(format!("sends to {}, which isn't open", stream.0))
                };
                let mut n = from.len as u64;
                if roll(p.parts) {
                    n = 1 + self.host.rng.lock().unwrap().below(n)
                }
                let room = out.most.saturating_sub(out.bytes.len() as u64);
                if n > room || out.cut {
                    n = n.min(room);
                    out.cut = true;
                    board.jobs.get_mut(&out.job).unwrap().hurt = true;
                    error = Some(HostError::Closed)
                }
                let at = self.window(from.at.0);
                for i in 0..n as usize {
                    let b = unsafe { at.add(i).cast::<std::sync::atomic::AtomicU8>().as_ref() };
                    if out.bytes.len() < 1 << 24 { out.bytes.push(b.load(Relaxed)) }
                }
                count = n;
            }
            Request::Report { job, news } => {
                let Some(it) = board.jobs.get_mut(&job.0) else {
                    die("no such job".into())
                };
                it.state = match (it.state, news) {
                    (JobState::Launched, News::Loaded) => JobState::Loaded,
                    (JobState::Launched, News::NotStarted(w)) => JobState::NotStarted(w),
                    (JobState::Loaded, News::Ended(e)) => JobState::Ended(e),
                    (a, b) => die(format!("{b:?} after {a:?}")),
                };
                if matches!(it.state, JobState::NotStarted(_) | JobState::Ended(_)) {
                    board.offers.retain(|_, (its, ..)| *its != job.0);
                }
                if let JobState::Ended(_) = it.state {
                    for n in 0..2 {
                        let wanted = it.prog.lens()[n];
                        if (n == 1 && DUP.load(Relaxed)) || it.refused[n] || (n == 1 && it.prog.both == 0) {
                            continue;
                        }
                        let open = board.streams.values().find(|o| o.job == job.0 && o.n == n);
                        let (bytes, cut) = match (&it.got[n], open) {
                            (Some((b, c)), _) => (b.as_slice(), *c),
                            (None, Some(o)) => (o.bytes.as_slice(), o.cut),
                            (None, None) => die("the stream is nowhere".into()),
                        };
                        check_bytes(it, n, bytes, cut, wanted);
                    }
                }
                self.host.changed.notify_all();
            }
        }
        // The lies.
        if p.lie != 0 && !board.lied && board.all_replies > 6 {
            match (p.lie, r) {
                (1, Request::Send { from, .. }) => {
                    board.lied = true;
                    count = from.len as u64 + 1
                }
                (2, Request::Send { .. }) => {
                    board.lied = true;
                    (count, error) = (0, None)
                }
                (3, Request::Report { .. }) => {
                    board.lied = true;
                    count = 1
                }
                (4, Request::Send { .. }) => {
                    // Twice.
                    board.lied = true;
                    self.answer(cpu, slot, count, error);
                }
                (5, Request::Report { .. }) => {
                    board.lied = true;
                    error = Some(HostError::Unanswered)
                }
                (6, Request::Close { .. }) => {
                    board.lied = true;
                    error = Some(HostError::Failed)
                }
                _ => {}
            }
        }
        board.all_replies += 1;
        self.answer(cpu, slot, count, error);
    }
    /// The embedder's.
    fn command(&self, make: impl FnOnce(&mut Board) -> (Command, Vec<u8>)) {
        let mut board = self.host.board.lock().unwrap();
        let (into, cpu, slot) = loop {
            if let Some(asked) = board.asking.take() {
                break asked;
            }
            board = self.host.changed.wait(board).unwrap()
        };
        let (command, payload) = make(&mut board);
        drop(board);
        let all = unsafe { Racy::new(self.window(into.at.0), into.len as usize) };
        let head = bytes_of(&command);
        all.part(0, head.len()).unwrap().copy_from(head);
        all.part(head.len(), payload.len())
            .unwrap()
            .copy_from(&payload);
        self.answer(cpu, slot, (head.len() + payload.len()) as u64, None);
    }
}
fn check_bytes(it: &Job, n: usize, bytes: &[u8], cut: bool, wanted: u64) {
    if DUP.load(Relaxed) {
        let (mut all, mut done) = (vec![], [0; 2]);
        for step in 0..it.prog.writes {
            let (stream, len) = it.prog.write(step);
            all.extend((0..len).map(|i| content(va(it.who, stream, done[stream] + i))));
            done[stream] += len;
        }
        if n == 0 && all != bytes {
            die(format!("job {}: both outputs together have {} of {} bytes, or in another order", it.who, bytes.len(), all.len()))
        }
        return;
    }
    let of = |child: u8| bytes.iter().copied().filter(move |b| b & 1 == child);
    let mine: Vec<u8> = of(0).collect();
    let right = |who: u64, got: &[u8]| {
        got.iter()
            .enumerate()
            .all(|(i, b)| *b == content(va(who, n, i as u64)))
    };
    // With holes in what was accepted (errors), only a prefix can be compared.
    if !cut && !it.hurt && mine.len() as u64 != wanted {
        die(format!(
            "job {} ended, and stream {n} has {} of {wanted} bytes",
            it.who,
            mine.len()
        ))
    }
    if !right(it.who, &mine) {
        die(format!("stream {n} of job {} has wrong bytes", it.who))
    }
    let theirs: Vec<u8> = of(1).collect();
    if !right(it.who | CHILD, &theirs) {
        die(format!("stream {n} of job {}'s child has wrong bytes", it.who))
    }
}

// ---------------------------------------------------------------- one run

struct Plan {
    cpus: u32,
    free: u64,
    policy: Policy,
    programs: u32,
    embedders: u32,
    make: fn(&mut Rng, u32) -> (Prog, PersonalityName, [bool; 2]),
}
fn boot(plan: &Plan) -> &'static Mach {
    let cpus = plan.cpus as usize;
    let mut at = 0u64;
    let mut take = |len: usize, align: u64| {
        at = at.next_multiple_of(align);
        let here = at;
        at += len as u64;
        BASE + here
    };
    let trace = take(cpus * size_of::<TraceRing>(), 4096);
    let crash = take(cpus * size_of::<CrashRecord>(), 4096);
    let slots = take(size_of::<SlotTable>(), 4096);
    let free_base = take(0, 4096);
    let ram_len = free_base - BASE + plan.free;
    let record = BootRecord {
        protocol: 1,
        bytes: 152,
        cpus: plan.cpus,
        planted: 0,
        ram_base: BASE,
        ram_len,
        free_base,
        images_base: 0,
        images_len: 0,
        counter_hz: 1_000_000_000,
        slots,
        trace,
        crash,
        platform: [0; 4],
        seed: [0; 32],
    };
    let mach: &'static Mach = Box::leak(Box::new(Mach {
        ram: mmap(ram_len as usize),
        record,
        heads: (0..plan.cpus).map(|n| CpuHead::new(CpuId(n))).collect(),
        threads: (0..cpus).map(|_| OnceLock::new()).collect(),
        stacks: mmap(PLACE * PLACES),
        halted: Mutex::default(),
        halted_changed: Condvar::new(),
        host: Host {
            policy: plan.policy,
            board: Mutex::default(),
            changed: Condvar::new(),
            senders: (0..cpus).map(|_| Mutex::default()).collect(),
            rng: Mutex::new(Rng(plan.policy.seed)),
            doorbells: AtomicU64::new(0),
            empty_bells: AtomicU64::new(0),
            out: (0..carrick_wire::SLOTS)
                .map(|_| AtomicBool::new(false))
                .collect(),
        },
        start: Instant::now(),
    }));
    for _ in 0..plan.policy.workers {
        thread::spawn(|| mach.worker());
    }
    for id in 0..cpus {
        thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(move || {
                mach.threads[id].set(thread::current()).ok();
                ME.with(|me| me.set(Box::leak(Box::new(Me { m: mach, id }))));
                run::<Cpu>(&mach.record, CpuId(id as u32), |kinds, at| {
                    kinds.add(
                        at,
                        Pers {
                            threads: Pool::new::<S>(),
                            processes: Pool::new::<S>(),
                            _x: (),
                        },
                    )
                })
            })
            .unwrap();
    }
    mach
}
static NO_MEMORY: AtomicUsize = AtomicUsize::new(0);
static ENDED: AtomicUsize = AtomicUsize::new(0);
static BELLS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static DEEPEST: AtomicUsize = AtomicUsize::new(0);
static FEWEST: AtomicU64 = AtomicU64::new(u64::MAX);
static MOST: AtomicU64 = AtomicU64::new(0);
static NOW: AtomicU32 = AtomicU32::new(0);

fn go(plan: &Plan, round: u32) {
    let mach = boot(plan);
    NOW.store(round, Relaxed);
    thread::scope(|all| {
        for e in 0..plan.embedders {
            all.spawn(move || {
                let mut rng = Rng(plan.policy.seed ^ (e as u64) << 32 ^ (round as u64) << 40);
                for n in (0..plan.programs).filter(|n| n % plan.embedders == e) {
                    let (prog, personality, offers) = (plan.make)(&mut rng, n);
                    let id = n + 1;
                    let who = (id % 1000) as u64;
                    let closes = offers.map(|_| rng.chance(plan.policy.closes));
                    LAUNCHED.fetch_add(1, Relaxed);
                    mach.command(|board| {
                        let mut stdio = [Offer::NONE; 3];
                        for i in 0..2 {
                            if offers[i] {
                                board.last_offer += 1;
                                stdio[i + 1] = Offer(board.last_offer);
                                board.offers.insert(board.last_offer, (id, i, closes[i]));
                            }
                        }
                        if DUP.load(Relaxed) { board.offers.remove(&stdio[2].0); stdio[2] = stdio[1] }
                        let job = Job {
                            state: JobState::Launched,
                            prog,
                            who,
                            got: [None, None],
                            refused: offers.map(|o| !o),
                            hurt: !offers[1] && prog.both == 1,
                        };
                        board.jobs.insert(id, job);
                        let mut payload = who.to_le_bytes().to_vec();
                        payload.extend(prog.bytes());
                        let command = Command {
                            verb: Verb::Launch as u32,
                            job: JobId(id),
                            personality,
                            stdio,
                            payload: payload.len() as u32,
                        };
                        (command, payload)
                    });
                }
            });
        }
    });
    let early = plan.policy.seed % 3 == 0;
    if !early {
        // Until all are over.
        let mut board = mach.host.board.lock().unwrap();
        while board
            .jobs
            .values()
            .any(|j| matches!(j.state, JobState::Launched | JobState::Loaded))
        {
            board = mach.host.changed.wait(board).unwrap()
        }
    }
    mach.command(|_| {
        let stop = Command {
            verb: Verb::Stop as u32,
            job: JobId(0),
            personality: PersonalityName::of(b""),
            stdio: [Offer::NONE; 3],
            payload: 0,
        };
        (stop, vec![])
    });
    let mut halted = mach.halted.lock().unwrap();
    while halted.len() < plan.cpus as usize {
        halted = mach.halted_changed.wait(halted).unwrap()
    }
    if halted.iter().any(|(_, code)| *code != 0) {
        die(format!("halted: {halted:?}"))
    }
    drop(halted);
    let board = mach.host.board.lock().unwrap();
    if !board.streams.is_empty() || !board.offers.is_empty() || !board.queue.is_empty() {
        die(format!(
            "left: {} streams, {} offers, {} requests",
            board.streams.len(),
            board.offers.len(),
            board.queue.len()
        ))
    }
    for job in board.jobs.values() {
        match job.state {
            JobState::NotStarted(StartError::NoMemory) => {
                NO_MEMORY.fetch_add(1, Relaxed);
            }
            JobState::NotStarted(_) => {}
            JobState::Ended(_) => {
                ENDED.fetch_add(1, Relaxed);
            }
            other => die(format!("a job is {other:?}")),
        }
        for n in 0..2 {
            if let (JobState::Ended(_), Some((bytes, cut))) = (job.state, &job.got[n]) {
                check_bytes(job, n, bytes, *cut, job.prog.lens()[n]);
            }
        }
    }
    for (out, back, what) in [
        (Count::FrameOut, Count::FrameBack, "frames"),
        (Count::ObjectMade, Count::ObjectEnded, "objects"),
        (Count::StackOut, Count::StackBack, "stacks"),
        (Count::Request, Count::Reply, "requests"),
    ] {
        let (out, back) = (mach.total(out), mach.total(back));
        if out != back {
            die(format!("{what}: {out} out, {back} back"))
        }
    }
    BELLS[0].fetch_add(mach.total(Count::Request), Relaxed);
    BELLS[1].fetch_add(mach.host.doorbells.load(Relaxed), Relaxed);
    BELLS[2].fetch_add(mach.host.empty_bells.load(Relaxed), Relaxed);
    for place in 0..200 {
        let words = unsafe { std::slice::from_raw_parts(mach.stacks.add(place * PLACE).cast::<u64>(), PLACE / 8) };
        // The kernel fills the first 16 KiB itself, and links the free ones through their end.
        if let Some(n) = words.iter().enumerate().skip(2048).find(|(_, w)| **w != 0).map(|(n, _)| n) {
            DEEPEST.fetch_max(PLACE - n * 8, Relaxed);
        }
    }
    let bells = mach.host.doorbells.load(Relaxed);
    FEWEST.fetch_min(bells, Relaxed);
    MOST.fetch_max(bells, Relaxed);
    unsafe {
        libc::munmap(mach.ram.cast(), mach.record.ram_len as usize);
        // The CPUs' threads are parked on their own stacks.
        libc::munmap(mach.stacks.cast(), PLACE * PLACES);
    }
}
fn env(name: &str, or: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(or)
}
fn runs(what: &'static str, make: impl Fn(u32, &mut Rng) -> Plan) {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        eprintln!("PANIC in round {}: {info}", NOW.load(Relaxed));
        let _ = &hook;
        std::process::exit(4)
    }));
    let rounds = env("ROUNDS", 200) as u32;
    let seed = env("SEED", 1);
    let limit = env("LIMIT", 20);
    let beat: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));
    thread::spawn(move || {
        let mut last = 0;
        loop {
            thread::sleep(Duration::from_secs(limit));
            let now = beat.load(Relaxed);
            if now == last {
                eprintln!("HANG in {what}, round {}", NOW.load(Relaxed));
                std::process::exit(5)
            }
            last = now
        }
    });
    for round in 0..rounds {
        let mut rng = Rng(seed.wrapping_mul(1_000_003) + round as u64);
        go(&make(round, &mut rng), round);
        beat.fetch_add(1, Relaxed);
    }
    let bells = BELLS.each_ref().map(|n| n.load(Relaxed));
    eprintln!(
        "{what}: {rounds} rounds, {} ended, {} without memory, requests/doorbells/empty {bells:?}",
        ENDED.load(Relaxed),
        NO_MEMORY.load(Relaxed)
    );
    eprintln!("deepest stack {}, doorbells of one machine {} to {}", DEEPEST.load(Relaxed), FEWEST.load(Relaxed), MOST.load(Relaxed));
}
fn any(rng: &mut Rng, _: u32) -> (Prog, PersonalityName, [bool; 2]) {
    let max = [20, 300, 5000, 9000][rng.below(4) as usize];
    let both = rng.below(2) as u32;
    let prog = Prog {
        seed: rng.next(),
        writes: rng.below(if max > 1000 { 12 } else { 40 }) as u32,
        max,
        ends: 1,
        child: u32::from(rng.chance(30)),
        bad: u32::from(rng.chance(10)),
        both,
    };
    let name = if rng.chance(8) {
        PersonalityName::of(b"nobody")
    } else {
        NAME
    };
    (prog, name, [true, both == 1 || rng.chance(50)])
}
fn policy(rng: &mut Rng) -> Policy {
    Policy {
        seed: rng.next(),
        workers: 0,
        parts: 0,
        refuse: 0,
        closes: 0,
        slow: 0,
        lie: 0,
    }
}
fn plan(rng: &mut Rng, policy: Policy) -> Plan {
    Plan {
        cpus: 1 + rng.below(4) as u32,
        free: 32 << 20,
        policy,
        programs: 40,
        embedders: 4,
        make: any,
    }
}

#[test]
fn kind_host() {
    runs("a host as today's", |_, rng| {
        let p = policy(rng);
        plan(rng, p)
    })
}
#[test]
fn slow_host() {
    runs("a slow host that takes parts", |_, rng| {
        let p = Policy {
            workers: 3,
            parts: 50,
            slow: [0, 20, 200][rng.below(3) as usize],
            ..policy(rng)
        };
        plan(rng, p)
    })
}
#[test]
fn mean_host() {
    runs("a host that refuses and closes", |_, rng| {
        let p = Policy {
            workers: [0, 3][rng.below(2) as usize],
            parts: 30,
            refuse: 20,
            closes: 30,
            slow: [0, 20, 100][rng.below(3) as usize],
            ..policy(rng)
        };
        plan(rng, p)
    })
}
#[test]
fn no_memory() {
    runs("little memory", |_, rng| {
        let p = Policy {
            workers: 3,
            parts: 30,
            refuse: 5,
            closes: 10,
            slow: [0, 20, 100][rng.below(3) as usize],
            ..policy(rng)
        };
        Plan {
            free: env("FREE", 0).max((env("FREE_FROM", 1900) + rng.below(400)) << 10),
            ..plan(rng, p)
        }
    })
}
#[test]
fn lying_host() {
    let lie = env("LIE", 1) as u32;
    runs("a host that lies", |_, rng| {
        let p = Policy {
            workers: 3,
            lie,
            ..policy(rng)
        };
        plan(rng, p)
    })
}

// ---------------------------------------------------------------- as `line.rs`, with a host as today's
fn fixed(rng: &mut Rng, writes: u32, max: u32) -> Prog {
    Prog { seed: rng.next(), writes, max, ends: 3, child: 0, bad: 0, both: 0 }
}
fn hello(rng: &mut Rng, _: u32) -> (Prog, PersonalityName, [bool; 2]) {
    (fixed(rng, 1, 15), NAME, [true, false])
}
fn pages(rng: &mut Rng, _: u32) -> (Prog, PersonalityName, [bool; 2]) {
    (fixed(rng, 100, 8177), NAME, [true, false])
}
fn never(rng: &mut Rng, n: u32) -> (Prog, PersonalityName, [bool; 2]) {
    let prog = Prog { bad: 1, ..fixed(rng, 1, 15) };
    (prog, if n / 8 % 2 == 0 { PersonalityName::of(b"nobody") } else { NAME }, [true, true])
}
fn as_line(programs: u32, embedders: u32, make: fn(&mut Rng, u32) -> (Prog, PersonalityName, [bool; 2]), rng: &mut Rng) -> Plan {
    let mut p = policy(rng);
    p.seed = p.seed / 3 * 3 + 1; // `stop` after all is over
    Plan { cpus: env("CPUS", 2) as u32, free: 32 << 20, policy: p, programs, embedders, make }
}
#[test]
fn line_first() { runs("the_first_line", |_, r| as_line(1, 1, hello, r)) }
#[test]
fn line_side_by_side() { runs("many_programs_side_by_side", |_, r| as_line(800, 8, hello, r)) }
#[test]
fn line_never() { runs("many_programs_that_never_run", |_, r| as_line(3200, 8, never, r)) }
#[test]
fn line_pages() { runs("a_full_stream", |_, r| as_line(1, 1, pages, r)) }

fn two(rng: &mut Rng, _: u32) -> (Prog, PersonalityName, [bool; 2]) {
    let prog = Prog { both: 1, ..fixed(rng, 2, 15) };
    (prog, NAME, [true, true])
}
#[test]
fn no_streams() {
    runs("more streams than there are", |_, r| {
        let p = Policy { workers: 1, slow: 100, ..policy(r) };
        Plan { cpus: 2, free: 600 << 20, policy: p, programs: 3600, embedders: 8, make: two }
    })
}
#[test]
fn many_cpus() {
    runs("many CPUs", |_, r| {
        let p = Policy { workers: 3, parts: 30, refuse: 5, closes: 10, slow: 20, ..policy(r) };
        Plan { cpus: 5 + r.below(12) as u32, ..plan(r, p) }
    })
}
fn two_endless(rng: &mut Rng, n: u32) -> (Prog, PersonalityName, [bool; 2]) {
    let writes = if n < ENDLESS.load(Relaxed) as u32 { 400_000_000 } else { 1 };
    (fixed(rng, writes, 11), NAME, [true, false])
}
static ENDLESS: AtomicUsize = AtomicUsize::new(0);
#[test]
fn endless() {
    let n = env("ENDLESS", 2) as usize;
    ENDLESS.store(n, Relaxed);
    thread::spawn(|| {
        thread::sleep(Duration::from_secs(3));
        eprintln!("after 3 s: {} commands taken by the kernel", LAUNCHED.load(Relaxed));
        std::process::exit(9)
    });
    runs("endless", |_, r| as_line(200, 1, two_endless, r))
}
static LAUNCHED: AtomicUsize = AtomicUsize::new(0);

static DUP: AtomicBool = AtomicBool::new(false);
fn both_same(rng: &mut Rng, n: u32) -> (Prog, PersonalityName, [bool; 2]) {
    let (prog, ..) = any(rng, n);
    (Prog { child: 0, bad: 0, both: 1, ..prog }, NAME, [true, true])
}
#[test]
fn same_offer() {
    DUP.store(true, Relaxed);
    runs("the same offer twice", |_, r| {
        let p = Policy { workers: 3, parts: 30, slow: 20, ..policy(r) };
        Plan { make: both_same, ..plan(r, p) }
    })
}
