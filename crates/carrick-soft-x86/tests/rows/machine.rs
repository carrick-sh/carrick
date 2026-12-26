//! What the engine needs from somebody who uses it: memory, a thread for each CPU, and a way to stop them.
use crate::{BLOB, SH, at, shared};
use carrick_machine::GuestRam;
use carrick_soft::{SoftDomainHandle, block_cache::CHAIN_QUANTUM};
use carrick_soft_x86::{
    ApicCluster, ApicNode, DescriptorTablePtr, ExtentRecord, ExtentTable, FrameGpa, GuestCpuidView,
    LinearPlacement, OwnerGeneration, RootGpa, SoftMachine, SoftMachineExit, SoftMmuMemory,
    SoftSegment, SoftVcpuSeat, reg,
};
use carrick_wire::{Gpa, Racy};
use std::{
    fmt::Write as _,
    hint,
    ptr::NonNull,
    sync::{
        Arc, Barrier, Mutex, RwLock,
        atomic::{
            AtomicBool, AtomicU32, AtomicU64,
            Ordering::{Relaxed, SeqCst},
        },
        mpsc::{RecvTimeoutError, channel},
    },
    thread,
    time::{Duration, Instant},
};

/// Whoever hasn't finished a round for this long never will. A round takes microseconds, and beside a load
/// some milliseconds.
const STUCK: Duration = Duration::from_secs(10);
/// No row takes nearly as long.
pub const LIMIT: Duration = Duration::from_secs(120);

const RAM: u64 = 64 << 20;
pub const PML4: u64 = 0x1000;
/// The first table of a second space. It has the page behind [`D0`] at `DATA`, and everything else as the first one.
pub const OTHER: u64 = 0x5_0000;
const GDT: u64 = 0x8000;
const IDT: u64 = 0x9000;
/// CPU 0's stack begins below this, and each next one's a page higher.
const STACK: u64 = 0xb000;
/// One for each CPU, 256 bytes apart. It says where the frame of interrupt 0x42 goes: below [`FRAME`].
const TSS: u64 = 0xe000;
const FRAME: u64 = 0x4_6000;
/// The page that the guest finds at `DATA`, first of two.
pub const D0: u64 = 0x3_2000;
const POOL: u64 = 0x40_0000;
const LAPIC: u64 = 0xfee0_0000;
const POISON: u32 = 0xdead_0000;
const GEN: OwnerGeneration = OwnerGeneration::FIRST;

pub struct Ram(GuestRam);
impl Ram {
    pub fn new() -> Ram {
        Ram(GuestRam::new(Gpa(0), RAM).unwrap())
    }
    pub fn word(&self, at: u64) -> &AtomicU32 {
        self.0.bytes(Gpa(at), 4).unwrap().view(0).unwrap()
    }
    pub fn put(&self, at: u64, value: u64) {
        let all = self.0.bytes(Gpa(at), 8).unwrap();
        all.write(0, &value).unwrap();
    }
    /// The code, its page tables, and a function that returns 0 wherever a row calls one.
    pub fn load(&self, cpus: usize) {
        unsafe extern "C" {
            static guest_start: u8;
        }
        let len = at!(guest_end) - BLOB;
        assert!(len <= 0x1_0000, "the guest runs into what comes after it");
        // SAFETY: these bytes are the guest's code in this program. Nobody writes there.
        let code = unsafe { Racy::new(NonNull::from(&guest_start), usize::try_from(len).unwrap()) };
        code.move_to(&self.0.bytes(Gpa(BLOB), len).unwrap());
        // The first MiB is where it is. Then the window with CODE and DATA, the pool of fresh pages, and at
        // the end of 4 GiB the interrupt controller.
        self.put(PML4, 0x2000 | 3);
        self.put(0x2000, 0x3000 | 3);
        self.put(0x2000 + 3 * 8, 0x6000 | 3);
        self.put(0x3000, 0x4000 | 3);
        self.put(0x3008, 0x5000 | 3);
        for page in 0..256 {
            self.put(0x4000 + page * 8, (page << 12) | 3);
        }
        for big in (POOL >> 21)..(RAM >> 21) {
            let table = 0x10_0000 + big * 4096;
            self.put(0x3000 + big * 8, table | 3);
            for page in 0..512 {
                let at = (big << 21) | (page << 12);
                self.put(table + page * 8, at | 3);
                // Keep block planning in the page for 50 instructions (within max_block_insns = 64)
                // so a concurrent store meets a half-planned block reliably even on a heavily loaded host.
                self.returns_padded(at + 0x43, 0, 48);
            }
        }
        self.put(0x5000, 0x3_0000 | 3);
        self.put(0x5008, D0 | 3);
        for (table, like) in [(0, PML4), (1, 0x2000), (2, 0x3000)] {
            for entry in (0..4096).step_by(8) {
                let value = self.0.bytes(Gpa(like + entry), 8).unwrap().read(0).unwrap();
                self.put(OTHER + table * 0x1000 + entry, value);
            }
        }
        self.put(OTHER, (OTHER + 0x1000) | 3);
        self.put(OTHER + 0x1000, (OTHER + 0x2000) | 3);
        self.put(OTHER + 0x2008, (OTHER + 0x3000) | 3);
        self.put(OTHER + 0x3000, 0x3_0000 | 3);
        self.put(OTHER + 0x3008, (D0 + 0x1000) | 3);
        self.put(0x6000 + ((LAPIC >> 21) & 0x1ff) * 8, 0x7000 | 3);
        // Present, writable, and not to be cached.
        self.put(0x7000 + ((LAPIC >> 12) & 0x1ff) * 8, LAPIC | 0x1b);
        self.put(GDT + 8, 0x00af_9b00_0000_ffff);
        self.put(GDT + 16, 0x00cf_9300_0000_ffff);
        for vector in 0..256 {
            let (to, stack) = match vector {
                14 => (at!(isr_pf), 0),
                0x41 => (at!(isr_ipi), 0),
                0x42 => (at!(isr_frame), 1),
                _ => (at!(isr_panic), 0),
            };
            let gate = (to & 0xffff) | 8 << 16 | (0x8e00 | stack) << 32 | (to >> 16) << 48;
            self.put(IDT + vector * 16, gate);
            self.put(IDT + vector * 16 + 8, to >> 32);
        }
        for cpu in 0..cpus as u64 {
            self.put(TSS + cpu * 0x100 + 36, FRAME);
        }
        for page in [
            0x3_0000, 0x3_1000, 0x3_4000, 0x3_5000, 0x3_6000, 0x3_8000, 0x3_9000, 0x3_a000,
        ] {
            self.returns(page + 0x43, 0);
            self.returns(page + 0x143, 0);
        }
        self.word(SH + shared::NCPU).store(cpus as u32, Relaxed);
    }
    /// `mov $n, %eax; ret`.
    fn returns(&self, at: u64, n: u32) {
        self.returns_padded(at, n, 0);
    }
    /// `mov $n, %eax`, followed by `nops` single-byte `nop`s, then `ret`.
    fn returns_padded(&self, at: u64, n: u32, nops: usize) {
        let len = (6 + nops) as u64;
        let all = self.0.bytes(Gpa(at), len).unwrap();
        all.write(0, &0xb8u8).unwrap();
        all.write(1, &n).unwrap();
        for i in 0..nops {
            all.write(5 + i, &0x90u8).unwrap();
        }
        all.write(5 + nops, &0xc3u8).unwrap();
    }
}

struct Vm {
    ram: Ram,
    place: LinearPlacement,
    extents: RwLock<ExtentTable>,
    domain: SoftDomainHandle,
}
#[derive(Clone)]
struct Memory(Arc<Vm>);

fn data_frame() -> ExtentRecord {
    ExtentRecord::new(FrameGpa::new(D0), 0x1000, GEN)
}

// SAFETY: `Vm` has the RAM for as long as any CPU has the `Vm`. The guest writes its page tables only with
// aligned stores of 8 bytes.
unsafe impl SoftMmuMemory for Memory {
    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R {
        f(&self.0.place)
    }
    fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R {
        f(&self.0.extents.read().unwrap())
    }
    fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R {
        f(&mut self.0.extents.write().unwrap())
    }
    fn is_seat_member(&self, seat: &SoftVcpuSeat) -> bool {
        self.0.domain.is_member(seat)
    }
}

/// Which engine-counted moment a row looks for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Moment {
    /// A page changed while one of the CPUs was in the middle of a block from it.
    CutShort,
    /// One of the CPUs wanted to translate a page while another one was still making it into code.
    HalfWay,
}

/// What a row wants from its machine.
pub struct Run<'a> {
    /// Where each CPU begins.
    pub cpus: &'a [u64],
    /// The host takes the data page away up to `rounds` times, stopping once it has met the CPU `want` times (if `want > 0`).
    pub host_retires: Option<(u32, u32)>,
    /// If the engine counts this row's moment, stop the machine once it has come `want` times (if `want > 0`).
    pub moment: Option<(Moment, u32)>,
    /// Counts of wrong answers. The first one ends the row.
    pub must_be_0: &'a [u64],
    /// How long this machine may run.
    pub limit: Duration,
}
pub struct End {
    /// Why it didn't come to its end, if it didn't.
    pub why: Option<String>,
    /// That was only the time. Nothing was wrong, every CPU still got on, and all came back.
    pub too_slow: bool,
    pub moments: Moments,
    pub took: Duration,
    pub note: String,
}
/// What the guest can't see, so the engine counts it.
#[derive(Clone, Copy, Default)]
pub struct Moments {
    /// A page changed while one of the CPUs was in the middle of a block from it.
    pub cut_short: u32,
    /// One of the CPUs wanted to translate a page while another one was still making it into code.
    pub half_way: u32,
}
/// What the CPUs' threads share with the watchdog.
struct Watch {
    /// The kick that they look at between blocks.
    stop: AtomicBool,
    /// Where each was when it last left translated code.
    at: [AtomicU64; 3],
    /// Moments counted across all CPUs so far, for rows where the engine counts them.
    met: AtomicU32,
    nodes: Mutex<Vec<Arc<ApicNode>>>,
}

pub struct Machine {
    memory: Memory,
}
/// Gives this thread its own share of the host's logical CPUs, so that no two of a machine's CPUs are ever on the same one.
/// If there are fewer than `shares` it changes nothing. Two of them may still be threads of one core.
///
/// The scheduler wouldn't see to it. Beside a load, three threads on one CPU and two on each other one are as even as it
/// gets, so it may leave both of a machine's on one for minutes. They never meet then.
fn stay_apart(share: usize, shares: usize) {
    // SAFETY: it's a list of bits, and none of them need be set.
    let [mut all, mut mine]: [libc::cpu_set_t; 2] = unsafe { std::mem::zeroed() };
    // SAFETY: 0 is this thread, and `all` is as long as we say.
    let got = unsafe { libc::sched_getaffinity(0, size_of_val(&all), &raw mut all) };
    assert_eq!(got, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: a set has a bit for each of these.
    let host = (0..libc::CPU_SETSIZE as usize).filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &all) });
    let host: Vec<usize> = host.collect();
    if host.len() < shares {
        return;
    }
    for &cpu in host.iter().skip(share).step_by(shares) {
        // SAFETY: as above.
        unsafe { libc::CPU_SET(cpu, &mut mine) };
    }
    // SAFETY: as for asking.
    let set = unsafe { libc::sched_setaffinity(0, size_of_val(&mine), &raw const mine) };
    assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
}

impl Machine {
    pub fn new(ram: Ram) -> Machine {
        let mut extents = ExtentTable::new();
        for (from, to) in [(0, D0), (D0 + 0x1000, RAM)] {
            assert!(extents.install(ExtentRecord::new(FrameGpa::new(from), to - from, GEN)));
        }
        assert!(extents.install(data_frame()));
        for table in [PML4, OTHER] {
            let root = RootGpa::page_aligned(FrameGpa::new(table)).unwrap();
            assert!(extents.set_root_generation(root, GEN));
        }
        let (base, len) = ram.0.mapping();
        // SAFETY: `Vm` keeps the RAM.
        let place = unsafe { LinearPlacement::with_x86_defaults(base.as_ptr().addr(), len) };
        let domain = extents.domain_handle();
        let memory = Memory(Arc::new(Vm {
            ram,
            place: place.unwrap(),
            extents: RwLock::new(extents),
            domain,
        }));
        Machine { memory }
    }
    pub fn ram(&self) -> &Ram {
        &self.memory.0.ram
    }

    /// A CPU as the guest's first instruction finds it.
    fn cpu(&self, cluster: &Arc<ApicCluster>, id: usize, entry: u64) -> SoftMachine<Memory> {
        let cpuid = GuestCpuidView::default().with_apic_id(id as u8);
        let mut cpu = SoftMachine::new(self.memory.clone(), Box::new(cpuid)).unwrap();
        cpu.attach_apic_cluster(cluster.clone());
        let ctx = cpu.context_mut();
        ctx.cr3 = PML4;
        ctx.xcr0 = 7;
        ctx.gdtr = DescriptorTablePtr::new(23, GDT);
        ctx.idtr = DescriptorTablePtr::new(0xfff, IDT);
        ctx.tr = SoftSegment::tss64_busy(24, TSS + id as u64 * 0x100, 0x67);
        ctx.gpr[reg::RSP] = STACK + 0x1000 * id as u64;
        ctx.gpr[reg::RSI] = LAPIC;
        ctx.gpr[reg::RDI] = SH;
        ctx.gpr[reg::R11] = SH + shared::PROGRESS + 64 * id as u64;
        ctx.set_cpl(0);
        ctx.cs = SoftSegment::kernel_code64(8);
        ctx.ss = SoftSegment::kernel_data(16);
        ctx.rip = entry;
        cpu
    }

    /// Until every CPU is through, or one doesn't get on.
    pub fn run(&self, run: &Run<'_>) -> End {
        let cluster = Arc::new(ApicCluster::new());
        let ready = Arc::new(Barrier::new(run.cpus.len() + 1));
        let watch = Arc::new(Watch {
            stop: AtomicBool::new(false),
            at: [const { AtomicU64::new(0) }; 3],
            met: AtomicU32::new(0),
            nodes: Mutex::new(Vec::new()),
        });
        let (tell, news) = channel();
        // Whoever takes frames away is one more that the CPU must meet.
        let shares = run.cpus.len() + usize::from(run.host_retires.is_some());
        for (id, &entry) in run.cpus.iter().enumerate() {
            let (watch, ready, tell, vm) = (
                watch.clone(),
                ready.clone(),
                tell.clone(),
                self.memory.0.clone(),
            );
            let mut cpu = self.cpu(&cluster, id, entry);
            watch.nodes.lock().unwrap().push(cpu.apic_node());
            let leaves_often = run.host_retires.is_some();
            let moment = run.moment;
            thread::spawn(move || {
                stay_apart(id, shares);
                ready.wait();
                let enough = vm.ram.word(SH + shared::ENOUGH);
                let end = run_cpu(&mut cpu, id, &watch, leaves_often, moment, enough);
                let c = cpu.cpu();
                let note = format!(
                    " [CPU {id}: {} blocks made, {} cut short, {} pages found half way, {} entered, {} by a link]",
                    c.translation_count(),
                    c.context().moved_under_a_block(),
                    c.context().found_half_way(),
                    c.dispatch_count(),
                    c.chained_block_count()
                );
                let moments = Moments {
                    cut_short: c.context().moved_under_a_block().try_into().unwrap(),
                    half_way: c.context().found_half_way().try_into().unwrap(),
                };
                // The watchdog may have given up on us.
                let _ = tell.send((id, end, note, moments));
            });
        }
        ready.wait();
        let start = Instant::now();
        if let Some((times, want)) = run.host_retires {
            let (mut memory, watch) = (self.memory.clone(), watch.clone());
            thread::spawn(move || {
                stay_apart(shares - 1, shares);
                retire_frames(&mut memory, times, want, &watch.stop)
            });
        }

        let mut note = String::new();
        let mut why: Option<String> = None;
        let mut too_slow = false;
        let mut moments = Moments::default();
        let mut out = vec![true; run.cpus.len()];
        let progress = |id: usize| {
            let at = SH + shared::PROGRESS + 64 * id as u64;
            self.ram().word(at).load(Relaxed)
        };
        let mut seen: Vec<(u32, Instant)> = (0..run.cpus.len())
            .map(|id| (progress(id), start))
            .collect();
        let limit = run.limit;
        let mut give_up = start + limit;
        // Where each was when the time was over.
        let mut late: Option<Vec<u32>> = None;
        while out.contains(&true) {
            match news.recv_timeout(Duration::from_millis(50)) {
                Ok((id, end, said, its)) => {
                    out[id] = false;
                    moments.cut_short += its.cut_short;
                    moments.half_way += its.half_way;
                    note += &said;
                    if let Err(reason) = end {
                        why.get_or_insert(format!("CPU {id} {reason}"));
                        // The others wait for it.
                        watch.kick();
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    why.get_or_insert("a CPU's thread panicked".to_owned());
                    break;
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            let now = Instant::now();
            for (id, (count, since)) in seen.iter_mut().enumerate() {
                if progress(id) != *count || !out[id] {
                    (*count, *since) = (progress(id), now);
                }
            }
            let mut wrong = run.must_be_0.iter().map(|&at| self.ram().word(SH + at));
            if why.is_none() && wrong.any(|count| count.load(Relaxed) != 0) {
                why = Some("one wrong answer is enough".to_owned());
                give_up = now + STUCK;
                watch.kick();
            }
            if why.is_none() && late.is_none() && now > give_up {
                late = Some((0..out.len()).map(progress).collect());
                give_up = now + 2 * STUCK;
            }
            // Too slow, or does one hang? That shows only when each has got on once more, or one hasn't for so long.
            let all_get_on = (late.as_ref())
                .is_some_and(|then| (0..out.len()).all(|id| !out[id] || progress(id) != then[id]));
            let stuck = seen.iter().position(|(_, since)| now - *since > STUCK);
            if why.is_none() && (stuck.is_some() || all_get_on) {
                let mut story = match stuck {
                    Some(id) => format!("CPU {id} got no further for {STUCK:?}"),
                    None => format!("it wasn't over after {limit:?}"),
                };
                for (id, at) in watch.at.iter().enumerate().take(run.cpus.len()) {
                    let at = at.load(Relaxed).wrapping_sub(run.cpus[id]) as i64;
                    let _ = write!(
                        story,
                        "; CPU {id} is {at:#x} after its label, in round {}",
                        progress(id)
                    );
                }
                why = Some(story);
                too_slow = stuck.is_none();
                give_up = now + STUCK;
                watch.kick();
            } else if why.is_some() && now > give_up {
                let who: Vec<_> = (0..out.len()).filter(|&id| out[id]).collect();
                why = why.map(|w| w + &format!("; CPUs {who:?} never came back"));
                break;
            }
        }
        // It may have come to its end just after the time.
        if late.is_some() && why.is_none() {
            why = Some(format!("it wasn't over after {limit:?}"));
            too_slow = true;
        }
        let mut wrong = run.must_be_0.iter().map(|&at| self.ram().word(SH + at));
        too_slow &= !out.contains(&true) && wrong.all(|count| count.load(Relaxed) == 0);
        End {
            why,
            too_slow,
            moments,
            took: start.elapsed(),
            note,
        }
    }

    /// Enters a CPU that has been kicked already. How many blocks did it run, and did it move?
    pub fn enter_kicked(&self, entry: u64) -> (u64, bool) {
        let mut cpu = self.cpu(&Arc::new(ApicCluster::new()), 0, entry);
        cpu.apic_node().kick();
        let mut session = cpu.running();
        let launch = session
            .run_chain(CHAIN_QUANTUM, &|| true, |_, _| {})
            .unwrap();
        (launch.blocks, session.context().rip != entry)
    }
}

impl Watch {
    fn kick(&self) {
        self.stop.store(true, SeqCst);
        for node in &*self.nodes.lock().unwrap() {
            node.kick();
        }
    }
}

fn run_cpu(
    cpu: &mut SoftMachine<Memory>,
    id: usize,
    watch: &Watch,
    leaves_often: bool,
    moment: Option<(Moment, u32)>,
    enough: &AtomicU32,
) -> Result<(), String> {
    let kicked = || watch.stop.load(SeqCst);
    let mut last = 0u32;
    for turn in 1usize.. {
        // If the host takes pages away, it must also meet a CPU that is just coming in.
        let launches = if leaves_often {
            turn % 7 + 1
        } else {
            usize::MAX
        };
        if leaves_often {
            (0..turn % 5 * 200).for_each(|_| hint::spin_loop());
        }
        let mut session = cpu.running();
        for _ in 0..launches {
            let launch = session.run_chain(CHAIN_QUANTUM, &kicked, |_, _| {});
            watch.at[id].store(session.context().rip, Relaxed);
            if let Some((kind, need)) = moment
                && need > 0
            {
                let now = match kind {
                    Moment::CutShort => session.context().moved_under_a_block(),
                    Moment::HalfWay => session.context().found_half_way(),
                };
                let now = u32::try_from(now).unwrap();
                if now > last {
                    let delta = now - last;
                    last = now;
                    if watch.met.fetch_add(delta, Relaxed) + delta >= need {
                        enough.store(1, SeqCst);
                    }
                }
            }
            match launch.map(|l| l.exit) {
                Ok(None) if kicked() => return Err("was kicked".to_owned()),
                Ok(None) => {}
                Ok(Some(SoftMachineExit::IoOut { port: 0xf4, .. })) => return Ok(()),
                Ok(Some(SoftMachineExit::IoOut { port: 0xf5, .. })) => {
                    return Err("took a fault that nobody expected".to_owned());
                }
                other => return Err(format!("left with {other:?}")),
            }
        }
    }
    unreachable!()
}

/// Takes the data page away from the guest while it runs, uses it for something else, and gives it back.
/// Stops early once the host has met the CPU in the middle of a block `want` times (when `want > 0`).
fn retire_frames(memory: &mut Memory, times: u32, want: u32, stop: &AtomicBool) {
    let vm = memory.0.clone();
    let (value, count) = (vm.ram.word(D0), vm.ram.word(D0 + 8));
    let mut met_total = 0u32;
    for round in 0..times {
        let seen = count.load(SeqCst);
        while count.load(SeqCst) == seen && !stop.load(SeqCst) {
            hint::spin_loop();
        }
        if stop.load(SeqCst) {
            break;
        }
        (0..round * 97 % 1024).for_each(|_| hint::spin_loop());
        let taken = memory.with_extents_mut(|e| e.remove(FrameGpa::new(D0), None));
        let mut pending = taken.unwrap().unwrap().pending;
        let mut met = false;
        let done = loop {
            match pending.try_complete() {
                Ok(done) => break done,
                // The CPU is in the middle of a block.
                Err(not_yet) => pending = not_yet,
            }
            met = true;
            hint::spin_loop();
        };
        if met {
            met_total += 1;
            vm.ram.word(SH + shared::MET).fetch_add(1, SeqCst);
        }
        // Now it's ours.
        let before = count.load(SeqCst);
        value.store(POISON, SeqCst);
        (0..300).for_each(|_| hint::spin_loop());
        if count.load(SeqCst) != before {
            vm.ram.word(SH + shared::FAIL_C).fetch_add(1, SeqCst);
        }
        value.store(1, SeqCst);
        memory.with_extents_mut(|e| {
            e.reclaim(&done);
            assert!(e.install(data_frame()));
        });
        if want > 0 && met_total >= want {
            break;
        }
    }
    vm.ram.word(SH + shared::DONE).store(1, SeqCst);
}
