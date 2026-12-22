//! Everything the engine needs from an embedder to run two CPUs: about sixty
//! lines. Nothing here comes from the old carrier.

use crate::*;
use carrick_softcpu_x86::*;
use carrick_softmmu::{SoftDomainHandle, block_cache::CHAIN_QUANTUM};
use std::sync::{Arc, Barrier, RwLock};

const GEN: OwnerGeneration = OwnerGeneration::FIRST;

struct Vm {
    place: LinearPlacement,
    extents: RwLock<ExtentTable>,
    domain: SoftDomainHandle,
    split_lock: AtomicBool,
    sabotage: Sabotage,
}
#[derive(Clone)]
struct Mem(Arc<Vm>);

fn data_frame() -> ExtentRecord {
    ExtentRecord::new(FrameGpa::new(D0), 0x1000, GEN)
}

impl Mem {
    fn new(ram: &Ram, sabotage: Sabotage) -> Self {
        let mut extents = ExtentTable::new().unwrap();
        for (from, to) in [(0, D0), (D0 + 0x1000, RAM as u64)] {
            assert!(extents.install(ExtentRecord::new(FrameGpa::new(from), to - from, GEN)));
        }
        assert!(extents.install(data_frame()));
        assert!(extents.set_root_generation(RootGpa::page_aligned(FrameGpa::new(PML4)).unwrap(), GEN));
        // SAFETY: `run` joins every CPU before the caller unmaps `ram`.
        let place = unsafe { LinearPlacement::with_x86_defaults(ram.0 as usize, RAM as u64) }.unwrap();
        let domain = extents.domain_handle();
        let extents = RwLock::new(extents);
        Self(Arc::new(Vm { place, extents, domain, split_lock: AtomicBool::new(false), sabotage }))
    }
}

// SAFETY: one live mapping for the whole run; the guest's page tables are only
// written with aligned 8-byte guest stores.
unsafe impl SoftMmuMemory for Mem {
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
    fn is_code_page(&self, frame: AuthenticatedGpa) -> bool {
        self.0.sabotage != Sabotage::BlindCode && self.with_extents(|e| e.is_code_page(frame))
    }
    fn acquire_split_lock(&self) {
        while self.0.sabotage != Sabotage::NoSplitLock && self.0.split_lock.swap(true, SeqCst) {
            std::thread::yield_now();
        }
    }
    fn release_split_lock(&self) {
        self.0.split_lock.store(false, SeqCst);
    }
}

fn machine(mem: Mem, cluster: Arc<ApicCluster>, id: usize, entry: u64) -> SoftMachine<Mem> {
    let cpuid = GuestCpuidView::default().with_apic_id(id as u8);
    let mut m = SoftMachine::new(mem, Box::new(cpuid)).unwrap();
    m.attach_apic_cluster(cluster);
    let ctx = m.context_mut();
    ctx.cr3 = PML4;
    ctx.gdtr = DescriptorTablePtr::new(23, GDT);
    ctx.idtr = DescriptorTablePtr::new(0xfff, IDT);
    ctx.gpr[reg::RSP] = 0xb000 + 0x1000 * id as u64;
    ctx.gpr[reg::RSI] = LAPIC;
    ctx.gpr[reg::RDI] = SH;
    ctx.set_cpl(0);
    ctx.cs = SoftSegment::kernel_code64(8);
    ctx.ss = SoftSegment::kernel_data(16);
    ctx.rip = entry;
    m
}

fn run_cpu(m: &mut SoftMachine<Mem>, stop: &AtomicBool, short_sessions: bool) -> End {
    let kicked = || stop.load(SeqCst);
    for turn in 1usize.. {
        // A short session leaves the machine (and parks its seat) every few
        // launches, so a retirement meets a CPU that is just entering.
        let launches = if short_sessions { turn % 7 + 1 } else { usize::MAX };
        if short_sessions {
            (0..turn % 5 * 200).for_each(|_| std::hint::spin_loop());
        }
        let mut session = m.running();
        for _ in 0..launches {
            match session.run_chain(CHAIN_QUANTUM, &kicked, |_, _| {}) {
                Ok(l) => match l.exit {
                    None => {}
                    Some(SoftMachineExit::IoOut { port: 0xf4, .. }) => return End::Done,
                    Some(SoftMachineExit::IoOut { port: 0xf5, .. }) => return End::Panic,
                    Some(other) => return End::Error(format!("{other:?}")),
                },
                Err(e) => return End::Error(format!("{e:?}")),
            }
            if m_fail(session.context().gpr[reg::RDI]) {
                carrick_softcpu_x86::cpu::SPIKE_TRACE.with_borrow(|t| t.iter().for_each(|l| eprintln!("{l}")));
                return End::Panic;
            }
            if kicked() {
                return End::Hang(session.context().rip);
            }
        }
    }
    unreachable!()
}

pub fn run(r: &Run) -> (Vec<End>, Duration, String) {
    FAILP.store(r.ram.u32(SH + 0x100) as *const _ as usize, SeqCst);
    let mem = Mem::new(r.ram, r.sabotage);
    let cluster = Arc::new(ApicCluster::new());
    let ready = Barrier::new(r.entries.len() + 1);
    std::thread::scope(|s| {
        let cpus: Vec<_> = r.entries.iter().enumerate().map(|(id, &entry)| {
            let (mem, cluster, ready) = (mem.clone(), Arc::clone(&cluster), &ready);
            s.spawn(move || {
                let mut m = machine(mem, cluster, id, entry);
                ready.wait();
                let end = run_cpu(&mut m, r.stop, r.retire != 0);
                let c = m.cpu();
                (end, format!("[translated={} dispatched={} chained={} code_epoch={}]", c.translation_count(),
                    c.dispatch_count(), c.chained_block_count(), m.context().code_epoch()))
            })
        }).collect();
        ready.wait();
        let start = Instant::now();
        let retired = if r.retire != 0 { retire_frames(&mem, r) } else { String::new() };
        let done: Vec<_> = cpus.into_iter().map(|c| c.join().unwrap()).collect();
        let time = start.elapsed();
        let (ends, notes): (Vec<_>, Vec<_>) = done.into_iter().unzip();
        (ends, time, format!("{retired}{}", notes.join(" ")))
    })
}

/// Take the data frame away from the running guest, reuse it, and give it
/// back. Once the retirement completes no guest store may land in it.
fn retire_frames(mem: &Mem, r: &Run) -> String {
    let (value, count) = (r.ram.u32(D0), r.ram.u32(D0 + 8));
    let (mut running, mut parked) = (0, 0);
    for round in 0..r.retire {
        let seen = count.load(SeqCst);
        while count.load(SeqCst) == seen && !r.stop.load(SeqCst) {
            std::hint::spin_loop();
        }
        (0..round * 97 % 1024).for_each(|_| std::hint::spin_loop());
        let taken = mem.0.extents.write().unwrap().remove(FrameGpa::new(D0), None).unwrap().unwrap();
        let mut pending = taken.pending;
        // Done at once: the CPU was outside its run loop. Otherwise it was
        // running and the host waits for its next block entry.
        let mut polls = 0;
        let mut wait = || loop {
            match pending.try_complete() {
                Ok(done) => return (done, polls),
                Err(p) => pending = p,
            }
            polls += 1;
            std::hint::spin_loop();
        };
        let reuse = || {
            let before = count.load(SeqCst);
            value.store(POISON, SeqCst);
            (0..300).for_each(|_| std::hint::spin_loop());
            if count.load(SeqCst) != before {
                r.ram.u32(SH + FAIL_C).fetch_add(1, SeqCst);
            }
        };
        let done = if r.sabotage == Sabotage::NoWait {
            reuse();
            wait()
        } else {
            let done = wait();
            reuse();
            done
        };
        let (done, polls) = done;
        *if polls == 0 { &mut parked } else { &mut running } += 1;
        value.store(1, SeqCst);
        let mut extents = mem.0.extents.write().unwrap();
        extents.reclaim(&done);
        assert!(extents.install(data_frame()));
    }
    r.ram.u32(SH + DONE).store(1, SeqCst);
    format!("running={running} parked={parked} ")
}

/// A kick that is already pending when the embedder enters the CPU.
pub fn kick_before_entry(entry: u64) {
    let ram = Ram::new();
    load_guest(&ram, 1, 1, false);
    let mut m = machine(Mem::new(&ram, Sabotage::None), Arc::new(ApicCluster::new()), 0, entry);
    m.apic_node().kick();
    let launch = m.running().run_chain(CHAIN_QUANTUM, &|| true, |_, _| {}).unwrap();
    println!("kicked before entry: ran {} block(s), rip {entry:#x} -> {:#x}", launch.blocks, m.context().rip);
}

pub static FAILP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
fn m_fail(_: u64) -> bool {
    let p = FAILP.load(SeqCst) as *const std::sync::atomic::AtomicU32;
    unsafe { (*p).load(SeqCst) != 0 }
}
