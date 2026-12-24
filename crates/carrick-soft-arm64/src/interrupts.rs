//! The part of the interrupt controller that lies in guest memory: a GICv3's distributor, and a redistributor for each
//! CPU (Arm IHI 0069H, 12.9 to 12.11). The other part, which each CPU has for itself, is `gic`.
//!
//! It knows the registers that a kernel needs to turn interrupts on, for one security state and group 1. Any other one
//! stops the machine, which then says where it is. So nobody takes a register that does nothing for one that works.
//!
//! What a CPU changes here holds for another one when that one next looks, and it is told to look at once. An interrupt
//! goes straight to the door of the CPU that it is for.
use crate::dispatch::RunControl;
use crate::gic::{GicCpuInterface, INTERRUPTS, PRIVATE};
use carrick_machine::CpuId;
use carrick_wire::wrong;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::Thread;

/// Where the distributor is.
pub const DISTRIBUTOR: u64 = 0x0800_0000;
/// Where the first redistributor is. The next CPU's follows after [`STRIDE`].
pub const REDISTRIBUTORS: u64 = 0x0a00_0000;
/// The interrupt that the host raises for CPU 0. The next CPU has the next number.
pub const HOST_INTERRUPT: u32 = 64;
const _: () = assert!(HOST_INTERRUPT as usize + carrick_wire::MAX_CPUS <= INTERRUPTS);

const DISTRIBUTOR_LEN: u64 = 0x1_0000;
/// Each redistributor is two frames of 64 KiB. The second has the CPU's private interrupts.
const STRIDE: u64 = 0x2_0000;
const PRIVATE_FRAME: u64 = 0x1_0000;

/// `GICD_CTLR`: affinity routing, which is always on, and group 1.
const ROUTING: u64 = 1 << 4;
const GROUP_1: u64 = 1 << 1;
/// `GICR_WAKER`: the guest asks for sleep with the first, and the answer is in the second.
const ASKS_FOR_SLEEP: u64 = 1 << 1;
const SLEEPS: u64 = 1 << 2;

/// A CPU's address in the controller, as `MPIDR_EL1` has it. One message there reaches 16 CPUs, so each 16 share the
/// second level.
pub fn affinity(cpu: CpuId) -> u64 {
    let id = u64::from(cpu.0);
    (id / 16) << 8 | (id % 16)
}

/// What there is for each interrupt.
#[derive(Clone)]
struct Bank {
    /// One bit for each: is it in group 1?
    group: u128,
    enabled: u128,
    priority: [u8; INTERRUPTS],
    /// Two bits for each. Whatever they say, an interrupt comes once for each time that it is raised.
    trigger: [u32; INTERRUPTS / 16],
}
impl Bank {
    const NEW: Bank = Bank {
        group: 0,
        enabled: 0,
        priority: [0; INTERRUPTS],
        trigger: [0; INTERRUPTS / 16],
    };
}

/// One register of a bank, 32 bits wide.
#[derive(Clone, Copy)]
enum Banked {
    Group(usize),
    Enable(usize),
    Priority(usize),
    Trigger(usize),
}
impl Banked {
    /// `first` is the first interrupt that this frame has, and `end` the one after its last.
    fn at(offset: u64, first: usize, end: usize) -> Option<Banked> {
        let offset = usize::try_from(offset)
            .ok()
            .filter(|at| at.is_multiple_of(4))?;
        let (register, bits) = match offset {
            0x80..0x100 => (Banked::Group((offset - 0x80) / 4), 1),
            0x100..0x180 => (Banked::Enable((offset - 0x100) / 4), 1),
            0x400..0x800 => (Banked::Priority(offset - 0x400), 8),
            0xc00..0xd00 => (Banked::Trigger((offset - 0xc00) / 4), 2),
            _ => return None,
        };
        let interrupt = match register {
            Banked::Group(n) | Banked::Enable(n) | Banked::Trigger(n) => n * (32 / bits),
            Banked::Priority(n) => n,
        };
        (first..end).contains(&interrupt).then_some(register)
    }
    fn read(self, bank: &Bank) -> u32 {
        match self {
            Banked::Group(n) => (bank.group >> (32 * n)) as u32,
            Banked::Enable(n) => (bank.enabled >> (32 * n)) as u32,
            Banked::Priority(n) => {
                (0..4).fold(0, |all, i| all | u32::from(bank.priority[n + i]) << (8 * i))
            }
            Banked::Trigger(n) => bank.trigger[n],
        }
    }
    fn write(self, bank: &mut Bank, value: u32) {
        let bits = |n: usize| u128::from(value) << (32 * n);
        match self {
            Banked::Group(n) => {
                bank.group = bank.group & !(u128::from(u32::MAX) << (32 * n)) | bits(n);
            }
            // Each bit that is set turns one on. The others say nothing.
            Banked::Enable(n) => bank.enabled |= bits(n),
            Banked::Priority(n) => {
                for i in 0..4 {
                    bank.priority[n + i] = (value >> (8 * i)) as u8;
                }
            }
            Banked::Trigger(n) => bank.trigger[n] = value,
        }
    }
}

struct Settings {
    /// Group 1 is on.
    on: bool,
    shared: Bank,
    /// `GICD_IROUTER<n>`: the affinity of the CPU that gets it.
    routes: [u64; INTERRUPTS],
    /// For each CPU: its private interrupts, and whether its redistributor sleeps.
    own: Vec<(Bank, bool)>,
}

/// Where whatever comes for a CPU arrives, and where the CPU sleeps.
#[derive(Default)]
pub struct Door {
    /// Ends the CPU's run.
    pub control: RunControl,
    /// One bit for each interrupt that has come and that the CPU hasn't seen.
    arrived: [AtomicU64; INTERRUPTS / 64],
    /// The CPU's thread, while there is one.
    thread: Mutex<Option<Thread>>,
}
impl Door {
    fn thread(&self) -> MutexGuard<'_, Option<Thread>> {
        self.thread.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// This thread runs the CPU from now on.
    pub fn sit(&self) {
        *self.thread() = Some(std::thread::current());
    }
    pub fn leave(&self) {
        *self.thread() = None;
    }
    /// If the CPU sleeps, it looks around once more. `unpark` is never lost: if the CPU is still on its way to sleep, it
    /// doesn't.
    pub fn wake(&self) {
        if wrong!(WakeWakesNobody) {
            return;
        }
        if let Some(thread) = &*self.thread() {
            thread.unpark();
        }
    }
    fn put(&self, interrupt: u32) {
        let place = interrupt as usize;
        self.arrived[place / 64].fetch_or(1 << (place % 64), SeqCst);
        self.control.request_reschedule();
        self.wake();
    }
}

/// See the top of this file.
pub struct Interrupts {
    settings: Mutex<Settings>,
    /// Goes up with every change to the settings.
    version: AtomicU64,
    doors: Box<[Door]>,
}
impl Interrupts {
    pub fn new(cpus: u32) -> Interrupts {
        Interrupts {
            settings: Mutex::new(Settings {
                on: false,
                shared: Bank::NEW,
                routes: [0; INTERRUPTS],
                own: (0..cpus).map(|_| (Bank::NEW, true)).collect(),
            }),
            version: AtomicU64::new(1),
            doors: (0..cpus).map(|_| Door::default()).collect(),
        }
    }
    fn settings(&self) -> MutexGuard<'_, Settings> {
        self.settings.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// # Panics
    /// If the machine has no such CPU.
    pub fn door(&self, cpu: CpuId) -> &Door {
        self.doors.get(cpu.0 as usize).unwrap_or_else(|| {
            panic!(
                "CPU {} does not exist (machine has {} CPUs)",
                cpu.0,
                self.doors.len()
            )
        })
    }
    pub fn cpus(&self) -> usize {
        self.doors.len()
    }
    fn cpu_at(&self, address: u64) -> Option<CpuId> {
        let mut all = (0..).map(CpuId).take(self.doors.len());
        all.find(|&cpu| affinity(cpu) == address)
    }

    /// The host raises `cpu`'s interrupt. If the guest hasn't turned it on, nothing happens.
    ///
    /// # Panics
    /// If the machine has no such CPU.
    pub fn from_the_host(&self, cpu: CpuId) {
        self.door(cpu);
        let interrupt = HOST_INTERRUPT + cpu.0;
        let settings = self.settings();
        let bit = 1 << interrupt;
        if !settings.on || settings.shared.group & settings.shared.enabled & bit == 0 {
            return;
        }
        let to = self.cpu_at(settings.routes[interrupt as usize]);
        drop(settings);
        if let Some(to) = to {
            self.door(to).put(interrupt);
        }
    }
    /// `from` has written `value` to `ICC_SGI1R_EL1`. Its own interrupt, if it meant itself too, is there already.
    pub fn from_a_cpu(&self, from: CpuId, value: u64) {
        for to in (0..).map(CpuId).take(self.doors.len()) {
            let sent = GicCpuInterface::sgi_for(value, affinity(from), affinity(to));
            if let Some(interrupt) = sent.filter(|_| to != from) {
                self.door(to).put(interrupt);
            }
        }
    }

    /// `cpu` takes in what has come for it. `seen` is the version of the settings that it knows.
    pub fn collect(&self, cpu: CpuId, seen: &mut u64, gic: &mut GicCpuInterface) {
        let version = self.version.load(SeqCst);
        if version != *seen {
            *seen = version;
            let settings = self.settings();
            let own = &settings.own[cpu.0 as usize].0;
            // The two banks have different interrupts, so nothing is in both.
            let on = own.group & own.enabled | settings.shared.group & settings.shared.enabled;
            let mut priority = settings.shared.priority;
            priority[..PRIVATE].copy_from_slice(&own.priority[..PRIVATE]);
            gic.set_up(if settings.on { on } else { 0 }, priority);
        }
        for (place, word) in self.door(cpu).arrived.iter().enumerate() {
            let mut new = word.swap(0, SeqCst);
            while new != 0 {
                gic.set_pending(64 * place as u32 + new.trailing_zeros(), true);
                new &= new - 1;
            }
        }
    }

    /// Is there a controller at this address at all?
    pub fn is_at(&self, at: u64) -> bool {
        let end = REDISTRIBUTORS + STRIDE * self.doors.len() as u64;
        (DISTRIBUTOR..DISTRIBUTOR + DISTRIBUTOR_LEN).contains(&at)
            || (REDISTRIBUTORS..end).contains(&at)
    }
    fn redistributor(&self, at: u64) -> Option<(CpuId, u64)> {
        let offset = at.checked_sub(REDISTRIBUTORS)?;
        let cpu = u32::try_from(offset / STRIDE).ok()?;
        ((cpu as usize) < self.doors.len()).then_some((CpuId(cpu), offset % STRIDE))
    }

    /// What a load of `len` bytes finds there. `None` if we know no such register.
    pub fn read(&self, at: u64, len: usize) -> Option<u64> {
        let settings = self.settings();
        if let Some((cpu, offset)) = self.redistributor(at) {
            let (bank, sleeps) = &settings.own[cpu.0 as usize];
            // `GICR_TYPER`: the CPU's address, its number, and whether it is the last one.
            let last = cpu.0 as usize + 1 == self.doors.len();
            let kind = affinity(cpu) << 32 | u64::from(cpu.0) << 8 | u64::from(last) << 4;
            return match (offset, len) {
                (0x8, 8) => Some(kind),
                (0x8, 4) => Some(kind & 0xffff_ffff),
                (0xc, 4) => Some(kind >> 32),
                (0x14, 4) => Some(if *sleeps { ASKS_FOR_SLEEP | SLEEPS } else { 0 }),
                (PRIVATE_FRAME.., 4) => Banked::at(offset - PRIVATE_FRAME, 0, PRIVATE)
                    .map(|register| register.read(bank).into()),
                _ => None,
            };
        }
        let offset = (at.checked_sub(DISTRIBUTOR)).filter(|&offset| offset < DISTRIBUTOR_LEN)?;
        match (offset, len) {
            (0, 4) => Some(ROUTING | if settings.on { GROUP_1 } else { 0 }),
            (_, 8) => route(offset).map(|interrupt| settings.routes[interrupt]),
            (_, 4) => Banked::at(offset, PRIVATE, INTERRUPTS)
                .map(|register| register.read(&settings.shared).into()),
            _ => None,
        }
    }
    /// A store. `None` if we know no such register, or not what the guest wants of it.
    pub fn write(&self, at: u64, len: usize, value: u64) -> Option<()> {
        let mut settings = self.settings();
        let settings = &mut *settings;
        if let Some((cpu, offset)) = self.redistributor(at) {
            let (bank, sleeps) = &mut settings.own[cpu.0 as usize];
            match (offset, len) {
                (0x14, 4) => *sleeps = value & ASKS_FOR_SLEEP != 0,
                (PRIVATE_FRAME.., 4) => {
                    Banked::at(offset - PRIVATE_FRAME, 0, PRIVATE)?.write(bank, value as u32);
                }
                _ => return None,
            }
        } else {
            let offset =
                (at.checked_sub(DISTRIBUTOR)).filter(|&offset| offset < DISTRIBUTOR_LEN)?;
            match (offset, len) {
                (0, 4) if value & !GROUP_1 == ROUTING => settings.on = value & GROUP_1 != 0,
                (_, 8) => settings.routes[route(offset)?] = value,
                (_, 4) => {
                    Banked::at(offset, PRIVATE, INTERRUPTS)?
                        .write(&mut settings.shared, value as u32);
                }
                _ => return None,
            }
        }
        self.version.fetch_add(1, SeqCst);
        for door in &self.doors {
            door.control.request_reschedule();
            door.wake();
        }
        Some(())
    }
}

/// Which interrupt a `GICD_IROUTER<n>` is for.
fn route(offset: u64) -> Option<usize> {
    let place = offset.checked_sub(0x6000)?;
    let interrupt = usize::try_from(place / 8).ok()?;
    (place.is_multiple_of(8) && (PRIVATE..INTERRUPTS).contains(&interrupt)).then_some(interrupt)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every interrupt of the host is on, and goes to CPU 0.
    fn on(cpus: u32) -> Interrupts {
        let all = Interrupts::new(cpus);
        write(&all, DISTRIBUTOR, ROUTING | GROUP_1);
        for word in [2, 3] {
            for register in [0x80, 0x100] {
                write(&all, DISTRIBUTOR + register + 4 * word, u32::MAX.into());
            }
        }
        all
    }
    fn write(all: &Interrupts, at: u64, value: u64) {
        assert_eq!(all.write(at, 4, value), Some(()), "{at:#x}");
    }
    /// What has come for the CPU since the last time.
    fn come(all: &Interrupts, cpu: u32) -> Vec<u32> {
        let mut gic = GicCpuInterface::default();
        all.collect(CpuId(cpu), &mut 0, &mut gic);
        let come = (0..INTERRUPTS as u32).filter(|&n| gic.is_latched(n));
        come.collect()
    }

    #[test]
    fn the_hosts_interrupt_goes_where_the_guest_sends_it() {
        let all = on(20);
        all.from_the_host(CpuId(17));
        assert_eq!((come(&all, 0), come(&all, 17)), (vec![81], vec![]));
        let route = DISTRIBUTOR + 0x6000 + 8 * 81;
        assert_eq!(all.write(route, 8, 1 << 8 | 1), Some(()));
        all.from_the_host(CpuId(17));
        assert!(all.door(CpuId(17)).control.requested());
        assert_eq!((come(&all, 0), come(&all, 17)), (vec![], vec![81]));
        assert_eq!(come(&all, 17), [], "it came once");
        // To nobody.
        assert_eq!(all.write(route, 8, 5 << 8), Some(()));
        all.from_the_host(CpuId(17));
        assert!((0..20).all(|cpu| come(&all, cpu).is_empty()));
    }
    #[test]
    fn nothing_comes_that_isnt_on() {
        let all = Interrupts::new(1);
        for (at, value) in [
            (DISTRIBUTOR, ROUTING | GROUP_1),
            (DISTRIBUTOR + 0x88, 1),
            (DISTRIBUTOR + 0x108, 1),
        ] {
            all.from_the_host(CpuId(0));
            assert_eq!(come(&all, 0), []);
            write(&all, at, value);
        }
        all.from_the_host(CpuId(0));
        assert_eq!(come(&all, 0), [HOST_INTERRUPT]);
    }
    /// Interrupt 9 to CPUs 16 and 17, which share the second level. One of them sends it.
    #[test]
    fn a_cpu_reaches_the_others_but_not_itself() {
        let all = on(20);
        all.from_a_cpu(CpuId(16), 9 << 24 | 1 << 16 | 0b11);
        let who: Vec<u32> = (0..20).filter(|&cpu| come(&all, cpu) == [9]).collect();
        assert_eq!(who, [17]);
    }
    #[test]
    fn each_cpu_has_its_own_private_registers() {
        let all = Interrupts::new(2);
        let frame = |cpu: u64| REDISTRIBUTORS + cpu * STRIDE;
        let priority = PRIVATE_FRAME + 0x400;
        write(&all, frame(1) + priority, 0x4433_2211);
        write(&all, frame(1) + 0x14, 0);
        let read = |cpu, offset| all.read(frame(cpu) + offset, 4);
        assert_eq!(
            (read(0, priority), read(1, priority)),
            (Some(0), Some(0x4433_2211))
        );
        assert_eq!(
            (read(0, 0x14), read(1, 0x14)),
            (Some(ASKS_FOR_SLEEP | SLEEPS), Some(0))
        );
        // Bit 4 of `GICR_TYPER` ends the guest's search.
        let last = [0, 1].map(|cpu| all.read(frame(cpu) + 8, 8).unwrap() >> 4 & 1);
        assert_eq!(last, [0, 1]);
    }
    /// The machine stops there, and says where.
    #[test]
    fn an_unknown_register_is_refused() {
        let all = Interrupts::new(1);
        for (at, len) in [
            // `GICD_ISPENDR`, half a register, one beside a register, the private part of the distributor, and past all.
            (DISTRIBUTOR + 0x200, 4),
            (DISTRIBUTOR + 0x88, 2),
            (DISTRIBUTOR + 0x8a, 4),
            (DISTRIBUTOR + 0x80, 4),
            (DISTRIBUTOR + 0x6000, 8),
            (REDISTRIBUTORS + PRIVATE_FRAME + 0x84, 4),
            (REDISTRIBUTORS + STRIDE, 4),
            (DISTRIBUTOR - 4, 4),
        ] {
            assert_eq!(all.read(at, len), None, "{at:#x}");
            assert_eq!(all.write(at, len, 0), None, "{at:#x}");
        }
        // No other way to route, and no other group.
        assert_eq!(all.write(DISTRIBUTOR, 4, GROUP_1), None);
        assert_eq!(all.write(DISTRIBUTOR, 4, ROUTING | 1), None);
    }
}
