//! One CPU, on its thread.
use crate::{
    Kvm,
    calls::{ioctl, request},
    leave::{HostCpu, Stays, leave},
};
use carrick_machine::{
    BackendFault, Cpu, CpuError, CpuId, EntryState, HaltCode, HostTicks, LooksAtCpus, RegisterFile,
    Sealed, Seat, Seated, Stop,
};
use carrick_wire::{
    Cursor,
    image::Soon,
    wrong,
    x86::{
        DOORBELL_PORT, HALT_PORT, HOST_VECTOR, NEVER_BRINGS, SOON_PORT, START_CODE, START_DATA,
        register,
    },
};
use kvm_bindings::{
    KVM_CAP_ENFORCE_PV_FEATURE_CPUID, KVM_MP_STATE_HALTED, KVM_MP_STATE_RUNNABLE,
    KVM_VCPU_TSC_CTRL, KVM_VCPU_TSC_OFFSET, kvm_device_attr, kvm_enable_cap, kvm_mp_state,
    kvm_pre_fault_memory, kvm_regs, kvm_segment, kvm_sregs,
};
use kvm_ioctls::{VcpuExit, VcpuFd};
use std::{
    io,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};

/// Intel SDM Vol. 3C, "VM Instruction Error Numbers": VM entry with invalid control field(s).
/// On AWS nested KVM a host CPU can temporarily fail every VM entry with this reason without
/// running any guest instruction (#4436).
const INVALID_CONTROL_FIELDS: u64 = 7;
/// After so many refusals in a row the thread goes to another host CPU.
const LEAVE_AFTER: u32 = 4;
/// How long one CPU may keep getting refused before giving up.
const REFUSAL_LIMIT: Duration = Duration::from_secs(1);
/// If the refused `KVM_RUN` took longer than this, the guest ran or the thread was off its CPU,
/// so a new refusal stretch begins.
const STRETCH_GAP: Duration = Duration::from_millis(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KickState {
    None,
    Pending,
}

#[derive(Debug, PartialEq, Eq)]
enum EntryAction {
    EnterAgain { elsewhere: bool },
    Kicked,
    Broken(String),
}

/// Decides what to do after `KVM_EXIT_FAIL_ENTRY` without touching KVM.
#[derive(Default)]
struct EntryRefusals {
    /// How long it has been refused in all. What lies between two refusals counts too, but not if something else came between them.
    lasted: Duration,
    /// When the last one came. `None` if something else has come since.
    last: Option<Instant>,
    count: u64,
    host_cpus: Vec<HostCpu>,
    /// How often the thread went to another host CPU.
    moves: u64,
    /// Why it couldn't, the last time that it tried.
    stays: Option<Stays>,
    /// How many tries were over at once because of a signal, as a look sends one. The refusals weren't in a row then.
    interrupted: u64,
}
impl EntryRefusals {
    fn reset(&mut self) {
        *self = EntryRefusals::default();
    }
    /// A signal has ended a try to enter. If that was over at once, nobody knows whether the guest ran at all: with a signal that waits, KVM never gets
    /// so far. So it's no refusal, and no end of them either. Otherwise whoever looks often enough would keep a CPU alive that never gets in.
    fn interrupted(&mut self, try_started: Instant, now: Instant) {
        self.last = None;
        let ran = now.saturating_duration_since(try_started) > STRETCH_GAP;
        if ran || wrong!(ALookEndsTheRefusals) {
            return self.reset();
        }
        if !wrong!(WhatCameBetweenIsUnsaid) {
            self.interrupted = self.interrupted.saturating_add(1)
        }
    }
    fn decide(
        &mut self,
        reason: u64,
        host_cpu: HostCpu,
        kicked: KickState,
        try_started: Instant,
        now: Instant,
    ) -> EntryAction {
        if reason != INVALID_CONTROL_FIELDS {
            return EntryAction::Broken(format_fail_entry(reason, host_cpu));
        }
        if now.saturating_duration_since(try_started) > STRETCH_GAP {
            self.reset();
            self.last = Some(now);
        }
        // The first one, or the first after a look: then this try alone counts.
        let since = self.last.replace(now).unwrap_or(try_started);
        let more = now.saturating_duration_since(since);
        self.lasted = self.lasted.saturating_add(more);
        self.count = self.count.saturating_add(1);
        if !self.host_cpus.contains(&host_cpu) {
            self.host_cpus.push(host_cpu);
        }
        if kicked == KickState::Pending {
            return EntryAction::Kicked;
        }
        let elapsed = self.lasted;
        if elapsed >= REFUSAL_LIMIT {
            self.host_cpus.sort_unstable();
            return EntryAction::Broken(format!(
                "{}; refused {} times over {:?} on host CPUs {:?}; its thread went to another one {} times{}{}",
                format_fail_entry(reason, host_cpu),
                self.count,
                elapsed,
                self.host_cpus.iter().map(|cpu| cpu.0).collect::<Vec<_>>(),
                self.moves,
                self.stays
                    .as_ref()
                    .map(|why| format!(", because {why}"))
                    .unwrap_or_default(),
                match self.interrupted {
                    0 => String::new(),
                    n => format!("; {n} looks or other signals came between"),
                },
            ));
        }
        EntryAction::EnterAgain {
            elsewhere: self.count >= u64::from(LEAVE_AFTER),
        }
    }
    /// What came of it when the thread was to go.
    fn went(&mut self, to: Result<HostCpu, Stays>) {
        match to {
            Ok(_) => {
                self.moves = self.moves.saturating_add(1);
                self.stays = None;
            }
            Err(why) => self.stays = Some(why),
        }
    }
}

pub struct KvmCpu {
    // Drop `cpu` before `vm` so the vCPU descriptor closes before `GuestRam` can be unmapped.
    pub(crate) cpu: VcpuFd,
    vm: Arc<Kvm>,
    /// Which signals this thread blocked before it had a CPU.
    before: libc::sigset_t,
    seat: Seated,
}
impl KvmCpu {
    /// KVM can't destroy a CPU, so each seat has at most one for as long as the machine.
    pub(crate) fn new(vm: Arc<Kvm>, seat: Seat, entry: &EntryState) -> io::Result<KvmCpu> {
        let id = seat.id();
        let kick = vm
            .kicks
            .get(id.0 as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "CPU id out of range"))?;
        let cpu = vm.vm.create_vcpu(id.0.into())?;
        if vm
            .vm
            .check_extension_raw(KVM_CAP_ENFORCE_PV_FEATURE_CPUID.into())
            > 0
        {
            let enforce = kvm_enable_cap {
                cap: KVM_CAP_ENFORCE_PV_FEATURE_CPUID,
                args: [1, 0, 0, 0],
                ..Default::default()
            };
            cpu.enable_cap(&enforce)?;
        }
        cpu.set_cpuid2(&vm.leaves(id))?;
        set_registers(&cpu, id, entry)?;
        begin_counter(&cpu, id, vm.counter.began())?;
        // Every CPU starts at the entry. None waits for another to start it.
        cpu.set_mp_state(kvm_mp_state {
            mp_state: KVM_MP_STATE_RUNNABLE,
        })?;
        let before = kick.listen(&cpu)?;
        Ok(KvmCpu {
            cpu,
            vm,
            before,
            seat: seat.sit(),
        })
    }
}
/// Makes the CPU's counter 0 for the moment when the host's said `began`. All CPUs get the same, and none has run yet.
fn begin_counter(cpu: &VcpuFd, id: CpuId, began: HostTicks) -> io::Result<()> {
    // KVM adds this to the host's, and what is over 64 bits is lost.
    let mut offset = began.0.wrapping_neg();
    if wrong!(OnlyTheFirstCpuBegins) && id != CpuId(0) {
        offset = 0
    }
    if wrong!(TheOtherCpusAreAhead) && id != CpuId(0) {
        offset = offset.wrapping_add(100)
    }
    let mut attribute = kvm_device_attr {
        group: KVM_VCPU_TSC_CTRL,
        attr: KVM_VCPU_TSC_OFFSET.into(),
        addr: &raw const offset as u64,
        flags: 0,
    };
    if wrong!(KvmRefusesTheBeginning) {
        attribute.attr = u64::MAX
    }
    // SAFETY: KVM reads both during the call.
    let set = unsafe { ioctl(cpu, request::SET_DEVICE_ATTR, &raw const attribute) };
    if wrong!(ARefusedBeginningIsFine) {
        return Ok(());
    }
    set.map(|_| ()).map_err(|why| {
        let what = format!("KVM can't say when a CPU's counter begins: {why}");
        io::Error::new(why.kind(), what)
    })
}
/// `EFER.LMA`: the CPU is in 64-bit mode.
const LONG_MODE_ACTIVE: u64 = 1 << 10;

impl Cpu for KvmCpu {
    fn seat(&self) -> &Seated {
        &self.seat
    }
    fn run(&mut self, _: &Sealed) -> Stop {
        let id = self.seat.id();
        let kick = self.vm.kick_of(id);
        if kick.wanted() {
            return Stop::Kicked;
        }
        let mut refusals = EntryRefusals::default();
        loop {
            let try_started = Instant::now();
            let left = self.cpu.run();
            if !matches!(left, Ok(VcpuExit::FailEntry(..))) {
                self.vm.exits.fetch_add(1, Relaxed);
            }
            let why = match left {
                // Straight back in. KVM finishes the instruction only there, and a kick gets out
                // all the same, because its signal is still waiting.
                Ok(VcpuExit::IoOut(DOORBELL_PORT, _)) => {
                    refusals.reset();
                    self.vm.bell.ring(id);
                    continue;
                }
                Ok(VcpuExit::IoOut(HALT_PORT, code @ [_, _, _, _])) => {
                    let code = Cursor::new(code).take().expect("four bytes");
                    return Stop::Halted(HaltCode(code));
                }
                // Straight back in too.
                Ok(VcpuExit::IoOut(SOON_PORT, which @ [_, _, _, _])) => {
                    refusals.reset();
                    let which = Cursor::new(which).take().expect("four bytes");
                    match self.bring(which) {
                        Ok(()) => continue,
                        Err(why) => why,
                    }
                }
                // A write to an image ends here too. KVM would skip it and go on.
                Ok(VcpuExit::MmioWrite(at, bytes)) => {
                    format!("the guest wrote {bytes:x?} to {at:#x}, which isn't RAM")
                }
                Ok(VcpuExit::MmioRead(at, _)) => {
                    format!("the guest read {at:#x}, where there is nothing")
                }
                Ok(VcpuExit::FailEntry(reason, cpu)) => {
                    let cpu = HostCpu(cpu);
                    if reason == INVALID_CONTROL_FIELDS {
                        self.vm.entry_refusals.fetch_add(1, Relaxed);
                    }
                    let kicked = if kick.wanted() {
                        KickState::Pending
                    } else {
                        KickState::None
                    };
                    match refusals.decide(reason, cpu, kicked, try_started, Instant::now()) {
                        EntryAction::EnterAgain { elsewhere } => {
                            if elsewhere {
                                let to = leave(cpu, &refusals.host_cpus);
                                if to.is_ok() {
                                    self.vm.entry_moves.fetch_add(1, Relaxed);
                                } else {
                                    std::thread::yield_now();
                                }
                                refusals.went(to);
                            }
                            if kick.wanted() {
                                return Stop::Kicked;
                            }
                            continue;
                        }
                        EntryAction::Kicked => return Stop::Kicked,
                        EntryAction::Broken(why) => why,
                    }
                }
                Ok(VcpuExit::Shutdown) => match self.registers() {
                    Ok(_) => "Shutdown".into(),
                    Err(CpuError(lost)) => format!("Shutdown, and {lost}"),
                },
                Ok(other) => format!("{other:?}"),
                Err(why) if why.errno() == libc::EINTR => {
                    refusals.interrupted(try_started, Instant::now());
                    kick.take_signal();
                    // A look and a kick may have become one signal. So the answer comes first, and leaves `wanted` alone.
                    if !wrong!(ALookWaitsForTheKick) {
                        self.vm.answer(id, || self.sees());
                    }
                    if kick.wanted() {
                        return Stop::Kicked;
                    }
                    if wrong!(ALookWaitsForTheKick) {
                        self.vm.answer(id, || self.sees());
                    }
                    // A look, another signal, or a debugger. It has had its turn.
                    continue;
                }
                // The host's own page is gone, and only KVM hears of it: no signal comes to this process.
                Err(why) if why.errno() == libc::EFAULT && !wrong!(NobodySaysWhatIsGone) => {
                    format!("KVM_RUN: {why}. Perhaps an image was cut short while it was mapped")
                }
                Err(why) => format!("KVM_RUN: {why}"),
            };
            return Stop::Broken(BackendFault(why));
        }
    }
    fn registers(&mut self) -> Result<RegisterFile, CpuError> {
        let read = || -> io::Result<_> { Ok((self.cpu.get_regs()?, self.cpu.get_sregs()?)) };
        let (mut general, mut special) = read().map_err(CpuError)?;
        // Every CPU of ours starts in 64-bit mode, and no kernel of ours leaves it. But a fault that nobody handles
        // ends in a shutdown, and an AMD CPU has nothing to say about itself after that (APM volume 2, "Shutdown
        // Intercept"). So KVM resets it, and these numbers would be of nobody.
        if special.efer & LONG_MODE_ACTIVE == 0 {
            let lost = "KVM has reset this CPU, so its registers are lost";
            return Err(CpuError(io::Error::other(lost)));
        }
        let all = numbered(&mut general, &mut special).map(|(_, name, value)| (name, *value));
        let mut all = Vec::from(all);
        all.extend(self.interrupts().map_err(CpuError)?);
        Ok(RegisterFile(all))
    }
}
/// What came of a request to bring many pages at once.
#[derive(Debug, PartialEq, Eq)]
enum Brought {
    /// All of them, or as many as KVM wanted to.
    Some,
    /// None. Each comes when a CPU uses it, as it always did. Nobody asks again for these.
    NotNow,
    /// The host can't read a page there. Perhaps no program ever uses that one, so only the embedder hears of it. If one does, `KVM_RUN` says
    /// the same, and the machine ends.
    BadPage,
    /// This host can't, whatever the pages are.
    Never,
    /// Something is wrong with the machine, or with an image.
    Broken(String),
}
impl Brought {
    /// The API's documentation, "KVM_PRE_FAULT_MEMORY", lists what KVM may say.
    fn of(answer: io::Result<u32>) -> Brought {
        let why = match answer {
            Ok(_) => return Brought::Some,
            Err(why) => why,
        };
        match why.raw_os_error() {
            // Something changed the machine's memory map meanwhile, or a signal waits for this thread that it doesn't block. It blocks the
            // kick's, so a kick is none.
            Some(libc::EAGAIN | libc::EINTR) if !wrong!(ALaterEndsTheMachine) => Brought::NotNow,
            // There is no second table of pages that KVM could fill before the guest has a program.
            Some(libc::EOPNOTSUPP) if !wrong!(ANoIsALater) => Brought::Never,
            Some(libc::EOPNOTSUPP) => Brought::NotNow,
            // The file is shorter than it was, the disk can't read it, or the host's memory is broken there.
            Some(libc::EFAULT | libc::EHWPOISON) if !wrong!(ABadPageEndsTheMachine) => {
                Brought::BadPage
            }
            _ if wrong!(AnyErrorIsALater) => Brought::NotNow,
            _ => Brought::Broken(format!("KVM can't bring an image's pages: {why}")),
        }
    }
}
impl KvmCpu {
    /// The guest will soon want some of these pages, so all of them come now. KVM has a call for it, which only the CPU's own
    /// thread may make while the CPU isn't in the guest. An error is why the machine can't go on.
    ///
    /// **A stop waits for the whole call,** and so does another CPU that wants this one to forget a translation. The thread blocks the kick's
    /// signal here, so KVM doesn't see it. That is as long as the host needs for 64 pages, where one page's fault was the longest before.
    /// Mostly the file is in the host's memory. If not, it can be 64 reads of a slow disk. Then the next `KVM_RUN` returns at once.
    fn bring(&self, which: Soon) -> Result<(), String> {
        let images = &self.vm.images;
        let there = which.place(images.base());
        let there = there.filter(|there| images.bytes(there.start, Soon::LEN).is_some());
        let Some(there) = there else {
            return Err(format!(
                "the kernel says that it will want {which:?}, and no image is there"
            ));
        };
        let size = if wrong!(OnlyHalfOfItComes) {
            Soon::LEN / 2
        } else {
            Soon::LEN
        };
        let mut range = kvm_pre_fault_memory {
            gpa: there.start.0,
            size,
            ..Default::default()
        };
        // SAFETY: KVM reads the range during the call, and writes there what it has left.
        let answer = unsafe { ioctl(&self.cpu, request::PRE_FAULT_MEMORY, &raw mut range) };
        if wrong!(AWishTakesTheKick) {
            self.vm.kick_of(self.seat.id()).take_signal()
        }
        match Brought::of(answer) {
            Brought::Some | Brought::NotNow => Ok(()),
            Brought::BadPage => {
                if !wrong!(NobodyCountsABadPage) {
                    self.vm.image_misses.fetch_add(1, Relaxed);
                }
                Ok(())
            }
            Brought::Never => {
                // The guest still is in its OUT, and has EAX when it goes on.
                let says = || {
                    let mut all = self.cpu.get_regs()?;
                    all.rax = NEVER_BRINGS.into();
                    self.cpu.set_regs(&all)
                };
                says().map_err(|why| format!("a CPU's registers can't be set: {why}"))
            }
            Brought::Broken(why) => Err(why),
        }
    }
    /// Whether the CPU was in a HLT when it left, which interrupts wait for it, which it hasn't finished, and what time it is by the
    /// counter that the kernel notes everything with.
    ///
    /// All that is of now, and the CPU may have left long ago. So an interrupt may have come only since, from a CPU that still ran or
    /// from a thread of the host. Only what stood before anybody was kicked can show that a wake-up is lost.
    ///
    /// Bare: what each register says, by its name.
    fn interrupts(&self) -> io::Result<[(&'static str, u64); 4]> {
        // Intel SDM volume 3A, "Local APIC Register Address Map": 32 interrupts in each, 16 bytes from one to the next. All
        // of our kernels' interrupts are in this one.
        const IN_SERVICE: usize = 0x120;
        const WAITING: usize = 0x220;
        const _: () = assert!(HOST_VECTOR / 32 == 2);
        let apic = self.cpu.get_lapic()?;
        let word = |at: usize| {
            let bytes = apic.regs.iter().skip(at).take(4).rev();
            bytes.fold(0, |word, byte| word << 8 | u64::from(byte.cast_unsigned()))
        };
        let state = self.cpu.get_mp_state()?.mp_state;
        let hidden = wrong!(WaitingInterruptsAreHidden);
        let waiting = if hidden { 0 } else { word(WAITING) };
        Ok([
            ("halted", u64::from(state == KVM_MP_STATE_HALTED)),
            ("irr_64_to_95", waiting),
            ("isr_64_to_95", word(IN_SERVICE)),
            ("TSC", self.vm.counter.now().0),
        ])
    }
}
impl Drop for KvmCpu {
    fn drop(&mut self) {
        self.vm.kick_of(self.seat.id()).stop_listening(&self.before);
    }
}

/// Every register that has a number here, its name, and where KVM keeps it.
fn numbered<'a>(
    r: &'a mut kvm_regs,
    s: &'a mut kvm_sregs,
) -> [(u32, &'static str, &'a mut u64); 25] {
    macro_rules! all {
        ($($name:ident: $place:expr,)*) => {
            [$((register::$name, stringify!($name), &mut $place)),*]
        };
    }
    all! {
        RAX: r.rax,
        RCX: r.rcx,
        RDX: r.rdx,
        RBX: r.rbx,
        RSP: r.rsp,
        RBP: r.rbp,
        RSI: r.rsi,
        RDI: r.rdi,
        R8: r.r8,
        R9: r.r9,
        R10: r.r10,
        R11: r.r11,
        R12: r.r12,
        R13: r.r13,
        R14: r.r14,
        R15: r.r15,
        RIP: r.rip,
        RFLAGS: r.rflags,
        CR0: s.cr0,
        CR2: s.cr2,
        CR3: s.cr3,
        CR4: s.cr4,
        EFER: s.efer,
        FS_BASE: s.fs.base,
        GS_BASE: s.gs.base,
    }
}
/// 64-bit mode with flat segments, then what the kernel file asks for, then the arguments.
fn set_registers(cpu: &VcpuFd, id: CpuId, entry: &EntryState) -> io::Result<()> {
    const ALWAYS_SET: u64 = 2;
    let mut general = kvm_regs {
        rflags: ALWAYS_SET,
        ..Default::default()
    };
    let mut special = cpu.get_sregs()?;
    let flat = |selector, type_, long| kvm_segment {
        limit: u32::MAX,
        selector,
        type_,
        present: 1,
        s: 1,
        l: long,
        db: u8::from(long == 0),
        g: 1,
        ..Default::default()
    };
    const RUN_AND_READ: u8 = 11;
    const READ_AND_WRITE: u8 = 3;
    special.cs = flat(START_CODE, RUN_AND_READ, 1);
    let data = flat(START_DATA, READ_AND_WRITE, 0);
    (special.ds, special.es, special.ss) = (data, data, data);
    (special.fs, special.gs) = (data, data);
    for wanted in &entry.registers {
        let mut all = numbered(&mut general, &mut special).into_iter();
        let Some((.., value)) = all.find(|(register, ..)| *register == wanted.register) else {
            let what = format!("the kernel file sets register {:#x}", wanted.register);
            return Err(io::Error::new(io::ErrorKind::InvalidInput, what));
        };
        *value = wanted.value;
    }
    general.rip = entry.pc;
    (general.rdi, general.rsi) = (entry.record, id.0.into());
    cpu.set_sregs(&special)?;
    Ok(cpu.set_regs(&general)?)
}

/// Explains `KVM_EXIT_FAIL_ENTRY` using Intel SDM Vol. 3C VM-instruction error numbers and
/// VM-entry failure basic exit reasons (bit 31 set: 33, 34, 41).
///
/// The CPU number reported by `KVM_EXIT_FAIL_ENTRY` is the host CPU (`fail_entry.cpu`), not the
/// guest vCPU index.
fn format_fail_entry(reason: u64, HostCpu(host_cpu): HostCpu) -> String {
    let text = match reason {
        4 => Some("VMLAUNCH with non-clear VMCS"),
        5 => Some("VMRESUME with non-launched VMCS"),
        INVALID_CONTROL_FIELDS => Some("VM entry with invalid control field(s)"),
        8 => Some("VM entry with invalid host-state field(s)"),
        0x8000_0021 => Some("VM-entry failure due to invalid guest state"),
        0x8000_0022 => Some("VM-entry failure due to MSR loading"),
        0x8000_0029 => Some("VM-entry failure due to machine-check event"),
        _ => None,
    };
    match text {
        Some(text) => {
            format!(
                "KVM failed to enter the guest on host CPU {host_cpu}: {text} (reason {reason:#x})"
            )
        }
        None => {
            format!("KVM failed to enter the guest on host CPU {host_cpu} (reason {reason:#x})")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KvmOptions;
    use carrick_machine::{
        Backend, Bell, CpuCount, Gpa, ImageFile, RegisterValue, Roster, VmConfig,
    };
    use carrick_wire::image::{BLOCK, PAGE};
    use std::{
        fs::File,
        ops::Range,
        os::{fd::FromRawFd, unix::fs::FileExt},
        ptr::null_mut,
    };

    /// What KVM adds to the host's counter for this CPU.
    fn added(cpu: &VcpuFd) -> u64 {
        let mut offset = 0u64;
        let attribute = kvm_device_attr {
            group: KVM_VCPU_TSC_CTRL,
            attr: KVM_VCPU_TSC_OFFSET.into(),
            addr: &raw mut offset as u64,
            flags: 0,
        };
        // SAFETY: KVM reads the attribute and writes the number during the call.
        unsafe { ioctl(cpu, request::GET_DEVICE_ATTR, &raw const attribute) }.unwrap();
        offset
    }
    /// KVM itself says so, to the tick. With turns nobody could tell a hundred ticks from a slow host.
    #[test]
    fn every_cpu_begins_at_the_same_tick() {
        let vm = kvm_ioctls::Kvm::new().unwrap().create_vm().unwrap();
        let began = HostTicks(1 << 40);
        let cpus = [0, 1, 2].map(|id| {
            let cpu = vm.create_vcpu(id).unwrap();
            begin_counter(&cpu, CpuId(id as u32), began).unwrap();
            added(&cpu).wrapping_add(began.0)
        });
        assert_eq!(
            cpus, [0; 3],
            "what each CPU says when the host's says {began:?}"
        );
    }

    /// How the host has an image's 2 MiB in its memory. That depends on its settings and its files, so a test says itself what it wants.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Backed {
        SmallPages,
        /// If the host can make one now. If it gives none for another reason, the test fails.
        ALargePage,
    }
    /// This file as an image, where a large page could be. Elsewhere Linux may bring a few neighbours for this process, up to a
    /// multiple of 64 KiB.
    fn aligned(file: &File) -> ImageFile {
        for _ in 0..16 {
            let image = ImageFile::open(file).unwrap();
            let behind = image.mapping().0.as_ptr() as usize % BLOCK as usize;
            if behind == 0 {
                return image;
            }
            drop(image);
            // The next one begins before this.
            let private = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
            // SAFETY: it's new memory, and nobody uses it.
            unsafe { libc::mmap(null_mut(), behind, libc::PROT_NONE, private, -1, 0) };
        }
        panic!("no image begins at a multiple of 2 MiB")
    }
    /// A new image, and nobody has touched it.
    fn image_with(backed: Backed) -> ImageFile {
        let file = match backed {
            Backed::SmallPages => {
                let path =
                    std::env::temp_dir().join(format!("carrick-soon-{}", std::process::id()));
                let new = File::options()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(&path);
                std::fs::remove_file(&path).unwrap();
                new.unwrap()
            }
            // SAFETY: the name is a string, and nobody else has the descriptor.
            Backed::ALargePage => unsafe {
                let file = libc::memfd_create(c"image".as_ptr(), 0);
                assert!(file >= 0, "{}", io::Error::last_os_error());
                File::from_raw_fd(file)
            },
        };
        for page in 0..BLOCK / PAGE {
            file.write_all_at(&[1; PAGE as usize], page * PAGE).unwrap()
        }
        let image = aligned(&file);
        let advise = |what| {
            let (at, len) = image.mapping();
            // SAFETY: the image's own mapping. None of these changes what somebody reads there.
            unsafe { libc::madvise(at.as_ptr().cast(), len as usize, what) }
        };
        match backed {
            Backed::SmallPages => {
                let done = advise(libc::MADV_NOHUGEPAGE);
                assert_eq!(done, 0, "{}", io::Error::last_os_error())
            }
            Backed::ALargePage => {
                // madvise(2): the first two say that there is no memory for one, or not for this group of processes, and the third that
                // something it needs isn't free at this moment, such as one of the pages.
                let has_none_now = |why: &io::Error| {
                    let why = why.raw_os_error();
                    matches!(why, Some(libc::ENOMEM | libc::EBUSY | libc::EAGAIN))
                };
                if advise(libc::MADV_COLLAPSE) != 0 {
                    let why = io::Error::last_os_error();
                    assert!(has_none_now(&why), "the host gives no large page: {why}");
                    println!("no large page now, so this shows nothing: {why}")
                }
                assert_eq!(advise(libc::MADV_DONTNEED), 0, "nobody has touched it")
            }
        }
        image
    }
    /// Which pages of such an image are there once the kernel has wanted the fourth stretch of it. Nothing if this host's KVM doesn't
    /// bring them.
    ///
    /// The host's own pages show it: `/proc/self/pagemap` has a word for each, and its highest bit says whether it is there. A page
    /// that KVM gives a guest comes there first. Nothing runs in the guest here, so nobody else brings one.
    fn there_after_a_wish(backed: Backed) -> Option<Vec<u64>> {
        struct Nobody;
        impl Bell for Nobody {
            fn ring(&self, _: CpuId) {}
        }
        let cpus = CpuCount::new(1).unwrap();
        let config = VmConfig {
            cpus,
            ram: 2 * BLOCK,
        };
        let own = KvmOptions {
            kick_signal: libc::SIGUSR1,
        };
        let (kvm, facts) = Kvm::create(&config, own, Arc::new(Nobody)).unwrap();
        if facts.platform[0] & carrick_wire::x86::BRINGS_IMAGES == 0 {
            println!("this host's KVM brings one page after the other, and we say so");
            return None;
        }
        let kvm = Arc::new(kvm);
        let first = kvm.map_image(image_with(backed)).unwrap();
        let host = kvm.images.rest(first).unwrap().as_ptr() as u64;
        let there = || {
            let pages = File::open("/proc/self/pagemap").unwrap();
            let is_there = |page: &u64| {
                let mut word = [0; 8];
                pages
                    .read_exact_at(&mut word, (host / PAGE + page) * 8)
                    .unwrap();
                let word: Option<u64> = Cursor::new(&word).take();
                word.unwrap() >> 63 == 1
            };
            (0..BLOCK / PAGE).filter(is_there).collect::<Vec<_>>()
        };
        let (_roster, mut seats) = Roster::new(cpus);
        // Paging, write protection, the long form of page tables, and 64-bit mode. It never runs.
        let registers = [
            (register::CR0, 0x8005_0033),
            (register::CR4, 0x20),
            (register::EFER, 0x500),
        ];
        let registers = registers.map(|(register, value)| RegisterValue {
            register,
            _pad: 0,
            value,
        });
        let entry = EntryState {
            pc: 0,
            record: 0,
            registers: registers.into(),
        };
        let cpu = kvm.bind(seats.pop().unwrap(), &entry).unwrap();
        assert_eq!(there(), [], "nobody has wanted any");
        let fourth = Gpa(first.0 + 3 * Soon::LEN);
        let wanted = Soon::with(&(first..Gpa(first.0 + BLOCK)), fourth);
        cpu.bring(wanted.unwrap()).unwrap();
        Some(there())
    }
    /// The fourth one.
    const STRETCH: Range<u64> = 3 * (Soon::LEN / PAGE)..4 * (Soon::LEN / PAGE);
    #[test]
    fn a_wanted_stretch_comes_whole_and_alone() {
        if let Some(there) = there_after_a_wish(Backed::SmallPages) {
            let wants: Vec<_> = STRETCH.collect();
            assert_eq!(there, wants, "the pages of the stretch, and no other")
        }
    }
    /// The host has no smaller piece of it to give. So other stretches come with the one that the kernel wants. That costs nothing
    /// more, and when the kernel wants those, they are there.
    ///
    /// No mistake: it says what a host does, and `OnlyHalfOfItComes` shows nothing here, because all of a large page comes.
    #[test]
    fn a_large_page_brings_other_stretches_too() {
        if let Some(there) = there_after_a_wish(Backed::ALargePage) {
            let comes = STRETCH.filter(|page| there.contains(page)).count() as u64;
            assert_eq!(
                comes,
                Soon::LEN / PAGE,
                "of the stretch, with {} pages in all",
                there.len()
            )
        }
    }

    const SEVEN: u64 = INVALID_CONTROL_FIELDS;

    #[test]
    fn non_seven_fail_entry_breaks_immediately() {
        let now = Instant::now();
        let mut r = EntryRefusals::default();
        assert_eq!(
            r.decide(SEVEN, HostCpu(3), KickState::None, now, now),
            EntryAction::EnterAgain { elsewhere: false }
        );
        assert_eq!(
            r.decide(8, HostCpu(1), KickState::Pending, now, now),
            EntryAction::Broken(
                "KVM failed to enter the guest on host CPU 1: VM entry with invalid host-state field(s) (reason 0x8)".to_owned()
            )
        );
        assert_eq!(
            r.decide(0x8000_0021, HostCpu(3), KickState::None, now, now),
            EntryAction::Broken(
                "KVM failed to enter the guest on host CPU 3: VM-entry failure due to invalid guest state (reason 0x80000021)".to_owned()
            )
        );
    }

    #[test]
    fn reason_seven_retries_leaves_and_gives_up_after_one_second() {
        let start = Instant::now();
        let mut r = EntryRefusals::default();
        for i in 1..LEAVE_AFTER {
            let at = start + Duration::from_millis(u64::from(i));
            assert_eq!(
                r.decide(SEVEN, HostCpu(3), KickState::None, at, at),
                EntryAction::EnterAgain { elsewhere: false }
            );
        }
        let at_100 = start + Duration::from_millis(100);
        assert_eq!(
            r.decide(SEVEN, HostCpu(3), KickState::None, at_100, at_100),
            EntryAction::EnterAgain { elsewhere: true }
        );
        let at_999 = start + Duration::from_millis(999);
        assert_eq!(
            r.decide(SEVEN, HostCpu(1), KickState::None, at_999, at_999),
            EntryAction::EnterAgain { elsewhere: true }
        );
        let at_1001 = start + Duration::from_millis(1001);
        let EntryAction::Broken(msg) =
            r.decide(SEVEN, HostCpu(3), KickState::None, at_1001, at_1001)
        else {
            panic!("expected Broken after one second");
        };
        assert!(msg.contains("reason 0x7"), "{msg}");
        assert!(msg.contains("refused 6 times"), "{msg}");
        assert!(msg.contains("host CPUs [1, 3]"), "{msg}");
        assert!(msg.ends_with("went to another one 0 times"), "{msg}");
    }

    #[test]
    fn a_cpu_that_gives_up_says_whether_its_thread_went() {
        let start = Instant::now();
        let end = |went: &mut dyn FnMut(&mut EntryRefusals)| {
            let mut r = EntryRefusals::default();
            r.decide(SEVEN, HostCpu(3), KickState::None, start, start);
            went(&mut r);
            let late = start + REFUSAL_LIMIT;
            let end = r.decide(SEVEN, HostCpu(3), KickState::None, late, late);
            let EntryAction::Broken(why) = end else {
                panic!("{end:?}");
            };
            why
        };
        let why = end(&mut |r| r.went(Err(Stays::NoOther)));
        assert!(
            why.ends_with("0 times, because it may run on no other"),
            "{why}"
        );
        let why = end(&mut |r| {
            r.went(Err(Stays::NoOther));
            r.went(Ok(HostCpu(1)));
            r.went(Ok(HostCpu(3)));
        });
        assert!(why.ends_with("went to another one 2 times"), "{why}");
    }

    #[test]
    fn reason_seven_honours_kick_between_tries() {
        let start = Instant::now();
        let mut r = EntryRefusals::default();
        assert_eq!(
            r.decide(SEVEN, HostCpu(3), KickState::Pending, start, start),
            EntryAction::Kicked
        );
        let later = start + Duration::from_secs(2);
        assert_eq!(
            r.decide(SEVEN, HostCpu(3), KickState::Pending, later, later),
            EntryAction::Kicked
        );
    }

    #[test]
    fn reset_starts_a_new_refusal_stretch() {
        let start = Instant::now();
        let mut r = EntryRefusals::default();
        for _ in 0..3 {
            assert_eq!(
                r.decide(SEVEN, HostCpu(3), KickState::None, start, start),
                EntryAction::EnterAgain { elsewhere: false }
            );
        }
        r.reset();
        let later = start + Duration::from_secs(5);
        assert_eq!(
            r.decide(SEVEN, HostCpu(2), KickState::None, later, later),
            EntryAction::EnterAgain { elsewhere: false }
        );
    }

    /// Every entry is refused, and a look comes after each. The CPU gives up all the same, once it has been refused for a second. The tries that a
    /// look ended don't count for that.
    #[test]
    fn looks_dont_keep_a_refused_cpu_alive() {
        const STEP: Duration = Duration::from_micros(500);
        let mut now = Instant::now();
        let mut r = EntryRefusals::default();
        // Each refused try takes one step, so the last of these reaches the second.
        for round in 1..=2_000 {
            let started = now;
            now += STEP;
            let does = r.decide(SEVEN, HostCpu(3), KickState::None, started, now);
            let gives_up = matches!(does, EntryAction::Broken(_));
            assert_eq!(gives_up, round == 2_000, "refused {round} times: {does:?}");
            if let EntryAction::Broken(says) = does {
                let between = "; 1999 looks or other signals came between";
                assert!(says.ends_with(between), "it wasn't in a row: {says}");
            }
            let started = now;
            now += STEP;
            r.interrupted(started, now);
        }
    }
    /// A signal that ends a long run says that the guest ran, so what was before counts no more.
    #[test]
    fn a_look_at_a_running_cpu_ends_the_refusals() {
        let start = Instant::now();
        let mut r = EntryRefusals::default();
        r.decide(SEVEN, HostCpu(3), KickState::None, start, start);
        r.interrupted(start, start + 2 * STRETCH_GAP);
        assert_eq!(r.count, 0);
    }
    #[test]
    fn refusal_after_a_long_run_starts_a_new_stretch() {
        let start = Instant::now();
        let mut r = EntryRefusals::default();
        for i in 1..=LEAVE_AFTER {
            assert_eq!(
                r.decide(SEVEN, HostCpu(3), KickState::None, start, start),
                EntryAction::EnterAgain {
                    elsewhere: i >= LEAVE_AFTER,
                }
            );
        }
        // Guest ran for an hour inside one KVM_RUN before the next refusal.
        let hour_later = start + Duration::from_secs(3600);
        assert_eq!(
            r.decide(SEVEN, HostCpu(3), KickState::None, start, hour_later),
            EntryAction::EnterAgain { elsewhere: false }
        );
        // A try taking exactly 1 ms stays in the new stretch rather than resetting.
        let plus_ms = hour_later + STRETCH_GAP;
        assert_eq!(
            r.decide(SEVEN, HostCpu(3), KickState::None, hour_later, plus_ms),
            EntryAction::EnterAgain { elsewhere: false }
        );
        assert_eq!(r.count, 2);
    }

    #[test]
    fn fail_entry_is_explained_with_cpu_number() {
        assert_eq!(
            format_fail_entry(7, HostCpu(2)),
            "KVM failed to enter the guest on host CPU 2: VM entry with invalid control field(s) (reason 0x7)"
        );
        assert_eq!(
            format_fail_entry(8, HostCpu(1)),
            "KVM failed to enter the guest on host CPU 1: VM entry with invalid host-state field(s) (reason 0x8)"
        );
        assert_eq!(
            format_fail_entry(0x8000_0021, HostCpu(3)),
            "KVM failed to enter the guest on host CPU 3: VM-entry failure due to invalid guest state (reason 0x80000021)"
        );
        assert_eq!(
            format_fail_entry(0x8000_0022, HostCpu(0)),
            "KVM failed to enter the guest on host CPU 0: VM-entry failure due to MSR loading (reason 0x80000022)"
        );
        assert_eq!(
            format_fail_entry(0x8000_0029, HostCpu(0)),
            "KVM failed to enter the guest on host CPU 0: VM-entry failure due to machine-check event (reason 0x80000029)"
        );
        assert_eq!(
            format_fail_entry(0x1234, HostCpu(5)),
            "KVM failed to enter the guest on host CPU 5 (reason 0x1234)"
        );
    }
}
