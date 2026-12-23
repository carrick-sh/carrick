//! One CPU, on its thread.
use crate::{
    Kvm,
    calls::{ioctl, request},
};
use carrick_machine::{
    BackendFault, Cpu, CpuError, CpuId, EntryState, HaltCode, RegisterFile, Sealed, Seat, Seated,
    Stop,
};
use carrick_wire::{
    Cursor,
    x86::{DOORBELL_PORT, HALT_PORT, START_CODE, START_DATA, register},
};
use kvm_bindings::{
    KVM_CAP_ENFORCE_PV_FEATURE_CPUID, KVM_MP_STATE_RUNNABLE, KVM_VCPU_TSC_CTRL,
    KVM_VCPU_TSC_OFFSET, kvm_device_attr, kvm_enable_cap, kvm_mp_state, kvm_regs, kvm_segment,
    kvm_sregs,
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
/// Consecutive reason-7 refusals before yielding the host CPU so the thread can migrate.
const YIELD_AFTER: u32 = 4;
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
    EnterAgain { yield_cpu: bool },
    Kicked,
    Broken(String),
}

/// Decides what to do after `KVM_EXIT_FAIL_ENTRY` without touching KVM.
#[derive(Default)]
struct EntryRefusals {
    started: Option<Instant>,
    count: u64,
    host_cpus: Vec<u32>,
}
impl EntryRefusals {
    fn reset(&mut self) {
        self.started = None;
        self.count = 0;
        self.host_cpus.clear();
    }
    fn decide(
        &mut self,
        reason: u64,
        host_cpu: u32,
        kicked: KickState,
        try_started: Instant,
        now: Instant,
    ) -> EntryAction {
        if reason != INVALID_CONTROL_FIELDS {
            return EntryAction::Broken(format_fail_entry(reason, host_cpu));
        }
        if now.saturating_duration_since(try_started) > STRETCH_GAP {
            self.reset();
        }
        let started = *self.started.get_or_insert(now);
        self.count = self.count.saturating_add(1);
        if !self.host_cpus.contains(&host_cpu) {
            self.host_cpus.push(host_cpu);
        }
        if kicked == KickState::Pending {
            return EntryAction::Kicked;
        }
        let elapsed = now.saturating_duration_since(started);
        if elapsed >= REFUSAL_LIMIT {
            self.host_cpus.sort_unstable();
            return EntryAction::Broken(format!(
                "{}; refused {} times over {:?} on host CPUs {:?}",
                format_fail_entry(reason, host_cpu),
                self.count,
                elapsed,
                self.host_cpus,
            ));
        }
        EntryAction::EnterAgain {
            yield_cpu: self.count >= u64::from(YIELD_AFTER),
        }
    }
}

pub struct KvmCpu {
    // Drop `cpu` before `vm` so the vCPU descriptor closes before `GuestRam` can be unmapped.
    cpu: VcpuFd,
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
        // The guest's counter is the host's, so all CPUs agree and so does this process.
        let zero = 0u64;
        let offset = kvm_device_attr {
            group: KVM_VCPU_TSC_CTRL,
            attr: KVM_VCPU_TSC_OFFSET.into(),
            addr: &raw const zero as u64,
            flags: 0,
        };
        // SAFETY: KVM reads both during the call.
        unsafe { ioctl(&cpu, request::SET_DEVICE_ATTR, &raw const offset) }?;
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
                // A write to an image ends here too. KVM would skip it and go on.
                Ok(VcpuExit::MmioWrite(at, bytes)) => {
                    format!("the guest wrote {bytes:x?} to {at:#x}, which isn't RAM")
                }
                Ok(VcpuExit::MmioRead(at, _)) => {
                    format!("the guest read {at:#x}, where there is nothing")
                }
                Ok(VcpuExit::FailEntry(reason, cpu)) => {
                    if reason == INVALID_CONTROL_FIELDS {
                        self.vm.entry_refusals.fetch_add(1, Relaxed);
                    }
                    let kicked = if kick.wanted() {
                        KickState::Pending
                    } else {
                        KickState::None
                    };
                    match refusals.decide(reason, cpu, kicked, try_started, Instant::now()) {
                        EntryAction::EnterAgain { yield_cpu } => {
                            if yield_cpu {
                                std::thread::yield_now();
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
                    refusals.reset();
                    kick.take_signal();
                    if kick.wanted() {
                        return Stop::Kicked;
                    }
                    // Another signal, or a debugger. It has had its turn.
                    continue;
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
        Ok(RegisterFile(all.into()))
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
fn format_fail_entry(reason: u64, host_cpu: u32) -> String {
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

    #[test]
    fn non_seven_fail_entry_breaks_immediately() {
        let now = Instant::now();
        let mut r = EntryRefusals::default();
        assert_eq!(
            r.decide(INVALID_CONTROL_FIELDS, 3, KickState::None, now, now),
            EntryAction::EnterAgain { yield_cpu: false }
        );
        assert_eq!(
            r.decide(8, 1, KickState::Pending, now, now),
            EntryAction::Broken(
                "KVM failed to enter the guest on host CPU 1: VM entry with invalid host-state field(s) (reason 0x8)".to_owned()
            )
        );
        assert_eq!(
            r.decide(0x8000_0021, 3, KickState::None, now, now),
            EntryAction::Broken(
                "KVM failed to enter the guest on host CPU 3: VM-entry failure due to invalid guest state (reason 0x80000021)".to_owned()
            )
        );
    }

    #[test]
    fn reason_seven_retries_yields_and_gives_up_after_one_second() {
        let start = Instant::now();
        let mut r = EntryRefusals::default();
        for i in 1..YIELD_AFTER {
            let at = start + Duration::from_millis(u64::from(i));
            assert_eq!(
                r.decide(INVALID_CONTROL_FIELDS, 3, KickState::None, at, at),
                EntryAction::EnterAgain { yield_cpu: false }
            );
        }
        let at_100 = start + Duration::from_millis(100);
        assert_eq!(
            r.decide(INVALID_CONTROL_FIELDS, 3, KickState::None, at_100, at_100),
            EntryAction::EnterAgain { yield_cpu: true }
        );
        let at_999 = start + Duration::from_millis(999);
        assert_eq!(
            r.decide(INVALID_CONTROL_FIELDS, 1, KickState::None, at_999, at_999),
            EntryAction::EnterAgain { yield_cpu: true }
        );
        let at_1001 = start + Duration::from_millis(1001);
        let EntryAction::Broken(msg) =
            r.decide(INVALID_CONTROL_FIELDS, 3, KickState::None, at_1001, at_1001)
        else {
            panic!("expected Broken after one second");
        };
        assert!(msg.contains("reason 0x7"), "{msg}");
        assert!(msg.contains("refused 6 times"), "{msg}");
        assert!(msg.contains("host CPUs [1, 3]"), "{msg}");
    }

    #[test]
    fn reason_seven_honours_kick_between_tries() {
        let start = Instant::now();
        let mut r = EntryRefusals::default();
        assert_eq!(
            r.decide(INVALID_CONTROL_FIELDS, 3, KickState::Pending, start, start),
            EntryAction::Kicked
        );
        let later = start + Duration::from_secs(2);
        assert_eq!(
            r.decide(INVALID_CONTROL_FIELDS, 3, KickState::Pending, later, later),
            EntryAction::Kicked
        );
    }

    #[test]
    fn reset_starts_a_new_refusal_stretch() {
        let start = Instant::now();
        let mut r = EntryRefusals::default();
        for _ in 0..3 {
            assert_eq!(
                r.decide(INVALID_CONTROL_FIELDS, 3, KickState::None, start, start),
                EntryAction::EnterAgain { yield_cpu: false }
            );
        }
        r.reset();
        let later = start + Duration::from_secs(5);
        assert_eq!(
            r.decide(INVALID_CONTROL_FIELDS, 2, KickState::None, later, later),
            EntryAction::EnterAgain { yield_cpu: false }
        );
    }

    #[test]
    fn refusal_after_a_long_run_starts_a_new_stretch() {
        let start = Instant::now();
        let mut r = EntryRefusals::default();
        for i in 1..=YIELD_AFTER {
            assert_eq!(
                r.decide(INVALID_CONTROL_FIELDS, 3, KickState::None, start, start),
                EntryAction::EnterAgain {
                    yield_cpu: i >= YIELD_AFTER,
                }
            );
        }
        // Guest ran for an hour inside one KVM_RUN before the next refusal.
        let hour_later = start + Duration::from_secs(3600);
        assert_eq!(
            r.decide(
                INVALID_CONTROL_FIELDS,
                3,
                KickState::None,
                start,
                hour_later,
            ),
            EntryAction::EnterAgain { yield_cpu: false }
        );
        // A try taking exactly 1 ms stays in the new stretch rather than resetting.
        let plus_ms = hour_later + STRETCH_GAP;
        assert_eq!(
            r.decide(
                INVALID_CONTROL_FIELDS,
                3,
                KickState::None,
                hour_later,
                plus_ms,
            ),
            EntryAction::EnterAgain { yield_cpu: false }
        );
        assert_eq!(r.count, 2);
    }

    #[test]
    fn fail_entry_is_explained_with_cpu_number() {
        assert_eq!(
            format_fail_entry(7, 2),
            "KVM failed to enter the guest on host CPU 2: VM entry with invalid control field(s) (reason 0x7)"
        );
        assert_eq!(
            format_fail_entry(8, 1),
            "KVM failed to enter the guest on host CPU 1: VM entry with invalid host-state field(s) (reason 0x8)"
        );
        assert_eq!(
            format_fail_entry(0x8000_0021, 3),
            "KVM failed to enter the guest on host CPU 3: VM-entry failure due to invalid guest state (reason 0x80000021)"
        );
        assert_eq!(
            format_fail_entry(0x8000_0022, 0),
            "KVM failed to enter the guest on host CPU 0: VM-entry failure due to MSR loading (reason 0x80000022)"
        );
        assert_eq!(
            format_fail_entry(0x8000_0029, 0),
            "KVM failed to enter the guest on host CPU 0: VM-entry failure due to machine-check event (reason 0x80000029)"
        );
        assert_eq!(
            format_fail_entry(0x1234, 5),
            "KVM failed to enter the guest on host CPU 5 (reason 0x1234)"
        );
    }
}
