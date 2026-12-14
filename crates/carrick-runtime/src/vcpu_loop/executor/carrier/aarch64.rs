//! The ARM task load identity: a task's MM/ASID generation and its stage-1
//! root, with every check a load, save or exec replacement makes against
//! them. An ARM task binding composes it, so each ARM carrier (HVF today,
//! the soft A64 seat in #3631) checks one identity the same way.
use std::sync::Arc;

use carrick_fatal::carrick_fatal;
use carrick_hal::TrapError;
use carrick_hal::threaded::GuestCpuState;
use carrick_kernel::kernel::objects::MigratableTaskState;

use crate::hvpatch::{AsidGeneration, AsidLoad, CowInvalidationObserver, Stage1MmLease};
use crate::vcpu_loop::executor::TaskLoadIdentity;

/// How a zone wait with no object operation in custody ended, as the value
/// its thread's call returns (`None`: the record's own completed context
/// already holds it). One rule for every ARM carrier whose executor resumes
/// a thread from its zone record (the HVF job and the soft A64 seat).
///
/// A `Service` or `Cancelled` record, or one with no handback, is never
/// resumed from a zone wait: the refusal hands the handback back.
pub(crate) fn zone_wait_return(
    handback: Option<carrick_el1_abi::Handback>,
    result: u64,
) -> Result<Option<i64>, Option<carrick_el1_abi::Handback>> {
    use carrick_el1_abi::Handback;
    match handback {
        Some(Handback::Woken) => Ok(Some(result as i64)),
        Some(Handback::Resumed) => Ok(None),
        Some(Handback::Timeout) => Ok(Some(carrick_abi::LINUX_ETIMEDOUT.guest_retval())),
        Some(Handback::Signal) => Ok(Some(carrick_abi::LINUX_EINTR.guest_retval())),
        // The host needed it runnable (an exit or exec drain, or a control
        // action): its wait ends as a spurious wakeup.
        Some(Handback::Control | Handback::GroupStop) => Ok(Some(0)),
        // A service record names a thread the host made runnable; it is
        // loaded from its own residency, never resumed from a zone wait.
        refused @ (Some(Handback::Cancelled | Handback::Service) | None) => Err(refused),
    }
}

/// What a resumed zone wait finds in its record.
pub(crate) enum ZoneWaitEnding<'a> {
    /// An object operation or a native service park is in custody with the
    /// thread: its owner settles it, and a wake value decides nothing.
    Custody(&'a carrick_el1_abi::ZoneRecord),
    /// A finished plain wait: the value its call returns
    /// ([`zone_wait_return`]), how the record resumes, and whether its saved
    /// PC sits at `SVC` (`SavedSyscallPc::AtSyscall`, re-executing with its
    /// original arguments rather than taking a wake return value in `x0`).
    Finished {
        value: Option<i64>,
        disposition: carrick_sched_core::object_wait::ResumeDisposition,
        at_syscall: bool,
    },
    /// The wait ended under `terminal_requested`: any custody token was taken
    /// out of the record and the record was freed so the caller can interrupt
    /// an owned IPC operation (`zone::retire_terminal_custody`) before retiring
    /// the thread.
    TerminalRetired {
        custody: Option<carrick_sched_core::object_wait::OperationToken>,
    },
}

/// Whether the resumed thread is still running or retiring under
/// `terminal_requested` (`exit_group` Closing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "Terminal is used by soft A64 (soft_a64.rs); unused on HVF/x86-only builds"
)]
pub(crate) enum ZoneWaitResume {
    Active,
    Terminal,
}

/// Read the record of a zone wait whose thread holds a CPU again: the one
/// place an ARM carrier's resume looks at it (the HVF job and the soft A64
/// seat). A record that is gone, or that is not a finished wait, is
/// refused with what it held. Under [`ZoneWaitResume::Terminal`], a live
/// record's custody token (if any) is returned in `TerminalRetired { custody }`
/// and the record is freed so the caller can interrupt owned IPC custody.
pub(crate) fn zone_wait_ending(
    zone: &carrick_el1_abi::ZoneTables,
    record: carrick_el1_abi::RecordRef,
    mode: ZoneWaitResume,
) -> Result<ZoneWaitEnding<'_>, String> {
    let Some(parked) = zone.live(record) else {
        return match mode {
            ZoneWaitResume::Terminal => Ok(ZoneWaitEnding::TerminalRetired { custody: None }),
            ZoneWaitResume::Active => Err(format!("zone resume: record {record:?} is gone")),
        };
    };
    if mode == ZoneWaitResume::Terminal {
        let custody = if parked.holds_custody() {
            // SAFETY: `zone.live(record)` authenticated host ownership of this
            // handed-back record; hand any custody token back to the caller so
            // an owned IPC operation is interrupted cleanly before retirement.
            unsafe { parked.take_object_operation() }
        } else {
            None
        };
        zone.free_record(record.id);
        return Ok(ZoneWaitEnding::TerminalRetired { custody });
    }
    if parked.holds_custody() {
        return Ok(ZoneWaitEnding::Custody(parked));
    }
    let value = zone_wait_return(parked.handback(), parked.result()).map_err(|handback| {
        format!("zone resume of record {record:?} with handback {handback:?}")
    })?;
    // SAFETY: `parked` is host-owned here (`zone.live(record)` authenticated
    // its host claim) and no other executor touches its saved context.
    let at_syscall = unsafe { parked.ctx_mut() }.saved_syscall_pc()
        == Some(carrick_sched_core::SavedSyscallPc::AtSyscall);
    Ok(ZoneWaitEnding::Finished {
        value,
        disposition: parked.resume_disposition(),
        at_syscall,
    })
}

/// One ARM task's load identity. Its fields are private: a lease-bound
/// identity exists only through [`Self::with_stage1_mm`] or
/// [`Self::exec_replacement`], which both check the lease's ASID generation.
pub(crate) struct Aarch64LoadIdentity {
    identity: TaskLoadIdentity,
    stage1_mm: Option<Arc<Stage1MmLease>>,
}

impl Aarch64LoadIdentity {
    /// An identity with no stage-1 lease, for bindings a test never loads.
    #[cfg(test)]
    pub(crate) const fn without_stage1_mm(identity: TaskLoadIdentity) -> Self {
        Self {
            identity,
            stage1_mm: None,
        }
    }

    /// The identity of a task on a carrier whose engine owns the stage-1
    /// tables (the soft A64 seat): there is no HVPatch stage-1 lease to
    /// hold, so loads check the MM, its ASID generation and the image ABI,
    /// and nothing here can begin an ASID load or publish a space. Only the
    /// soft A64 seat's build has it: an HVF binding always holds its lease.
    #[cfg(any(
        feature = "carrier-pool-test-control",
        all(
            feature = "platform-linux",
            target_os = "linux",
            target_arch = "aarch64"
        )
    ))]
    pub(crate) const fn engine_owned_stage1(identity: TaskLoadIdentity) -> Self {
        Self {
            identity,
            stage1_mm: None,
        }
    }

    pub(crate) fn with_stage1_mm(
        identity: TaskLoadIdentity,
        stage1_mm: Arc<Stage1MmLease>,
    ) -> Result<Self, TrapError> {
        if identity.asid_generation != stage1_mm.asid_generation().generation() {
            return Err(TrapError::Hypervisor(
                "HVPatch task binding rejected mismatched strong ASID generation".to_owned(),
            ));
        }
        Ok(Self {
            identity,
            stage1_mm: Some(stage1_mm),
        })
    }

    /// The identity of an `execve` successor on its replacement lease.
    pub(crate) fn exec_replacement(
        identity: TaskLoadIdentity,
        stage1_mm: Arc<Stage1MmLease>,
    ) -> Result<Self, TrapError> {
        if identity.asid_generation != stage1_mm.asid_generation().generation() {
            return Err(TrapError::Hypervisor(
                "HVPatch exec binding rejected replacement ASID generation".to_owned(),
            ));
        }
        Ok(Self {
            identity,
            stage1_mm: Some(stage1_mm),
        })
    }

    /// This identity's lease under another `identity`, unchecked.
    #[cfg(test)]
    pub(crate) fn replacement_for_tests(&self, identity: TaskLoadIdentity) -> Self {
        Self {
            identity,
            stage1_mm: self.stage1_mm.clone(),
        }
    }

    pub(crate) const fn identity(&self) -> TaskLoadIdentity {
        self.identity
    }

    /// Terminal execution belongs to the host, so live TTBRs may already
    /// name the carrier maintenance root. The MM lease is the sole source
    /// of both the process root and its current ASID; never tag the idle root.
    pub(crate) fn terminal_cpu_state(
        &self,
        mut cpu: GuestCpuState,
    ) -> Result<GuestCpuState, TrapError> {
        if cpu.task_identity() != (self.identity.mm.raw(), self.identity.asid_generation) {
            return Err(TrapError::Hypervisor(
                "terminal CPU save lost its exact MM/ASID generation".into(),
            ));
        }
        let ttbr = self.stage1_ttbr0().ok_or_else(|| {
            TrapError::Hypervisor("terminal CPU save has no stage-1 lease".into())
        })?;
        let GuestCpuState::Aarch64V1(registers) = &mut cpu else {
            return Err(TrapError::Hypervisor(
                "HVPatch terminal save requires AArch64 state".into(),
            ));
        };
        let registers = Arc::make_mut(registers);
        registers.ttbr0 = ttbr;
        registers.ttbr1 = ttbr;
        Ok(cpu)
    }

    /// Whether this identity's address space has stopped admitting loads.
    ///
    /// Asked AFTER a rejected load to classify it: a rejection here means some
    /// other thread's `execve` or exit is retiring this address space, which
    /// on Linux terminates this thread -- an ordinary outcome, not a failure of
    /// the executor that tried to run it. The generation only moves forward
    /// (Live -> RetirementPrepared -> Retired), so a `true` answer after the
    /// rejection is sound: it was already retiring when the load was refused.
    pub(crate) fn address_space_is_retiring(&self) -> bool {
        self.stage1_mm
            .as_ref()
            .is_none_or(|stage1_mm| stage1_mm.is_retiring())
    }

    pub(crate) fn begin_asid_load(&self) -> Result<AsidLoad, TrapError> {
        let stage1_mm = self.stage1_mm.as_ref().ok_or_else(|| {
            TrapError::Hypervisor(
                "HVPatch task binding has no strong stage-1/ASID lease".to_owned(),
            )
        })?;
        if self.identity.asid_generation != stage1_mm.asid_generation().generation() {
            return Err(TrapError::Hypervisor(
                "HVPatch task binding strong ASID generation drifted".to_owned(),
            ));
        }
        stage1_mm
            .begin_asid_load()
            .map_err(|error| TrapError::Hypervisor(format!("HVPatch ASID load rejected: {error}")))
    }

    pub(crate) fn service_pending_cow_invalidation<E>(
        &self,
        observer: &CowInvalidationObserver,
        invalidate: impl FnOnce(AsidGeneration) -> Result<(), E>,
    ) -> Result<(), E> {
        self.stage1_mm
            .as_ref()
            .unwrap_or_else(|| {
                carrick_fatal!(
                    "hvpatch::mm_authority",
                    "HvpatchTaskBinding missing stage-1 MM lease when servicing pending COW invalidations: mm={:?}",
                    self.identity.mm
                );
            })
            .service_pending_cow_invalidation(observer, invalidate)
    }

    /// Publish the task's address space for guest EL1 to install on a vCPU
    /// itself (EL1 increment 2), once per address space: `publish` makes the
    /// publication from the loaded task's roots.
    pub(crate) fn publish_address_space(
        &self,
        publish: impl FnOnce(u64) -> Option<carrick_kernel::kernel::AddressSpacePublication>,
    ) {
        if let Some(stage1_mm) = self.stage1_mm.as_ref() {
            stage1_mm.publish_address_space(publish);
        }
    }

    /// The task's `TTBR0_EL1` (its address space's root and ASID), from its
    /// stage-1 lease.
    pub(crate) fn stage1_ttbr0(&self) -> Option<u64> {
        self.stage1_mm
            .as_ref()
            .map(|stage1_mm| stage1_mm.binding().ttbr0.raw())
    }

    /// Guest EL1 may never install the task's address space again.
    pub(crate) fn withdraw_address_space(&self) {
        if let Some(stage1_mm) = self.stage1_mm.as_ref() {
            stage1_mm.withdraw_address_space();
        }
    }

    pub(crate) fn cow_invalidation_observer(&self) -> CowInvalidationObserver {
        self.stage1_mm
            .as_ref()
            .unwrap_or_else(|| {
                carrick_fatal!(
                    "hvpatch::mm_authority",
                    "HvpatchTaskBinding missing stage-1 MM lease when obtaining COW invalidation observer: mm={:?}",
                    self.identity.mm
                );
            })
            .cow_invalidation_observer()
    }

    pub(crate) fn validate_state(&self, state: &MigratableTaskState) -> Result<(), TrapError> {
        if self.identity.mm != state.mm
            || self.identity.asid_generation != state.asid_generation
            || self.identity.abi != state.cpu.guest_abi()
            || self.identity.version != state.cpu.version()
        {
            return Err(TrapError::Hypervisor(
                "HVPatch task binding rejected stale MM/ASID generation".to_owned(),
            ));
        }
        if let (Some(stage1_mm), GuestCpuState::Aarch64V1(cpu)) = (&self.stage1_mm, &state.cpu) {
            let expected = stage1_mm.binding().ttbr0.raw();
            if cpu.ttbr0 != expected || cpu.ttbr1 != expected {
                return Err(TrapError::Hypervisor(format!(
                    "HVPatch task binding rejected CPU TTBR pair 0x{:x}/0x{:x}; expected 0x{expected:x}",
                    cpu.ttbr0, cpu.ttbr1
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod zone_wait_return_tests {
    use carrick_el1_abi::Handback;

    use super::zone_wait_return;

    /// Each ending maps to its own value: a wake returns the record's
    /// result (an asymmetric high-bit word survives whole), a timeout and a
    /// signal their errnos, a control action zero.
    #[test]
    fn a_zone_wait_returns_what_its_handback_decided() {
        let result = 0x8000_0000_0000_0001_u64;
        assert_eq!(
            zone_wait_return(Some(Handback::Woken), result),
            Ok(Some(result as i64))
        );
        assert_eq!(zone_wait_return(Some(Handback::Resumed), result), Ok(None));
        assert_eq!(
            zone_wait_return(Some(Handback::Timeout), result),
            Ok(Some(-110))
        );
        assert_eq!(
            zone_wait_return(Some(Handback::Signal), result),
            Ok(Some(-4))
        );
        assert_eq!(
            zone_wait_return(Some(Handback::Control), result),
            Ok(Some(0))
        );
        assert_eq!(
            zone_wait_return(Some(Handback::GroupStop), result),
            Ok(Some(0))
        );
    }

    /// A record the host made runnable as a service, a cancelled one and
    /// one with no handback are refused, each naming what it held.
    #[test]
    fn a_zone_wait_refuses_a_record_that_is_not_a_finished_wait() {
        for refused in [Some(Handback::Service), Some(Handback::Cancelled), None] {
            assert_eq!(zone_wait_return(refused, 7), Err(refused));
        }
    }
}
