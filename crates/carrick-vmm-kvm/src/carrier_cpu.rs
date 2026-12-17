//! KVM hardware operations consumed by the sealed carrier CPU custody.

use carrick_hal::{HvVcpu, HvVm, TrapError, VcpuExit};
use carrick_x86::{BringupLayout, X86Reg, X86SysReg, X86Vcpu, X86VcpuSnapshot};
pub use carrick_x86_cpl0_host::carrier_cpu::{
    CarrierChildBindings, CarrierCpu, CarrierCpuIo, CarrierRunExit, OwnedCpuIo, StoppedTaskExit,
    claim_carrier_cpu_io,
};

struct ProductionCpuStatic {
    sregs: kvm_bindings::kvm_sregs,
    lstar: u64,
    star: u64,
    sfmask: u64,
}

pub type KvmCpuIo = OwnedCpuIo<KvmCpuBackend>;

pub struct KvmCpuBackend {
    vcpu: crate::KvmVcpu,
    _vm: crate::KvmVm,
    layout: BringupLayout,
    production_run: Option<crate::cpl0_boot::ProductionRunContext>,
    production_static: Option<ProductionCpuStatic>,
    /// Binds each `ArmedKick` to this vCPU (#3669).
    arm: carrick_hal::ArmCell,
}

impl carrick_hal::CarrierCpu for KvmCpuBackend {
    type Image = X86VcpuSnapshot;
    type Reg = X86Reg;
    type SysReg = X86SysReg;
    type Kick = crate::KvmKickHandle;
    type Watchdog = crate::cpl0_boot::Watchdog;
    type Exit = VcpuExit;

    fn for_current_thread_kick() -> Self::Kick {
        crate::KvmKickHandle::for_current_thread()
    }

    fn read_image(&self) -> Result<X86VcpuSnapshot, TrapError> {
        carrick_x86::snapshot(&self.vcpu)
    }

    fn write_image(&mut self, image: &X86VcpuSnapshot) -> Result<(), TrapError> {
        crate::kvm_x86_engine::restore_kvm_vcpu(
            &mut self.vcpu,
            self.layout,
            image,
            [0; 4],
            [0; 4],
            [0; 4],
            [0; 4],
        )?;
        if let Some(static_state) = &self.production_static {
            let mut sregs = self
                .vcpu
                .fd()
                .get_sregs()
                .map_err(|error| TrapError::Hypervisor(format!("KVM sregs: {error}")))?;
            sregs.gdt = static_state.sregs.gdt;
            sregs.idt = static_state.sregs.idt;
            sregs.tr = crate::kvm_x86_engine::KvmSegment::from(
                carrick_x86::SegmentDescriptor::tss64_busy(static_state.sregs.tr.base)
                    .with_selector(static_state.sregs.tr.selector),
            )
            .0;
            sregs.ldt = static_state.sregs.ldt;
            sregs.apic_base = static_state.sregs.apic_base;
            self.vcpu
                .fd()
                .set_sregs(&sregs)
                .map_err(|error| TrapError::Hypervisor(format!("KVM sregs: {error}")))?;
            self.vcpu
                .set_syscall_msrs(static_state.lstar, static_state.star, static_state.sfmask)
                .map_err(|error| TrapError::Hypervisor(format!("KVM msrs: {error}")))?;
        }
        Ok(())
    }

    fn arm_cell(&self) -> &carrick_hal::ArmCell {
        &self.arm
    }

    fn run(&mut self, _: carrick_hal::ArmedEntry<'_, Self::Kick>) -> Result<VcpuExit, TrapError> {
        if let Some(context) = &self.production_run {
            context.run(&mut self.vcpu)
        } else {
            Ok(HvVcpu::run(&mut self.vcpu)?)
        }
    }

    fn complete_pending_io(&mut self) -> Result<(), TrapError> {
        self.vcpu
            .complete_pending_io_exit()
            .map_err(|error| TrapError::Hypervisor(format!("KVM pending IO: {error}")))
    }

    fn arm_run_kick(
        &mut self,
        kick: &Self::Kick,
        _: carrick_hal::KickCustody,
    ) -> Result<(), TrapError> {
        self.vcpu.run_map().arm_kick(kick);
        Ok(())
    }

    fn disarm_run_kick(kick: &Self::Kick, _: carrick_hal::KickCustody) {
        kick.disarm_run();
    }

    fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
        self.production_run
            .as_ref()
            .map(crate::cpl0_boot::ProductionRunContext::physical_slot)
    }

    fn get_reg(&self, reg: X86Reg) -> Result<u64, TrapError> {
        self.vcpu.get_gpr(reg)
    }

    fn read_sys_reg(&self, reg: X86SysReg) -> Result<u64, TrapError> {
        match reg {
            X86SysReg::Msr(msr) => self.vcpu.read_msr(msr),
            X86SysReg::FsBase => self.get_fs_base(),
            X86SysReg::Cs => Ok(u64::from(
                self.vcpu
                    .fd()
                    .get_sregs()
                    .map_err(|e| TrapError::Hypervisor(e.to_string()))?
                    .cs
                    .selector,
            )),
            X86SysReg::GsBase => Ok(self
                .vcpu
                .fd()
                .get_sregs()
                .map_err(|e| TrapError::Hypervisor(e.to_string()))?
                .gs
                .base),
        }
    }

    fn write_sys_reg(&mut self, reg: X86SysReg, value: u64) -> Result<(), TrapError> {
        match reg {
            X86SysReg::Msr(msr) => self.write_msr(msr, value),
            X86SysReg::FsBase => self.set_fs_base(value),
            X86SysReg::Cs | X86SysReg::GsBase => Err(TrapError::Hypervisor(format!(
                "KVM carrier refused write to read-only sysreg {reg:?}"
            ))),
        }
    }

    fn has_in_flight_event(&self) -> Result<bool, TrapError> {
        crate::cpl0_boot::kvm_vcpu_has_in_flight_event(&self.vcpu)
    }
}

impl KvmCpuBackend {
    fn get_fs_base(&self) -> Result<u64, TrapError> {
        Ok(self
            .vcpu
            .fd()
            .get_sregs()
            .map_err(|e| TrapError::Hypervisor(e.to_string()))?
            .fs
            .base)
    }
    fn set_fs_base(&mut self, address: u64) -> Result<(), TrapError> {
        let mut sregs = self
            .vcpu
            .fd()
            .get_sregs()
            .map_err(|e| TrapError::Hypervisor(e.to_string()))?;
        sregs.fs.base = address;
        self.vcpu
            .fd()
            .set_sregs(&sregs)
            .map_err(|e| TrapError::Hypervisor(e.to_string()))
    }

    fn write_msr(&mut self, msr: u32, value: u64) -> Result<(), TrapError> {
        let msrs = kvm_bindings::Msrs::from_entries(&[kvm_bindings::kvm_msr_entry {
            index: msr,
            data: value,
            ..Default::default()
        }])
        .map_err(|error| TrapError::Hypervisor(format!("write_msr entry: {error}")))?;
        let written = self
            .vcpu
            .fd()
            .set_msrs(&msrs)
            .map_err(|error| TrapError::Hypervisor(format!("KVM_SET_MSRS: {error}")))?;
        if written != 1 {
            return Err(TrapError::Hypervisor("KVM_SET_MSRS refused entry".into()));
        }
        Ok(())
    }
}

pub struct KvmCarrierCpu;

impl KvmCarrierCpu {
    pub fn create_stopped(layout: BringupLayout) -> Result<CarrierCpu<KvmCpuIo>, TrapError> {
        let mut vm =
            crate::KvmVm::create_empty().map_err(|e| TrapError::Hypervisor(e.to_string()))?;
        let mut vcpu = vm
            .add_vcpu()
            .map_err(|e| TrapError::Hypervisor(e.to_string()))?;
        carrick_x86::program_longmode_entry(&mut vcpu, layout, 0x1000, 0x2000)?;
        CarrierCpu::new(claim_carrier_cpu_io(KvmCpuBackend {
            vcpu,
            _vm: vm,
            layout,
            production_run: None,
            production_static: None,
            arm: carrick_hal::ArmCell::new(),
        }))
    }

    pub(crate) fn from_production(
        vcpu: crate::KvmVcpu,
        vm: crate::KvmVm,
        layout: BringupLayout,
        production_run: crate::cpl0_boot::ProductionRunContext,
        child_bindings: CarrierChildBindings,
    ) -> Result<CarrierCpu<KvmCpuIo>, TrapError> {
        let static_state = ProductionCpuStatic {
            sregs: vcpu
                .fd()
                .get_sregs()
                .map_err(|error| TrapError::Hypervisor(format!("KVM sregs: {error}")))?,
            lstar: vcpu
                .read_msr(0xc000_0082)
                .map_err(|error| TrapError::Hypervisor(format!("KVM lstar: {error}")))?,
            star: vcpu
                .read_msr(0xc000_0081)
                .map_err(|error| TrapError::Hypervisor(format!("KVM star: {error}")))?,
            sfmask: vcpu
                .read_msr(0xc000_0084)
                .map_err(|error| TrapError::Hypervisor(format!("KVM sfmask: {error}")))?,
        };
        let maintenance_root = production_run.maintenance_root.ok_or_else(|| {
            TrapError::Hypervisor("worker production run has no maintenance root".into())
        })?;
        CarrierCpu::new_with_maintenance(
            claim_carrier_cpu_io(KvmCpuBackend {
                vcpu,
                _vm: vm,
                layout,
                production_run: Some(production_run),
                production_static: Some(static_state),
                arm: carrick_hal::ArmCell::new(),
            }),
            child_bindings,
            Some(maintenance_root),
        )
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod in_flight_event_tests {
    use super::*;
    use carrick_hal::guest_arch_binding::{GuestArchBinding, core_arch::*};
    use carrick_hal::threaded::{X86_TASK_RESUME_MAGIC, X86_TASK_RESUME_PAYLOAD_LEN};
    use carrick_x86::arch_context::X86ArchContext;
    use std::num::NonZeroU64;
    use std::sync::{Arc, Mutex};

    struct SharedKvmBackend {
        inner: Arc<Mutex<KvmCpuBackend>>,
        arm: carrick_hal::ArmCell,
    }

    impl carrick_hal::CarrierCpu for SharedKvmBackend {
        type Image = X86VcpuSnapshot;
        type Reg = X86Reg;
        type SysReg = X86SysReg;
        type Kick = crate::KvmKickHandle;
        type Watchdog = crate::cpl0_boot::Watchdog;
        type Exit = VcpuExit;

        fn for_current_thread_kick() -> Self::Kick {
            KvmCpuBackend::for_current_thread_kick()
        }
        fn read_image(&self) -> Result<X86VcpuSnapshot, TrapError> {
            self.inner.lock().expect("kvm backend").read_image()
        }
        fn write_image(&mut self, image: &X86VcpuSnapshot) -> Result<(), TrapError> {
            self.inner.lock().expect("kvm backend").write_image(image)
        }
        fn arm_cell(&self) -> &carrick_hal::ArmCell {
            &self.arm
        }
        fn run(
            &mut self,
            entry: carrick_hal::ArmedEntry<'_, Self::Kick>,
        ) -> Result<VcpuExit, TrapError> {
            self.inner.lock().expect("kvm backend").run(entry)
        }
        fn complete_pending_io(&mut self) -> Result<(), TrapError> {
            self.inner
                .lock()
                .expect("kvm backend")
                .complete_pending_io()
        }
        fn arm_run_kick(
            &mut self,
            kick: &Self::Kick,
            custody: carrick_hal::KickCustody,
        ) -> Result<(), TrapError> {
            self.inner
                .lock()
                .expect("kvm backend")
                .arm_run_kick(kick, custody)
        }
        fn disarm_run_kick(kick: &Self::Kick, custody: carrick_hal::KickCustody) {
            KvmCpuBackend::disarm_run_kick(kick, custody)
        }
        fn physical_slot(&self) -> Option<carrick_guest_arch::CpuId> {
            self.inner.lock().expect("kvm backend").physical_slot()
        }
        fn get_reg(&self, reg: X86Reg) -> Result<u64, TrapError> {
            self.inner.lock().expect("kvm backend").get_reg(reg)
        }
        fn read_sys_reg(&self, reg: X86SysReg) -> Result<u64, TrapError> {
            self.inner.lock().expect("kvm backend").read_sys_reg(reg)
        }
        fn write_sys_reg(&mut self, reg: X86SysReg, value: u64) -> Result<(), TrapError> {
            self.inner
                .lock()
                .expect("kvm backend")
                .write_sys_reg(reg, value)
        }
        fn has_in_flight_event(&self) -> Result<bool, TrapError> {
            self.inner
                .lock()
                .expect("kvm backend")
                .has_in_flight_event()
        }
    }

    fn user_context(mut image: X86VcpuSnapshot) -> X86ArchContext {
        let nz = |n| NonZeroU64::new(n).expect("nonzero");
        let root = RootGpa::page_aligned(FrameGpa::new(0x2000)).expect("aligned root");
        let binding = GuestArchBinding::x86(
            TaskIdentity {
                carrier: CarrierGeneration::new(nz(1)),
                task: TaskSerial::new(nz(2)),
                execution: ExecutionGeneration::new(nz(12)),
            },
            AddressContext {
                root,
                mm: MmGeneration::new(nz(22)),
                generation: ContextGeneration::new(nz(32)),
            },
        );
        image.gprs = [0x11; 16];
        image.rsp = 0x00ff_fffe_fd00;
        image.gprs[7] = image.rsp;
        image.rip = 0x40_17ba;
        image.cr3 = root.address().raw();
        image.fs_base = 0x7000_0000;
        image.gs_base = 0;
        let xs = image.xsave.as_mut().expect("xsave");
        xs[512..520].copy_from_slice(&7u64.to_le_bytes());
        let mut resume = [0; X86_TASK_RESUME_PAYLOAD_LEN];
        for (slot, word) in [
            15,
            image.rip,
            39,
            172,
            0x2_0000,
            0x202,
            0,
            X86_TASK_RESUME_MAGIC,
        ]
        .into_iter()
        .enumerate()
        {
            resume[slot * 8..slot * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        X86ArchContext::capture(binding, &image, resume).expect("capture user context")
    }

    #[test]
    fn kvm_save_and_detach_refuses_in_flight_page_fault_and_preserves_cr2() {
        carrick_test_support::require_kvm!();
        let mut vm = crate::KvmVm::create_empty().expect("create kvm vm");
        let mut vcpu = vm.add_vcpu().expect("add vcpu");
        let layout = crate::cpl0_boot::LAYOUT;
        carrick_x86::program_longmode_entry(&mut vcpu, layout, 0x1000, 0x2000).expect("long mode");
        let backend = Arc::new(Mutex::new(KvmCpuBackend {
            vcpu,
            _vm: vm,
            layout,
            production_run: None,
            production_static: None,
            arm: carrick_hal::ArmCell::new(),
        }));
        let mut cpu = CarrierCpu::new(claim_carrier_cpu_io(SharedKvmBackend {
            inner: Arc::clone(&backend),
            arm: carrick_hal::ArmCell::new(),
        }))
        .expect("create carrier cpu");
        let ctx = user_context(cpu.neutral_image().clone());
        let task = ctx.binding().task();
        cpu.load(ctx.clone()).expect("load user context");

        // Reproduce the exact KVM stop captured on #4142 vfork_500: Ring-3
        // COW write #PF (vector 14, error_code = 7) injected with CR2 = 0x403040.
        const COW_CR2: u64 = 0x40_3040;
        let mut events = {
            let guard = backend.lock().expect("backend");
            let fd = guard.vcpu.fd();
            let mut sregs = fd.get_sregs().expect("get_sregs");
            sregs.cr2 = COW_CR2;
            fd.set_sregs(&sregs).expect("set_sregs cr2");

            let mut events = fd.get_vcpu_events().expect("get_vcpu_events");
            events.exception.injected = 1;
            events.exception.nr = 14;
            events.exception.has_error_code = 1;
            events.exception.error_code = 0x7;
            fd.set_vcpu_events(&events).expect("inject #PF vcpu event");
            events
        };

        let refusal = cpu.save_and_detach(task);
        assert!(
            refusal.is_err(),
            "save_and_detach must refuse a vCPU with an injected #PF instead of zeroing CR2: {refusal:?}"
        );
        assert_eq!(
            cpu.loaded_binding(),
            Some(ctx.binding()),
            "refused detach must leave loaded custody intact"
        );
        {
            let guard = backend.lock().expect("backend");
            let fd = guard.vcpu.fd();
            assert_eq!(
                fd.get_sregs().expect("get_sregs after refusal").cr2,
                COW_CR2,
                "refused detach must not wipe CR2"
            );
            let after = fd.get_vcpu_events().expect("get_vcpu_events after refusal");
            assert_eq!(after.exception.injected, 1);
            assert_eq!(after.exception.nr, 14);
            assert_eq!(after.exception.error_code, 0x7);

            // Also refuse injected interrupt, injected NMI, and interrupt shadow.
            events.exception.injected = 0;
            events.exception.has_error_code = 0;
            events.exception.error_code = 0;
            events.interrupt.injected = 1;
            events.interrupt.nr = carrick_x86::interrupts::RESCHED_VECTOR;
            fd.set_vcpu_events(&events).expect("inject interrupt event");
        }
        assert!(
            cpu.save_and_detach(task).is_err(),
            "save_and_detach must refuse an injected interrupt"
        );

        {
            let guard = backend.lock().expect("backend");
            let fd = guard.vcpu.fd();
            events.interrupt.injected = 0;
            events.nmi.injected = 1;
            events.flags |= kvm_bindings::KVM_VCPUEVENT_VALID_NMI_PENDING;
            fd.set_vcpu_events(&events).expect("inject nmi event");
        }
        assert!(
            cpu.save_and_detach(task).is_err(),
            "save_and_detach must refuse an injected NMI"
        );

        {
            let guard = backend.lock().expect("backend");
            let fd = guard.vcpu.fd();
            events.nmi.injected = 0;
            events.interrupt.shadow = kvm_bindings::KVM_X86_SHADOW_INT_MOV_SS as u8;
            events.flags |= kvm_bindings::KVM_VCPUEVENT_VALID_SHADOW;
            fd.set_vcpu_events(&events).expect("inject mov-ss shadow");
        }
        assert!(
            cpu.save_and_detach(task).is_err(),
            "save_and_detach must refuse an active interrupt shadow"
        );

        // Clearing every in-flight event restores saveability cleanly.
        {
            let guard = backend.lock().expect("backend");
            events.interrupt.shadow = 0;
            guard
                .vcpu
                .fd()
                .set_vcpu_events(&events)
                .expect("clear vcpu events");
        }
        let saved = cpu
            .save_and_detach(task)
            .expect("clean vCPU must save and detach");
        assert_eq!(saved.state(), ctx.state());
        cpu.audit_idle().expect("detached vCPU is idle");
    }
}
