//! Shared AArch64 parked-context ABI. Machine conversion belongs to the ISA leaf.

use crate::ThreadCtx;
use carrick_guest_arch::{
    AddressContext, ContextGeneration, FrameGpa, MmGeneration, RootGpa, SavedSyscallPc,
    SavedSyscallPcWord,
};
use core::num::NonZeroU64;

/// Mask extracting the physical base address from an ARM TTBR0_EL1 register value
/// (bits \[47:12\], page-aligned). Upper bits \[63:48\] store the ASID.
pub const AARCH64_ROOT_ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;

/// The zero-valid AArch64 save area in a shared scheduler record.
/// Holds the architectural thread context and exact address-space binding.
#[repr(C, align(16))]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
    ::zerocopy::FromZeros,
)]
pub struct Aarch64ParkedContext {
    pub native: ThreadCtx,
    root: u64,
    mm: u64,
    generation: u64,
    saved_syscall_pc: u64,
}

const _: () = {
    assert!(core::mem::offset_of!(Aarch64ParkedContext, native) == 0);
    assert!(core::mem::offset_of!(Aarch64ParkedContext, root) == 832);
    assert!(core::mem::offset_of!(Aarch64ParkedContext, mm) == 840);
    assert!(core::mem::offset_of!(Aarch64ParkedContext, generation) == 848);
    assert!(core::mem::offset_of!(Aarch64ParkedContext, saved_syscall_pc) == 856);
    assert!(core::mem::size_of::<Aarch64ParkedContext>() == 864);
    assert!(core::mem::align_of::<Aarch64ParkedContext>() == 16);
};

/// A trapped thread's saved context, with where its PC sits relative to its
/// `SVC`, as native admission receives it (#2900). Only a saved context
/// makes one, so admission can bind it to an address space but never
/// relabel the PC: a rerun already rewound onto its `SVC`, or an interrupt
/// or fault's resume point, is parked exactly as its frame carried it. One
/// pointer wide, so the context is never copied onto a small EL1 stack.
#[derive(Clone, Copy, Debug)]
pub struct Aarch64EntryContext<'a>(&'a Aarch64ParkedContext);

impl<'a> Aarch64EntryContext<'a> {
    /// The context `ThreadCpu::save` captured from the trapped frame. Its
    /// position word is the frame's, verbatim; its address binding is not
    /// read.
    pub fn saved(saved: &'a Aarch64ParkedContext) -> Self {
        Self(saved)
    }

    /// The architectural registers.
    pub fn native(&self) -> &'a ThreadCtx {
        &self.0.native
    }

    /// Where the PC sits, as stored.
    pub fn position(&self) -> SavedSyscallPcWord {
        self.0.saved_syscall_pc_word()
    }
}

impl Aarch64ParkedContext {
    /// A thread context saved at a trap whose PC sits at `position`, not
    /// yet bound to an address space.
    pub fn trapped(native: ThreadCtx, position: SavedSyscallPc) -> Self {
        Self {
            native,
            saved_syscall_pc: position.word(),
            ..Self::ZERO
        }
    }

    /// Bind an admitted entry context to its root register, MM and
    /// generation, keeping its PC's position.
    pub fn admitted(
        entry: Aarch64EntryContext<'_>,
        register: u64,
        mm: u64,
        generation: u64,
    ) -> Self {
        Self {
            native: *entry.native(),
            root: register,
            mm,
            generation,
            saved_syscall_pc: entry.position().stored(),
        }
    }

    /// Bind an admitted entry context to an exact address context, keeping
    /// its PC's position.
    pub fn admitted_at(entry: Aarch64EntryContext<'_>, address: AddressContext<RootGpa>) -> Self {
        Self {
            native: *entry.native(),
            root: address.root.address().raw(),
            mm: address.mm.raw().get(),
            generation: address.generation.raw().get(),
            saved_syscall_pc: entry.position().stored(),
        }
    }

    /// The exact root incarnation saved with this parked execution context.
    pub fn address_context(&self) -> Option<AddressContext<RootGpa>> {
        Some(AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(self.root & AARCH64_ROOT_ADDRESS_MASK))?,
            mm: MmGeneration::new(NonZeroU64::new(self.mm)?),
            generation: ContextGeneration::new(NonZeroU64::new(self.generation)?),
        })
    }

    pub const ZERO: Self = Self {
        native: ThreadCtx::ZERO,
        root: 0,
        mm: 0,
        generation: 0,
        saved_syscall_pc: 0,
    };

    pub fn from_parts(native: ThreadCtx, address: AddressContext<RootGpa>) -> Self {
        Self {
            native,
            root: address.root.address().raw(),
            mm: address.mm.raw().get(),
            generation: address.generation.raw().get(),
            saved_syscall_pc: 0,
        }
    }

    pub fn from_register(native: ThreadCtx, register: u64, mm: u64, generation: u64) -> Self {
        Self {
            native,
            root: register,
            mm,
            generation,
            saved_syscall_pc: 0,
        }
    }

    pub fn authenticates(&self, expected: AddressContext<RootGpa>) -> bool {
        let physical_root = self.root & AARCH64_ROOT_ADDRESS_MASK;
        physical_root != 0
            && physical_root == expected.root.address().raw()
            && self.mm == expected.mm.raw().get()
            && self.generation == expected.generation.raw().get()
    }

    pub fn fork_child(mut self, address: AddressContext<RootGpa>) -> Self {
        self.native.x[0] = 0;
        self.root = address.root.address().raw();
        self.mm = address.mm.raw().get();
        self.generation = address.generation.raw().get();
        self
    }

    pub fn set_syscall_return(&mut self, value: u64) {
        self.native.x[0] = value;
    }

    pub fn syscall_return(&self) -> u64 {
        self.native.x[0]
    }

    pub fn root(&self) -> u64 {
        self.root
    }

    pub fn mm(&self) -> u64 {
        self.mm
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Replace the architectural PC and its syscall-relative meaning together.
    pub fn replace_saved_pc(&mut self, pc: u64, position: SavedSyscallPc) {
        self.native.pc = pc;
        self.saved_syscall_pc = position.word();
    }

    /// Save a frame's PC with the position word it carries, verbatim: a
    /// corrupt word stays corrupt for [`Self::saved_syscall_pc`] to refuse.
    pub fn replace_saved_pc_word(&mut self, pc: u64, word: carrick_guest_arch::SavedSyscallPcWord) {
        self.native.pc = pc;
        self.saved_syscall_pc = word.stored();
    }

    /// The position word a frame loaded from this context carries.
    pub fn saved_syscall_pc_word(&self) -> carrick_guest_arch::SavedSyscallPcWord {
        carrick_guest_arch::SavedSyscallPcWord::from_stored(self.saved_syscall_pc)
    }

    /// Interpret the position stored with this exact saved context.
    pub fn saved_syscall_pc(&self) -> Option<SavedSyscallPc> {
        SavedSyscallPc::from_word(self.saved_syscall_pc)
    }

    /// Lower retained owner custody to the same native entry instruction.
    /// The original arguments survive; the entry consumes the continuation
    /// before dispatching any new operation.
    pub fn host_resume(
        &self,
        disposition: crate::object_wait::ResumeDisposition,
    ) -> Option<ThreadCtx> {
        let mut native = self.native;
        use crate::object_wait::{OwnerEntry, ResumeDisposition};
        match disposition {
            ResumeDisposition::UserReturn => {}
            ResumeDisposition::OwnerContinuation(OwnerEntry::Exception) => return None,
            ResumeDisposition::OwnerContinuation(OwnerEntry::Syscall) => {
                // The context's own position: one already at its `SVC`
                // (rewound in place, #2900) is never rewound again.
                native.pc = self
                    .saved_syscall_pc()?
                    .syscall_instruction(native.pc, carrick_guest_arch::AARCH64_SVC_LEN)?;
                if native.pc == 0 || !native.pc.is_multiple_of(4) || native.pstate & 0xf != 0 {
                    return None;
                }
            }
        }
        Some(native)
    }
}

impl carrick_guest_arch::ProcessContext for Aarch64ParkedContext {
    fn authenticates(&self, expected: AddressContext<RootGpa>) -> bool {
        Aarch64ParkedContext::authenticates(self, expected)
    }
    fn fork_child(self, address: AddressContext<RootGpa>) -> Self {
        Aarch64ParkedContext::fork_child(self, address)
    }
    fn set_user_stack(&mut self, stack: u64) {
        self.native.sp_el0 = stack;
    }
    fn set_syscall_return(&mut self, value: u64) {
        Aarch64ParkedContext::set_syscall_return(self, value);
    }
    fn set_syscall_number(&mut self, number: u64) {
        self.native.x[8] = number;
    }
    fn syscall_return(&self) -> u64 {
        Aarch64ParkedContext::syscall_return(self)
    }
    /// Only a PC after `SVC` moves: a context already at its `SVC` (rewound
    /// once, parked on an object at it, or interrupted) keeps it (#2851).
    fn restart_syscall(&mut self) {
        if let Some(pc) = self.saved_syscall_pc().and_then(|position| {
            position.syscall_instruction(self.native.pc, carrick_guest_arch::AARCH64_SVC_LEN)
        }) {
            self.replace_saved_pc(pc, SavedSyscallPc::AtSyscall);
        }
    }
    fn saved_syscall_pc(&self) -> Option<SavedSyscallPc> {
        Aarch64ParkedContext::saved_syscall_pc(self)
    }
}

impl carrick_guest_arch::ThreadContext for Aarch64ParkedContext {
    fn thread_pointer(&self, register: carrick_guest_arch::ThreadPointerRegister) -> u64 {
        self.native.thread_pointer(register)
    }

    fn set_thread_pointer(
        &mut self,
        register: carrick_guest_arch::ThreadPointerRegister,
        value: u64,
    ) {
        self.native.set_thread_pointer(register, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_guest_arch::{
        ContextGeneration, FrameGpa, MmGeneration, ProcessContext, ThreadContext,
        ThreadPointerRegister,
    };
    use core::num::NonZeroU64;

    #[test]
    fn host_resume_refuses_exception_owner() {
        let mut native = ThreadCtx::ZERO;
        native.pc = 0x4000; // An exception frame saves the faulting PC.
        let ctx = Aarch64ParkedContext::from_parts(native, test_address(0x1000, 1, 1));
        assert!(
            ctx.host_resume(crate::object_wait::ResumeDisposition::OwnerContinuation(
                crate::object_wait::OwnerEntry::Exception
            ))
            .is_none()
        );
    }

    /// #2851, one lane: a saved SVC rerun twice stays at `SVC`, and a context
    /// an object park saved at its `SVC` is never rewound by a host resume.
    #[test]
    fn a_saved_svc_rerun_twice_stays_at_its_instruction() {
        let mut native = ThreadCtx::ZERO;
        native.pc = 0x4008; // ELR after `svc` at 0x4004.
        let mut ctx = Aarch64ParkedContext::from_parts(native, test_address(0x1000, 1, 1));
        ctx.restart_syscall();
        assert_eq!(
            (ctx.native.pc, ctx.saved_syscall_pc()),
            (0x4004, Some(SavedSyscallPc::AtSyscall))
        );
        ctx.restart_syscall();
        assert_eq!(ctx.native.pc, 0x4004);
        let mut parked =
            Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, test_address(0x1000, 1, 1));
        parked.replace_saved_pc(0x5004, SavedSyscallPc::AtSyscall);
        parked.restart_syscall();
        assert_eq!(parked.native.pc, 0x5004);
    }

    fn test_address(root_addr: u64, mm_val: u64, gen_val: u64) -> AddressContext<RootGpa> {
        AddressContext {
            root: RootGpa::page_aligned(FrameGpa::new(root_addr)).unwrap(),
            mm: MmGeneration::new(NonZeroU64::new(mm_val).unwrap()),
            generation: ContextGeneration::new(NonZeroU64::new(gen_val).unwrap()),
        }
    }

    #[test]
    fn aarch64_context_authenticates_and_refuses_mismatches() {
        let binding = test_address(0x1000, 1, 1);
        let ctx = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, binding);

        // Authenticates against its own binding
        assert!(ctx.authenticates(binding));

        // Refuses differing root
        let diff_root = test_address(0x2000, 1, 1);
        assert!(!ctx.authenticates(diff_root));

        // Refuses differing mm
        let diff_mm = test_address(0x1000, 2, 1);
        assert!(!ctx.authenticates(diff_mm));

        // Refuses differing generation
        let diff_gen = test_address(0x1000, 1, 2);
        assert!(!ctx.authenticates(diff_gen));

        // ASID in upper register bits authenticates against clean page-aligned GPA
        let asid_ctx =
            Aarch64ParkedContext::from_register(ThreadCtx::ZERO, 0xabcd_0000_0000_1000, 1, 1);
        assert!(asid_ctx.authenticates(binding));
        assert!(!asid_ctx.authenticates(diff_root));

        // Zero root does not authenticate
        let zero_ctx = Aarch64ParkedContext::ZERO;
        assert!(!zero_ctx.authenticates(binding));
    }

    #[test]
    fn aarch64_context_fork_child_clears_x0_and_rebinds_address() {
        let parent_binding = test_address(0x1000, 1, 1);
        let mut parent_ctx = Aarch64ParkedContext::from_parts(ThreadCtx::ZERO, parent_binding);
        parent_ctx.native.x[0] = 42;
        parent_ctx.native.x[1] = 123;

        let child_binding = test_address(0x2000, 2, 1);
        let child_ctx = parent_ctx.fork_child(child_binding);

        // x0 is cleared to 0 (fork child return value)
        assert_eq!(child_ctx.syscall_return(), 0);
        assert_eq!(child_ctx.native.x[0], 0);
        assert_eq!(child_ctx.native.x[1], 123);

        // Child authenticates against child binding
        assert!(child_ctx.authenticates(child_binding));

        // Child REFUSES parent's binding
        assert!(!child_ctx.authenticates(parent_binding));
    }

    #[test]
    fn aarch64_context_set_user_stack_updates_only_sp_el0() {
        const OLD_STACK: u64 = 0x0000_ffff_d000_1000;
        const NEW_STACK: u64 = 0x0000_ffff_e000_ff00;
        const TLS_TPIDR_EL0: u64 = 0x0000_ffff_cc00_0710;
        const TLS_X18: u64 = 0x0000_ffff_ee18_0018;

        let mut native = ThreadCtx::ZERO;
        native.x = core::array::from_fn(|i| 0x1000_0000_0000_0000 | ((i as u64 + 1) * 0x101));
        native.pc = 0x0000_aaaa_bbbb_0040;
        native.pstate = 0x6000_0000;
        native.sp_el0 = OLD_STACK;
        native.tpidrro_el0 = 0x0000_ffff_cc00_0720;
        native.contextidr_el1 = 0x0000_0000_cafe_0001;
        native.v = core::array::from_fn(|i| {
            ((0x2000_0000_0000_0000_u128 | (i as u128 + 1)) << 64)
                | (0x3000_0000_0000_0000_u128 | (i as u128 + 1))
        });
        native.fpsr = 0x0800_0010;
        native.fpcr = 0x0100_0000;

        let binding = test_address(0x3000, 7, 11);
        let initial_contexts = [
            Aarch64ParkedContext::from_parts(native, binding),
            Aarch64ParkedContext::from_register(native, 0xabcd_0000_0000_3000, 7, 11),
        ];

        for mut ctx in initial_contexts {
            ctx.set_thread_pointer(ThreadPointerRegister::TPIDR_EL0, TLS_TPIDR_EL0);
            ctx.set_thread_pointer(ThreadPointerRegister::X18, TLS_X18);
            let before = ctx;
            assert_eq!(before.native.sp_el0, OLD_STACK);
            assert_ne!(OLD_STACK, NEW_STACK);

            ProcessContext::set_user_stack(&mut ctx, NEW_STACK);

            assert_eq!(ctx.native.sp_el0, NEW_STACK);

            // Every other saved register and FP/SIMD word keeps its exact value.
            assert_eq!(ctx.native.x, before.native.x);
            assert_eq!(
                ProcessContext::syscall_return(&ctx),
                before.syscall_return()
            );
            assert_eq!(ctx.native.pc, before.native.pc);
            assert_eq!(ctx.native.pstate, before.native.pstate);
            assert_eq!(ctx.native.tpidr_el0, TLS_TPIDR_EL0);
            assert_eq!(ctx.native.tpidrro_el0, before.native.tpidrro_el0);
            assert_eq!(ctx.native.contextidr_el1, before.native.contextidr_el1);
            assert_eq!(ctx.native.v, before.native.v);
            assert_eq!(ctx.native.fpsr, before.native.fpsr);
            assert_eq!(ctx.native.fpcr, before.native.fpcr);

            // Both AArch64 TLS thread-pointer registers remain intact.
            assert_eq!(
                ctx.thread_pointer(ThreadPointerRegister::TPIDR_EL0),
                TLS_TPIDR_EL0
            );
            assert_eq!(ctx.thread_pointer(ThreadPointerRegister::X18), TLS_X18);

            // Address binding (including upper ASID bits in root) remains intact.
            assert_eq!(ctx.address_context(), Some(binding));
            assert!(ProcessContext::authenticates(&ctx, binding));
            assert!(!ProcessContext::authenticates(
                &ctx,
                test_address(0x4000, 7, 11)
            ));
            assert!(!ProcessContext::authenticates(
                &ctx,
                test_address(0x3000, 8, 11)
            ));
            assert!(!ProcessContext::authenticates(
                &ctx,
                test_address(0x3000, 7, 12)
            ));
            assert_eq!(ctx.root(), before.root());
            assert_eq!(ctx.mm(), before.mm());
            assert_eq!(ctx.generation(), before.generation());

            // Exhaustive whole-struct equality (including private padding/binding fields).
            let mut expected = before;
            expected.native.sp_el0 = NEW_STACK;
            assert_eq!(ctx, expected);

            // Composed fork_child + set_user_stack (vfork/clone child setup).
            let child_binding = test_address(0x5000, 9, 13);
            let mut child = ProcessContext::fork_child(before, child_binding);
            ProcessContext::set_user_stack(&mut child, NEW_STACK);
            assert_eq!(child.native.sp_el0, NEW_STACK);
            assert_eq!(ProcessContext::syscall_return(&child), 0);
            assert_eq!(&child.native.x[1..], &before.native.x[1..]);
            assert_eq!(child.native.pc, before.native.pc);
            assert_eq!(child.native.pstate, before.native.pstate);
            assert_eq!(child.native.v, before.native.v);
            assert_eq!(child.native.fpsr, before.native.fpsr);
            assert_eq!(child.native.fpcr, before.native.fpcr);
            assert_eq!(
                child.thread_pointer(ThreadPointerRegister::TPIDR_EL0),
                TLS_TPIDR_EL0
            );
            assert_eq!(child.thread_pointer(ThreadPointerRegister::X18), TLS_X18);
            assert_eq!(child.address_context(), Some(child_binding));
            assert!(ProcessContext::authenticates(&child, child_binding));
            assert!(!ProcessContext::authenticates(&child, binding));
        }
    }
}
