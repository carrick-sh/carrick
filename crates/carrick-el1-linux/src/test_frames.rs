//! Host-test syscall frames shared by the dispatch witnesses.
use carrick_el1_abi::TrapFrame;
use carrick_guest_arch::UserVa;

/// Host-test frame with the production CPL0 scheduler capability boundary.
pub(crate) struct Cpl0IdentityFrame(pub(crate) TrapFrame);
impl carrick_personality_linux::dispatch::SyscallFrame for Cpl0IdentityFrame {
    fn canonical_ordinal(&self) -> carrick_syscall_abi::CanonicalNr {
        carrick_personality_linux::dispatch::SyscallFrame::canonical_ordinal(&self.0)
    }
    fn argument(&self, index: usize) -> Option<u64> {
        carrick_personality_linux::dispatch::SyscallFrame::argument(&self.0, index)
    }
    fn result(&self) -> carrick_guest_arch::NativeReturnWord {
        carrick_personality_linux::dispatch::SyscallFrame::result(&self.0)
    }
    fn set_result(&mut self, result: carrick_guest_arch::NativeReturnWord) {
        carrick_personality_linux::dispatch::SyscallFrame::set_result(&mut self.0, result);
    }
    fn slot(&self) -> Option<carrick_guest_arch::SlotId> {
        carrick_personality_linux::dispatch::SyscallFrame::slot(&self.0)
    }
    fn user_sp(&self) -> Option<UserVa> {
        carrick_personality_linux::dispatch::SyscallFrame::user_sp(&self.0)
    }
}
impl crate::dispatch::GuestDispatchFrame for Cpl0IdentityFrame {
    fn native_number(&self) -> carrick_guest_arch::NativeOrdinal {
        carrick_guest_arch::NativeOrdinal::new(218)
    }
    fn crossing_set(&self) -> carrick_personality_linux::crossing::HostCrossingSet {
        carrick_personality_linux::crossing::HostCrossingSet::X86
    }
    fn arm_frame(&mut self) -> Option<&mut TrapFrame> {
        None
    }
    fn arm_frame_ref(&self) -> Option<&TrapFrame> {
        None
    }
    fn arm_scheduler(&self) -> bool {
        false
    }
    fn robust_publications(&self) -> Option<&core::sync::atomic::AtomicU64> {
        None
    }
}
