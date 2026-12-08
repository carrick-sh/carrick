//! Neutral operating system personality API for Carrick.
//!
//! Re-exports the single path for personality-facing contracts: the [`Personality`]
//! trait, TLS / context pointer register selections, and typed keys an external
//! personality implementation requires.
#![no_std]

// 1. Personality trait, decoding interfaces, and memory copy handles from carrick-core
pub use carrick_core::{
    CallContext, CallOrdinal, Personality, PersonalityAbi, ThreadKey, UserMemory,
};

// 2. Thread pointer register from carrick-guest-arch
pub use carrick_guest_arch::{
    Aarch64ThreadPointerRegister, ThreadPointerRegister, X86ThreadPointerRegister,
};

// 3. Hardware boundary, errors, and typed keys from carrick-guest-arch
pub use carrick_guest_arch::{
    AddressSpaceRegister, Asid, CanonicalNr, CpuId, EntryArch, EntryDecodeError, EntryEvent,
    FaultInfo, FrameGpa, GuestIsa, KernelVa, NativeAbi, NativeReturnWord, ReturnKind, RootGpa,
    ServiceError, SlotId, ThreadContext, UserReturn, UserVa,
};

// 4. Neutral process identity and termination from core
pub use carrick_core::{TaskKey, TaskRusage, TaskSerial, TerminationStatus};

// 5. Neutral lifecycle authority and entry tokens from carrick-core-abi
pub use carrick_core_abi::{
    EntryRef, EntryState, GateState, NativeRunFailureCause, NativeRunFailureReason, Served,
    ThreadLedgerActivity,
};

// 6. Capability-based neutral file service
pub use carrick_core::file;

// 7. Neutral syscall register frame implemented directly by native trap frames
/// Registers needed by shared syscall families. Native frames implement this
/// directly; no ISA-shaped substitute frame is constructed.
pub trait SyscallFrame {
    fn canonical_ordinal(&self) -> CanonicalNr;
    fn argument(&self, index: usize) -> Option<u64>;
    fn result(&self) -> NativeReturnWord;
    fn set_result(&mut self, result: NativeReturnWord);
    fn slot(&self) -> Option<SlotId>;
    /// Index within the supplied task slice. A projected one-task slice uses
    /// index zero while retaining its real CPU slot in `slot()`.
    fn task_index(&self) -> usize {
        self.slot().map_or(usize::MAX, SlotId::index)
    }
    fn user_sp(&self) -> Option<UserVa>;
}
