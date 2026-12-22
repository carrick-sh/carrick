//! File operations for delegated regular files at EL1.

use carrick_el1_abi::CopyRefusalReason;
use carrick_el1_abi::{
    CurrentTask, DELEGATED_FILE_MAX_SIZE, DELEGATED_FLAG_APPEND, DELEGATED_FLAG_READABLE,
    DELEGATED_FLAG_WRITABLE, DELEGATED_PAGE_SIZE, DELEGATED_STATE_GUEST, DelegatedFile,
    DelegatedInotify, DelegatedOpenFile, EL1_GUEST_LOCK_SPINS, MAX_DELEGATED_MARKS_PER_FILE,
};
use core::sync::atomic::Ordering;

#[cfg(any(test, feature = "host-test"))]
pub type TestUserAccess = std::boxed::Box<
    dyn Fn(
        carrick_guest_arch::UserVa,
        carrick_guest_arch::GuestLen,
        carrick_guest_arch::Access,
    ) -> bool,
>;
#[cfg(any(test, feature = "host-test"))]
std::thread_local! {
    /// Host fixture projection of live guest permissions (no host MMU at EL1).
    pub static TEST_USER_ACCESS: std::cell::RefCell<Option<TestUserAccess>> =
        const { std::cell::RefCell::new(None) };
    pub static SIMULATE_COPY_FAULT: core::sync::atomic::AtomicBool =
        const { core::sync::atomic::AtomicBool::new(false) };
    pub static SIMULATE_COPYOUT_FAULT: core::sync::atomic::AtomicBool =
        const { core::sync::atomic::AtomicBool::new(false) };
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[inline(always)]
unsafe fn copy_user_guarded_pages<const TO_USER: bool>(
    cur_task: &CurrentTask,
    dest: *mut u8,
    src: *const u8,
    len: usize,
) -> bool {
    #[inline(always)]
    unsafe fn copy_small<const TO_USER: bool>(
        fixup_ptr: *const u64,
        dest: *mut u8,
        src: *const u8,
        len: usize,
    ) -> bool {
        let mut success: u64 = 1;
        if TO_USER {
            // SAFETY: `fixup_ptr` is this task's fixup slot; user faults jump to
            // label `2:` which clears `fixup_pc` and returns failure.
            unsafe {
                core::arch::asm!(
                    "adr {tmp}, 2f",
                    "str {tmp}, [{fixup}]",
                    "cmp {len}, #8",
                    "b.lo 4f",
                    "5:",
                    "ldr {tmp}, [{src}], #8",
                    "sttr {tmp}, [{dst}]",
                    "add {dst}, {dst}, #8",
                    "sub {len}, {len}, #8",
                    "cmp {len}, #8",
                    "b.hs 5b",
                    "4:",
                    "cbz {len}, 1f",
                    "0:",
                    "ldrb {tmp:w}, [{src}], #1",
                    "sttrb {tmp:w}, [{dst}]",
                    "add {dst}, {dst}, #1",
                    "sub {len}, {len}, #1",
                    "cbnz {len}, 0b",
                    "1:",
                    "str xzr, [{fixup}]",
                    "b 3f",
                    "2:",
                    "str xzr, [{fixup}]",
                    "mov {succ}, #0",
                    "3:",
                    tmp = out(reg) _,
                    fixup = in(reg) fixup_ptr,
                    dst = inout(reg) dest => _,
                    src = inout(reg) src => _,
                    len = inout(reg) len => _,
                    succ = inout(reg) success,
                    options(nostack)
                );
            }
        } else {
            // SAFETY: see `TO_USER` branch above.
            unsafe {
                core::arch::asm!(
                    "adr {tmp}, 2f",
                    "str {tmp}, [{fixup}]",
                    "cmp {len}, #8",
                    "b.lo 4f",
                    "5:",
                    "ldtr {tmp}, [{src}]",
                    "add {src}, {src}, #8",
                    "str {tmp}, [{dst}], #8",
                    "sub {len}, {len}, #8",
                    "cmp {len}, #8",
                    "b.hs 5b",
                    "4:",
                    "cbz {len}, 1f",
                    "0:",
                    "ldtrb {tmp:w}, [{src}]",
                    "add {src}, {src}, #1",
                    "strb {tmp:w}, [{dst}], #1",
                    "sub {len}, {len}, #1",
                    "cbnz {len}, 0b",
                    "1:",
                    "str xzr, [{fixup}]",
                    "b 3f",
                    "2:",
                    "str xzr, [{fixup}]",
                    "mov {succ}, #0",
                    "3:",
                    tmp = out(reg) _,
                    fixup = in(reg) fixup_ptr,
                    dst = inout(reg) dest => _,
                    src = inout(reg) src => _,
                    len = inout(reg) len => _,
                    succ = inout(reg) success,
                    options(nostack)
                );
            }
        }
        success != 0
    }

    #[inline(always)]
    unsafe fn copy_page_bulk<const TO_USER: bool>(
        fixup_ptr: *const u64,
        dest: *mut u8,
        src: *const u8,
        len: usize,
    ) -> bool {
        let user_va = if TO_USER { dest as u64 } else { src as u64 };
        let par: u64;
        // SAFETY: IRQs are masked across `AT`/`ISB`/`MRS PAR_EL1` so preemption
        // cannot clobber `PAR_EL1`; caller's exact `DAIF` mask is restored.
        unsafe {
            if TO_USER {
                core::arch::asm!(
                    "mrs {daif}, daif",
                    "msr daifset, #2",
                    "at s1e0w, {va}",
                    "isb",
                    "mrs {par}, par_el1",
                    "msr daif, {daif}",
                    daif = out(reg) _,
                    va = in(reg) user_va,
                    par = out(reg) par,
                    options(nostack)
                );
            } else {
                core::arch::asm!(
                    "mrs {daif}, daif",
                    "msr daifset, #2",
                    "at s1e0r, {va}",
                    "isb",
                    "mrs {par}, par_el1",
                    "msr daif, {daif}",
                    daif = out(reg) _,
                    va = in(reg) user_va,
                    par = out(reg) par,
                    options(nostack)
                );
            }
        }
        if par & 1 != 0 {
            return false;
        }

        let mut success: u64 = 1;
        // SAFETY: `user_va..user_va+len` lies within one validated lower-half EL0
        // page (and outside the EL1 kernel window). Any concurrent unmap or RO
        // downgrade faults into label `2:`, which restores `PAN` and clears
        // `fixup_pc` before returning failure.
        unsafe {
            core::arch::asm!(
                ".arch_extension pan",
                "mrs {pan}, pan",
                "adr {tmp}, 2f",
                "str {tmp}, [{fixup}]",
                "msr pan, #0",
                "cmp {len}, #16",
                "b.lo 6f",
                "7:",
                "ldp {tmp}, {tmp2}, [{src}], #16",
                "stp {tmp}, {tmp2}, [{dst}], #16",
                "sub {len}, {len}, #16",
                "cmp {len}, #16",
                "b.hs 7b",
                "6:",
                "cmp {len}, #8",
                "b.lo 4f",
                "ldr {tmp}, [{src}], #8",
                "str {tmp}, [{dst}], #8",
                "sub {len}, {len}, #8",
                "4:",
                "cbz {len}, 1f",
                "0:",
                "ldrb {tmp:w}, [{src}], #1",
                "strb {tmp:w}, [{dst}], #1",
                "sub {len}, {len}, #1",
                "cbnz {len}, 0b",
                "1:",
                "msr pan, {pan}",
                "str xzr, [{fixup}]",
                "b 3f",
                "2:",
                "msr pan, {pan}",
                "str xzr, [{fixup}]",
                "mov {succ}, #0",
                "3:",
                pan = out(reg) _,
                tmp = out(reg) _,
                tmp2 = out(reg) _,
                fixup = in(reg) fixup_ptr,
                dst = inout(reg) dest => _,
                src = inout(reg) src => _,
                len = inout(reg) len => _,
                succ = inout(reg) success,
                options(nostack)
            );
        }
        success != 0
    }

    if len == 0 {
        return true;
    }
    let user_base = if TO_USER { dest as u64 } else { src as u64 };
    // access_ok: reject the EL1 kernel window, upper-half addresses, and
    // overflowing lengths before arming any fixup (#369).
    if carrick_el1_abi::user_range_overlaps_el1_kernel(user_base, len)
        || !valid_lower_half_range(user_base, len)
    {
        return false;
    }
    let fixup_ptr = &cur_task.linux.fixup_pc as *const _ as *const u64;
    let mut offset = 0usize;
    while offset < len {
        let cur_user = user_base + offset as u64;
        let page_rem = 4096 - (cur_user as usize & 4095);
        let chunk = core::cmp::min(len - offset, page_rem);
        // SAFETY: `offset + chunk <= len`, validated lower-half range.
        let ok = if chunk <= 16 {
            unsafe { copy_small::<TO_USER>(fixup_ptr, dest.add(offset), src.add(offset), chunk) }
        } else {
            unsafe {
                copy_page_bulk::<TO_USER>(fixup_ptr, dest.add(offset), src.add(offset), chunk)
            }
        };
        if !ok {
            return false;
        }
        offset += chunk;
    }
    true
}

/// Copy `len` bytes from `src` to `dest` (user virtual address), guarded by EL1 exception fixup.
/// Returns `true` if copy succeeded, `false` if a fault occurred and was intercepted by fixup.
///
/// On AArch64, page chunks longer than 16 bytes validate EL0 write access once
/// per page via `AT S1E0W` and copy bulk 16-byte `LDP`/`STP` pairs with `PAN`
/// lowered under `fixup_pc`. On a multi-page range where a later page faults,
/// earlier valid pages may already be written and `false` (`EFAULT`) is
/// returned, matching Linux `copy_to_user` semantics.
///
/// # Safety
///
/// `dest` and `src` must be valid for pointer arithmetic. Faults on accessing user memory
/// are safely caught by the EL1 fixup mechanism.
#[inline(never)]
pub unsafe fn copy_to_user_guarded(
    cur_task: &CurrentTask,
    dest: *mut u8,
    src: *const u8,
    len: usize,
) -> bool {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        // SAFETY: forwarded from the caller.
        unsafe { copy_user_guarded_pages::<true>(cur_task, dest, src, len) }
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = cur_task;
        #[cfg(any(test, feature = "host-test"))]
        if !TEST_USER_ACCESS.with(|hook| {
            hook.borrow().as_ref().is_none_or(|check| {
                check(
                    carrick_guest_arch::UserVa::new(dest as u64),
                    carrick_guest_arch::GuestLen::new(len as u64),
                    carrick_guest_arch::Access::Write,
                )
            })
        }) || SIMULATE_COPY_FAULT.with(|f| f.load(Ordering::Relaxed))
            || SIMULATE_COPYOUT_FAULT.with(|f| f.load(Ordering::Relaxed))
        {
            return false;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(src, dest, len);
        }
        true
    }
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        // SAFETY: `dest` is the guarded user operand and `src` is retained
        // kernel memory for the duration of the copy.
        unsafe { crate::isa::x86::user_access::copy(cur_task, dest, src, len, dest as u64, true) }
    }
}

/// Copy `len` bytes from `src` (user virtual address) to `dest`, guarded by EL1 exception fixup.
/// Returns `true` if copy succeeded, `false` if a fault occurred and was intercepted by fixup.
///
/// On AArch64, page chunks longer than 16 bytes validate EL0 read access once
/// per page via `AT S1E0R` and copy bulk 16-byte `LDP`/`STP` pairs with `PAN`
/// lowered under `fixup_pc`.
///
/// # Safety
///
/// `dest` and `src` must be valid for pointer arithmetic. Faults on accessing user memory
/// are safely caught by the EL1 fixup mechanism.
#[inline(never)]
pub unsafe fn copy_from_user_guarded(
    cur_task: &CurrentTask,
    dest: *mut u8,
    src: *const u8,
    len: usize,
) -> bool {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        // SAFETY: forwarded from the caller.
        unsafe { copy_user_guarded_pages::<false>(cur_task, dest, src, len) }
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = cur_task;
        #[cfg(any(test, feature = "host-test"))]
        if !TEST_USER_ACCESS.with(|hook| {
            hook.borrow().as_ref().is_none_or(|check| {
                check(
                    carrick_guest_arch::UserVa::new(src as u64),
                    carrick_guest_arch::GuestLen::new(len as u64),
                    carrick_guest_arch::Access::Read,
                )
            })
        }) || SIMULATE_COPY_FAULT.with(|f| f.load(Ordering::Relaxed))
        {
            return false;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(src, dest, len);
        }
        true
    }
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        // SAFETY: `src` is the guarded user operand and `dest` is retained
        // kernel memory for the duration of the copy.
        unsafe { crate::isa::x86::user_access::copy(cur_task, dest, src, len, src as u64, false) }
    }
}

/// Abstraction for validating user memory permissions before access.
pub trait MemoryValidator {
    /// Return the number of contiguous bytes from `user_va` that EL0 can write.
    fn writable_bytes(&self, user_va: u64, len: usize) -> usize;

    /// Return the number of contiguous bytes from `user_va` that EL0 can read.
    fn readable_bytes(&self, user_va: u64, len: usize) -> usize;

    /// Preserve the validator's original refusal before a boolean caller loses it.
    fn check_range(&self, address: u64, len: usize, write: bool) -> Result<(), CopyRefusalReason> {
        let checked = if write {
            self.writable_bytes(address, len)
        } else {
            self.readable_bytes(address, len)
        };
        if checked >= len {
            Ok(())
        } else if valid_lower_half_range(address, len) {
            Err(CopyRefusalReason::Validator)
        } else {
            Err(CopyRefusalReason::ForbiddenRange)
        }
    }
}

#[cfg(test)]
mod range_tests {
    use super::{HardwareValidator, MemoryValidator};

    #[test]
    fn hardware_validator_rejects_overflowing_and_upper_half_ranges() {
        let validator = HardwareValidator;
        assert_eq!(validator.readable_bytes(u64::MAX - 3, 8), 0);
        assert_eq!(validator.writable_bytes(u64::MAX - 3, 8), 0);
        assert_eq!(validator.readable_bytes(1 << 63, 1), 0);
        assert_eq!(validator.writable_bytes((1 << 63) - 4, 8), 0);
        assert_eq!(
            validator.readable_bytes(carrick_guest_arch::USER_CEILING - 4, 8),
            0
        );
        assert_eq!(
            validator.writable_bytes(carrick_guest_arch::USER_CEILING, 1),
            0
        );
    }

    #[test]
    fn guarded_user_copy_round_trips_sigframe_and_refuses_partial_frame() {
        use super::{CurrentTask, TEST_USER_ACCESS, copy_from_user_guarded, copy_to_user_guarded};
        let task = CurrentTask::new();
        let src: Vec<u8> = (0..4720usize).map(|i| (i * 37 + 13) as u8).collect();
        let mut user = vec![0u8; 4720];
        let mut restored = vec![0u8; 4720];
        for &len in &[0usize, 1, 7, 8, 15, 16, 17, 63, 4095, 4096, 4720] {
            user[..len].fill(0);
            restored[..len].fill(0);
            // SAFETY: disjoint host buffers valid for `len` bytes.
            assert!(unsafe { copy_to_user_guarded(&task, user.as_mut_ptr(), src.as_ptr(), len) });
            assert_eq!(&user[..len], &src[..len], "copy_to_user len={len}");
            assert!(unsafe {
                copy_from_user_guarded(&task, restored.as_mut_ptr(), user.as_ptr(), len)
            });
            assert_eq!(&restored[..len], &src[..len], "copy_from_user len={len}");
        }

        // Partial frame: only first 4096 bytes accessible.
        let allowed_end = user.as_ptr() as u64 + 4096;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                TEST_USER_ACCESS.with(|hook| *hook.borrow_mut() = None);
            }
        }
        let _reset = Reset;
        TEST_USER_ACCESS.with(|hook| {
            *hook.borrow_mut() = Some(std::boxed::Box::new(move |va, len, _| {
                va.raw().saturating_add(len.raw()) <= allowed_end
            }));
        });
        assert!(!unsafe { copy_to_user_guarded(&task, user.as_mut_ptr(), src.as_ptr(), 4720) });
        assert!(!unsafe {
            copy_from_user_guarded(&task, restored.as_mut_ptr(), user.as_ptr(), 4720)
        });
    }
}

/// Reject an entire invalid user range before probing or copying any byte.
fn valid_lower_half_range(user_va: u64, len: usize) -> bool {
    let Ok(len) = u64::try_from(len) else {
        return false;
    };
    carrick_guest_arch::lower_half_range(user_va, len)
}

#[cfg(not(target_os = "none"))]
pub struct HardwareValidator;

#[cfg(not(target_os = "none"))]
impl MemoryValidator for HardwareValidator {
    fn writable_bytes(&self, user_va: u64, len: usize) -> usize {
        if valid_lower_half_range(user_va, len) {
            len
        } else {
            0
        }
    }

    fn readable_bytes(&self, user_va: u64, len: usize) -> usize {
        if valid_lower_half_range(user_va, len) {
            len
        } else {
            0
        }
    }
}

#[cfg(target_os = "none")]
pub struct HardwareValidator;

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
impl HardwareValidator {
    fn checked_bytes(
        &self,
        user_va: u64,
        len: usize,
        write: bool,
    ) -> (usize, Option<CopyRefusalReason>) {
        if len == 0 {
            return (0, None);
        }
        if !valid_lower_half_range(user_va, len) {
            return (0, Some(CopyRefusalReason::ForbiddenRange));
        }
        let mut checked = 0;
        while checked < len {
            let cur_va = user_va + checked as u64;
            let par: u64;
            unsafe {
                if write {
                    core::arch::asm!("at s1e0w, {va}", va = in(reg) cur_va, options(nostack));
                } else {
                    core::arch::asm!("at s1e0r, {va}", va = in(reg) cur_va, options(nostack));
                }
                core::arch::asm!("isb", "mrs {par}, par_el1", par = out(reg) par, options(nostack));
            }
            if par & 1 != 0 {
                // Keep this exact AT result. A second AT can see different tables.
                return (
                    checked,
                    Some(CopyRefusalReason::ArmTranslation(((par >> 1) & 0x3f) as u8)),
                );
            }
            checked += core::cmp::min(len - checked, 4096 - (cur_va as usize & 4095));
        }
        (checked, None)
    }
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
impl MemoryValidator for HardwareValidator {
    fn writable_bytes(&self, user_va: u64, len: usize) -> usize {
        self.checked_bytes(user_va, len, true).0
    }
    fn readable_bytes(&self, user_va: u64, len: usize) -> usize {
        self.checked_bytes(user_va, len, false).0
    }
    fn check_range(&self, address: u64, len: usize, write: bool) -> Result<(), CopyRefusalReason> {
        self.checked_bytes(address, len, write)
            .1
            .map_or(Ok(()), Err)
    }
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl MemoryValidator for HardwareValidator {
    fn writable_bytes(&self, user_va: u64, len: usize) -> usize {
        if !valid_lower_half_range(user_va, len) {
            return 0;
        }
        crate::isa::x86::user_access::accessible_bytes(user_va, len, true)
    }
    fn readable_bytes(&self, user_va: u64, len: usize) -> usize {
        if !valid_lower_half_range(user_va, len) {
            return 0;
        }
        crate::isa::x86::user_access::accessible_bytes(user_va, len, false)
    }
}

/// One transfer into a held destination, for the operation the owner keeps
/// custody of meanwhile.
pub type CopyoutSource<'s> =
    dyn FnMut(&carrick_sched_core::object_wait::OperationToken, &mut HeldCopy<'_>) + 's;

/// The output copier of a transfer that runs inside its destination's hold:
/// the same guarded copy the refused attempt used. It takes no input, and it
/// refuses output past the hold, which bounds how long the hold lasts.
pub struct HeldCopy<'h> {
    held: &'h carrick_core::mm::transaction::HeldOutput<'h>,
    copy: &'h mut dyn FnMut(u64, &[u8]) -> bool,
    refused: Option<carrick_core::mm::transaction::CopyoutRequest>,
}

impl<'h> HeldCopy<'h> {
    pub fn new(
        held: &'h carrick_core::mm::transaction::HeldOutput<'h>,
        copy: &'h mut dyn FnMut(u64, &[u8]) -> bool,
    ) -> Self {
        Self {
            held,
            copy,
            refused: None,
        }
    }
}

impl UserCopy for HeldCopy<'_> {
    fn copy_in(&mut self, _dst: &mut [u8], _src: u64) -> bool {
        false
    }
    fn copy_out(&mut self, address: u64, bytes: &[u8]) -> bool {
        let output = carrick_core::mm::transaction::CopyoutRequest {
            address: carrick_guest_arch::UserVa::new(address),
            len: carrick_guest_arch::GuestLen::new(bytes.len() as u64),
        };
        if self.held.holds(output) && (self.copy)(address, bytes) {
            return true;
        }
        self.refused = Some(output);
        false
    }
    fn take_copyout_refusal(&mut self) -> Option<carrick_core::mm::transaction::CopyoutRequest> {
        self.refused.take()
    }
}

/// How a file operation moves bytes between a user buffer and the object's
/// cache. EL1 checks stage-1 permissions and copies with fixup-guarded
/// unprivileged accesses; the host copies through the guest address space.
/// `false` means the copy cannot be done exactly here, and the caller takes its
/// fallback path (EL1 forwards to the host; the host recalls the object).
pub trait UserCopy {
    /// Lineage of the owner that receives a structural service refusal.
    fn service_origin(&self) -> carrick_core_abi::service::ServiceOrigin {
        carrick_core_abi::service::ServiceOrigin::Initial
    }

    fn take_copyout_refusal(&mut self) -> Option<carrick_core::mm::transaction::CopyoutRequest> {
        None
    }
    fn yield_owned_operation(
        &mut self,
        operation: carrick_sched_core::object_wait::OperationToken,
    ) -> carrick_core::mm::transaction::OwnedOperationYield {
        carrick_core::mm::transaction::OwnedOperationYield::Unrouted(operation)
    }
    /// Deliver a refused output through the memory's owner, which calls
    /// `source` once while it holds `request`'s pages writable. The source
    /// runs the operation's own transfer, so the object gives up only the
    /// bytes that land.
    fn deliver_copyout(
        &mut self,
        _request: carrick_core::mm::transaction::CopyoutRequest,
        operation: carrick_sched_core::object_wait::OperationToken,
        _source: &mut CopyoutSource<'_>,
    ) -> carrick_core::mm::transaction::CopyoutDelivery {
        carrick_core::mm::transaction::CopyoutDelivery::Unrouted(operation)
    }
    /// Whether the caller's last delivery parked with its turn at the memory
    /// editor kept. The woken operation goes on in that delivery, which
    /// spends the turn, or ends the turn first: the direct copy it would try
    /// otherwise knows nothing of one.
    fn retains_copy_turn(&self) -> bool {
        false
    }
    /// End a turn whose delivery will not run.
    fn end_copy_turn(&mut self) {}

    /// Consume a typed owner refusal from the last output attempt. No byte
    /// from the refused piece was committed; the operation must retain custody.
    fn take_owner_wait(&mut self) -> Option<carrick_core_abi::PortalOwnerWait> {
        None
    }

    /// Probe and consume a pending native signal interruption after queue
    /// enrollment or on a Signal handback.
    fn interrupt_pending_wait(&mut self) -> bool {
        false
    }

    /// Make `temporary` (a signal-set word, `epoll_pwait`'s sigmask) the
    /// calling thread's blocked mask for the wait it is about to park, saving
    /// the persistent mask for the native signal checkpoint that ends the
    /// call. `false`: this user has no native signal owner, so the host
    /// swaps the mask around its own wait.
    fn arm_wait_sigmask(&mut self, _temporary: u64) -> bool {
        false
    }

    /// Restore the persistent mask [`arm_wait_sigmask`](Self::arm_wait_sigmask)
    /// saved, when the wait ends without a signal checkpoint (a re-entered
    /// call, or a park that did not happen). A no-op when nothing is armed.
    fn disarm_wait_sigmask(&mut self) {}

    /// Retain an `epoll_pwait` that accepted its mask and timeout for the
    /// rerun of its call (it waits for an operation slot). `false`: no
    /// native owner retains this caller's reruns.
    fn retain_accepted_epoll_wait(&mut self, _wait: carrick_core_abi::wait::AcceptedWait) -> bool {
        false
    }

    /// The accepted `epoll_pwait` this call reruns, consumed once.
    fn take_accepted_epoll_wait(&mut self) -> Option<carrick_core_abi::wait::AcceptedWait> {
        None
    }

    /// Retain a zero-progress interrupted IPC wait (`pipe`, `sock`, `flock`,
    /// `F_SETLKW`) so stop+continue and `SA_RESTART` work on both ISAs (#4261).
    fn retain_zero_progress_restart(&mut self, _orig_arg0: u64) {}

    /// Retain an interrupted `poll`/`ppoll`/`select`/`pselect6` wait (`RestartClass::Never`).
    /// `Some(deadline)` restarts `SYS_poll` via `restart_syscall` keeping its deadline;
    /// `None` restarts `ppoll`/`select`/`pselect6` from `Entry` keeping any temp mask.
    fn retain_poll_restart(&mut self, _orig_arg0: u64, _poll_deadline: Option<u64>) {}

    /// Consume a retained `RestartBlock::Poll` deadline for `SYS_restart_syscall`.
    fn take_poll_restart_deadline(&mut self) -> Option<u64> {
        None
    }

    /// Whether `SYS_restart_syscall` should re-enter `ipc::serve_readiness`.
    fn has_poll_restart_deadline(&self) -> bool {
        false
    }

    /// A pre-effect argument read can retain its exact owner-preparation
    /// request rather than turn a preparable refusal into an address errno.
    fn has_copyin_refusal(&self) -> bool {
        false
    }

    /// Copy `src` to the user buffer at `dst_va`.
    fn copy_out(&mut self, dst_va: u64, src: &[u8]) -> bool;
    /// Fill `dst` from the user buffer at `src_va`.
    fn copy_in(&mut self, dst: &mut [u8], src_va: u64) -> bool;
}

/// EL1's user copy: the whole range must pass the permission check, then the
/// copy runs with the exception fixup armed.
pub struct ValidatedCopy<'a, V: MemoryValidator> {
    pub task: &'a CurrentTask,
    pub validator: &'a V,
}

impl<V: MemoryValidator> ValidatedCopy<'_, V> {
    /// Copyout counterpart of `copy_in_diagnosed` with the same reason codes.
    pub fn copy_out_diagnosed(&mut self, dst: u64, src: &[u8]) -> Result<(), CopyRefusalReason> {
        self.validator.check_range(dst, src.len(), true)?;
        // SAFETY: user faults are intercepted by the fixup.
        if unsafe { copy_to_user_guarded(self.task, dst as *mut u8, src.as_ptr(), src.len()) } {
            Ok(())
        } else {
            Err(CopyRefusalReason::GuardedFault)
        }
    }

    /// Refusal provenance, before the boolean interface discards it.
    /// 1 = forbidden range, 2 = validator refusal, 3 = guarded instruction
    /// fault. On ARM, 0x100 | PAR.FST identifies the failed translation.
    pub fn copy_in_diagnosed(&mut self, dst: &mut [u8], src: u64) -> Result<(), CopyRefusalReason> {
        self.validator.check_range(src, dst.len(), false)?;
        if unsafe {
            copy_from_user_guarded(self.task, dst.as_mut_ptr(), src as *const u8, dst.len())
        } {
            Ok(())
        } else {
            Err(CopyRefusalReason::GuardedFault)
        }
    }
}

impl<V: MemoryValidator> UserCopy for ValidatedCopy<'_, V> {
    fn copy_out(&mut self, dst_va: u64, src: &[u8]) -> bool {
        self.copy_out_diagnosed(dst_va, src).is_ok()
    }

    fn copy_in(&mut self, dst: &mut [u8], src_va: u64) -> bool {
        self.copy_in_diagnosed(dst, src_va).is_ok()
    }
}

/// The typed interface preserves a refused access for exact-MM owner
/// preparation. Atomic operands use ISA word instructions, never byte copies.
impl<V: MemoryValidator> carrick_core::user_copy::UserCopy for ValidatedCopy<'_, V> {
    fn copy_in(
        &mut self,
        dst: &mut [u8],
        src: carrick_guest_arch::UserVa,
    ) -> carrick_core::user_copy::CopyOutcome {
        use carrick_core::user_copy::{CopyOutcome, GuestCopyRequest};
        if !valid_lower_half_range(src.raw(), dst.len()) {
            return CopyOutcome::Fault;
        }
        if UserCopy::copy_in(self, dst, src.raw()) {
            CopyOutcome::Done
        } else {
            CopyOutcome::NotYet(GuestCopyRequest {
                address: src,
                len: carrick_guest_arch::GuestLen::new(dst.len() as u64),
                access: carrick_guest_arch::Access::Read,
            })
        }
    }

    fn copy_out(
        &mut self,
        dst: carrick_guest_arch::UserVa,
        src: &[u8],
    ) -> carrick_core::user_copy::CopyOutcome {
        use carrick_core::user_copy::{CopyOutcome, GuestCopyRequest};
        if !valid_lower_half_range(dst.raw(), src.len()) {
            return CopyOutcome::Fault;
        }
        if UserCopy::copy_out(self, dst.raw(), src) {
            CopyOutcome::Done
        } else {
            CopyOutcome::NotYet(GuestCopyRequest {
                address: dst,
                len: carrick_guest_arch::GuestLen::new(src.len() as u64),
                access: carrick_guest_arch::Access::Write,
            })
        }
    }

    fn atomic_load_u32(
        &mut self,
        address: carrick_guest_arch::UserVa,
        value: &mut u32,
    ) -> carrick_core::user_copy::CopyOutcome {
        use carrick_core::user_copy::{CopyOutcome, atomic_word_refusal};
        let refusal = atomic_word_refusal(address, carrick_guest_arch::Access::Read);
        if refusal == CopyOutcome::Fault || self.validator.readable_bytes(address.raw(), 4) != 4 {
            return refusal;
        }
        let Some(word) = crate::substrate::sched::hw::atomic_load_u32(self.task, address.raw())
        else {
            return refusal;
        };
        *value = word;
        CopyOutcome::Done
    }

    fn atomic_compare_exchange_u32(
        &mut self,
        address: carrick_guest_arch::UserVa,
        expected: u32,
        desired: u32,
        observed: &mut u32,
    ) -> carrick_core::user_copy::CopyOutcome {
        use carrick_core::user_copy::{CopyOutcome, atomic_word_refusal};
        let refusal = atomic_word_refusal(address, carrick_guest_arch::Access::Write);
        if refusal == CopyOutcome::Fault
            || self.validator.readable_bytes(address.raw(), 4) != 4
            || self.validator.writable_bytes(address.raw(), 4) != 4
        {
            return refusal;
        }
        let Some(word) = crate::substrate::sched::hw::atomic_compare_exchange_u32(
            self.task,
            address.raw(),
            expected,
            desired,
        ) else {
            return refusal;
        };
        *observed = word;
        CopyOutcome::Done
    }
}

/// One open description of an in-zone inode, as the file operations see it:
/// the inode's bytes, size and dirty state, and this description's offset and
/// access flags (open(2): each open file description has its own offset; all
/// share the inode). The caller holds the inode's lock.
#[derive(Clone, Copy)]
pub struct ZoneFile<'a> {
    pub inode: &'a DelegatedFile,
    pub open: &'a DelegatedOpenFile,
}

/// Service `lseek` at EL1.
pub fn seek(zf: &ZoneFile<'_>, offset: i64, whence: SeekFrom) -> Result<i64, FileError> {
    let (file, open) = (zf.inode, zf.open);
    let cur_off = open.offset.load(Ordering::Acquire) as i64;
    let size = file.size.load(Ordering::Acquire) as i64;
    let target = match whence {
        SeekFrom::Start => offset,
        SeekFrom::Current => match cur_off.checked_add(offset) {
            Some(t) => t,
            None => return Err(FileError::OffsetOverflow),
        },
        SeekFrom::End => match size.checked_add(offset) {
            Some(t) => t,
            None => return Err(FileError::OffsetOverflow),
        },
    };
    if target < 0 {
        return Err(FileError::InvalidOffset);
    }
    open.offset.store(target as u64, Ordering::Release);
    Ok(target)
}

/// `read` on a delegated object, for any caller holding its lock.
///
/// # Safety
///
/// `cache_base` must point at this object's cache slot of
/// `DELEGATED_FILE_MAX_SIZE` bytes, and the caller must hold the object lock.
pub unsafe fn read_with(
    zf: &ZoneFile<'_>,
    cache_base: *const u8,
    buf_va: u64,
    count: usize,
    user: &mut impl UserCopy,
) -> Result<i64, FileError> {
    let (file, open) = (zf.inode, zf.open);
    let flags = open.flags.load(Ordering::Acquire);
    if (flags & DELEGATED_FLAG_READABLE) == 0 {
        return Err(FileError::AccessDenied);
    }
    if count == 0 {
        return Ok(0);
    }
    let cur_off = open.offset.load(Ordering::Acquire);
    // SAFETY: forwarded from the caller.
    let src = unsafe { resident_at(file, cache_base, cur_off, count) };
    if src.is_empty() {
        return Ok(0);
    }
    if !user.copy_out(buf_va, src) {
        return Err(FileError::Forward);
    }
    open.offset
        .store(cur_off + src.len() as u64, Ordering::Release);
    Ok(src.len() as i64)
}

/// `pread64` on a delegated object, for any caller holding its lock.
///
/// # Safety
///
/// As for [`read_with`].
pub unsafe fn pread64_with(
    zf: &ZoneFile<'_>,
    cache_base: *const u8,
    buf_va: u64,
    count: usize,
    offset: i64,
    user: &mut impl UserCopy,
) -> Result<i64, FileError> {
    let (file, open) = (zf.inode, zf.open);
    if offset < 0 {
        return Err(FileError::InvalidOffset);
    }
    let flags = open.flags.load(Ordering::Acquire);
    if (flags & DELEGATED_FLAG_READABLE) == 0 {
        return Err(FileError::AccessDenied);
    }
    if count == 0 {
        return Ok(0);
    }
    // SAFETY: forwarded from the caller.
    let src = unsafe { resident_at(file, cache_base, offset as u64, count) };
    if src.is_empty() {
        return Ok(0);
    }
    if !user.copy_out(buf_va, src) {
        return Err(FileError::Forward);
    }
    Ok(src.len() as i64)
}

/// The resident bytes at `offset`: at most `count`, none at or beyond EOF.
///
/// # Safety
///
/// As for [`read_with`]; the borrow ends before the object lock is released.
pub unsafe fn resident_at<'c>(
    file: &DelegatedFile,
    cache_base: *const u8,
    offset: u64,
    count: usize,
) -> &'c [u8] {
    let size = file.size.load(Ordering::Acquire);
    if offset >= size {
        return &[];
    }
    let avail = core::cmp::min(count, (size - offset) as usize);
    // SAFETY: [offset, offset + avail) lies below size <= the slot size.
    unsafe { core::slice::from_raw_parts(cache_base.add(offset as usize), avail) }
}

/// Where a positional store lands. `End` is selected from the size published
/// under the same object lock as the store, so concurrent appenders cannot
/// overwrite each other.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreAt {
    Offset(u64),
    End,
}

/// Store `count` bytes produced by `fill` at `at`, for any caller holding the
/// object lock. Returns the selected offset. A store past the resident slot is
/// `Forward`: the host owns bytes the zone cannot hold.
///
/// # Safety
///
/// As for [`read_with`].
pub unsafe fn store_with(
    file: &DelegatedFile,
    cache_base: *mut u8,
    at: StoreAt,
    count: usize,
    fill: impl FnOnce(&mut [u8]) -> bool,
) -> Result<u64, FileError> {
    let start = match at {
        StoreAt::Offset(offset) => offset,
        StoreAt::End => file.size.load(Ordering::Acquire),
    };
    if count == 0 {
        return Ok(start);
    }
    let Some(end) = start.checked_add(count as u64) else {
        return Err(FileError::OffsetOverflow);
    };
    if end > DELEGATED_FILE_MAX_SIZE {
        return Err(FileError::Forward);
    }
    // SAFETY: bounds checked above; the caller holds the lock.
    unsafe { store_at(file, cache_base, start, count, fill)? };
    Ok(start)
}

/// Copy `count` bytes from `fill` into the cache at `at`, zero any gap past
/// the old size, and publish size, dirty and zero-filled state.
///
/// # Safety
///
/// As for [`read_with`]; `at + count` must not exceed the slot size.
unsafe fn store_at(
    file: &DelegatedFile,
    cache_base: *mut u8,
    at: u64,
    count: usize,
    fill: impl FnOnce(&mut [u8]) -> bool,
) -> Result<u64, FileError> {
    // SAFETY: [at, at + count) lies inside the slot (checked by the caller).
    let dst = unsafe { core::slice::from_raw_parts_mut(cache_base.add(at as usize), count) };
    if !fill(dst) {
        return Err(FileError::Forward);
    }
    let delivered_end = at + count as u64;
    let old_size = file.size.load(Ordering::Acquire);
    if at > old_size {
        // SAFETY: the gap [old_size, at) lies inside the slot.
        unsafe {
            core::ptr::write_bytes(
                cache_base.add(old_size as usize),
                0,
                (at - old_size) as usize,
            );
        }
        mark_gap_zero_pages(file, old_size, at);
    }
    mark_dirty_pages(file, at, delivered_end);
    if delivered_end > old_size {
        file.size.store(delivered_end, Ordering::Release);
    }
    Ok(delivered_end)
}

/// `write` on a delegated object, for any caller holding its lock.
///
/// # Safety
///
/// As for [`read_with`].
pub unsafe fn write_with(
    zf: &ZoneFile<'_>,
    cache_base: *mut u8,
    buf_va: u64,
    count: usize,
    user: &mut impl UserCopy,
) -> Result<i64, FileError> {
    let (file, open) = (zf.inode, zf.open);
    let flags = open.flags.load(Ordering::Acquire);
    if (flags & DELEGATED_FLAG_WRITABLE) == 0 {
        return Err(FileError::AccessDenied);
    }
    if (flags & DELEGATED_FLAG_APPEND) != 0 {
        return Err(FileError::Forward);
    }
    if count == 0 {
        return Ok(0);
    }
    let cur_off = open.offset.load(Ordering::Acquire);
    let Some(end_off) = cur_off.checked_add(count as u64) else {
        return Err(FileError::Forward);
    };
    if end_off > DELEGATED_FILE_MAX_SIZE {
        return Err(FileError::Forward);
    }
    // SAFETY: bounds checked above; the caller holds the lock.
    let delivered_end = unsafe {
        store_at(file, cache_base, cur_off, count, |dst| {
            user.copy_in(dst, buf_va)
        })?
    };
    open.offset.store(delivered_end, Ordering::Release);
    Ok(count as i64)
}

/// `pwrite64` on a delegated object, for any caller holding its lock.
///
/// # Safety
///
/// As for [`read_with`].
pub unsafe fn pwrite64_with(
    zf: &ZoneFile<'_>,
    cache_base: *mut u8,
    buf_va: u64,
    count: usize,
    offset: i64,
    user: &mut impl UserCopy,
) -> Result<i64, FileError> {
    let (file, open) = (zf.inode, zf.open);
    if offset < 0 {
        return Err(FileError::InvalidOffset);
    }
    let flags = open.flags.load(Ordering::Acquire);
    if (flags & DELEGATED_FLAG_WRITABLE) == 0 {
        return Err(FileError::AccessDenied);
    }
    if count == 0 {
        return Ok(0);
    }
    let off = offset as u64;
    let Some(end_off) = off.checked_add(count as u64) else {
        return Err(FileError::Forward);
    };
    if end_off > DELEGATED_FILE_MAX_SIZE {
        return Err(FileError::Forward);
    }
    // SAFETY: bounds checked above; the caller holds the lock.
    unsafe {
        store_at(file, cache_base, off, count, |dst| {
            user.copy_in(dst, buf_va)
        })?
    };
    Ok(count as i64)
}

fn mark_gap_zero_pages(file: &DelegatedFile, old_size: u64, cur_off: u64) {
    if cur_off <= old_size {
        return;
    }
    let partial_end = old_size.div_ceil(DELEGATED_PAGE_SIZE) * DELEGATED_PAGE_SIZE;
    if partial_end <= cur_off && !old_size.is_multiple_of(DELEGATED_PAGE_SIZE) {
        mark_dirty_pages(file, old_size, partial_end);
    } else if partial_end > cur_off {
        mark_dirty_pages(file, old_size, cur_off);
        return;
    }

    let start_p = old_size.div_ceil(DELEGATED_PAGE_SIZE) as usize;
    let end_p = (cur_off / DELEGATED_PAGE_SIZE) as usize;
    if end_p > start_p {
        let mut zero_mask = 0u64;
        for p in start_p..core::cmp::min(end_p, 64) {
            zero_mask |= 1u64 << p;
        }
        if zero_mask != 0 {
            file.zero_filled_mask.fetch_or(zero_mask, Ordering::Release);
            file.dirty_mask.fetch_and(!zero_mask, Ordering::Release);
        }
    }
}

fn mark_dirty_pages(file: &DelegatedFile, start: u64, end: u64) {
    if start >= end {
        return;
    }
    let start_p = (start / DELEGATED_PAGE_SIZE) as usize;
    let end_p = end.div_ceil(DELEGATED_PAGE_SIZE) as usize;
    let mut mask = 0u64;
    for p in start_p..core::cmp::min(end_p, 64) {
        mask |= 1u64 << p;
    }
    if mask != 0 {
        file.dirty_mask.fetch_or(mask, Ordering::Release);
        file.zero_filled_mask.fetch_and(!mask, Ordering::Release);
    }
}

/// Failure of a delegated cache operation, before ABI result encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileError {
    Forward,
    AccessDenied,
    InvalidOffset,
    OffsetOverflow,
}
/// Origin for an offset calculation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeekFrom {
    Start,
    Current,
    End,
}

/// How a file operation acquires the watch instances that mark the inode.
/// The guest tries for a bounded spin budget and refuses if contended; the host
/// waits because it is the terminal fallback.
pub trait InstanceLockPolicy {
    fn acquire(&self, instance: &DelegatedInotify) -> bool;
}

/// Guest policy: take the watch instance lock only if it becomes free within
/// the bounded spin budget.
pub struct TryInstanceLock;

impl InstanceLockPolicy for TryInstanceLock {
    fn acquire(&self, instance: &DelegatedInotify) -> bool {
        instance.lock_guest_bounded(EL1_GUEST_LOCK_SPINS)
    }
}

/// Data notification event produced when a file operation moves bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileDataEvent {
    None,
    Access,
    Modify,
}

impl FileDataEvent {
    const fn mask(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Access => 0x01,
            Self::Modify => 0x02,
        }
    }
}

/// Run `op` on a locked `file` while holding every watch instance that marks it
/// for `event`, then queue `event` on each matching watch if `op` moved bytes.
/// If any matching watch instance is not guest-resident, has spilled, or cannot
/// be locked under `locks`, releases any acquired locks and returns
/// `Err(unsupported)` before `op` runs.
pub fn with_data_marks<T, E: Copy>(
    file: &DelegatedFile,
    watches: &[DelegatedInotify],
    event: FileDataEvent,
    locks: &impl InstanceLockPolicy,
    unsupported: E,
    moved: impl FnOnce(&T) -> bool,
    op: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let mask = event.mask();
    let mut locked = [0u32; MAX_DELEGATED_MARKS_PER_FILE];
    let mut num_locked = 0;
    let mut lock_failed = false;
    if mask != 0 && file.has_marks() {
        file.for_each_mark(|m| {
            if lock_failed || m.inotify_handle == 0 {
                return;
            }
            if (m.mask & mask) == 0 || locked[..num_locked].contains(&m.inotify_handle) {
                return;
            }
            match watches.get((m.inotify_handle - 1) as usize) {
                Some(watch)
                    if watch.state.load(Ordering::Acquire) == DELEGATED_STATE_GUEST
                        && watch.spilled.load(Ordering::Acquire) == 0
                        && locks.acquire(watch) =>
                {
                    locked[num_locked] = m.inotify_handle;
                    num_locked += 1;
                }
                _ => lock_failed = true,
            }
        });
    }
    let release = |locked: &[u32]| {
        for &h in locked {
            if let Some(watch) = watches.get((h - 1) as usize) {
                watch.unlock();
            }
        }
    };
    if lock_failed {
        release(&locked[..num_locked]);
        return Err(unsupported);
    }
    let outcome = op();
    if mask != 0
        && let Ok(ref value) = outcome
        && moved(value)
    {
        file.for_each_mark(|m| {
            if (m.mask & mask) != 0
                && m.inotify_handle != 0
                && let Some(watch) = watches.get((m.inotify_handle - 1) as usize)
            {
                watch.push_record(m.wd, mask, 0, None);
            }
        });
    }
    release(&locked[..num_locked]);
    outcome
}

#[cfg(test)]
mod atomic_copy_tests {
    use super::*;
    use carrick_core::user_copy::{CopyOutcome, UserCopy as TypedCopy};
    use carrick_guest_arch::{Access, UserVa};
    use core::cell::Cell;

    struct Backing(Cell<bool>);
    impl MemoryValidator for Backing {
        fn readable_bytes(&self, _: u64, len: usize) -> usize {
            if self.0.get() { len } else { 0 }
        }
        fn writable_bytes(&self, address: u64, len: usize) -> usize {
            self.readable_bytes(address, len)
        }
    }

    #[test]
    fn typed_atomic_word_defers_without_changing_memory_or_output() {
        let task = CurrentTask::new();
        let word = carrick_test_support::GuestUserValue::new(0x12345678_u32);
        let address = word.va();
        let backing = Backing(Cell::new(false));
        let mut copy = ValidatedCopy {
            task: &task,
            validator: &backing,
        };
        let mut observed = 0xfeed;
        assert!(matches!(copy.atomic_load_u32(address, &mut observed),
            CopyOutcome::NotYet(request) if request.address == address
                && request.len.raw() == 4 && request.access == Access::Read));
        assert_eq!(observed, 0xfeed);
        assert!(
            matches!(copy.atomic_compare_exchange_u32(address, 0x12345678, 7, &mut observed),
            CopyOutcome::NotYet(request) if request.access == Access::Write)
        );
        assert_eq!(observed, 0xfeed);
        assert_eq!(word.get(), 0x12345678);
        backing.0.set(true);
        // Exercise the blanket &mut adapter as well as the native adapter.
        let mut borrowed = &mut copy;
        assert_eq!(
            TypedCopy::atomic_load_u32(&mut borrowed, address, &mut observed),
            CopyOutcome::Done
        );
        assert_eq!(observed, 0x12345678);
        assert_eq!(
            borrowed.atomic_compare_exchange_u32(address, 3, 7, &mut observed),
            CopyOutcome::Done
        );
        assert_eq!(observed, 0x12345678);
        assert_eq!(word.get(), 0x12345678);
        assert_eq!(
            borrowed.atomic_compare_exchange_u32(address, observed, 7, &mut observed),
            CopyOutcome::Done
        );
        assert_eq!(observed, 0x12345678);
        assert_eq!(word.get(), 7);
    }

    #[test]
    fn typed_atomic_word_rejects_alignment_and_upper_half_before_access() {
        let task = CurrentTask::new();
        let mut copy = ValidatedCopy {
            task: &task,
            validator: &HardwareValidator,
        };
        for address in [
            UserVa::new(1),
            UserVa::new(u64::MAX - 3),
            UserVa::new(1 << 63),
        ] {
            let mut observed = 31;
            assert_eq!(
                copy.atomic_load_u32(address, &mut observed),
                CopyOutcome::Fault
            );
            assert_eq!(
                copy.atomic_compare_exchange_u32(address, 31, 1, &mut observed),
                CopyOutcome::Fault
            );
            assert_eq!(observed, 31);
        }
    }
}

#[cfg(test)]
#[test]
fn diagnosed_copy_distinguishes_validation_from_guarded_fault() {
    struct Refuse;
    impl MemoryValidator for Refuse {
        fn readable_bytes(&self, _: u64, _: usize) -> usize {
            0
        }
        fn writable_bytes(&self, _: u64, _: usize) -> usize {
            0
        }
    }
    let task = carrick_el1_abi::CurrentTask::new();
    let mut dst = [0; 8];
    let src = carrick_test_support::GuestUserBuffer::from_bytes(&[7u8; 8]);
    let address = src.arg();
    let mut copy = ValidatedCopy {
        task: &task,
        validator: &Refuse,
    };
    assert_eq!(
        copy.copy_in_diagnosed(&mut dst, address),
        Err(CopyRefusalReason::Validator)
    );
    let mut copy = ValidatedCopy {
        task: &task,
        validator: &HardwareValidator,
    };
    SIMULATE_COPY_FAULT.with(|flag| flag.store(true, Ordering::Relaxed));
    let result = copy.copy_in_diagnosed(&mut dst, address);
    SIMULATE_COPY_FAULT.with(|flag| flag.store(false, Ordering::Relaxed));
    assert_eq!(result, Err(CopyRefusalReason::GuardedFault));
    assert_eq!(copy.copy_in_diagnosed(&mut dst, address), Ok(()));
    assert_eq!(dst, src.as_bytes());
}

#[cfg(test)]
#[test]
fn diagnosed_empty_copy_preserves_zero_length_validation() {
    // No address is accessed. Keep the boolean primitive's existing behavior
    // when adding provenance, including a zero-byte copy above USER_CEILING.
    let validator = HardwareValidator;
    assert_eq!(validator.check_range(u64::MAX, 0, false), Ok(()));
    assert_eq!(validator.check_range(u64::MAX, 0, true), Ok(()));
}
