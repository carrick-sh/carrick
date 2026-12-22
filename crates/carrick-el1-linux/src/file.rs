//! Linux file syscall result and seek-origin mapping.
use carrick_el1::substrate::file::{self as core_file, FileError, SeekFrom};
pub use carrick_el1::substrate::file::{
    CopyoutSource, FileDataEvent, HardwareValidator, HeldCopy, InstanceLockPolicy, MemoryValidator,
    TryInstanceLock, UserCopy, ValidatedCopy, ZoneFile, with_data_marks,
};
#[cfg(test)]
pub use carrick_el1::substrate::file::{SIMULATE_COPY_FAULT, SIMULATE_COPYOUT_FAULT};
pub(crate) use carrick_el1::substrate::file::{copy_from_user_guarded, copy_to_user_guarded};
use carrick_el1_abi::Action;
#[cfg(test)]
use carrick_el1_abi::CurrentTask;
pub const EBADF: i64 = -9;
pub const EFAULT: i64 = -14;
pub const EINVAL: i64 = -22;
pub const EFBIG: i64 = -27;
pub const ESPIPE: i64 = -29;
pub const EOVERFLOW: i64 = -75;

pub const SEEK_SET: u32 = 0;
pub const SEEK_CUR: u32 = 1;
pub const SEEK_END: u32 = 2;
pub const SEEK_DATA: u32 = 3;
pub const SEEK_HOLE: u32 = 4;

fn linux_result(result: Result<i64, FileError>) -> Result<i64, Action> {
    match result {
        Ok(value) => Ok(value),
        Err(FileError::Forward) => Err(Action::Forward),
        Err(FileError::AccessDenied) => Ok(EBADF),
        Err(FileError::InvalidOffset) => Ok(EINVAL),
        Err(FileError::OffsetOverflow) => Ok(EOVERFLOW),
    }
}
pub fn el1_lseek(zf: &ZoneFile<'_>, offset: i64, whence: u32) -> Result<i64, Action> {
    let origin = match whence {
        SEEK_SET => SeekFrom::Start,
        SEEK_CUR => SeekFrom::Current,
        SEEK_END => SeekFrom::End,
        SEEK_DATA | SEEK_HOLE => return Err(Action::Forward),
        _ => return Ok(EINVAL),
    };
    linux_result(core_file::seek(zf, offset, origin))
}
/// Linux result mapping for the delegated cache operation.
///
/// # Safety
/// The cache must cover the object's slot and its lock must be held.
pub unsafe fn read_with(
    zf: &ZoneFile<'_>,
    cache_base: *const u8,
    buf_va: u64,
    count: usize,
    user: &mut impl UserCopy,
) -> Result<i64, Action> {
    // SAFETY: forwarded unchanged from the caller's contract.
    linux_result(unsafe { core_file::read_with(zf, cache_base, buf_va, count, user) })
}
/// Linux result mapping for the delegated cache operation.
///
/// # Safety
/// The cache must cover the object's slot and its lock must be held.
pub unsafe fn pread64_with(
    zf: &ZoneFile<'_>,
    cache_base: *const u8,
    buf_va: u64,
    count: usize,
    offset: i64,
    user: &mut impl UserCopy,
) -> Result<i64, Action> {
    // SAFETY: forwarded unchanged from the caller's contract.
    linux_result(unsafe { core_file::pread64_with(zf, cache_base, buf_va, count, offset, user) })
}
/// Linux result mapping for the delegated cache operation.
///
/// # Safety
/// The cache must cover the object's slot and its lock must be held.
pub unsafe fn write_with(
    zf: &ZoneFile<'_>,
    cache_base: *mut u8,
    buf_va: u64,
    count: usize,
    user: &mut impl UserCopy,
) -> Result<i64, Action> {
    // SAFETY: forwarded unchanged from the caller's contract.
    linux_result(unsafe { core_file::write_with(zf, cache_base, buf_va, count, user) })
}
/// Linux result mapping for the delegated cache operation.
///
/// # Safety
/// The cache must cover the object's slot and its lock must be held.
pub unsafe fn pwrite64_with(
    zf: &ZoneFile<'_>,
    cache_base: *mut u8,
    buf_va: u64,
    count: usize,
    offset: i64,
    user: &mut impl UserCopy,
) -> Result<i64, Action> {
    // SAFETY: forwarded unchanged from the caller's contract.
    linux_result(unsafe { core_file::pwrite64_with(zf, cache_base, buf_va, count, offset, user) })
}
#[cfg(test)]
/// Service `read` at EL1.
pub(crate) fn el1_read<V: MemoryValidator>(
    zf: &ZoneFile<'_>,
    cur_task: &CurrentTask,
    cache_base: *const u8,
    buf_va: u64,
    count: usize,
    validator: &V,
) -> Result<i64, Action> {
    let mut user = ValidatedCopy {
        task: cur_task,
        validator,
    };
    // SAFETY: EL1 callers pass this object's slot and hold its lock.
    unsafe { read_with(zf, cache_base, buf_va, count, &mut user) }
}

#[cfg(test)]
/// Service `pread64` at EL1.
pub(crate) fn el1_pread64<V: MemoryValidator>(
    zf: &ZoneFile<'_>,
    cur_task: &CurrentTask,
    cache_base: *const u8,
    buf_va: u64,
    count: usize,
    offset: i64,
    validator: &V,
) -> Result<i64, Action> {
    let mut user = ValidatedCopy {
        task: cur_task,
        validator,
    };
    // SAFETY: EL1 callers pass this object's slot and hold its lock.
    unsafe { pread64_with(zf, cache_base, buf_va, count, offset, &mut user) }
}

#[cfg(test)]
/// Service `write` at EL1.
pub(crate) fn el1_write<V: MemoryValidator>(
    zf: &ZoneFile<'_>,
    cur_task: &CurrentTask,
    cache_base: *mut u8,
    buf_va: u64,
    count: usize,
    validator: &V,
) -> Result<i64, Action> {
    let mut user = ValidatedCopy {
        task: cur_task,
        validator,
    };
    // SAFETY: EL1 callers pass this object's slot and hold its lock.
    unsafe { write_with(zf, cache_base, buf_va, count, &mut user) }
}

#[cfg(test)]
/// Service `pwrite64` at EL1.
pub(crate) fn el1_pwrite64<V: MemoryValidator>(
    zf: &ZoneFile<'_>,
    cur_task: &CurrentTask,
    cache_base: *mut u8,
    buf_va: u64,
    count: usize,
    offset: i64,
    validator: &V,
) -> Result<i64, Action> {
    let mut user = ValidatedCopy {
        task: cur_task,
        validator,
    };
    // SAFETY: EL1 callers pass this object's slot and hold its lock.
    unsafe { pwrite64_with(zf, cache_base, buf_va, count, offset, &mut user) }
}

/// Diagnostic context captured before copy or owner preparation. It grants no
/// authority and never replaces the original refusal with a later result.
pub(crate) struct CopyDiagnostic<'a> {
    pub counters: &'a carrick_el1_abi::Counters,
    pub ordinal: carrick_syscall_abi::CanonicalNr,
    pub arguments: [u64; 6],
    pub pc: u64,
    pub presented: Option<carrick_el1_abi::ExecutionBinding>,
    pub expected: Option<carrick_el1_abi::ExecutionBinding>,
}
impl CopyDiagnostic<'_> {
    pub fn record(
        &self,
        address: carrick_guest_arch::UserVa,
        len: carrick_guest_arch::GuestLen,
        access: carrick_guest_arch::Access,
        reason: carrick_el1_abi::CopyRefusalReason,
    ) {
        self.counters
            .record_copy_refusal(carrick_el1_abi::CopyRefusal {
                ordinal: self.ordinal,
                arguments: self.arguments,
                pc: self.pc,
                address,
                len,
                argument: self.arguments.iter().position(|&arg| arg == address.raw()),
                access,
                reason,
                owner_present: self.presented.is_some(),
                presented: self.presented,
                expected: self.expected,
            });
    }
    pub(crate) fn record_copy_failure(
        &self,
        address: carrick_guest_arch::UserVa,
        len: carrick_guest_arch::GuestLen,
        access: carrick_guest_arch::Access,
        reason: carrick_el1_abi::CopyRefusalReason,
    ) {
        self.record(address, len, access, reason);
        // Owner authentication is a separate refusal, never a replacement for
        // the validator/guarded-copy result recorded above.
        let reason = if self.presented.is_none() {
            Some(carrick_el1_abi::CopyRefusalReason::OwnerAbsent)
        } else if self.presented != self.expected {
            Some(carrick_el1_abi::CopyRefusalReason::OwnerMismatch)
        } else {
            None
        };
        if let Some(reason) = reason {
            self.record(address, len, access, reason);
        }
    }
}

/// Use the diagnosed primitive on the boolean IPC interface, publishing before
/// OwnerCopy can retain a request and before native preparation/redispatch.
pub(crate) struct DiagnosedCopy<'a, V: MemoryValidator> {
    pub inner: ValidatedCopy<'a, V>,
    pub diagnostic: CopyDiagnostic<'a>,
}
impl<V: MemoryValidator> UserCopy for DiagnosedCopy<'_, V> {
    fn copy_in(&mut self, dst: &mut [u8], address: u64) -> bool {
        match self.inner.copy_in_diagnosed(dst, address) {
            Ok(()) => true,
            Err(reason) => {
                self.diagnostic.record_copy_failure(
                    carrick_guest_arch::UserVa::new(address),
                    carrick_guest_arch::GuestLen::new(dst.len() as u64),
                    carrick_guest_arch::Access::Read,
                    reason,
                );
                false
            }
        }
    }
    fn copy_out(&mut self, address: u64, bytes: &[u8]) -> bool {
        match self.inner.copy_out_diagnosed(address, bytes) {
            Ok(()) => true,
            Err(reason) => {
                self.diagnostic.record_copy_failure(
                    carrick_guest_arch::UserVa::new(address),
                    carrick_guest_arch::GuestLen::new(bytes.len() as u64),
                    carrick_guest_arch::Access::Write,
                    reason,
                );
                false
            }
        }
    }
}

/// Bind ring output to the existing exact-MM native write protocol. Input
/// refusals retain their access direction; outputs carry producer observations.
pub(crate) struct OwnerCopy<'a, 'p, 'ipc, U, C: carrick_core_abi::EntryContext> {
    pub inner: U,
    pub owner:
        Option<&'a mut (dyn carrick_personality_linux::lifecycle::ProcessNative<'ipc, C> + 'p)>,
    pub wait: Option<carrick_core::mm::transaction::CopyoutRequest>,
    pub input_wait: Option<carrick_core::user_copy::GuestCopyRequest>,
}
impl<U: UserCopy, C: carrick_core_abi::EntryContext> UserCopy for OwnerCopy<'_, '_, '_, U, C> {
    fn service_origin(&self) -> carrick_core_abi::service::ServiceOrigin {
        if self
            .owner
            .as_deref()
            .is_some_and(|owner| !owner.is_root_process())
        {
            carrick_core_abi::service::ServiceOrigin::Descendant
        } else {
            carrick_core_abi::service::ServiceOrigin::Initial
        }
    }

    fn copy_in(&mut self, dst: &mut [u8], address: u64) -> bool {
        let done = self.inner.copy_in(dst, address);
        if !done
            && self.owner.is_some()
            && carrick_guest_arch::lower_half_range(address, dst.len() as u64)
        {
            self.input_wait = Some(carrick_core::user_copy::GuestCopyRequest {
                address: carrick_guest_arch::UserVa::new(address),
                len: carrick_guest_arch::GuestLen::new(dst.len() as u64),
                access: carrick_guest_arch::Access::Read,
            });
        }
        done
    }
    fn has_copyin_refusal(&self) -> bool {
        self.input_wait.is_some()
    }
    fn copy_out(&mut self, address: u64, bytes: &[u8]) -> bool {
        if self.inner.copy_out(address, bytes) {
            return true;
        }
        if self.owner.is_some() {
            self.wait = Some(carrick_core::mm::transaction::CopyoutRequest {
                address: carrick_guest_arch::UserVa::new(address),
                len: carrick_guest_arch::GuestLen::new(bytes.len() as u64),
            });
        }
        false
    }
    fn take_copyout_refusal(&mut self) -> Option<carrick_core::mm::transaction::CopyoutRequest> {
        self.wait.take()
    }
    fn yield_owned_operation(
        &mut self,
        operation: carrick_sched_core::object_wait::OperationToken,
    ) -> carrick_core::mm::transaction::OwnedOperationYield {
        match self.owner.as_deref_mut() {
            Some(owner) => owner.yield_owned_operation(operation),
            None => carrick_core::mm::transaction::OwnedOperationYield::Unrouted(operation),
        }
    }
    fn deliver_copyout(
        &mut self,
        request: carrick_core::mm::transaction::CopyoutRequest,
        operation: carrick_sched_core::object_wait::OperationToken,
        source: &mut CopyoutSource<'_>,
    ) -> carrick_core::mm::transaction::CopyoutDelivery {
        let inner = &mut self.inner;
        match self.owner.as_deref_mut() {
            Some(owner) => {
                owner.deliver_owned_copyout(request, operation, &mut |operation, held| {
                    source(
                        operation,
                        &mut HeldCopy::new(held, &mut |address, bytes| {
                            inner.copy_out(address, bytes)
                        }),
                    )
                })
            }
            None => carrick_core::mm::transaction::CopyoutDelivery::Unrouted(operation),
        }
    }
    fn retains_copy_turn(&self) -> bool {
        self.owner
            .as_deref()
            .is_some_and(|owner| owner.retains_copy_turn())
    }
    fn end_copy_turn(&mut self) {
        if let Some(owner) = self.owner.as_deref_mut() {
            owner.end_copy_turn();
        }
    }
    fn interrupt_pending_wait(&mut self) -> bool {
        self.owner
            .as_deref_mut()
            .is_some_and(|owner| owner.interrupt_pending_wait())
    }
    fn arm_wait_sigmask(&mut self, temporary: u64) -> bool {
        self.owner
            .as_deref_mut()
            .is_some_and(|owner| owner.arm_wait_sigmask(temporary))
    }
    fn disarm_wait_sigmask(&mut self) {
        if let Some(owner) = self.owner.as_deref_mut() {
            owner.disarm_wait_sigmask();
        }
    }
    fn retain_accepted_epoll_wait(&mut self, wait: carrick_core_abi::wait::AcceptedWait) -> bool {
        self.owner
            .as_deref_mut()
            .is_some_and(|owner| owner.retain_accepted_epoll_wait(wait))
    }
    fn retain_zero_progress_restart(&mut self, orig_arg0: u64) {
        if let Some(owner) = self.owner.as_deref_mut() {
            owner.retain_zero_progress_restart(orig_arg0);
        }
    }
    fn retain_poll_restart(&mut self, orig_arg0: u64, poll_deadline: Option<u64>) {
        if let Some(owner) = self.owner.as_deref_mut() {
            owner.retain_poll_restart(orig_arg0, poll_deadline);
        }
    }
    fn take_poll_restart_deadline(&mut self) -> Option<u64> {
        self.owner.as_deref_mut()?.take_poll_restart_deadline()
    }
    fn has_poll_restart_deadline(&self) -> bool {
        self.owner
            .as_deref()
            .is_some_and(|owner| owner.has_poll_restart_deadline())
    }
    fn take_accepted_epoll_wait(&mut self) -> Option<carrick_core_abi::wait::AcceptedWait> {
        self.owner.as_deref_mut()?.take_accepted_epoll_wait()
    }
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)]
mod tests {
    extern crate std;
    use super::*;
    use carrick_el1_abi::DELEGATED_STATE_GUEST;
    use carrick_el1_abi::{
        DELEGATED_FILE_MAX_SIZE, DELEGATED_FLAG_READABLE, DELEGATED_FLAG_WRITABLE, DelegatedFile,
        DelegatedOpenFile,
    };
    use core::sync::atomic::Ordering;
    use std::vec;
    use std::vec::Vec;

    struct FakeOracleValidator {
        writable_regions: Vec<core::ops::Range<u64>>,
        readable_regions: Vec<core::ops::Range<u64>>,
    }

    impl MemoryValidator for FakeOracleValidator {
        fn writable_bytes(&self, user_va: u64, len: usize) -> usize {
            let mut checked = 0;
            while checked < len {
                let cur = user_va + checked as u64;
                let in_range = self.writable_regions.iter().find(|r| r.contains(&cur));
                match in_range {
                    Some(r) => {
                        let remaining_in_range = (r.end - cur) as usize;
                        checked += core::cmp::min(len - checked, remaining_in_range);
                    }
                    None => break,
                }
            }
            checked
        }

        fn readable_bytes(&self, user_va: u64, len: usize) -> usize {
            let mut checked = 0;
            while checked < len {
                let cur = user_va + checked as u64;
                let in_range = self.readable_regions.iter().find(|r| r.contains(&cur));
                match in_range {
                    Some(r) => {
                        let remaining_in_range = (r.end - cur) as usize;
                        checked += core::cmp::min(len - checked, remaining_in_range);
                    }
                    None => break,
                }
            }
            checked
        }
    }

    fn fixture_file(
        size: u64,
        offset: u64,
        flags: u32,
    ) -> (DelegatedFile, DelegatedOpenFile, Vec<u8>) {
        let file = DelegatedFile::new();
        let of = DelegatedOpenFile::new();
        of.state.store(DELEGATED_STATE_GUEST, Ordering::Relaxed);
        file.state.store(DELEGATED_STATE_GUEST, Ordering::Relaxed);
        file.size.store(size, Ordering::Relaxed);
        of.offset.store(offset, Ordering::Relaxed);
        of.flags.store(flags, Ordering::Relaxed);
        let cache = vec![0u8; DELEGATED_FILE_MAX_SIZE as usize];
        (file, of, cache)
    }

    #[test]
    fn test_lseek_model() {
        let (file, of, _) = fixture_file(100, 10, DELEGATED_FLAG_READABLE);

        // SEEK_SET
        assert_eq!(
            el1_lseek(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                50,
                SEEK_SET
            ),
            Ok(50)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 50);

        // SEEK_SET negative -> EINVAL
        assert_eq!(
            el1_lseek(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                -1,
                SEEK_SET
            ),
            Ok(EINVAL)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 50);

        // SEEK_CUR
        assert_eq!(
            el1_lseek(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                20,
                SEEK_CUR
            ),
            Ok(70)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 70);

        // SEEK_CUR negative
        assert_eq!(
            el1_lseek(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                -30,
                SEEK_CUR
            ),
            Ok(40)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 40);

        // SEEK_CUR past 0 -> EINVAL
        assert_eq!(
            el1_lseek(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                -50,
                SEEK_CUR
            ),
            Ok(EINVAL)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 40);

        // SEEK_END
        assert_eq!(
            el1_lseek(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                0,
                SEEK_END
            ),
            Ok(100)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 100);

        // SEEK_END with positive offset (allowed in Linux)
        assert_eq!(
            el1_lseek(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                50,
                SEEK_END
            ),
            Ok(150)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 150);

        // SEEK_DATA / SEEK_HOLE -> Action::Forward
        assert_eq!(
            el1_lseek(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                0,
                SEEK_DATA
            ),
            Err(Action::Forward)
        );
        assert_eq!(
            el1_lseek(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                0,
                SEEK_HOLE
            ),
            Err(Action::Forward)
        );
    }

    #[test]
    fn test_read_and_pread64_model() {
        let task = CurrentTask::new();
        let (file, of, mut cache) = fixture_file(200, 0, DELEGATED_FLAG_READABLE);
        for (i, byte) in cache.iter_mut().enumerate().take(200) {
            *byte = (i % 251) as u8;
        }

        let mut user_buf = vec![0u8; 100];
        let user_va = user_buf.as_mut_ptr() as u64;
        let validator = FakeOracleValidator {
            writable_regions: vec![user_va..user_va + 100],
            readable_regions: vec![],
        };

        // Read 50 bytes from offset 0
        let n = el1_read(
            &ZoneFile {
                inode: &file,
                open: &of,
            },
            &task,
            cache.as_ptr(),
            user_va,
            50,
            &validator,
        )
        .unwrap();
        assert_eq!(n, 50);
        assert_eq!(of.offset.load(Ordering::Relaxed), 50);
        assert_eq!(&user_buf[0..50], &cache[0..50]);

        // Pread 30 bytes from offset 100 (should not change file offset 50)
        let n = el1_pread64(
            &ZoneFile {
                inode: &file,
                open: &of,
            },
            &task,
            cache.as_ptr(),
            user_va,
            30,
            100,
            &validator,
        )
        .unwrap();
        assert_eq!(n, 30);
        assert_eq!(of.offset.load(Ordering::Relaxed), 50);
        assert_eq!(&user_buf[0..30], &cache[100..130]);

        // Read past EOF
        of.offset.store(200, Ordering::Relaxed);
        let n = el1_read(
            &ZoneFile {
                inode: &file,
                open: &of,
            },
            &task,
            cache.as_ptr(),
            user_va,
            50,
            &validator,
        )
        .unwrap();
        assert_eq!(n, 0);

        // Pread negative offset -> EINVAL
        assert_eq!(
            el1_pread64(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                &task,
                cache.as_ptr(),
                user_va,
                30,
                -1,
                &validator
            ),
            Ok(EINVAL)
        );
    }

    #[test]
    fn test_write_and_pwrite64_model() {
        let task = CurrentTask::new();
        let (file, of, mut cache) = fixture_file(0, 0, DELEGATED_FLAG_WRITABLE);
        let mut user_data = vec![0xABu8; 8192];
        let user_va = user_data.as_mut_ptr() as u64;
        let validator = FakeOracleValidator {
            writable_regions: vec![],
            readable_regions: vec![user_va..user_va + 8192],
        };

        // Write 4096 bytes: extends size from 0 to 4096, sets dirty bit 0
        let n = el1_write(
            &ZoneFile {
                inode: &file,
                open: &of,
            },
            &task,
            cache.as_mut_ptr(),
            user_va,
            4096,
            &validator,
        )
        .unwrap();
        assert_eq!(n, 4096);
        assert_eq!(file.size.load(Ordering::Relaxed), 4096);
        assert_eq!(of.offset.load(Ordering::Relaxed), 4096);
        assert_eq!(file.dirty_mask.load(Ordering::Relaxed), 1 << 0);
        assert_eq!(&cache[0..4096], &user_data[0..4096]);

        // Write another 4096 bytes: extends size from 4096 to 8192, sets dirty bit 1
        let n = el1_write(
            &ZoneFile {
                inode: &file,
                open: &of,
            },
            &task,
            cache.as_mut_ptr(),
            user_va,
            4096,
            &validator,
        )
        .unwrap();
        assert_eq!(n, 4096);
        assert_eq!(file.size.load(Ordering::Relaxed), 8192);
        assert_eq!(of.offset.load(Ordering::Relaxed), 8192);
        assert_eq!(file.dirty_mask.load(Ordering::Relaxed), (1 << 0) | (1 << 1));

        // Pwrite at offset 0 (does not change file offset 8192)
        let n = el1_pwrite64(
            &ZoneFile {
                inode: &file,
                open: &of,
            },
            &task,
            cache.as_mut_ptr(),
            user_va,
            100,
            0,
            &validator,
        )
        .unwrap();
        assert_eq!(n, 100);
        assert_eq!(of.offset.load(Ordering::Relaxed), 8192);

        // Pwrite with negative offset -> EINVAL
        assert_eq!(
            el1_pwrite64(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                &task,
                cache.as_mut_ptr(),
                user_va,
                100,
                -5,
                &validator
            ),
            Ok(EINVAL)
        );

        // Write beyond 256 KiB returns Action::Forward
        of.offset
            .store(DELEGATED_FILE_MAX_SIZE - 10, Ordering::Relaxed);
        assert_eq!(
            el1_write(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                &task,
                cache.as_mut_ptr(),
                user_va,
                100,
                &validator
            ),
            Err(Action::Forward)
        );
    }

    #[test]
    fn test_efault_forward_semantics() {
        let task = CurrentTask::new();
        let (file, of, mut cache) = fixture_file(
            16384,
            8192,
            DELEGATED_FLAG_READABLE | DELEGATED_FLAG_WRITABLE,
        );
        for (i, byte) in cache.iter_mut().enumerate().take(16384) {
            *byte = (i % 251) as u8;
        }

        let mut user_buffer = vec![0u8; 8192];
        let user_va = user_buffer.as_mut_ptr() as u64;

        // Oracle: first 4096 bytes are writable, next 4096 bytes are denied/readonly
        let oracle = FakeOracleValidator {
            writable_regions: vec![user_va..user_va + 4096],
            readable_regions: vec![user_va..user_va + 4096],
        };

        // Read 8192 bytes into user_va: partial user range fails AT check.
        // EL1 must return Err(Action::Forward) without touching the file (no partial service).
        assert_eq!(
            el1_read(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                &task,
                cache.as_ptr(),
                user_va,
                8192,
                &oracle
            ),
            Err(Action::Forward)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 8192);

        // Read 4096 bytes: entire range is valid in AT check -> served at EL1!
        let n = el1_read(
            &ZoneFile {
                inode: &file,
                open: &of,
            },
            &task,
            cache.as_ptr(),
            user_va,
            4096,
            &oracle,
        )
        .unwrap();
        assert_eq!(n, 4096);
        assert_eq!(of.offset.load(Ordering::Relaxed), 8192 + 4096);
        assert_eq!(&user_buffer[0..4096], &cache[8192..8192 + 4096]);

        // Next read at readonly page: fails AT check -> Action::Forward, offset untouched.
        assert_eq!(
            el1_read(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                &task,
                cache.as_ptr(),
                user_va + 4096,
                4096,
                &oracle
            ),
            Err(Action::Forward)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 8192 + 4096);

        // Same for write: partial user range fails AT check -> Action::Forward, file untouched.
        of.offset.store(0, Ordering::Relaxed);
        assert_eq!(
            el1_write(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                &task,
                cache.as_mut_ptr(),
                user_va,
                8192,
                &oracle
            ),
            Err(Action::Forward)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 0);
        assert_eq!(file.size.load(Ordering::Relaxed), 16384);

        // Write 4096 bytes: entire range is readable in AT check -> served at EL1!
        let n = el1_write(
            &ZoneFile {
                inode: &file,
                open: &of,
            },
            &task,
            cache.as_mut_ptr(),
            user_va,
            4096,
            &oracle,
        )
        .unwrap();
        assert_eq!(n, 4096);
        assert_eq!(of.offset.load(Ordering::Relaxed), 4096);

        // Next write from denied address: fails AT check -> Action::Forward, offset untouched.
        assert_eq!(
            el1_write(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                &task,
                cache.as_mut_ptr(),
                user_va + 4096,
                4096,
                &oracle
            ),
            Err(Action::Forward)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 4096);
    }

    #[test]
    fn test_fixup_fault_interception() {
        let task = CurrentTask::new();
        let (file, of, mut cache) =
            fixture_file(4096, 0, DELEGATED_FLAG_READABLE | DELEGATED_FLAG_WRITABLE);
        let mut user_buffer = vec![0u8; 100];
        let user_va = user_buffer.as_mut_ptr() as u64;
        let oracle = FakeOracleValidator {
            writable_regions: vec![user_va..user_va + 100],
            readable_regions: vec![user_va..user_va + 100],
        };

        // When SIMULATE_COPY_FAULT is set (simulating concurrent unmap during copy):
        SIMULATE_COPY_FAULT.with(|f| f.store(true, Ordering::Relaxed));

        // Read must return Err(Action::Forward) and leave offset unchanged at 0
        assert_eq!(
            el1_read(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                &task,
                cache.as_ptr(),
                user_va,
                50,
                &oracle
            ),
            Err(Action::Forward)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 0);

        // Pread must return Err(Action::Forward) and leave offset unchanged
        assert_eq!(
            el1_pread64(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                &task,
                cache.as_ptr(),
                user_va,
                50,
                0,
                &oracle
            ),
            Err(Action::Forward)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 0);

        // Write must return Err(Action::Forward) and leave offset/size/dirty_mask unchanged
        assert_eq!(
            el1_write(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                &task,
                cache.as_mut_ptr(),
                user_va,
                50,
                &oracle
            ),
            Err(Action::Forward)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 0);
        assert_eq!(file.size.load(Ordering::Relaxed), 4096);
        assert_eq!(file.dirty_mask.load(Ordering::Relaxed), 0);

        // Pwrite must return Err(Action::Forward) and leave offset/size/dirty_mask unchanged
        assert_eq!(
            el1_pwrite64(
                &ZoneFile {
                    inode: &file,
                    open: &of
                },
                &task,
                cache.as_mut_ptr(),
                user_va,
                50,
                0,
                &oracle
            ),
            Err(Action::Forward)
        );
        assert_eq!(of.offset.load(Ordering::Relaxed), 0);
        assert_eq!(file.size.load(Ordering::Relaxed), 4096);
        assert_eq!(file.dirty_mask.load(Ordering::Relaxed), 0);

        // Clear fault simulation
        SIMULATE_COPY_FAULT.with(|f| f.store(false, Ordering::Relaxed));

        // Now read and write succeed
        let n = el1_read(
            &ZoneFile {
                inode: &file,
                open: &of,
            },
            &task,
            cache.as_ptr(),
            user_va,
            50,
            &oracle,
        )
        .unwrap();
        assert_eq!(n, 50);
        assert_eq!(of.offset.load(Ordering::Relaxed), 50);
    }

    #[test]
    fn test_write_extension_zeroes_hole() {
        let task = CurrentTask::new();
        let (file, of, mut cache) =
            fixture_file(10, 0, DELEGATED_FLAG_WRITABLE | DELEGATED_FLAG_READABLE);
        // Fill cache with non-zero garbage simulating previous file contents
        cache.fill(0xFE);

        let mut user_data = vec![b'x'];
        let user_va = user_data.as_mut_ptr() as u64;
        let validator = FakeOracleValidator {
            writable_regions: vec![],
            readable_regions: vec![user_va..user_va + 1],
        };

        // Pwrite at offset 8000: extends size from 10 to 8001
        let n = el1_pwrite64(
            &ZoneFile {
                inode: &file,
                open: &of,
            },
            &task,
            cache.as_mut_ptr(),
            user_va,
            1,
            8000,
            &validator,
        )
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(file.size.load(Ordering::Relaxed), 8001);

        // Gap [10, 8000) must be zero-filled!
        for (i, &byte) in cache[10..8000].iter().enumerate() {
            assert_eq!(byte, 0, "byte at offset {} was not zeroed", 10 + i);
        }
        assert_eq!(cache[8000], b'x');
    }

    #[test]
    fn test_extension_gap_pages_tracked_in_zero_filled_mask() {
        let task = CurrentTask::new();
        let (file, of, mut cache) = fixture_file(0, 0, DELEGATED_FLAG_WRITABLE);
        let mut user_buf = vec![0x42u8; 128];
        let user_va = user_buf.as_mut_ptr() as u64;
        let validator = FakeOracleValidator {
            writable_regions: vec![user_va..user_va + 128],
            readable_regions: vec![user_va..user_va + 128],
        };

        // Write at offset 8192 (skipping 2 pages: page 0 and page 1)
        of.offset.store(8192, Ordering::Relaxed);
        let n = el1_write(
            &ZoneFile {
                inode: &file,
                open: &of,
            },
            &task,
            cache.as_mut_ptr(),
            user_va,
            128,
            &validator,
        )
        .unwrap();
        assert_eq!(n, 128);
        assert_eq!(of.offset.load(Ordering::Relaxed), 8192 + 128);
        assert_eq!(file.size.load(Ordering::Relaxed), 8192 + 128);

        // Page 0 and Page 1 must be in zero_filled_mask, NOT dirty_mask
        assert_eq!(
            file.zero_filled_mask.load(Ordering::Relaxed),
            (1 << 0) | (1 << 1)
        );
        assert_eq!(file.dirty_mask.load(Ordering::Relaxed), (1 << 2));

        // Now write into page 1: it must be removed from zero_filled_mask and added to dirty_mask!
        of.offset.store(4096, Ordering::Relaxed);
        let n = el1_write(
            &ZoneFile {
                inode: &file,
                open: &of,
            },
            &task,
            cache.as_mut_ptr(),
            user_va,
            64,
            &validator,
        )
        .unwrap();
        assert_eq!(n, 64);
        assert_eq!(file.zero_filled_mask.load(Ordering::Relaxed), (1 << 0));
        assert_eq!(file.dirty_mask.load(Ordering::Relaxed), (1 << 1) | (1 << 2));
    }
}
