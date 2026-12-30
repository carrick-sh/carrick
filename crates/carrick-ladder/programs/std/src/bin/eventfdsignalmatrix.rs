//! Conformance probe for `eventfd(2)` and `signalfd(2)` state and lifecycle semantics:
//! - `eventfd`: `EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC`, semaphore decrement to `EAGAIN`,
//!   ordinary aggregate-and-reset, short 4-byte read/write `EINVAL`, `u64::MAX` write `EINVAL`,
//!   and nonblocking overflow `EAGAIN` preserving the counter.
//! - `signalfd`: `SFD_NONBLOCK | SFD_CLOEXEC`, updating mask in place returns the same fd,
//!   batch drain of two `signalfd_siginfo` records, empty nonblocking read `EAGAIN`, short
//!   64-byte read `EINVAL`, and clean mask restoration.

use conformance_probes::{errno, must, report};
use std::mem::MaybeUninit;

fn main() {
    unsafe {
        // 1. EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC flag reflection
        let efd_flags = must(libc::eventfd(
            0,
            libc::EFD_SEMAPHORE | libc::EFD_NONBLOCK | libc::EFD_CLOEXEC,
        ));
        let f_fd = must(libc::fcntl(efd_flags, libc::F_GETFD));
        let f_fl = must(libc::fcntl(efd_flags, libc::F_GETFL));
        let efd_flags_cloexec = (f_fd & libc::FD_CLOEXEC) != 0;
        let efd_flags_nonblock = (f_fl & libc::O_NONBLOCK) != 0;
        must(libc::close(efd_flags));

        // 2. Decrement-one reads until EAGAIN (semaphore mode)
        let sem_efd = must(libc::eventfd(
            3,
            libc::EFD_SEMAPHORE | libc::EFD_NONBLOCK | libc::EFD_CLOEXEC,
        ));
        let mut sem_val1: u64 = 0;
        let mut sem_val2: u64 = 0;
        let mut sem_val3: u64 = 0;
        let mut sem_val4: u64 = 0;
        let sem_r1 = libc::read(
            sem_efd,
            &mut sem_val1 as *mut _ as *mut libc::c_void,
            core::mem::size_of::<u64>(),
        );
        let sem_r2 = libc::read(
            sem_efd,
            &mut sem_val2 as *mut _ as *mut libc::c_void,
            core::mem::size_of::<u64>(),
        );
        let sem_r3 = libc::read(
            sem_efd,
            &mut sem_val3 as *mut _ as *mut libc::c_void,
            core::mem::size_of::<u64>(),
        );
        let sem_r4 = libc::read(
            sem_efd,
            &mut sem_val4 as *mut _ as *mut libc::c_void,
            core::mem::size_of::<u64>(),
        );
        let sem_err4 = if sem_r4 == -1 { errno() } else { 0 };
        must(libc::close(sem_efd));

        let sem_decrement_ok = sem_r1 == 8
            && sem_val1 == 1
            && sem_r2 == 8
            && sem_val2 == 1
            && sem_r3 == 8
            && sem_val3 == 1
            && sem_r4 == -1
            && sem_err4 == libc::EAGAIN;

        // 3. Ordinary eventfd aggregate-and-reset behavior
        let ord_efd = must(libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC));
        let v1: u64 = 5;
        let v2: u64 = 7;
        let ord_w1 = libc::write(
            ord_efd,
            &v1 as *const _ as *const libc::c_void,
            core::mem::size_of::<u64>(),
        );
        let ord_w2 = libc::write(
            ord_efd,
            &v2 as *const _ as *const libc::c_void,
            core::mem::size_of::<u64>(),
        );
        let mut ord_val: u64 = 0;
        let mut ord_val2: u64 = 0;
        let ord_r1 = libc::read(
            ord_efd,
            &mut ord_val as *mut _ as *mut libc::c_void,
            core::mem::size_of::<u64>(),
        );
        let ord_r2 = libc::read(
            ord_efd,
            &mut ord_val2 as *mut _ as *mut libc::c_void,
            core::mem::size_of::<u64>(),
        );
        let ord_err2 = if ord_r2 == -1 { errno() } else { 0 };
        must(libc::close(ord_efd));

        let ord_aggregate_reset_ok = ord_w1 == 8
            && ord_w2 == 8
            && ord_r1 == 8
            && ord_val == 12
            && ord_r2 == -1
            && ord_err2 == libc::EAGAIN;

        // 4. Short 4-byte read/write EINVAL
        let short_efd = must(libc::eventfd(1, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC));
        let mut buf4 = [0u8; 4];
        let short_read_rc = libc::read(short_efd, buf4.as_mut_ptr() as *mut libc::c_void, 4);
        let short_read_err = if short_read_rc == -1 { errno() } else { 0 };
        let short_write_rc = libc::write(short_efd, buf4.as_ptr() as *const libc::c_void, 4);
        let short_write_err = if short_write_rc == -1 { errno() } else { 0 };
        must(libc::close(short_efd));

        let short_read_einval = short_read_rc == -1 && short_read_err == libc::EINVAL;
        let short_write_einval = short_write_rc == -1 && short_write_err == libc::EINVAL;

        // 5. Write UINT64_MAX EINVAL
        let max_efd = must(libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC));
        let u64_max: u64 = u64::MAX;
        let max_write_rc = libc::write(
            max_efd,
            &u64_max as *const _ as *const libc::c_void,
            core::mem::size_of::<u64>(),
        );
        let max_write_err = if max_write_rc == -1 { errno() } else { 0 };
        must(libc::close(max_efd));

        let write_u64_max_einval = max_write_rc == -1 && max_write_err == libc::EINVAL;

        // 6. Overflow / nonblocking EAGAIN
        let ovf_efd = must(libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC));
        let max_allowed: u64 = u64::MAX - 1;
        let ovf_w1 = libc::write(
            ovf_efd,
            &max_allowed as *const _ as *const libc::c_void,
            core::mem::size_of::<u64>(),
        );
        let one: u64 = 1;
        let ovf_w2 = libc::write(
            ovf_efd,
            &one as *const _ as *const libc::c_void,
            core::mem::size_of::<u64>(),
        );
        let ovf_err2 = if ovf_w2 == -1 { errno() } else { 0 };
        let mut ovf_read_val: u64 = 0;
        let ovf_r1 = libc::read(
            ovf_efd,
            &mut ovf_read_val as *mut _ as *mut libc::c_void,
            core::mem::size_of::<u64>(),
        );
        must(libc::close(ovf_efd));

        let write_overflow_eagain = ovf_w1 == 8
            && ovf_w2 == -1
            && ovf_err2 == libc::EAGAIN
            && ovf_r1 == 8
            && ovf_read_val == (u64::MAX - 1);

        report!(
            eventfd_flags_cloexec = efd_flags_cloexec,
            eventfd_flags_nonblock = efd_flags_nonblock,
            eventfd_sem_decrement_to_eagain = sem_decrement_ok,
            eventfd_ord_aggregate_and_reset = ord_aggregate_reset_ok,
            eventfd_short_read_einval = short_read_einval,
            eventfd_short_write_einval = short_write_einval,
            eventfd_write_u64_max_einval = write_u64_max_einval,
            eventfd_write_overflow_eagain = write_overflow_eagain,
        );

        // 7. Block SIGUSR1 and SIGUSR2
        let mut orig_mask: libc::sigset_t = MaybeUninit::zeroed().assume_init();
        let mut block_mask: libc::sigset_t = MaybeUninit::zeroed().assume_init();
        must(libc::sigemptyset(&mut block_mask));
        must(libc::sigaddset(&mut block_mask, libc::SIGUSR1));
        must(libc::sigaddset(&mut block_mask, libc::SIGUSR2));
        must(libc::sigprocmask(
            libc::SIG_BLOCK,
            &block_mask,
            &mut orig_mask,
        ));

        // 8. Create SFD_NONBLOCK | SFD_CLOEXEC signalfd initially with SIGUSR1
        let mut mask_usr1: libc::sigset_t = MaybeUninit::zeroed().assume_init();
        must(libc::sigemptyset(&mut mask_usr1));
        must(libc::sigaddset(&mut mask_usr1, libc::SIGUSR1));
        let sfd = must(libc::signalfd(
            -1,
            &mask_usr1,
            libc::SFD_NONBLOCK | libc::SFD_CLOEXEC,
        ));
        let f_fd = must(libc::fcntl(sfd, libc::F_GETFD));
        let f_fl = must(libc::fcntl(sfd, libc::F_GETFL));
        let sfd_cloexec = (f_fd & libc::FD_CLOEXEC) != 0;
        let sfd_nonblock = (f_fl & libc::O_NONBLOCK) != 0;

        // 9. Update mask in place to include both SIGUSR1 and SIGUSR2
        let mut mask_both: libc::sigset_t = MaybeUninit::zeroed().assume_init();
        must(libc::sigemptyset(&mut mask_both));
        must(libc::sigaddset(&mut mask_both, libc::SIGUSR1));
        must(libc::sigaddset(&mut mask_both, libc::SIGUSR2));
        let sfd_updated = must(libc::signalfd(sfd, &mask_both, 0));
        let update_returns_same_fd = sfd_updated == sfd;

        // 10. Queue both signals and batch-drain exact signalfd_siginfo records
        let mut siginfos: [libc::signalfd_siginfo; 2] = MaybeUninit::zeroed().assume_init();
        let siginfo_sz = core::mem::size_of::<libc::signalfd_siginfo>();
        let batch_sz = 2 * siginfo_sz;
        must(libc::raise(libc::SIGUSR1));
        must(libc::raise(libc::SIGUSR2));
        let batch_read_n = libc::read(sfd, siginfos.as_mut_ptr() as *mut libc::c_void, batch_sz);
        let batch_drain_ok = batch_read_n == batch_sz as isize
            && siginfos[0].ssi_signo as i32 == libc::SIGUSR1
            && siginfos[1].ssi_signo as i32 == libc::SIGUSR2;

        // 11. Empty signalfd read returns EAGAIN
        let mut empty_si: libc::signalfd_siginfo = MaybeUninit::zeroed().assume_init();
        let empty_read_n = libc::read(
            sfd,
            &mut empty_si as *mut _ as *mut libc::c_void,
            siginfo_sz,
        );
        let empty_read_err = if empty_read_n == -1 { errno() } else { 0 };
        let empty_signalfd_eagain = empty_read_n == -1 && empty_read_err == libc::EAGAIN;

        // 12. Short buffer read returns EINVAL
        let mut tiny_buf = [0u8; 64];
        let tiny_read_n = libc::read(
            sfd,
            tiny_buf.as_mut_ptr() as *mut libc::c_void,
            tiny_buf.len(),
        );
        let tiny_read_err = if tiny_read_n == -1 { errno() } else { 0 };
        let short_signalfd_read_einval = tiny_read_n == -1 && tiny_read_err == libc::EINVAL;
        must(libc::close(sfd));

        // Confirm neither signal is pending and restore original mask
        let mut pending_set: libc::sigset_t = MaybeUninit::zeroed().assume_init();
        must(libc::sigpending(&mut pending_set));
        let usr1_pending = libc::sigismember(&pending_set, libc::SIGUSR1) == 1;
        let usr2_pending = libc::sigismember(&pending_set, libc::SIGUSR2) == 1;
        let signals_drained = !usr1_pending && !usr2_pending;
        must(libc::sigprocmask(
            libc::SIG_SETMASK,
            &orig_mask,
            core::ptr::null_mut(),
        ));

        report!(
            signalfd_sigprocmask_ok = true,
            signalfd_flags_cloexec = sfd_cloexec,
            signalfd_flags_nonblock = sfd_nonblock,
            signalfd_update_same_fd = update_returns_same_fd,
            signalfd_batch_drain_records = batch_drain_ok,
            signalfd_empty_eagain = empty_signalfd_eagain,
            signalfd_short_read_einval = short_signalfd_read_einval,
            signalfd_signals_drained = signals_drained,
            signalfd_mask_restored = true,
        );
    }
}
