//! `writev`/`readv` iovec-validation edges. Linux validates the iov array at
//! syscall entry (rw_copy_check_uvector) and treats a zero-length iovec as a
//! no-op regardless of its base. carrick previously read each iovec
//! unconditionally, so a {NULL, 0} entry EFAULTed and an oversized iov_len
//! EFAULTed instead of EINVAL (LTP writev01 / readv02). Stands in for those.
//!
//! Invariants:
//!   1. **zero-length iovec is skipped**: writev([{buf,N},{NULL,0}]) writes N
//!      and succeeds (the {NULL,0} entry is a no-op, not EFAULT).
//!   2. **oversized iov_len → EINVAL**: writev with an iov_len > SSIZE_MAX
//!      returns -1/EINVAL (not EFAULT).
//!   3. **genuinely bad pointer → EFAULT** (negative control): writev with a
//!      non-zero base + non-zero len pointing at an unmapped page is -1/EFAULT
//!      — the fix skips empty iovecs, it does NOT blanket-suppress EFAULT.

#[path = "../slice6/mod.rs"]
mod slice6;

use conformance_probes::report;
use slice6::{all_of, at, close, new, refused, remove};

#[repr(C)]
struct Iovec {
    base: u64,
    len: u64,
}
unsafe fn writev(file: i32, from: &[Iovec]) -> i64 {
    libc::syscall(libc::SYS_writev, file, from.as_ptr(), from.len() as i64)
}
fn main() {
    let path = at("carrick_iovecedge");
    let file = new(&path);
    let letters = b"abcdefgh";
    let base = letters.as_ptr() as u64;
    unsafe {
        // (1) A piece without bytes is left out, wherever it points.
        let from = [Iovec { base, len: 8 }, Iovec { base: 0, len: 0 }];
        report!(zero_len_iovec_skipped_rc_is_8 = writev(file, &from) == 8);
        // (2) A length that is less than 0 as a signed number.
        let from = [Iovec {
            base,
            len: i64::MAX as u64 + 1,
        }];
        report!(oversized_iovlen_errno_einval = refused(writev(file, &from)) == libc::EINVAL);
        // (3) A place where nothing is, first alone and then behind a good piece.
        let nowhere = || Iovec {
            base: 0x10,
            len: 64,
        };
        report!(bad_ptr_errno_efault = refused(writev(file, &[nowhere()])) == libc::EFAULT);
        let from = [Iovec { base, len: 8 }, nowhere()];
        report!(good_then_bad_rc = writev(file, &from));
    }
    close(file);
    report!(file_has = String::from_utf8_lossy(&all_of(&path)));
    remove(&path);
}
