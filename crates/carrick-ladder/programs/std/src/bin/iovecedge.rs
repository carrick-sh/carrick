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
use slice6::*;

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
    // The same for reading, and a piece that is good only up to its middle.
    let page = page();
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(
        -1,
        0,
        2 * page,
        both,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
    );
    let half = Iovec {
        base: there as u64 + page as u64 - 4,
        len: 8,
    };
    let edge = unsafe { core::slice::from_raw_parts_mut(there.add(page - 4), 4) };
    edge.copy_from_slice(b"edge");
    unmap(unsafe { there.add(page) }, page);
    let to = [
        Iovec {
            base: there as u64,
            len: 3,
        },
        Iovec { base: 0, len: 0 },
        half,
    ];
    unsafe {
        let from = [
            Iovec { base, len: 2 },
            Iovec {
                base: to[2].base,
                len: 8,
            },
        ];
        let answer = writev(file, &from);
        println!("good_then_half_bad_rc={answer}");
        let end = must(libc::lseek(file, 0, libc::SEEK_CUR));
        println!("the_place_is={end}");
        must(libc::lseek(file, 0, libc::SEEK_SET));
        let answer = libc::syscall(libc::SYS_readv, file, to.as_ptr(), 3i64);
        let error = refused(answer);
        let first = String::from_utf8_lossy(core::slice::from_raw_parts(there, 3));
        println!(
            "readv_rc={answer} errno={error} first={first} edge={}",
            String::from_utf8_lossy(edge)
        );
        println!(
            "then_the_place_is={}",
            must(libc::lseek(file, 0, libc::SEEK_CUR))
        );
        let nowhere = [Iovec {
            base: 0x10,
            len: 64,
        }];
        let answer = libc::syscall(libc::SYS_readv, file, nowhere.as_ptr(), 1i64);
        report!(readv_bad_ptr_errno_efault = refused(answer) == libc::EFAULT);
    }
    unmap(there, page);
    close(file);
    report!(file_has = String::from_utf8_lossy(&all_of(&path)));
    remove(&path);
}
