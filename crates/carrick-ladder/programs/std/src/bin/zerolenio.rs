//! A zero-length transfer never accesses the user buffer: `write`/`pwrite`
//! with count=0 (even a NULL buffer) returns 0, and a `{NULL, 0}` iovec
//! segment in `pwritev` is a permitted no-op — NOT EFAULT. carrick previously
//! validated the buffer regardless of length, faulting on `read_bytes(NULL,0)`.
//! Stands in for LTP pwrite03 / pwritev01 / pwritev201. Deterministic booleans.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let path = at("zlio");
    let file = new(&path);
    let nowhere = core::ptr::null_mut();
    unsafe {
        println!("pwrite={}", must(libc::pwrite(file, nowhere, 0, 0)));
        println!("write={}", must(libc::write(file, nowhere, 0)));
        println!("read={}", must(libc::read(file, nowhere, 0)));
        // A piece without bytes may be anywhere.
        let bytes = libc::iovec {
            iov_base: c"abcd".as_ptr().cast_mut().cast(),
            iov_len: 4,
        };
        let none = libc::iovec {
            iov_base: nowhere,
            iov_len: 0,
        };
        println!(
            "pwritev={}",
            must(libc::pwritev(file, [bytes, none].as_ptr(), 2, 0))
        );
        println!(
            "none_at_all={}",
            must(libc::pwritev(file, nowhere.cast(), 0, 0))
        );
    }
    println!("file={}", read_at(file, 9, 0) == b"abcd");
    close(file);
    remove(&path);
}
