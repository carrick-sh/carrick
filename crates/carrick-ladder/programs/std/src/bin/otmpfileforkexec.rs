//! O_TMPFILE fork+exec coherence probe.
//!
//! Models test_faulthandler's pattern: open an unnamed temp file
//! (`tempfile.TemporaryFile()` == `open(dir, O_TMPFILE|O_RDWR)`), hand the fd
//! to a FORKED + EXEC'd subprocess that writes a known payload to it, then the
//! PARENT lseeks to 0 and reads the payload back. This ONLY works if the fd is
//! a real kernel fd shared across fork(2) and inherited across exec(2): an
//! in-memory per-process model loses the child's write entirely.
//!
//! Steps, all reported as booleans (deterministic):
//!   open_ok        — O_TMPFILE|O_RDWR open succeeded
//!   rdonly_einval  — O_RDONLY|O_TMPFILE is rejected with EINVAL (kernel rule)
//!   child_status0  — the exec'd child exited 0 (it wrote + closed cleanly)
//!   parent_readback— the parent read back EXACTLY the bytes the child wrote
//!
//! On real Linux all four are true. Under carrick they are true iff O_TMPFILE
//! is backed by a fork+exec-coherent host fd.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::ffi::CString;

const PAYLOAD: &[u8] = b"carrick-o-tmpfile-payload-0123456789";

fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args.get(1).is_some_and(|what| what == "--write-fd") {
        return write(args[2].parse().expect("a number"), PAYLOAD);
    }
    let folder = at("");
    let makes = |how: i32| unsafe { libc::open(folder.as_ptr(), libc::O_TMPFILE | how, 0o600) };
    println!(
        "rdonly_einval={}",
        refused(makes(libc::O_RDONLY)) == libc::EINVAL
    );
    let file = must(makes(libc::O_RDWR));
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    must(unsafe { libc::fstat(file, &mut stat) });
    println!("names={} mode={:o}", stat.st_nlink, stat.st_mode);
    // The child becomes another program, which has the file under the same number.
    let [me, what, number] = [&args[0], "--write-fd", &file.to_string()]
        .map(|word| CString::new(word).expect("no zero"));
    let child = in_a_child(|| unsafe {
        let args = [
            me.as_ptr(),
            what.as_ptr(),
            number.as_ptr(),
            core::ptr::null(),
        ];
        must(libc::execv(me.as_ptr(), args.as_ptr()))
    });
    println!("child={}", how(child));
    must(unsafe { libc::lseek(file, 0, libc::SEEK_SET) });
    println!("parent_readback={}", read(file, 99) == PAYLOAD);
    close(file);
}
