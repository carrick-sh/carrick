//! `open(O_CREAT|O_EXCL)` on an existing DIRECTORY must fail with EEXIST (Linux:
//! O_EXCL "fail if the path already exists" takes priority over EISDIR). carrick
//! returned EISDIR for the writable-open-of-a-dir case before checking O_EXCL,
//! so CPython's tempfile.mkstemp retry-on-collision
//! (test_tempfile.test_collision_with_existing_directory) saw the wrong errno
//! and didn't retry.
//!
//!  * excl_existing_dir_eexist: open(<existing dir>, O_CREAT|O_EXCL|O_RDWR) → EEXIST

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let folder = at("cr_excldir");
    unsafe { must(libc::mkdir(folder.as_ptr(), 0o755)) };
    let opens = |how: i32| refused(unsafe { libc::open(folder.as_ptr(), how, 0o644) });
    let makes = libc::O_CREAT | libc::O_RDWR;
    println!(
        "excl_eexist={}",
        opens(makes | libc::O_EXCL) == libc::EEXIST
    );
    println!("creat_eisdir={}", opens(makes) == libc::EISDIR);
    println!(
        "creat_to_read_eisdir={}",
        opens(libc::O_CREAT) == libc::EISDIR
    );
    must(unsafe { libc::rmdir(folder.as_ptr()) });
}
