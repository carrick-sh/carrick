//! A symlink the GUEST creates whose target lives in the (read-only) image
//! layers must resolve for every operation, not just `open`.
//!
//! carrick's `--fs host` layout is a sparse writable UPPER over an immutable
//! LOWER holding the image layers. `stat(2)` asked the overlay backend to
//! follow the link, and that backend can only follow WITHIN the upper — so a
//! link pointing at image content looked dangling and got ENOENT, while
//! `open(2)` through the same link succeeded because open takes the layered
//! path. Anything that stats before acting (a PATH search, `os.path.exists`,
//! `execve`'s target check) therefore failed on a link real Linux resolves
//! fine. CPython `test_posix.test_posix_spawnp` is the canonical shape: it
//! symlinks a temp-dir program name at `sys.executable`, puts the temp dir on
//! PATH, and spawns it.
//!
//!  * link_to_image_file_stats: stat() through the link succeeds.
//!  * link_to_image_file_same_size: it describes the TARGET, not the link.
//!  * link_to_image_file_opens: open() through the link succeeds (control —
//!    this always worked, so a diff here means something else broke).
//!  * link_to_image_file_access_x: access(X_OK) through a link to an
//!    executable image file succeeds.
//!  * link_to_image_binary_execs: execve through the link runs the target.
//!  * dangling_link_stat_enoent: a link to a genuinely absent target still
//!    reports ENOENT — the fix must not make stat over-permissive.
//!  * dangling_link_lstat_ok: lstat of that same dangling link still
//!    describes the link itself.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let [data, program, nowhere] = ["ol_data", "ol_prog", "ol_dangling"].map(at);
    symlink(c"/etc/passwd", &data);
    symlink(c"/bin/true", &program);
    symlink(c"/carrick-no-such-target-anywhere", &nowhere);

    let [through, direct] = [stat(&data), stat(c"/etc/passwd")].map(|stat| stat.expect("stat"));
    println!("link_to_image_file_same={}", same(&through, &direct));
    println!(
        "link_to_image_file_same_bytes={}",
        all_of(&data) == all_of(&c"/etc/passwd".to_owned())
    );
    let access =
        |path: &std::ffi::CString| refused(unsafe { libc::access(path.as_ptr(), libc::X_OK) });
    println!("link_to_image_file_access_x={}", access(&program));
    let child = in_a_child(|| unsafe {
        let args = [c"true".as_ptr(), core::ptr::null()];
        libc::execve(
            program.as_ptr(),
            args.as_ptr(),
            [core::ptr::null()].as_ptr(),
        );
        99
    });
    println!("link_to_image_binary_execs={}", how(child));
    println!(
        "dangling_link_stat_enoent={}",
        stat(&nowhere).err() == Some(libc::ENOENT)
    );
    println!(
        "dangling_link_lstat={}",
        is(libc::S_IFLNK, &lstat(&nowhere).expect("lstat"))
    );
    [&data, &program, &nowhere].into_iter().for_each(remove);
}
