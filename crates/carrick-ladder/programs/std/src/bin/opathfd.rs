//! O_PATH file-descriptor semantics probe. An fd opened with O_PATH is a bare
//! reference to the filesystem object: it can be passed to *at() calls and
//! fstat()'d, but it is NOT open for I/O — read/write/fchmod/fchown/fgetxattr
//! against it must fail with EBADF. carrick previously treated an O_PATH fd as
//! an ordinary descriptor (it routed through the normal open path and lost the
//! O_PATH restriction), so reads/writes succeeded where Linux rejects them.
//! This probe pins the exact Linux contract; the harness diffs carrick vs Linux
//! line by line.
//!
//! Deterministic: booleans only (each op's -1/EBADF outcome, plus fstat OK).
//! Never raw addresses, fds, inodes, or sizes.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let [path, folder, inner, link] = [
        "opath_file",
        "opath_folder",
        "opath_folder/in",
        "opath_link",
    ]
    .map(at);
    let file = new(&path);
    write(file, b"x");
    close(file);
    let only = open(&path, libc::O_PATH);
    let mut room = [0u8; 16];
    // The calls themselves. For some, musl has another way if they say EBADF.
    unsafe {
        let room = room.as_mut_ptr();
        let answers = [
            ("read", refused(libc::read(only, room.cast(), 16))),
            ("write", refused(libc::write(only, room.cast(), 1))),
            (
                "fchmod",
                refused(libc::syscall(libc::SYS_fchmod, only, 0o600)),
            ),
            (
                "fchown",
                refused(libc::syscall(libc::SYS_fchown, only, u32::MAX, u32::MAX)),
            ),
            (
                "fgetxattr",
                refused(libc::fgetxattr(
                    only,
                    c"user.none".as_ptr(),
                    room.cast(),
                    16,
                )),
            ),
            ("ftruncate", refused(libc::ftruncate(only, 0))),
            ("lseek", refused(libc::lseek(only, 0, libc::SEEK_SET))),
            ("fsync", refused(libc::fsync(only))),
        ];
        for (name, answer) in answers {
            println!("{name}_ebadf={}", answer == libc::EBADF);
        }
        let at = libc::mmap(
            core::ptr::null_mut(),
            page(),
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            only,
            0,
        );
        println!(
            "mmap_ebadf={}",
            at == libc::MAP_FAILED && errno() == libc::EBADF
        );
        let mut stat = core::mem::zeroed();
        must(libc::fstat(only, &mut stat));
        println!(
            "fstat={:o} size={}",
            stat.st_mode & libc::S_IFMT,
            stat.st_size
        );
        let flags = must(libc::fcntl(only, libc::F_GETFL));
        println!(
            "flags_path={} others={:#x}",
            flags & libc::O_PATH != 0,
            flags & 3
        );
        close(must(libc::dup(only)));
        close(only);

        // A folder is good enough for the calls that begin there.
        make_folder(&folder);
        close(new(&inner));
        let only = open(&folder, libc::O_PATH | libc::O_DIRECTORY);
        close(must(libc::openat(only, c"in".as_ptr(), libc::O_RDONLY)));
        println!("openat=true");
        must(libc::fchdir(only));
        println!("fchdir={}", stat_ok(c"in"));
        must(libc::chdir(c"/".as_ptr()));
        close(only);

        // And so a link itself can be open.
        symlink(c"opath_file", &link);
        let only = open(&link, libc::O_PATH | libc::O_NOFOLLOW);
        let len = must(libc::readlinkat(only, c"".as_ptr(), room.cast(), 16));
        println!("readlinkat={len}");
        close(only);
    }
    remove(&link);
    remove(&inner);
    remove_folder(&folder);
    remove(&path);
}
fn stat_ok(path: &std::ffi::CStr) -> bool {
    names::stat(path).is_ok()
}
