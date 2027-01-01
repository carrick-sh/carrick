//! Filesystem metadata probe. Exercises stat/access/readlink/getcwd-family
//! syscalls and prints one labelled line per observation. The conformance
//! harness runs this identical static binary under carrick and real Linux
//! and diffs line by line — a divergent line names the exact failing syscall.
//!
//! Deterministic only: no timestamps, pids, addresses, or inode numbers.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let [base, inner, file, other, link] =
        ["", "/a", "/f", "/r", "/lnk"].map(|name| at(&format!("fsmeta{name}")));
    unsafe { libc::umask(0o022) };
    assert_eq!(unsafe { libc::umask(0o022) }, 0o022, "umask");
    make_folder(&base);
    make_folder(&inner);
    must(unsafe { libc::chdir(inner.as_ptr()) });
    let here = std::env::current_dir().expect("getcwd");
    println!("getcwd={}", here.to_str() == inner.to_str().ok());

    let passwd = stat(c"/etc/passwd").expect("the image has it");
    println!(
        "passwd mode={:o} empty={}",
        passwd.st_mode,
        passwd.st_size == 0
    );

    let access = |path: &std::ffi::CStr, how| refused(unsafe { libc::access(path.as_ptr(), how) });
    println!("access_passwd_r={}", access(c"/etc/passwd", libc::R_OK));
    println!("access_missing={}", access(c"/no/such/path", libc::F_OK));
    // Every file is open to root. Nobody asks here whether it may be run: Docker's `/dev/shm` says no to that, whatever the file's mode.
    unsafe {
        let how = libc::O_CREAT | libc::O_WRONLY | libc::O_EXCL;
        must(libc::close(libc::open(file.as_ptr(), how, 0o666)))
    };
    let says = |who: &str| {
        let mode = stat(&file).expect("stat").st_mode;
        let [r, w] = [libc::R_OK, libc::W_OK].map(|how| access(&file, how));
        println!("{who} mode={mode:o} r={r} w={w}");
    };
    says("new");
    for to in [0o640, 0] {
        must(unsafe { libc::chmod(file.as_ptr(), to) });
        says("chmod");
    }

    symlink(c"f", &link);
    let [itself, through] = [lstat(&link), stat(&link)].map(|stat| stat.expect("stat"));
    println!(
        "lstat_link={} size={}",
        is(libc::S_IFLNK, &itself),
        itself.st_size
    );
    println!("stat_follows={}", is(libc::S_IFREG, &through));
    let error = refused(unsafe { libc::symlink(c"g".as_ptr(), link.as_ptr()) });
    println!("symlink_again_eexist={}", error == libc::EEXIST);
    // Two bytes have room. It is cut without a word, and has no zero at its end.
    let mut to = [b'.'; 2];
    let long = at("fsmeta/long");
    symlink(c"/etc/passwd", &long);
    let len = must(unsafe { libc::readlink(long.as_ptr(), to.as_mut_ptr().cast(), 2) });
    println!("readlink_cut={len} {}", String::from_utf8_lossy(&to));

    rename(&file, &other);
    println!(
        "rename src_enoent={}",
        access(&file, libc::F_OK) == libc::ENOENT
    );
    println!(
        "rename same={}",
        same(&through, &stat(&other).expect("stat"))
    );
    for path in [&other, &link, &long] {
        remove(path);
    }
    must(unsafe { libc::chdir(c"/".as_ptr()) });
    remove_folder(&inner);
    remove_folder(&base);
}
