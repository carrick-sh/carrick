//! fd-stat vs path-stat INODE-IDENTITY probe (the `os.path.samestat` invariant).
//!
//! Python's `os.path.samestat(a, b)` is `a.st_ino == b.st_ino && a.st_dev ==
//! b.st_dev`. `shutil.rmtree` uses it as a security check: it `lstat`s the
//! directory and `fstat`s the fd it `open`ed, and refuses to recurse ("Cannot
//! call rmtree on a symbolic link") unless they're the same object. Under
//! `--fs host`, carrick derived a DIRECTORY fd's `st_ino` from a synthetic hash
//! of its path while a path-stat of the same directory reported the REAL host
//! inode, so `samestat(lstat(dir), fstat(open(dir)))` was False. rmtree then
//! never cleaned the tempdir and every later test setUp hit FileExistsError —
//! test_glob cascaded to 15 ERRORs. REGULAR FILES already agreed (they open as
//! a real host fd whose `fstat` reports the same inode).
//!
//! This probe pins the invariant for BOTH a directory and a regular file, plus
//! a symlink lstat/stat type check. On real Linux every boolean is `true`.
//!
//! Deterministic only: prints BOOLEAN `st_ino == st_ino && st_dev == st_dev`
//! agreement (never a raw inode/dev/size — those differ across machines).

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let [folder, file, link] = ["statfd_dir", "statfd_file", "statfd_link"].map(at);
    let opened = |path, how| unsafe {
        let file = open(path, how);
        let mut stat = core::mem::zeroed();
        must(libc::fstat(file, &mut stat));
        close(file);
        stat
    };
    make_folder(&folder);
    let [by_name, by_number] = [
        lstat(&folder).expect("lstat"),
        opened(&folder, libc::O_DIRECTORY),
    ];
    println!("dir_samestat={}", same(&by_name, &by_number));
    println!(
        "dir_isdir_both={}",
        [by_name, by_number]
            .iter()
            .all(|stat| is(libc::S_IFDIR, stat))
    );

    close(new(&file));
    let by_name = lstat(&file).expect("lstat");
    println!(
        "file_samestat={}",
        same(&by_name, &opened(&file, libc::O_RDONLY))
    );

    symlink(&file, &link);
    let itself = lstat(&link).expect("lstat");
    println!("symlink_lstat_islnk={}", is(libc::S_IFLNK, &itself));
    println!(
        "symlink_stat_samestat={}",
        same(&by_name, &stat(&link).expect("stat"))
    );
    println!(
        "symlink_open_samestat={}",
        same(&by_name, &opened(&link, libc::O_RDONLY))
    );
    println!("symlink_distinct_from_target={}", !same(&itself, &by_name));
    remove(&link);
    remove(&file);
    remove_folder(&folder);
}
