//! Symlink-follow, dangling-symlink, named-pipe-fstat and trailing-slash
//! create edge cases. Each is a place where a macOS-host detail leaked a
//! non-Linux result the CPython fs tests caught (test_shutil copytree/rmtree,
//! test_copyfile_nonexistent_dir). The harness diffs this static binary under
//! carrick and real Linux line by line; on Linux every boolean is `true`.
//!
//! Deterministic only: fixed /tmp paths, no inodes/pids/timestamps; cleanup
//! first so the run is repeatable.

#[path = "../slice6/fifos.rs"]
mod fifos;
#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use fifos::*;
use names::*;
use slice6::*;

fn main() {
    unsafe { libc::umask(0) };
    let [nowhere, target, link, none, fifo] = [
        "slf_dangling",
        "slf_target",
        "slf_link",
        "slf_none",
        "slf_fifo",
    ]
    .map(at);
    symlink(c"slf_NO_SUCH_TARGET", &nowhere);
    println!(
        "dangling_lstat_islnk={}",
        is(libc::S_IFLNK, &lstat(&nowhere).expect("lstat"))
    );
    println!(
        "dangling_stat_enoent={}",
        stat(&nowhere).err() == Some(libc::ENOENT)
    );
    remove(&nowhere);

    must(unsafe {
        libc::close(libc::open(
            target.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
            0o640,
        ))
    });
    symlink(&target, &link);
    println!(
        "symlink_follow_target_mode={:o}",
        stat(&link).expect("stat").st_mode
    );

    // No file has a name with a stroke behind it, whether something is there or not.
    let makes = |path: &std::ffi::CString| {
        refused(unsafe { libc::open(path.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o644) })
    };
    let stroke = |path: &std::ffi::CString| {
        std::ffi::CString::new([path.to_bytes(), b"/"].concat()).expect("no zero")
    };
    println!(
        "create_trailing_slash_eisdir={}",
        makes(&stroke(&none)) == libc::EISDIR
    );
    println!("create_trailing_slash_there={}", makes(&stroke(&target)));
    println!(
        "nothing_was_made={}",
        stat(&none).err() == Some(libc::ENOENT)
    );

    make_fifo(&fifo);
    let by_name = lstat(&fifo).expect("lstat");
    let opened = unsafe {
        let file = open(&fifo, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW);
        let mut stat = core::mem::zeroed();
        must(libc::fstat(file, &mut stat));
        close(file);
        stat
    };
    println!(
        "fifo_samestat={} mode={:o}",
        same(&by_name, &opened),
        opened.st_mode
    );
    [&fifo, &link, &target].into_iter().for_each(remove);
}
