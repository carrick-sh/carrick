//! sendfile(2) validates fd access modes: a write-only (O_WRONLY) in_fd → EBADF
//! (sendfile READS the source, LTP sendfile03 case 4); a read-only out_fd →
//! EBADF; a valid O_RDONLY→O_WRONLY transfer of N bytes returns N. carrick
//! previously read the source regardless of the guest's in_fd access mode.
//! Deterministic booleans, diffed line-exact carrick-vs-Linux.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let [from_path, to_path] = ["sendfile_from", "sendfile_to"].map(at);
    let file = new(&from_path);
    write(file, b"sendfile");
    close(file);
    close(new(&to_path));
    let open_both = |how: i32| [&from_path, &to_path].map(|path| open(path, how));
    let [from_writes, to] = open_both(libc::O_WRONLY);
    let [from, to_reads] = open_both(libc::O_RDONLY);
    let send = |to: i32, from: i32, mut at: Option<i64>, len: usize| {
        let place = at.as_mut().map_or(core::ptr::null_mut(), |at| at);
        let answer = unsafe { libc::sendfile(to, from, place, len) };
        let error = refused(answer);
        let own = unsafe { libc::lseek(from, 0, libc::SEEK_CUR) };
        format!("{answer} errno={error} at={at:?} place={own}")
    };
    println!(
        "from_one_that_only_writes={}",
        send(to, from_writes, None, 8)
    );
    println!("to_one_that_only_reads={}", send(to_reads, from, None, 8));
    println!("all={}", send(to, from, None, 8));
    println!("at_the_end={}", send(to, from, None, 8));
    // A place that the call is given. The file's own stays.
    println!("given={}", send(to, from, Some(4), 100));
    println!("given_below_0={}", send(to, from, Some(-1), 1));
    println!("bytes={}", String::from_utf8_lossy(&all_of(&to_path)));
    for file in [from_writes, from, to, to_reads] {
        close(file);
    }
    remove(&from_path);
    remove(&to_path);
}
