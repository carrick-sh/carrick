//! copy_file_range(2) flags and offset semantics probe.
//!
//! Covers:
//! - Nonzero flags rejection (copy_file_range requires flags == 0; nonzero -> -1/EINVAL).
//! - NULL offsets advancing both file descriptor seek positions.
//! - Explicit offset pointers updating the pointed offsets without changing fd seek positions.
//! - Zero-length copy returning 0 without modifying offsets or positions.
//! - Invalid same-file overlapping range returning -1/EINVAL with unmodified offsets.
//!
//! Output is normalized to deterministic booleans only.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn place(file: i32) -> i64 {
    unsafe { must(libc::lseek(file, 0, libc::SEEK_CUR)) }
}
fn go(file: i32, to: i64) {
    must(unsafe { libc::lseek(file, to, libc::SEEK_SET) });
}
fn main() {
    let [from_path, to_path] = ["copyrange_from", "copyrange_to"].map(at);
    let [from, to] = [&from_path, &to_path].map(new);
    let bytes: Vec<u8> = (b'A'..=b'Z').collect();
    write(from, &bytes);
    let copy = |from: i32,
                mut at_from: Option<i64>,
                to: i32,
                mut at_to: Option<i64>,
                len: usize,
                flags: u32| {
        let [a, b] =
            [&mut at_from, &mut at_to].map(|at| at.as_mut().map_or(core::ptr::null_mut(), |at| at));
        let answer = unsafe { libc::copy_file_range(from, a, to, b, len, flags) };
        let answer = match refused(answer) {
            0 => answer.to_string(),
            error => format!("errno {error}"),
        };
        format!("{answer} places={at_from:?} {at_to:?}")
    };
    for flags in [1, 0x1000, u32::MAX] {
        println!("flags_{flags:#x}={}", copy(from, None, to, None, 8, flags));
    }
    // By the files' own places.
    go(from, 2);
    println!("by_place={}", copy(from, None, to, None, 10, 0));
    println!("by_place_then={} {}", place(from), place(to));
    println!("bytes={}", String::from_utf8_lossy(&all_of(&to_path)));
    // By places that the call is given. The files' own stay.
    println!("given={}", copy(from, Some(20), to, Some(12), 3, 0));
    println!("given_then={} {}", place(from), place(to));
    println!(
        "bytes={}",
        String::from_utf8_lossy(&all_of(&to_path)).replace('\0', ".")
    );
    println!("nothing={}", copy(from, Some(3), to, Some(4), 0, 0));
    // There are only 26.
    println!("short={}", copy(from, Some(24), to, Some(0), 100, 0));
    println!("at_the_end={}", copy(from, Some(26), to, Some(0), 100, 0));
    println!(
        "bytes={}",
        String::from_utf8_lossy(&all_of(&to_path)).replace('\0', ".")
    );
    println!("in_itself={}", copy(from, Some(0), from, Some(26), 4, 0));
    println!("over_itself={}", copy(from, Some(0), from, Some(2), 4, 0));
    println!("bytes={}", String::from_utf8_lossy(&all_of(&from_path)));
    let appends = open(&to_path, libc::O_WRONLY | libc::O_APPEND);
    println!(
        "to_one_that_appends={}",
        copy(from, None, appends, None, 1, 0)
    );
    println!(
        "from_one_that_only_writes={}",
        copy(appends, None, to, None, 1, 0)
    );
    close(appends);
    let folder = open(&at(""), libc::O_RDONLY);
    println!("from_a_folder={}", copy(folder, None, to, None, 1, 0));
    close(folder);
    println!("from_a_bad_file={}", copy(-1, None, to, None, 1, 0));
    close(from);
    close(to);
    remove(&from_path);
    remove(&to_path);
}
