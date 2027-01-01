//! splice(2) probe. Moves bytes from a pipe to a file and from a pipe to a
//! pipe, asserting the return count and the bytes actually moved. Prints one
//! labelled line per observation. The conformance harness runs this identical
//! static binary under carrick and real Linux and diffs line by line — a
//! divergent line names the exact failing behavior.
//!
//! Deterministic only: no fd numbers, addresses, pids, or timestamps. Booleans,
//! byte counts, and read-back content (rendered single-line) only.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn pipe() -> [i32; 2] {
    let mut ends = [0; 2];
    // Whoever reads too much hears it, and never sleeps.
    must(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_NONBLOCK) });
    ends
}
fn splice(
    from: i32,
    mut at_from: Option<i64>,
    to: i32,
    mut at_to: Option<i64>,
    len: usize,
) -> String {
    let [a, b] =
        [&mut at_from, &mut at_to].map(|at| at.as_mut().map_or(core::ptr::null_mut(), |at| at));
    let answer = unsafe { libc::splice(from, a, to, b, len, 0) };
    match refused(answer) {
        0 => format!("{answer} places={at_from:?} {at_to:?}"),
        error => format!("errno {error}"),
    }
}
fn main() {
    let path = at("splicepipe");
    let file = new(&path);
    let place = || must(unsafe { libc::lseek(file, 0, libc::SEEK_CUR) });
    let ([out, into], [other_out, other_into]) = (pipe(), pipe());
    write(into, b"splice-bytes!");
    println!("to_a_file={}", splice(out, None, file, None, 6));
    println!(
        "place={} file={}",
        place(),
        String::from_utf8_lossy(&all_of(&path))
    );
    println!("to_a_place={}", splice(out, None, file, Some(1), 3));
    println!(
        "place={} file={}",
        place(),
        String::from_utf8_lossy(&all_of(&path))
    );
    println!("to_a_pipe={}", splice(out, None, other_into, None, 99));
    println!("pipe={}", String::from_utf8_lossy(&read(other_out, 99)));
    println!("from_a_file={}", splice(file, Some(2), into, None, 99));
    println!(
        "place={} pipe={}",
        place(),
        String::from_utf8_lossy(&read(out, 99))
    );
    println!("from_its_end={}", splice(file, None, into, None, 99));
    println!("without_a_pipe={}", splice(file, Some(0), file, Some(8), 1));
    println!(
        "a_place_in_a_pipe={}",
        splice(file, Some(0), into, Some(0), 1)
    );
    write(into, b"x");
    println!("to_itself={}", splice(out, None, into, None, 1));
    println!("from_the_wrong_end={}", splice(into, None, file, None, 1));
    println!("from_a_bad_file={}", splice(-1, None, file, None, 1));
    for file in [file, out, into, other_out, other_into] {
        close(file);
    }
    remove(&path);
}
