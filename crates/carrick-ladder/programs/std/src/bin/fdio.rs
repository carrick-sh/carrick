//! File-descriptor / IO probe. Exercises pipe2/dup/lseek/pread/pwrite/fcntl/
//! O_APPEND/ftruncate/readv/writev syscalls and prints one labelled line per
//! observation. The conformance harness runs this identical static binary
//! under carrick and real Linux and diffs line by line — a divergent line
//! names the exact failing syscall.
//!
//! Deterministic only: no fd numbers, timestamps, pids, or addresses. Where
//! content contains newlines they are shown as '|' so each line stays single.

#[path = "../slice6/mod.rs"]
mod slice6;

use conformance_probes::{must, pipe2};
use slice6::{all_of, at, close, cut, new, open, read, read_at, refused, remove, write, write_at};

fn main() {
    // A pipe gives what was written, and nothing once nobody can write any more.
    let (from, to) = pipe2();
    write(to, b"ping");
    println!("pipe2_read={}", show(&read(from, 16)));
    close(to);
    println!("pipe2_eof={}", read(from, 16).is_empty());
    close(from);

    // A second number for the same end.
    let (from, to) = pipe2();
    let again = unsafe { must(libc::dup(to)) };
    write(again, b"dup!");
    println!("dup_roundtrip={}", read(from, 16) == b"dup!");
    let error = refused(unsafe { libc::dup3(to, to, 0) });
    println!("dup3_same_einval={}", error == libc::EINVAL);
    for one in [again, to, from] {
        close(one)
    }

    // The place in a file.
    let seek = at("seek");
    let place = |file, to, whence| unsafe { must(libc::lseek(file, to, whence)) };
    let file = new(&seek);
    write(file, b"0123456789");
    place(file, 3, libc::SEEK_SET);
    println!("lseek_read={}", show(&read(file, 2)));
    println!("lseek_end={}", place(file, 0, libc::SEEK_END));
    // `pread` and `pwrite` leave it where it is.
    place(file, 2, libc::SEEK_SET);
    write_at(file, b"XY", 5);
    println!("pread={}", show(&read_at(file, 2, 5)));
    println!("pread_offset={}", place(file, 0, libc::SEEK_CUR));
    close(file);

    // How it was opened, and a flag of the number itself.
    let file = open(&seek, libc::O_WRONLY);
    let fcntl = |ask, with: i32| unsafe { must(libc::fcntl(file, ask, with)) };
    println!(
        "fcntl_accmode={}",
        fcntl(libc::F_GETFL, 0) & libc::O_ACCMODE
    );
    println!("fcntl_cloexec_initial={}", fcntl(libc::F_GETFD, 0));
    fcntl(libc::F_SETFD, libc::FD_CLOEXEC);
    println!("fcntl_cloexec_set={}", fcntl(libc::F_GETFD, 0));
    close(file);
    remove(&seek);

    // Whoever opens to append writes at the end.
    let appends = at("ap");
    let file = new(&appends);
    write(file, b"one\n");
    close(file);
    let file = open(&appends, libc::O_WRONLY | libc::O_APPEND);
    write(file, b"two\n");
    close(file);
    println!("o_append={}", show(&all_of(&appends)));
    remove(&appends);

    let cuts = at("tr");
    let file = new(&cuts);
    write(file, b"abcdef");
    cut(file, 3);
    close(file);
    println!("ftruncate={}", show(&all_of(&cuts)));
    remove(&cuts);

    // Two pieces of memory in one call.
    let pieces = at("v");
    let file = new(&pieces);
    let (mut ab, mut cd) = (*b"AB", *b"CD");
    let piece = |bytes: &mut [u8; 2]| libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: 2,
    };
    let both = [piece(&mut ab), piece(&mut cd)];
    println!("writev={}", unsafe {
        must(libc::writev(file, both.as_ptr(), 2))
    });
    place(file, 0, libc::SEEK_SET);
    let (mut first, mut second) = ([0; 2], [0; 2]);
    let both = [piece(&mut first), piece(&mut second)];
    println!("readv={}", unsafe {
        must(libc::readv(file, both.as_ptr(), 2))
    });
    println!("readv_bytes={}|{}", show(&first), show(&second));
    close(file);
    remove(&pieces);
}
/// In one line: `|` for a new line, and whatever can't be printed as a number.
fn show(bytes: &[u8]) -> String {
    let one = |byte: &u8| match byte {
        b'\n' => "|".to_owned(),
        0x20..=0x7e => char::from(*byte).to_string(),
        _ => format!("\\x{byte:02x}"),
    };
    bytes.iter().map(one).collect()
}
