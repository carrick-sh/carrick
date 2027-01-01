//! Regular-file overwrite/rewind: the write/lseek mechanism from inotify09.
//! Linux authority: write(2), lseek(2), getrlimit(2). This is not a timing probe.
//! `writeseek [1|8|32|128] [path]`; generic oracle default is eight iterations.
//! No watchers are created. Each write starts at offset zero and must preserve
//! exactly 64 bytes. The structural binding separately meters host offset queries.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let path = at("carrick-writeseek");
    let file = new(&path);
    let place = |file: i32| must(unsafe { libc::lseek(file, 0, libc::SEEK_CUR) });
    let back = || must(unsafe { libc::lseek(file, 0, libc::SEEK_SET) });
    for round in 0..128_u8 {
        write(file, &[round; 64]);
        back();
    }
    println!("last_round_stays={}", read(file, 99) == [127; 64]);
    println!("place={}", place(file));
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    must(unsafe { libc::fstat(file, &mut stat) });
    println!("len={}", stat.st_size);
    // A second number for the same open file has the same place. To open it again makes one of its own.
    let second = must(unsafe { libc::dup(file) });
    let again = open(&path, libc::O_RDONLY);
    back();
    write(second, b"x");
    println!("places={:?}", [file, second, again].map(place));
    println!("byte={:?}", read(again, 1));
    for one in [second, again, file] {
        close(one);
    }
    remove(&path);
}
