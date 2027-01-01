//! Conformance probe for SEEK_DATA and SEEK_HOLE mapping on sparse files and non-seekable streams.
//!
//! Invariants:
//! - Sparse regular file of 1 MiB with 4 KiB data at 0 and 4 KiB data at 512 KiB:
//!   * Offset 0: SEEK_DATA -> 0, SEEK_HOLE -> 4096
//!   * Offset 100: SEEK_DATA -> 100, SEEK_HOLE -> 4096
//!   * Offset 4096: SEEK_DATA -> 524288, SEEK_HOLE -> 4096
//!   * Offset 524288 (512 KiB): SEEK_DATA -> 524288, SEEK_HOLE -> 528384
//!   * Offset 528384 (512 KiB + 4096): SEEK_DATA -> -1 (ENXIO), SEEK_HOLE -> 528384
//!   * Offset 1048576 (EOF): SEEK_DATA -> -1 (ENXIO), SEEK_HOLE -> -1 (ENXIO)
//!   * Offset 1048577 (past EOF): SEEK_DATA -> -1 (ENXIO), SEEK_HOLE -> -1 (ENXIO)
//!   * Offset -1 (negative): SEEK_DATA/SEEK_HOLE fail; the errno is reported
//!     as a number so the oracle, not an assumption, names it
//! - Pipe descriptor:
//!   * SEEK_DATA -> -1 (ESPIPE)
//!   * SEEK_HOLE -> -1 (ESPIPE)

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let (path, page) = (at("cr_seekholemap"), page());
    let file = new(&path);
    let to = |file: i32, from: i64, whence: i32| unsafe { libc::lseek(file, from, whence) };
    // Where it gets to, or the error.
    let seeks = |file: i32, from: i64| {
        [libc::SEEK_DATA, libc::SEEK_HOLE].map(|whence| match to(file, from, whence) {
            -1 => match errno() {
                libc::ENXIO => "ENXIO".into(),
                libc::EINVAL => "EINVAL".into(),
                libc::ESPIPE => "ESPIPE".into(),
                other => format!("errno {other}"),
            },
            place => {
                let (pages, bytes) = (place as usize / page, place as usize % page);
                format!("{pages} pages and {bytes}")
            }
        })
    };
    // 256 pages. The first has bytes, and the one in the middle.
    cut(file, 256 * page);
    for nth in [0, 128] {
        write_at(file, &vec![0xaa; page], nth * page);
    }
    let page_at = |nth: usize| (nth * page) as i64;
    for (who, from) in [
        ("first", 0),
        ("in_the_first", 100),
        ("second", page_at(1)),
        ("middle", page_at(128)),
        ("behind_the_middle", page_at(129)),
        ("end", page_at(256)),
        ("behind_the_end", page_at(256) + 1),
        ("before_it", -1),
    ] {
        println!("{who}={:?}", seeks(file, from));
    }
    let (reads, writes) = conformance_probes::pipe2();
    println!("pipe={:?}", seeks(reads, 0));
    close(reads);
    close(writes);
    // One byte somewhere in a file that was empty. Its whole page counts.
    for from in [page / 16, page / 2, page, 2 * page, 4 * page + 5] {
        cut(file, 0);
        write_at(file, b"a", from);
        must(unsafe { libc::fsync(file) });
        println!("one_byte={:?}", seeks(file, 0));
    }
    close(file);
    remove(&path);
}
