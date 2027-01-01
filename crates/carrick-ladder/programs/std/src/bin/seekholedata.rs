//! lseek(SEEK_DATA)/lseek(SEEK_HOLE) on a sparse file must work — CPython
//! test_posix.test_fs_holes relies on them. macOS supports both but SWAPS the
//! constants (Linux SEEK_DATA=3/SEEK_HOLE=4; macOS SEEK_DATA=4/SEEK_HOLE=3), and
//! carrick's lseek rejected any whence outside SET/CUR/END (EINVAL → OSError →
//! the test skipped). carrick now translates them to the macOS values.
//!
//!  * seek_data_ok: lseek(fd, 0, SEEK_DATA) succeeds (>= 0), not EINVAL.
//!  * seek_hole_ok: lseek(fd, 0, SEEK_HOLE) succeeds (>= 0).

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let (path, page) = (at("cr_sparse"), page());
    let file = new(&path);
    // One page with bytes, then fifteen that nobody has written.
    write(file, &vec![b'x'; page]);
    cut(file, 16 * page);
    let to = |from: usize, whence: i32| unsafe { libc::lseek(file, from as i64, whence) };
    let is = |place: i64, wanted: usize| must(place) as usize == wanted;
    println!("data_from_0={}", is(to(0, libc::SEEK_DATA), 0));
    println!("hole_from_0={}", is(to(0, libc::SEEK_HOLE), page));
    println!(
        "hole_in_the_hole={}",
        is(to(3 * page, libc::SEEK_HOLE), 3 * page)
    );
    let error = refused(to(page, libc::SEEK_DATA));
    println!("no_more_data_enxio={}", error == libc::ENXIO);
    let error = refused(to(16 * page, libc::SEEK_HOLE));
    println!("hole_at_the_end_enxio={}", error == libc::ENXIO);
    close(file);
    remove(&path);
}
