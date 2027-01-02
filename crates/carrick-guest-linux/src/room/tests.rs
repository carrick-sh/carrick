//! fallocate(2), and lseek(2) for bytes and holes, on the fake CPU. The ladder's `keeps_room` has what Linux says.
extern crate std;

use crate::{
    calls::{DATA, Texts, boot_on, call, no},
    mounting::tests::image,
    names::tests::each_says,
};
use carrick_ladder::{alone::alone, hosted::stop};
use carrick_linux_abi::{Errno, x86_64::*};

const O_CREAT: u32 = 0o100;
const O_RDWR: u32 = 2;
const O_PATH: u32 = 0o10000000;
const SEEK_SET: u32 = 0;
const SEEK_CUR: u32 = 1;
const SEEK_END: u32 = 2;
const SEEK_DATA: u32 = 3;
const SEEK_HOLE: u32 = 4;
const KEEP_SIZE: u32 = 1;
const PUNCH_HOLE: u32 = 2;
/// Somewhere for a `struct stat`, and the place of `st_blocks` in it: stat(3type) and the header files.
const STAT: u32 = DATA + 0x400;
const ITS_BLOCKS: u32 = 64;

/// A file gets room, and stays as long or doesn't. Whoever looks for bytes finds them only where somebody has written.
#[test]
fn room_comes_before_its_bytes() {
    alone("room::tests::room_comes_before_its_bytes", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [name, folder] = ["new", "."].map(|path| texts.at(path));
        let opens = |path, flags| call(SYS_OPEN, [path, flags, 0o644]);
        let room = |file, how, from, len| call(SYS_FALLOCATE, [file, how, from, len]);
        let seeks = |from, whence| call(SYS_LSEEK, [3, from, whence]);
        let (wrong, bad) = (no(Errno::EINVAL), no(Errno::EBADF));
        let nothing = no(Errno::ENXIO);
        let rows = [
            ("a new file", opens(name, O_CREAT | O_RDWR), 3),
            ("the same, to read", opens(name, 0), 4),
            ("its place", opens(name, O_PATH), 5),
            ("a folder", opens(folder, 0), 6),
            ("no file", room(9, 0, 0, 0), bad),
            ("no bytes", room(3, 0, 0, 0), wrong),
            (
                "a way that nobody knows",
                room(3, PUNCH_HOLE, 0, 1),
                no(Errno::EOPNOTSUPP),
            ),
            ("nobody has written it", room(3, 3, 0, 1), no(Errno::ENOSYS)),
            ("only to read", room(4, 0, 0, 1), bad),
            ("only a place", room(5, 0, 0, 1), bad),
            ("of a folder", room(6, 0, 0, 1), bad),
            ("two pages and a bit", room(3, 0, 0, 9000), 0),
            ("it's as long as that", seeks(0, SEEK_END), 9000),
            ("no bytes yet", seeks(0, SEEK_DATA), nothing),
            ("all of it is a hole", seeks(7, SEEK_HOLE), 7),
            ("the place is there now", seeks(0, SEEK_CUR), 7),
            ("room behind the end", room(3, KEEP_SIZE, 20_000, 5), 0),
            ("it's as long as before", seeks(0, SEEK_END), 9000),
            (
                "bytes in the second page",
                call(SYS_PWRITE64, [3, DATA, 5, 5000]),
                5,
            ),
            ("there they are", seeks(1, SEEK_DATA), 4096),
            ("the hole behind them", seeks(4099, SEEK_HOLE), 8192),
            (
                "bytes in the last one",
                call(SYS_PWRITE64, [3, DATA, 1, 8999]),
                1,
            ),
            ("the hole at the end", seeks(4096, SEEK_HOLE), 9000),
            ("from the end on", seeks(9000, SEEK_HOLE), nothing),
            ("back", seeks(0, SEEK_SET), 0),
            (
                "a folder has neither",
                call(SYS_LSEEK, [6, 0, SEEK_DATA]),
                wrong,
            ),
            (
                "bytes behind a hole",
                call(SYS_PWRITE64, [3, DATA, 1, 0x10_0000]),
                1,
            ),
            ("about it", call(SYS_FSTAT, [3, STAT]), 0),
            ("its blocks", call(SYS_WRITE, [1, STAT + ITS_BLOCKS, 8]), 8),
        ];
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        // Five pages: of the nine thousand bytes three, one behind the end by then, and the last one.
        let pages = said
            .try_into()
            .map(u64::from_ne_bytes)
            .map(|blocks| blocks / 8);
        assert_eq!(pages, Ok(5), "a hole has no blocks");
        stop(host)
    })
}
