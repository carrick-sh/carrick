//! memfd_create(2) on the fake CPU. The ladder's `memfdcreate` and `nameless` have what Linux says.
extern crate std;

use crate::{
    calls::{DATA, PAGE, Texts, boot_on, call, no},
    mounting::tests::{STAT, image, its, says},
    names::tests::each_says,
};
use carrick_ladder::{alone::alone, hosted::stop};
use carrick_linux_abi::{Errno, x86_64::*};
use std::string::String;

/// Where a call puts its answer.
const TO: u32 = DATA + PAGE as u32;

const AT_EMPTY_PATH: u32 = 0x1000;
const AT_FDCWD: u32 = (-100_i32).cast_unsigned();
const F_GETFD: u32 = 1;
const F_GETFL: u32 = 3;
const SEEK_SET: u32 = 0;

/// It takes bytes and has them, and grows. It's in no folder, and gets no name in any: each mount is another file system for it.
#[test]
fn a_file_that_no_path_leads_to() {
    alone("memfd::tests::a_file_that_no_path_leads_to", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let long = String::from_iter(['x'; 250]);
        let [name, nothing, longer, there, long, new] =
            ["a/b", "", &long, "folder", &long[1..], "new"].map(|path| texts.at(path));
        let makes = |name, flags| call(SYS_MEMFD_CREATE, [name, flags]);
        let named = |name| call(SYS_LINKAT, [3, nothing, AT_FDCWD, name, AT_EMPTY_PATH]);
        let (wrong, fault) = (no(Errno::EINVAL), no(Errno::EFAULT));
        let rows = [
            ("a flag that nobody knows", makes(0, 0x8000), wrong),
            ("no place for a name", makes(0, 0), fault),
            ("a name of 250 bytes", makes(longer, 0), wrong),
            ("never to be run", makes(name, 8), no(Errno::ENOSYS)),
            ("large pages", makes(name, 4), no(Errno::ENOSYS)),
            ("a file", makes(name, 1), 3),
            (
                "it closes at the next program",
                call(SYS_FCNTL, [3, F_GETFD]),
                1,
            ),
            (
                "to read and to write",
                call(SYS_FCNTL, [3, F_GETFL]),
                0x8002,
            ),
            ("it takes bytes", call(SYS_WRITE, [3, DATA, 5]), 5),
            ("from the start", call(SYS_LSEEK, [3, 0, SEEK_SET]), 0),
            ("it has them", call(SYS_READ, [3, TO, 8]), 5),
            ("it gets longer", call(SYS_FTRUNCATE, [3, 5000]), 0),
            ("and has zeros", call(SYS_PREAD64, [3, TO, 8, 4999]), 1),
            ("a folder", call(SYS_MKDIR, [there, 0o755]), 0),
            ("a name that is taken", named(there), no(Errno::EEXIST)),
            ("a free one", named(new), no(Errno::EXDEV)),
            ("a second one", makes(nothing, 0), 4),
            ("that stays open", call(SYS_FCNTL, [4, F_GETFD]), 0),
            ("a name of 249 bytes", makes(long, 2), 5),
        ];
        each_says(&mut host, (image(), 1), &rows, &texts);

        let [asks, writes] = says(SYS_FSTAT, 3, STAT);
        let rows = [
            ("a new one", makes(name, 0), 3),
            ("about it", asks, 0),
            ("its words", writes, STAT as i64),
        ];
        let said = each_says(&mut host, (image(), 2), &rows, &texts);
        assert_eq!(its(&said).mode, 0o100_777, "everybody may do everything");
        stop(host)
    })
}
