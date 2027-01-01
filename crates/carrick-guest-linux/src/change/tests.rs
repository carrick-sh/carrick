//! What changes a file's rights, owner and times, on the fake CPU. The ladder's `changes_files` has what Linux says, and compares it on a whole machine.
extern crate std;

use crate::{
    calls::{DATA, PAGE, Texts, boot_on, call, no},
    mounting::tests::{STAT, image, its, says},
    names::tests::{Row, each_says, times_of},
};
use carrick_ladder::{alone::alone, fake_cpu::Step, hosted::stop};
use carrick_linux_abi::{Errno, x86_64::*};
use carrick_wire::bytes_of;
use std::vec::Vec;

/// Where a call puts its answer.
const TO: u32 = DATA + PAGE as u32;
const O_CREAT: u32 = 0o100;
const O_TRUNC: u32 = 0o1000;
const O_PATH: u32 = 0o10000000;
const RDWR: u32 = 2;
const CWD: u32 = (-100i32).cast_unsigned();
const SAME: u32 = u32::MAX;
const OMIT: i64 = 0x3fff_fffe;

fn stat(path: u32) -> [Row; 2] {
    let [asks, says] = says(SYS_STAT, path, STAT);
    [("stat", asks, 0), ("its words", says, STAT as i64)]
}
fn new_file(path: u32) -> Row {
    (
        "a new file",
        call(SYS_OPEN, [path, O_CREAT | RDWR, 0o644]),
        3,
    )
}

/// A chown of anything but a folder takes away what lets a file run as its owner, also if nothing changes. The part for the group stays if the group
/// can't run it: then it's only a mark for locks.
#[test]
fn an_owner_goes_with_what_he_may() {
    alone("change::tests::an_owner_goes_with_what_he_may", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [file, folder] = ["file", "a_folder"].map(|path| texts.at(path));
        let chmod = |path, rights| ("chmod", call(SYS_CHMOD, [path, rights]), 0);
        let chown = |path, user, group| ("chown", call(SYS_CHOWN, [path, user, group]), 0);
        let rows = [
            &[new_file(file), chmod(file, 0o6755), chown(file, 3, SAME)][..],
            &stat(file),
            &[chmod(file, 0o6745), chown(file, SAME, 4)],
            &stat(file),
            &[chmod(file, 0o6755), chown(file, SAME, SAME)],
            &stat(file),
            &[("a folder", call(SYS_MKDIR, [folder, 0o755]), 0)],
            &[chmod(folder, 0o7755), chown(folder, 5, 6)],
            &stat(folder),
        ]
        .concat();
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        let is: Vec<_> = (said.chunks(STAT))
            .map(|stat| {
                let its = its(stat);
                (its.mode, its.user, its.group)
            })
            .collect();
        let want = [
            (0o100_755, 3, 0),
            (0o102_745, 3, 4),
            (0o100_755, 3, 4),
            (0o047_755, 5, 6),
        ];
        assert_eq!(is, want, "the rights, the user and the group");
        stop(host)
    })
}

/// A descriptor of `O_PATH` is only a place: EBADF. Without a path `utimensat` takes the descriptor itself.
#[test]
fn a_place_isnt_an_open_file() {
    alone("change::tests::a_place_isnt_an_open_file", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let file = texts.at("file");
        let bad = no(Errno::EBADF);
        let rows = [
            new_file(file),
            ("its place", call(SYS_OPEN, [file, O_PATH]), 4),
            ("fchmod of a file", call(SYS_FCHMOD, [3, 0o600]), 0),
            ("fchmod of a place", call(SYS_FCHMOD, [4, 0o600]), bad),
            ("fchown of a file", call(SYS_FCHOWN, [3, 1, 1]), 0),
            ("fchown of a place", call(SYS_FCHOWN, [4, 1, 1]), bad),
            ("the times of a file", call(SYS_UTIMENSAT, [3, 0, 0, 0]), 0),
            (
                "the times of a place",
                call(SYS_UTIMENSAT, [4, 0, 0, 0]),
                bad,
            ),
            ("fchmod of nothing", call(SYS_FCHMOD, [99, 0o600]), bad),
        ];
        each_says(&mut host, (image(), 1), &rows, &texts);
        stop(host)
    })
}

/// Where nobody may write, nobody changes anything of a file either. Whether it's there at all comes first.
#[test]
fn nothing_changes_where_one_may_only_read() {
    alone(
        "change::tests::nothing_changes_where_one_may_only_read",
        || {
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let [file, nothing, link] = ["/file", "/nothing", "/link"].map(|path| texts.at(path));
            let read_only = no(Errno::EROFS);
            let missing = no(Errno::ENOENT);
            let rows = [
                ("chmod", call(SYS_CHMOD, [file, 0o600]), read_only),
                (
                    "chmod through a link",
                    call(SYS_CHMOD, [link, 0]),
                    read_only,
                ),
                ("chown", call(SYS_CHOWN, [file, 1, 1]), read_only),
                (
                    "lchown of a link",
                    call(SYS_LCHOWN, [link, 1, 1]),
                    read_only,
                ),
                ("utime", call(SYS_UTIME, [file, 0]), read_only),
                ("chmod of nothing", call(SYS_CHMOD, [nothing, 0]), missing),
                (
                    "chown of nothing",
                    call(SYS_CHOWN, [nothing, 1, 1]),
                    missing,
                ),
                ("utime of nothing", call(SYS_UTIME, [nothing, 0]), missing),
            ];
            each_says(&mut host, (image(), 1), &rows, &texts);
            stop(host)
        },
    )
}

/// Each time by itself, and which mistake is first. `O_TRUNC` says when also of a file that was empty before, and `O_CREAT` of one that is there says
/// nothing.
#[test]
fn a_program_sets_the_times() {
    alone("change::tests::a_program_sets_the_times", || {
        let mut host = boot_on(1);
        // Otherwise it stands still on this CPU.
        host.let_the_clock_run();
        let mut texts = Texts::default();
        let [file, nothing] = ["file", "nothing"].map(|path| texts.at(path));
        let mut times = |four: [i64; 4]| {
            texts.0.resize(texts.0.len().next_multiple_of(8), 0);
            let at = DATA + texts.0.len() as u32;
            texts.0.extend(bytes_of(&four));
            at
        };
        let old = times([11, 12, -13, 14]);
        let one = times([0, OMIT, 21, 22]);
        let bad = times([0, 1_000_000_000, 0, 0]);
        let bad_micros = times([0, 1_000_000, 0, 0]);
        let neither = times([0, OMIT, 0, OMIT]);
        let sets = |path, times, flags| call(SYS_UTIMENSAT, [CWD, path, times, flags]);
        let opens = |flags| call(SYS_OPEN, [file, flags, 0]);
        let (wrong, missing) = (no(Errno::EINVAL), no(Errno::ENOENT));
        let rows = [
            &[new_file(file)][..],
            &stat(file),
            &[("both", sets(file, old, 0), 0)],
            &stat(file),
            &[("only the second", sets(file, one, 0), 0)],
            &stat(file),
            &[("O_CREAT", opens(O_CREAT), 4)],
            &stat(file),
            &[("O_TRUNC", opens(O_TRUNC), 5)],
            &stat(file),
            &[
                ("no such nanosecond", sets(file, bad, 0), wrong),
                ("there or not", sets(nothing, bad, 0), missing),
                ("no such flag", sets(nothing, bad, 1), wrong),
                ("neither of them", sets(nothing, neither, 1), 0),
                ("from nowhere", sets(nothing, 8, 1), no(Errno::EFAULT)),
                (
                    "no such microsecond",
                    call(SYS_UTIMES, [nothing, bad_micros]),
                    wrong,
                ),
            ],
        ]
        .concat();
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        let all: Vec<_> = said.chunks(STAT).map(times_of).collect();
        let [new, both, second, creat, trunc] = all[..] else {
            panic!("five looks: {all:?}")
        };
        assert_eq!(both[..2], [[11, 12], [-13, 14]], "both of them");
        // The clock has 24 ticks in a microsecond, and there were two calls in between.
        assert!(both[2] > new[2], "when it was changed: {all:?}");
        assert_eq!(second[..2], [[11, 12], [21, 22]], "only the second one");
        assert_eq!(creat, second, "O_CREAT of a file that is there");
        assert_eq!(trunc[0], [11, 12], "O_TRUNC doesn't read");
        assert!(trunc[1][0] > 1 << 30, "O_TRUNC writes: {trunc:?}");
        assert_eq!(trunc[1], trunc[2], "and changes at the same moment");
        stop(host)
    })
}

/// What `cp` and `tar` ask of a file beside that. Nothing here has extended attributes, and no two files share blocks.
#[test]
fn what_cp_asks_beside_that() {
    alone("change::tests::what_cp_asks_beside_that", || {
        const FICLONE: u32 = 0x4004_9409;
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [file, other, here, root] = ["file", "other", ".", "/file"].map(|path| texts.at(path));
        let clones = |from: u32, to: u32| -> Step { call(SYS_IOCTL, [to, FICLONE, from]) };
        let bad = no(Errno::EBADF);
        let rows = [
            new_file(file),
            ("another", call(SYS_CREAT, [other, 0o644]), 4),
            ("a folder", call(SYS_OPEN, [here, 0]), 5),
            ("in another tree", call(SYS_OPEN, [root, 0]), 6),
            ("a place", call(SYS_OPEN, [file, O_PATH]), 7),
            ("listxattr", call(SYS_LISTXATTR, [file, TO, 8]), 0),
            ("flistxattr", call(SYS_FLISTXATTR, [3, TO, 8]), 0),
            (
                "flistxattr of a place",
                call(SYS_FLISTXATTR, [7, 0, 0]),
                bad,
            ),
            ("a file", clones(3, 4), no(Errno::EOPNOTSUPP)),
            ("one that only writes", clones(4, 3), bad),
            ("a folder", clones(5, 4), no(Errno::EISDIR)),
            ("from another tree", clones(6, 4), no(Errno::EXDEV)),
            ("from a place", clones(7, 4), bad),
            ("from nobody", clones(99, 4), bad),
            ("from the output", clones(1, 1), no(Errno::EINVAL)),
            ("sync", call(SYS_SYNC, []), 0),
        ];
        each_says(&mut host, (image(), 1), &rows, &texts);
        stop(host)
    })
}
