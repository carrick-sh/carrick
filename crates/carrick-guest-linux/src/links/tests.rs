//! Links and second names on the fake CPU. The ladder's `makes_links` has what Linux says to each kind of path. Here is that the calls do what they say.
extern crate std;

use crate::{
    calls::{DATA, PAGE, Texts, boot_on, call, no, runs_in},
    mounting::tests::{at, image, mounted},
    names::tests::{Row, each_says},
};
use carrick_ladder::{alone::alone, hosted::stop};
use carrick_linux_abi::{Errno, x86_64::*};
use std::vec::Vec;

/// Where a call puts its answer.
const TO: u32 = DATA + PAGE as u32;
const O_CREAT: u32 = 0o100;
const RDWR: u32 = 2;

/// Each name leads to the same file, until the last one has gone. A link has names of its own.
#[test]
fn a_file_has_two_names() {
    alone("links::tests::a_file_has_two_names", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [file, second, way, link, its_second] =
            ["file", "second", "file", "link", "link2"].map(|path| texts.at(path));
        let reads = |path| call(SYS_READLINK, [path, TO, 8]);
        let gone = no(Errno::ENOENT);
        let rows = [
            ("a file", call(SYS_OPEN, [file, O_CREAT | RDWR, 0o644]), 3),
            ("link", call(SYS_LINK, [file, second]), 0),
            (
                "a taken name",
                call(SYS_LINK, [file, second]),
                no(Errno::EEXIST),
            ),
            ("symlink", call(SYS_SYMLINK, [way, link]), 0),
            ("where it leads", reads(link), 4),
            (
                "a link's second name",
                call(SYS_LINK, [link, its_second]),
                0,
            ),
            ("it's a link", reads(its_second), 4),
            ("the first name goes", call(SYS_UNLINK, [file]), 0),
            ("the link leads nowhere", call(SYS_ACCESS, [link, 0]), gone),
            ("the second is there", call(SYS_ACCESS, [second, 0]), 0),
        ];
        each_says(&mut host, (image(), 1), &rows, &texts);
        stop(host)
    })
}
/// Only a folder's name may have a slash behind it.
#[test]
fn a_slash_is_for_a_folder() {
    alone("links::tests::a_slash_is_for_a_folder", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [file, new, folder] = ["file", "new/", "folder/"].map(|path| texts.at(path));
        let [gone, there] = [Errno::ENOENT, Errno::EEXIST].map(no);
        let rows = [
            ("a file", call(SYS_OPEN, [file, O_CREAT | RDWR, 0o644]), 3),
            ("a folder", call(SYS_MKDIR, [folder, 0o755]), 0),
            ("symlink and a slash", call(SYS_SYMLINK, [file, new]), gone),
            ("link and a slash", call(SYS_LINK, [file, new]), gone),
            (
                "symlink of a folder",
                call(SYS_SYMLINK, [file, folder]),
                there,
            ),
            ("link of a folder", call(SYS_LINK, [file, folder]), there),
        ];
        each_says(&mut host, (image(), 1), &rows, &texts);
        stop(host)
    })
}
/// A file stays in its mount. Whether the name is free there comes first.
#[test]
fn no_file_has_a_name_in_another_mount() {
    alone("links::tests::no_file_has_a_name_in_another_mount", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [file, other, taken] = ["file", "a/b/new", "a/b/taken"].map(|path| texts.at(path));
        let rows: [Row; 6] = [
            ("a file", call(SYS_OPEN, [file, O_CREAT | RDWR, 0o644]), 3),
            ("one there", call(SYS_MKDIR, [taken, 0o755]), 0),
            ("link", call(SYS_LINK, [file, other]), no(Errno::EXDEV)),
            (
                "link, taken",
                call(SYS_LINK, [file, taken]),
                no(Errno::EEXIST),
            ),
            (
                "nothing came",
                call(SYS_ACCESS, [other, 0]),
                no(Errno::ENOENT),
            ),
            // Where it leads is nobody's question.
            ("symlink", call(SYS_SYMLINK, [file, other]), 0),
        ];
        let steps: Vec<_> = rows.iter().map(|(_, step, _)| *step).collect();
        let mounts = [at(c"/folder"), at(c"/folder/a/b")];
        let what = mounted(&mounts, c"/folder", &steps, &texts);
        let (_, answers) = runs_in(&mut host, image(), 1, &what);
        for ((what, _, wants), is) in rows.iter().zip(answers) {
            assert_eq!(is, *wants, "{what} in another mount")
        }
        stop(host)
    })
}
