//! Renames on the fake CPU. The ladder's `moves_names` has what Linux says to each kind of name onto each other kind. Here is that nothing gets lost.
extern crate std;

use super::leads_to;
use crate::{
    calls::{Texts, boot_on, call, no, runs_in},
    mounting::tests::{at, image, mounted},
    names::tests::{Row, each_says},
    paths::tests::{Is, Tree, in_the_kernel, root_of},
};
use carrick_files::Name;
use carrick_ladder::{alone::alone, hosted::stop};
use carrick_linux_abi::{Errno, x86_64::*};
use std::{string::String, vec::Vec};

const O_CREAT: u32 = 0o100;
const RDWR: u32 = 2;

/// A file never takes the place of a folder, nor a folder that of a file, and a full folder stays.
#[test]
fn only_what_fits_is_replaced() {
    alone("moves::tests::only_what_fits_is_replaced", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [file, other, folder, full, in_it, slash, full_slash] = [
            "file", "other", "folder", "full", "full/in", "file/", "full/",
        ]
        .map(|path| texts.at(path));
        let makes = |path| call(SYS_OPEN, [path, O_CREAT | RDWR, 0o644]);
        let renames = |old, new| call(SYS_RENAME, [old, new]);
        let is_there = |path| call(SYS_ACCESS, [path, 0]);
        let (a_folder, no_folder) = (no(Errno::EISDIR), no(Errno::ENOTDIR));
        let rows = [
            ("a file", makes(file), 3),
            ("another", makes(other), 4),
            ("a folder", call(SYS_MKDIR, [folder, 0o755]), 0),
            ("a full one", call(SYS_MKDIR, [full, 0o755]), 0),
            ("its file", makes(in_it), 5),
            ("a file onto a folder", renames(file, folder), a_folder),
            ("a folder onto a file", renames(folder, file), no_folder),
            ("a file and a slash", renames(slash, other), no_folder),
            (
                "onto a full folder",
                renames(folder, full),
                no(Errno::ENOTEMPTY),
            ),
            ("into itself", renames(full, in_it), no(Errno::EINVAL)),
            (
                "onto what it's in",
                renames(in_it, full),
                no(Errno::ENOTEMPTY),
            ),
            (
                "the same and a slash",
                renames(in_it, full_slash),
                no(Errno::ENOTEMPTY),
            ),
            ("the file is there", is_there(file), 0),
            ("the folder is there", is_there(folder), 0),
            ("a file onto another", renames(file, other), 0),
            ("it has gone from here", is_there(file), no(Errno::ENOENT)),
            ("a folder onto an empty one", renames(full, folder), 0),
            ("it has gone from there", is_there(in_it), no(Errno::ENOENT)),
        ];
        each_says(&mut host, (image(), 1), &rows, &texts);
        stop(host)
    })
}
/// One step for each folder, up to the one that has the name or to the root. A kill is heard there too.
#[test]
fn a_long_way_up_gives_way() {
    const DEEP: usize = 300;
    let path = |depth| ["d"; DEEP][..depth].join("/");
    let tree: Tree = (1..=DEEP)
        .map(path)
        .chain([String::from("other")])
        .map(|path| (path, Is::Folder))
        .collect();
    in_the_kernel("moves::tests::a_long_way_up_gives_way", |by| {
        let mounts = root_of(&tree, |_| 0o700);
        let root = mounts.root();
        let below = by.below(&mounts, &root, &path(DEEP));
        for (name, leads, steps) in [
            ("d", true, DEEP - 1),
            ("other", false, DEEP),
            ("none", false, 0),
        ] {
            by.steps = 0;
            let name = Name::new(name.as_bytes()).expect("a name");
            let is = leads_to(by, &mounts, (&root, name), &below);
            assert_eq!(is.expect("a way"), leads, "{name:?}");
            assert_eq!(by.steps, steps, "how often it may give way")
        }
    })
}
/// Two names of one file both stay, and that is no mistake.
#[test]
fn two_names_of_one_file_stay() {
    alone("moves::tests::two_names_of_one_file_stay", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let [file, second, other] = ["file", "second", "other"].map(|path| texts.at(path));
        let makes = |path| call(SYS_OPEN, [path, O_CREAT | RDWR, 0o644]);
        let is_there = |path| call(SYS_ACCESS, [path, 0]);
        let rows = [
            ("a file", makes(file), 3),
            ("another", makes(other), 4),
            ("its second name", call(SYS_LINK, [file, second]), 0),
            ("onto the second", call(SYS_RENAME, [file, second]), 0),
            ("the first is there", is_there(file), 0),
            ("the second is there", is_there(second), 0),
            ("onto itself", call(SYS_RENAME, [file, file]), 0),
            ("onto another", call(SYS_RENAME, [file, other]), 0),
            ("that was the first", is_there(file), no(Errno::ENOENT)),
        ];
        each_says(&mut host, (image(), 1), &rows, &texts);
        stop(host)
    })
}
/// Whoever finds a mount by its name finds it by that one for ever. The folder above may get another one.
#[test]
fn a_mount_moves_only_with_the_folder_above() {
    alone(
        "moves::tests::a_mount_moves_only_with_the_folder_above",
        || {
            let mut host = boot_on(1);
            let mut texts = Texts::default();
            let [b, c, folder, a] = ["a/b", "a/c", "folder", "a"].map(|path| texts.at(path));
            let [in_it, other, still] =
                ["a/b/in", "other", "other/b/in"].map(|path| texts.at(path));
            let [busy, none] = [Errno::EBUSY, Errno::EXDEV].map(no);
            let rows: [Row; 8] = [
                ("mkdir in it", call(SYS_MKDIR, [in_it, 0o755]), 0),
                ("mkdir beside it", call(SYS_MKDIR, [folder, 0o755]), 0),
                ("a rename", call(SYS_RENAME, [b, c]), busy),
                ("a folder", call(SYS_RENAME, [folder, b]), busy),
                ("a folder into it", call(SYS_RENAME, [folder, in_it]), none),
                ("onto itself", call(SYS_RENAME, [b, b]), 0),
                ("the one above", call(SYS_RENAME, [a, other]), 0),
                ("a look", call(SYS_ACCESS, [still, 0]), 0),
            ];
            let steps: Vec<_> = rows.iter().map(|(_, step, _)| *step).collect();
            let mounts = [at(c"/folder"), at(c"/folder/a/b")];
            let what = mounted(&mounts, c"/folder", &steps, &texts);
            let (_, answers) = runs_in(&mut host, image(), 1, &what);
            for ((what, _, wants), is) in rows.iter().zip(answers) {
                assert_eq!(is, *wants, "{what} where something is mounted")
            }
            stop(host)
        },
    )
}
