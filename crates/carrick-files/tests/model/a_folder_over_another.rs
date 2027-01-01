//! Folders of the image that change: their names go, come again and get other files, and they move.
use super::{
    layers::{FileNr, Image, Kind, Made, Mark, No, Use, What},
    machine::{Place, Root, on_another_cpu},
};
use carrick_kernel::model::platform::{drain, top, whole};

carrick_kernel::scenarios! {
    a_folder_goes_beside_a_make = a_folder_goes_beside_a_make::<SHIPS>, Some(3), Some(3);
    a_folder_is_made_again = a_folder_is_made_again::<SHIPS>, None, None;
    a_list_beside_a_name_that_was_gone = a_list_beside_a_name_that_was_gone::<SHIPS>, None, None;
    a_list_beside_a_name_that_is_taken = a_list_beside_a_name_that_is_taken::<SHIPS>, None, None;
    two_folders_of_the_image_move_into_each_other = two_folders_move::<SHIPS>, Some(2), Some(2);
    a_folder_of_the_image_moves = a_folder_moves::<SHIPS>, None, None;
    a_list_that_renames_what_it_gets = a_list_that_renames::<SHIPS>, Some(3), Some(3);
    a_rename_into_a_folder_that_goes = a_rename_into_a_folder_that_goes::<SHIPS>, Some(3), Some(3);
    a_rename_over_a_folder_that_gets_a_name = a_rename_over_a_folder::<SHIPS>, Some(3), Some(3);
    somebody_has_a_folder_that_goes = somebody_has_a_folder_that_goes::<SHIPS>, Some(3), Some(3);
    a_folder_that_only_the_image_fills = a_folder_that_only_the_image_fills::<SHIPS>, None, None;
    nobody_looks_into_a_folder_that_has_gone = nobody_looks_into_it::<SHIPS>, None, None;
}

const ROOT: FileNr = Image::<char>::ROOT;
const D: FileNr = FileNr(2);
/// `d/a`, and nothing else.
const A_FOLDER: Image<char> = Image(&[
    (ROOT, 'd', D, Kind::Folder),
    (D, 'a', FileNr(3), Kind::File),
]);

/// `d/a` goes, and then `d`. Meanwhile somebody makes `d/b`. Only one of the two can have their way.
fn a_folder_goes_beside_a_make<const SHIPS: bool>() {
    Root::<SHIPS>::with(A_FOLDER, |root| {
        let other = on_another_cpu(root, |root| {
            root.layer.makes(&mut top(), (D, 'b'), Kind::File)
        });
        assert_eq!(root.layer.removes(&mut top(), (D, 'a')), Ok(()));
        let goes = root.layer.removes(&mut top(), (ROOT, 'd'));
        drain();
        let made = other.hears();
        // It says more than what they have heard.
        assert_eq!(root.layer.check(&mut top()), Ok(()));
        match (goes, made) {
            (Ok(()), Err(No::FolderHasGone)) | (Err(No::HasNames), Ok(Made::New(_))) => {}
            both => panic!("a folder goes, and somebody has put a name into it: {both:?}"),
        }
    })
}
/// `d` goes and is made again. Somebody else goes to `d/a` meanwhile, in two steps. Once `d` is there again, nobody finds `a` in it.
fn a_folder_is_made_again<const SHIPS: bool>() {
    Root::<SHIPS>::with(A_FOLDER, |root| {
        let other = on_another_cpu(root, |root| {
            let was_over = root.over();
            let d = root.layer.finds(&mut top(), (ROOT, 'd'));
            let a = d.and_then(|d| root.layer.finds(&mut top(), (d, 'a')));
            (was_over, a)
        });
        for place in [(D, 'a'), (ROOT, 'd')] {
            assert_eq!(root.layer.removes(&mut top(), place), Ok(()))
        }
        let made = root.layer.makes(&mut top(), (ROOT, 'd'), Kind::Folder);
        let Ok(Made::New(new)) = made else {
            panic!("the name is free: {made:?}")
        };
        drain();
        let all = lists(root, new);
        assert_eq!(all, [], "what the image had is there again");
        root.is_over();
        let (was_over, a) = other.hears();
        assert!(
            !(was_over && a.is_ok()),
            "what the image had is there again"
        )
    })
}
fn lists<const SHIPS: bool>(root: &Root<SHIPS>, folder: FileNr) -> Vec<(char, FileNr)> {
    let mut all = Vec::new();
    lists_and(root, folder, |name, file| all.push((name, file)));
    all
}
/// It ends where the folder ended as it began.
fn lists_and<const SHIPS: bool>(
    root: &Root<SHIPS>,
    folder: FileNr,
    mut does: impl FnMut(char, FileNr),
) {
    let last = (root.layer.last_mark(&mut top(), folder)).expect("the folder is there");
    let mut behind = Mark::START;
    loop {
        let next = root.layer.lists(&mut top(), folder, behind);
        match next.expect("the folder is there") {
            Some((mark, name, file)) if mark <= last => {
                does(name, file);
                behind = mark
            }
            Some(_) | None => return,
        }
    }
}
const A: FileNr = FileNr(2);
const B: FileNr = FileNr(3);
const C: FileNr = FileNr(4);
/// Three files.
const THREE: Image<char> = Image(&[
    (ROOT, 'a', A, Kind::File),
    (ROOT, 'b', B, Kind::File),
    (ROOT, 'c', C, Kind::File),
]);
const fn at_the_top(name: char) -> Place {
    (ROOT, name)
}
/// `c` goes, and `a` gets its name. Somebody goes through the list meanwhile, and may have got `a` already. So the file must not come again where the image
/// has `c`. If it gets its new name while the list goes on, they may miss it, as on Linux.
fn a_list_beside_a_name_that_was_gone<const SHIPS: bool>() {
    Root::<SHIPS>::with(THREE, |root| {
        let other = on_another_cpu(root, |root| (root.over(), lists(root, ROOT)));
        let [a, c] = ['a', 'c'].map(at_the_top);
        assert_eq!(root.layer.removes(&mut top(), c), Ok(()));
        assert_eq!(root.renames(0, a, c), Ok(()));
        root.is_over();
        let (was_over, all) = other.hears();
        let its = all.iter().filter(|(_, file)| *file == A).count();
        assert!(
            its <= 1,
            "a file comes by its old name and its new one: {all:?}"
        );
        assert!(
            !was_over || its == 1,
            "it had its name before the list began: {all:?}"
        );
        let b = all.iter().filter(|it| **it == ('b', B)).count();
        assert_eq!(b, 1, "how often a name comes: {all:?}");
        let mut now = lists(root, ROOT);
        now.sort();
        assert_eq!(now, [('b', B), ('c', A)])
    })
}
/// `c` gets the name `b`, which is there all the time. So that comes once, whoever has it.
fn a_list_beside_a_name_that_is_taken<const SHIPS: bool>() {
    Root::<SHIPS>::with(THREE, |root| {
        let other = on_another_cpu(root, |root| lists(root, ROOT));
        let [b, c] = ['b', 'c'].map(at_the_top);
        assert_eq!(root.renames(0, c, b), Ok(()));
        let all = other.hears();
        let often = |name| all.iter().filter(|(its, _)| *its == name).count();
        assert_eq!(
            [often('a'), often('b')],
            [1, 1],
            "how often a name comes: {all:?}"
        );
        assert!(often('c') <= 1, "an old name comes twice: {all:?}")
    })
}
/// `a/i`, and `b`.
const TWO_FOLDERS: Image<char> = Image(&[
    (ROOT, 'a', A, Kind::Folder),
    (ROOT, 'b', B, Kind::Folder),
    (A, 'i', C, Kind::Folder),
]);
/// `a` moves into `b`, and `b` into `a/i`. One of them does, and the other one hears that it would be below itself.
fn two_folders_move<const SHIPS: bool>() {
    Root::<SHIPS>::with(TWO_FOLDERS, |root| {
        let other = on_another_cpu(root, |root| root.renames(1, at_the_top('b'), (C, 'b')));
        let one = root.renames(0, at_the_top('a'), (B, 'a'));
        let both = (one, other.hears());
        assert_eq!(root.layer.check(&mut top()), Ok(()));
        let one_does = matches!(
            both,
            (Ok(()), Err(No::IntoItself)) | (Err(No::IntoItself), Ok(()))
        );
        assert!(one_does, "what both hear: {both:?}")
    })
}
/// `a` moves into `b`. Somebody goes from `a` to the folder above it meanwhile.
fn a_folder_moves<const SHIPS: bool>() {
    Root::<SHIPS>::with(TWO_FOLDERS, |root| {
        let other = on_another_cpu(root, |root| {
            let was_over = root.over();
            let above = root.layer.above(&mut top(), A);
            (was_over, above.expect("it's there"))
        });
        assert_eq!(root.renames(0, at_the_top('a'), (B, 'a')), Ok(()));
        root.is_over();
        let (was_over, above) = other.hears();
        let is_right = above == Some(B) || !was_over && above == Some(ROOT);
        assert!(is_right, "`..` leads to where the image has it: {above:?}");
        assert_eq!(
            root.layer.above(&mut top(), A),
            Ok(Some(B)),
            "`..` leads to where the image has it"
        )
    })
}
/// `c` has gone. Somebody lists the folder and gives each name that comes another one, and the first of them gets `c`, which the image has further on. Meanwhile
/// somebody makes `d`. The list has what was there, perhaps `d`, and nothing that it has named itself.
fn a_list_that_renames<const SHIPS: bool>() {
    Root::<SHIPS>::with(THREE, |root| {
        assert_eq!(root.layer.removes(&mut top(), at_the_top('c')), Ok(()));
        drain();
        let other = on_another_cpu(root, |root| {
            let mut got = Vec::new();
            lists_and(root, ROOT, |name, _| {
                let new = match name {
                    'a' => 'c',
                    'b' => 'x',
                    'd' => 'y',
                    _ => panic!("a list has a name that it has given itself: {name}"),
                };
                assert_eq!(root.renames(1, at_the_top(name), at_the_top(new)), Ok(()));
                got.push(name)
            });
            got
        });
        let made = root.layer.makes(&mut top(), at_the_top('d'), Kind::File);
        assert!(matches!(made, Ok(Made::New(_))), "{made:?}");
        drain();
        let got = other.hears();
        assert!(got.starts_with(&['a', 'b']), "what was there: {got:?}")
    })
}
/// `d` and `e` are empty, and `f` is a file.
const TWO_EMPTY_ONES: Image<char> = Image(&[
    (ROOT, 'd', D, Kind::Folder),
    (ROOT, 'e', E, Kind::Folder),
    (ROOT, 'f', F, Kind::File),
]);
const E: FileNr = FileNr(3);
const F: FileNr = FileNr(4);
/// `f` moves into `d`, and `d` goes. Only one of the two can have their way.
fn a_rename_into_a_folder_that_goes<const SHIPS: bool>() {
    Root::<SHIPS>::with(TWO_EMPTY_ONES, |root| {
        let other = on_another_cpu(root, |root| {
            let goes = root.layer.removes(&mut top(), at_the_top('d'));
            drain();
            goes
        });
        let moves = root.renames(0, at_the_top('f'), (D, 'f'));
        let both = (moves, other.hears());
        let one_does = matches!(
            both,
            (Ok(()), Err(No::HasNames)) | (Err(No::FolderHasGone), Ok(()))
        );
        assert!(
            one_does,
            "a file moves into a folder that has gone: {both:?}"
        )
    })
}
/// `e` gets the name of `d`, and somebody makes `d/b`. Either `d` has a name then and stays, or it goes and takes none.
fn a_rename_over_a_folder<const SHIPS: bool>() {
    Root::<SHIPS>::with(TWO_EMPTY_ONES, |root| {
        let other = on_another_cpu(root, |root| {
            root.layer.makes(&mut top(), (D, 'b'), Kind::File)
        });
        let moves = root.renames(0, at_the_top('e'), at_the_top('d'));
        let both = (moves, other.hears());
        let one_does = matches!(
            both,
            (Ok(()), Err(No::FolderHasGone)) | (Err(No::HasNames), Ok(Made::New(_)))
        );
        assert!(
            one_does,
            "a folder goes, and a name in it is lost: {both:?}"
        )
    })
}
/// Somebody works in `d`. Meanwhile it moves into `e`, and then it goes. `..` leads to where it was last, and nobody puts anything into it. With its last user
/// all that is over.
fn somebody_has_a_folder_that_goes<const SHIPS: bool>() {
    Root::<SHIPS>::with(TWO_EMPTY_ONES, |root| {
        let has = root.keeps(What::Name(at_the_top('d')), Use::Reads);
        let has = has.expect("it's there");
        let other = on_another_cpu(root, |root| {
            assert_eq!(root.renames(1, at_the_top('d'), (E, 'd')), Ok(()));
            assert_eq!(root.layer.removes(&mut top(), (E, 'd')), Ok(()));
            drain()
        });
        let above = root.layer.above(&mut top(), D);
        assert!(
            [Ok(Some(ROOT)), Ok(Some(E))].contains(&above),
            "`..` of a folder that somebody has: {above:?}"
        );
        other.hears();
        let above = root.layer.above(&mut top(), D);
        assert_eq!(
            above,
            Ok(Some(E)),
            "`..` leads to where the folder was last"
        );
        let made = root.layer.makes(&mut top(), (D, 'x'), Kind::File);
        assert_eq!(
            made,
            Err(No::FolderHasGone),
            "a folder that has gone takes a name, because somebody has it"
        );
        drop(has);
        drain();
        let above = root.layer.above(&mut top(), D);
        assert_eq!(above, Err(No::FolderHasGone), "nobody has it any more")
    })
}
/// `d` has `a` and `b`, both of them the image's.
const A_FULL_FOLDER: Image<char> = Image(&[
    (ROOT, 'd', D, Kind::Folder),
    (D, 'a', FileNr(3), Kind::File),
    (D, 'b', FileNr(4), Kind::File),
]);
/// It goes only when the last of them has gone, and until then no other folder gets its name. A folder that somebody has made, and keeps, is the same then.
fn a_folder_that_only_the_image_fills<const SHIPS: bool>() {
    Root::<SHIPS>::with(A_FULL_FOLDER, |root| {
        let goes = || root.layer.removes(&mut top(), at_the_top('d'));
        let made = root.layer.makes(&mut top(), at_the_top('e'), Kind::Folder);
        assert!(matches!(made, Ok(Made::New(_))), "{made:?}");
        for name in ['a', 'b'] {
            let full = goes();
            assert_eq!(
                full,
                Err(No::HasNames),
                "a folder goes with what the image has in it"
            );
            let moved = root.renames(0, at_the_top('e'), at_the_top('d'));
            assert_eq!(
                moved,
                Err(No::HasNames),
                "a folder is replaced with what the image has in it"
            );
            assert_eq!(root.layer.removes(&mut top(), (D, name)), Ok(()))
        }
        assert_eq!(goes(), Ok(()));
        drain();
        let made = root.layer.makes(&mut top(), at_the_top('n'), Kind::Folder);
        let Ok(Made::New(new)) = made else {
            panic!("the name is free: {made:?}")
        };
        let has = root
            .keeps(What::Looked(new), Use::Reads)
            .expect("it's there");
        assert_eq!(root.layer.removes(&mut top(), at_the_top('n')), Ok(()));
        let above = root.layer.above(&mut top(), new);
        assert_eq!(above, Ok(Some(ROOT)), "where it was");
        drop(has);
        drain();
        let found = root.keeps(What::Looked(new), Use::Reads).err();
        assert_eq!(found, Some(No::NotThere))
    })
}
/// `d/a` goes, and `d`. Somebody has looked `d` up before, and another one is at its last mark. Both hear that it has gone, whatever they do there.
fn nobody_looks_into_it<const SHIPS: bool>() {
    Root::<SHIPS>::with(A_FOLDER, |root| {
        let end = root.layer.last_mark(&mut top(), D).expect("it's there");
        for place in [(D, 'a'), at_the_top('d')] {
            assert_eq!(root.layer.removes(&mut top(), place), Ok(()))
        }
        let found = root.layer.finds(&mut top(), (D, 'a'));
        assert_eq!(
            found,
            Err(No::FolderHasGone),
            "somebody finds what the image has in a folder that has gone"
        );
        let found = root.keeps(What::Name((D, 'a')), Use::Reads).err();
        assert_eq!(found, Some(No::FolderHasGone));
        let last = root.layer.last_mark(&mut top(), D);
        assert_eq!(last, Err(No::FolderHasGone));
        for mark in [Mark::START, end] {
            let listed = root.layer.lists(&mut top(), D, mark);
            assert_eq!(
                listed,
                Err(No::FolderHasGone),
                "somebody lists a folder that has gone"
            )
        }
        let above = root.layer.above(&mut top(), D);
        assert_eq!(
            above,
            Err(No::FolderHasGone),
            "somebody goes up out of a folder that has gone"
        );
        let gone = root.layer.removes(&mut top(), (D, 'a'));
        assert_eq!(gone, Err(No::FolderHasGone));
        let moved = root.renames(0, (D, 'a'), at_the_top('a'));
        assert_eq!(moved, Err(No::FolderHasGone));
        drain()
    })
}
