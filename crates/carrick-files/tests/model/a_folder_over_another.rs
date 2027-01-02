//! Folders of the image that change: their names go, come again and get other files, and they move.
use super::{
    layers::{self, FileNr, Image, Kind, Made, No, Use, What},
    machine::{Place, Root, on_another_cpu},
    real::{Real, finishes},
};
use carrick_files::Mark;
use carrick_kernel::model::platform::{drain, top, whole};
use loom::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;

carrick_kernel::scenarios! {
    a_folder_goes_beside_a_make = a_folder_goes_beside_a_make::<SHIPS>, Some(2), Some(2);
    a_folder_is_made_again = a_folder_is_made_again::<SHIPS>, None, None;
    a_folder_is_made_again_beside_a_walk = a_folder_is_made_again_beside_a_walk::<SHIPS>, Some(2), Some(2);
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
    nobody_moves_out_of_a_folder_that_has_gone = nobody_moves_out_of_it::<SHIPS>, None, None;
    a_rename_over_a_folder_that_only_the_image_fills = a_rename_over_one_that_only_the_image_fills::<SHIPS>, None, None;
    a_list_beside_a_name_that_is_made_again = a_list_beside_a_name_made_again::<SHIPS>, Some(3), Some(3);
    somebody_works_in_a_folder_that_goes = somebody_works_in_a_folder_that_goes::<SHIPS>, Some(3), Some(3);
    an_open_file_is_removed_beside_its_folder = an_open_file_is_removed::<SHIPS>, Some(3), Some(3);
}

const ROOT: FileNr = Image::<char>::ROOT;
const D: FileNr = FileNr(2);
const I: FileNr = FileNr(3);
/// `d/i`, both of them folders.
const TWO_DEEP: Image<char> = Image(&[(ROOT, 'd', D, Kind::Folder), (D, 'i', I, Kind::Folder)]);
const FILE: carrick_files::Kind = carrick_files::Kind::File;
const FOLDER: carrick_files::Kind = carrick_files::Kind::Folder;
/// `d/a`, and nothing else.
const A_FOLDER: Image<char> = Image(&[
    (ROOT, 'd', D, Kind::Folder),
    (D, 'a', FileNr(3), Kind::File),
]);

/// `d/a` goes, and then `d`. Meanwhile somebody makes `d/b`. Only one of the two can have their way.
fn a_folder_goes_beside_a_make<const SHIPS: bool>() {
    Real::<SHIPS>::with(A_FOLDER, |layer| {
        let other = on_another_cpu(layer, |layer| layer.makes((D, 'b'), FILE));
        assert_eq!(layer.removes((D, 'a')), Ok(()));
        let goes = layer.removes((ROOT, 'd'));
        let made = other.hears();
        finishes::<SHIPS>();
        // It says more than what they have heard.
        layer.is_right();
        match (goes, made) {
            (Ok(()), Err(No::FolderHasGone)) | (Err(No::HasNames), Ok(Made::New(_))) => {}
            both => panic!("a folder goes, and somebody has put a name into it: {both:?}"),
        }
    })
}
/// What somebody has who goes to `d/a`, in two steps.
type Way = (Result<FileNr, No>, Result<FileNr, No>);
/// `d` goes and is made again, and `goes` is on its way meanwhile. Once `d` is there again, nobody finds `a` in it.
fn made_again_beside<const SHIPS: bool, T: 'static>(
    layer: &Real<SHIPS>,
    goes: impl FnOnce(&Real<SHIPS>) -> (Way, T) + 'static,
) {
    let over = Arc::new(AtomicBool::new(false));
    let was = over.clone();
    let other = on_another_cpu(layer, move |layer| (was.load(SeqCst), goes(layer)));
    for place in [(D, 'a'), (ROOT, 'd')] {
        assert_eq!(layer.removes(place), Ok(()))
    }
    let made = layer.makes((ROOT, 'd'), FOLDER);
    let Ok(Made::New(new)) = made else {
        panic!("the name is free: {made:?}")
    };
    let all = layer.lists(new);
    assert_eq!(all, [], "what the image had is there again");
    over.store(true, SeqCst);
    let (was_over, ((_, a), _rest)) = other.hears();
    assert!(
        !(was_over && a.is_ok()),
        "what the image had is there again"
    )
}
/// Each look-up is one hold here. Their memory was there before, and what they have found they keep until all is over.
fn a_folder_is_made_again<const SHIPS: bool>() {
    Real::<SHIPS>::with(A_FOLDER, |layer| {
        let [mut one, mut two] = [ROOT, D].map(|folder| layer.rooms_to_find(folder));
        made_again_beside(layer, move |layer| {
            let d = layer.finds_in_a_hold((ROOT, 'd'), &mut one);
            let a = d.and_then(|d| layer.finds_in_a_hold((d, 'a'), &mut two));
            ((d, a), (one, two))
        })
    })
}
/// The same as a walk does it: it asks for the memory in between, and lets go of each folder behind it.
fn a_folder_is_made_again_beside_a_walk<const SHIPS: bool>() {
    Real::<SHIPS>::with(A_FOLDER, |layer| {
        made_again_beside(layer, |layer| {
            let d = layer.finds((ROOT, 'd'));
            ((d, d.and_then(|d| layer.finds((d, 'a')))), ())
        })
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
    let mut behind = layers::Mark::START;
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
/// It goes only when the last of them has gone. A folder that somebody has made, and keeps, is the same then.
fn a_folder_that_only_the_image_fills<const SHIPS: bool>() {
    Real::<SHIPS>::with(A_FULL_FOLDER, |layer| {
        let goes = || layer.removes(at_the_top('d'));
        for name in ['a', 'b'] {
            let full = goes();
            assert_eq!(
                full,
                Err(No::HasNames),
                "a folder goes with what the image has in it"
            );
            assert_eq!(layer.removes((D, name)), Ok(()))
        }
        assert_eq!(goes(), Ok(()));
        let made = layer.makes(at_the_top('n'), FOLDER);
        let Ok(Made::New(new)) = made else {
            panic!("the name is free: {made:?}")
        };
        let has = layer.keeps(What::Looked(new), Use::Reads);
        let has = has.expect("it's there");
        assert_eq!(layer.removes(at_the_top('n')), Ok(()));
        assert_eq!(layer.above(new), Ok(ROOT), "where it was");
        drop(has);
        finishes::<SHIPS>();
        let found = layer.keeps(What::Looked(new), Use::Reads).err();
        assert_eq!(found, Some(No::NotThere))
    })
}
/// No other folder gets its name as long as one of them is there.
fn a_rename_over_one_that_only_the_image_fills<const SHIPS: bool>() {
    Root::<SHIPS>::with(A_FULL_FOLDER, |root| {
        let made = root.layer.makes(&mut top(), at_the_top('e'), Kind::Folder);
        assert!(matches!(made, Ok(Made::New(_))), "{made:?}");
        for name in ['a', 'b'] {
            let moved = root.renames(0, at_the_top('e'), at_the_top('d'));
            assert_eq!(
                moved,
                Err(No::HasNames),
                "a folder is replaced with what the image has in it"
            );
            assert_eq!(root.layer.removes(&mut top(), (D, name)), Ok(()))
        }
        drain()
    })
}
/// `d/a` goes, and `d`. Somebody has looked `d` up before, and another one is at its last mark. Both hear that it has gone, whatever they do there. Only a name
/// is simply not there, as on Linux.
fn nobody_looks_into_it<const SHIPS: bool>() {
    Real::<SHIPS>::with(A_FOLDER, |layer| {
        let end = layer.last_mark(D).expect("it's there");
        for place in [(D, 'a'), at_the_top('d')] {
            assert_eq!(layer.removes(place), Ok(()))
        }
        let found = layer.finds((D, 'a'));
        assert_eq!(
            found,
            Err(No::NotThere),
            "somebody finds what the image has in a folder that has gone"
        );
        let found = layer.keeps(What::Name((D, 'a')), Use::Reads).err();
        assert_eq!(found, Some(No::FolderHasGone));
        assert_eq!(layer.last_mark(D), Err(No::FolderHasGone));
        for mark in [Mark::FIRST, end] {
            let listed = layer.next(D, mark);
            assert_eq!(
                listed,
                Err(No::FolderHasGone),
                "somebody lists a folder that has gone"
            )
        }
        let above = layer.above(D);
        assert_eq!(
            above,
            Err(No::FolderHasGone),
            "somebody goes up out of a folder that has gone"
        );
        let gone = layer.removes((D, 'a'));
        assert_eq!(
            gone,
            Err(No::FolderHasGone),
            "somebody removes a name in a folder that has gone"
        )
    })
}
/// Nor does anybody take a file out of it.
fn nobody_moves_out_of_it<const SHIPS: bool>() {
    Root::<SHIPS>::with(A_FOLDER, |root| {
        for place in [(D, 'a'), at_the_top('d')] {
            assert_eq!(root.layer.removes(&mut top(), place), Ok(()))
        }
        let moved = root.renames(0, (D, 'a'), at_the_top('a'));
        assert_eq!(moved, Err(No::FolderHasGone));
        drain()
    })
}
/// `c` goes, and a new file gets that name. Somebody has asked for the last mark before, and goes through the list up to there. They may get the old `c`, and
/// never the new one: a name that comes later is behind that mark.
fn a_list_beside_a_name_made_again<const SHIPS: bool>() {
    Real::<SHIPS>::with(THREE, |layer| {
        let last = layer.last_mark(ROOT).expect("it's there");
        let other = on_another_cpu(layer, move |layer| {
            let (mut all, mut behind) = (Vec::new(), Mark::FIRST);
            while let Some((mark, name, file)) = layer.next(ROOT, behind).expect("it's there")
                && mark <= last
            {
                all.push((name, file));
                behind = mark
            }
            all
        });
        let c = at_the_top('c');
        assert_eq!(layer.removes(c), Ok(()));
        let made = layer.makes(c, FILE);
        let Ok(Made::New(new)) = made else {
            panic!("the name is free: {made:?}")
        };
        let all = other.hears();
        let mut right = vec![('a', A), ('b', B)];
        if all.len() == 3 {
            right.push(('c', C))
        }
        assert_eq!(all, right, "a name that came later is before the last mark");
        let now = layer.lists(ROOT);
        assert_eq!(now, [('a', A), ('b', B), ('c', new)])
    })
}
/// Somebody works in `d` as it goes, and then the folder above it goes too. `..` still leads there, and nobody puts anything into `d`. With its last user all
/// that is over.
fn somebody_works_in_a_folder_that_goes<const SHIPS: bool>() {
    Real::<SHIPS>::with(TWO_DEEP, |layer| {
        let has = layer.keeps(What::Name((D, 'i')), Use::Reads);
        let has = has.expect("it's there");
        let other = on_another_cpu(layer, |layer| {
            assert_eq!(layer.removes((D, 'i')), Ok(()));
            assert_eq!(layer.removes(at_the_top('d')), Ok(()))
        });
        let above = layer.above(I);
        assert_eq!(above, Ok(D), "`..` leads to where the folder was last");
        other.hears();
        let above = [layer.above(I), layer.above(D)];
        assert_eq!(
            above,
            [Ok(D), Ok(ROOT)],
            "`..` leads to where the folder was last"
        );
        let made = layer.makes((I, 'x'), FILE);
        assert_eq!(
            made,
            Err(No::FolderHasGone),
            "a folder that has gone takes a name, because somebody has it"
        );
        drop(has);
        finishes::<SHIPS>();
        for folder in [I, D] {
            let above = layer.above(folder);
            assert_eq!(above, Err(No::FolderHasGone), "nobody has it any more")
        }
    })
}
/// Somebody has `d/a` open and removes it, wherever it is. Meanwhile somebody else removes it by its name, and then `d`. Only one of them takes it away.
fn an_open_file_is_removed<const SHIPS: bool>() {
    Real::<SHIPS>::with(A_FOLDER, |layer| {
        let has = layer.keeps(What::Name((D, 'a')), Use::Reads);
        let has = has.expect("it's there");
        let other = on_another_cpu(layer, |layer| {
            let by_name = layer.removes((D, 'a'));
            assert_eq!(layer.removes(at_the_top('d')), Ok(()));
            by_name
        });
        let mut both = [layer.removes_what_is_open(&has, (D, 'a')), other.hears()];
        both.sort_by_key(Result::is_err);
        assert_eq!(
            both,
            [Ok(()), Err(No::NotThere)],
            "a name goes twice, because its folder has gone"
        );
        drop(has);
        finishes::<SHIPS>()
    })
}
