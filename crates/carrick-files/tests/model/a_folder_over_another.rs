//! Folders of the image that change: their names go, come again and get other files, and they move.
use super::{
    layers::{FileNr, Image, Kind, Made, Mark, No},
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
    let (mut all, mut behind) = (Vec::new(), Mark::START);
    while let Some((mark, name, file)) =
        (root.layer.lists(&mut top(), folder, behind)).expect("the folder is there")
    {
        all.push((name, file));
        behind = mark
    }
    all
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
/// `a` goes, and `c` gets its name. Somebody goes through the list meanwhile, and may have passed `a`. They find the file of `c` by one of its names, for it's
/// there all the time.
fn a_list_beside_a_name_that_was_gone<const SHIPS: bool>() {
    Root::<SHIPS>::with(THREE, |root| {
        let other = on_another_cpu(root, |root| lists(root, ROOT));
        let [a, c] = ['a', 'c'].map(at_the_top);
        assert_eq!(root.layer.removes(&mut top(), a), Ok(()));
        assert_eq!(root.renames(0, c, a), Ok(()));
        let all = other.hears();
        let its = all.iter().filter(|(_, file)| *file == C).count();
        assert!(
            its > 0,
            "a file is there all the time, and isn't in the list"
        );
        let b = all.iter().filter(|it| **it == ('b', B)).count();
        assert_eq!(b, 1, "how often a name comes: {all:?}");
        let mut now = lists(root, ROOT);
        now.sort();
        assert_eq!(now, [('a', C), ('b', B)])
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
            (was_over, root.layer.above(&mut top(), A))
        });
        assert_eq!(root.renames(0, at_the_top('a'), (B, 'a')), Ok(()));
        root.is_over();
        let (was_over, above) = other.hears();
        let is_right = above == Some(B) || !was_over && above == Some(ROOT);
        assert!(is_right, "`..` leads to where the image has it: {above:?}");
        assert_eq!(
            root.layer.above(&mut top(), A),
            Some(B),
            "`..` leads to where the image has it"
        )
    })
}
