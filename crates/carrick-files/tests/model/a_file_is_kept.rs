//! Who keeps a file of the image, and who finds which record of it.
use super::{
    machine::{Image, Made, No, ROOT, Use, What, on_another_cpu},
    over,
    real::{Real, finishes},
};
use carrick_files::{Change, FileNr, Kind};
use carrick_kernel::model::platform::whole;
use loom::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;

carrick_kernel::scenarios! {
    a_last_user_beside_the_next_one = a_last_user_beside_the_next_one::<SHIPS>, Some(3), Some(3);
    a_refused_one_beside_a_last_user = a_refused_one_beside_a_last_user::<SHIPS>, Some(3), Some(3);
    it_runs_or_it_is_written = it_runs_or_it_is_written::<SHIPS>, Some(3), Some(3);
    an_open_or_make_beside_a_remove = an_open_or_make_beside_a_remove::<SHIPS>, Some(3), Some(3);
    a_look_up_beside_a_remove = a_look_up_beside_a_remove::<SHIPS>, Some(2), Some(2);
    a_look_up_beside_a_change_and_a_remove = a_look_up_beside_a_change_and_a_remove::<SHIPS>, Some(3), Some(3);
    one_more_name_beside_the_last_remove = one_more_name::<SHIPS>, Some(3), Some(3);
    a_name_goes_and_comes_again = a_name_goes_and_comes_again::<SHIPS>, Some(3), Some(3);
    somebody_waits_and_its_rights_change = somebody_waits_and_it_changes::<SHIPS>, Some(3), Some(3);
    somebody_waits_and_it_gets_another_name = somebody_waits_and_it_moves::<SHIPS>, Some(3), Some(3);
    a_look_up_beside_a_rename_over_it = a_look_up_beside_a_rename_over_it::<SHIPS>, Some(3), Some(3);
    an_open_beside_a_rename_over_it = an_open_beside_a_rename_over_it::<SHIPS>, Some(3), Some(3);
    a_rename_beside_a_removal_by_its_entry = a_rename_beside_a_removal_by_its_entry::<SHIPS>, Some(3), Some(3);
    nobody_finds_a_kept_file_without_a_name = nobody_finds_a_kept_file::<SHIPS>, None, None;
}

const F: (FileNr, char) = (ROOT, 'f');
const G: (FileNr, char) = (ROOT, 'g');
/// The image has one file, `f`.
const ONE_FILE: Image = Image(&[(ROOT, 'f', FileNr(2), Kind::File)]);

/// One user goes as another one comes, and that one asks for it once more. Each time it's the same record. When all have gone, there is none.
fn a_last_user_beside_the_next_one<const SHIPS: bool>() {
    Real::<SHIPS>::with(ONE_FILE, |files| {
        let first = files.keeps(What::Name(F), Use::Reads).expect("it's there");
        let _other = on_another_cpu(files, |files| {
            let one = files.keeps(What::Name(F), Use::Reads).expect("it's there");
            let again = files.keeps(What::Name(F), Use::Reads).expect("it's there");
            assert!(
                core::ptr::addr_eq(&raw const *one.note, &raw const *again.note),
                "somebody keeps it, and nobody finds its record"
            );
        });
        drop(first);
        finishes::<SHIPS>()
    })
}
/// The look refuses somebody, as another user of the file goes. Whoever is refused goes the same way as the other one, and the record goes with the last of
/// them.
fn a_refused_one_beside_a_last_user<const SHIPS: bool>() {
    Real::<SHIPS>::with(ONE_FILE, |files| {
        let reads = files.keeps(What::Name(F), Use::Reads).expect("it's there");
        let other = on_another_cpu(files, |files| {
            files.keeps(What::Name(F), Use::Refused).err()
        });
        drop(reads);
        finishes::<SHIPS>();
        assert_eq!(other.hears(), Some(No::Refused))
    })
}
/// Somebody starts `f` as a program, and somebody else opens it to write. At most one of them can, if neither has gone.
fn it_runs_or_it_is_written<const SHIPS: bool>() {
    Real::<SHIPS>::with(ONE_FILE, |files| {
        let other = on_another_cpu(files, |files| files.keeps(What::Name(F), Use::Runs));
        let writes = files.keeps(What::Name(F), Use::Writes);
        let runs = other.hears();
        let both = writes.is_ok() && runs.is_ok();
        assert!(!both, "it runs, and somebody writes to it");
        assert!(writes.is_ok() || runs.is_ok(), "neither of them has it")
    })
}
/// Somebody has opened `f` and waits there, as with a pipe that has a name. Somebody else changes its rights, and then comes too. The two meet only if they have
/// one record.
fn somebody_waits_and_it_changes<const SHIPS: bool>() {
    Real::<SHIPS>::with(ONE_FILE, |files| {
        let other = on_another_cpu(files, |files| {
            let it = files.keeps(What::Name(F), Use::Reads).expect("it's there");
            let change = Change {
                runnable: Some(true),
                ..Change::default()
            };
            assert_eq!(files.changes(FileNr(2), change), Ok(()));
            drop(it);
            files.keeps(What::Name(F), Use::Reads).expect("it's there")
        });
        let waits = files.keeps(What::Name(F), Use::Reads).expect("it's there");
        let comes = other.hears();
        assert!(
            core::ptr::addr_eq(&raw const *waits.note, &raw const *comes.note),
            "who waits and who comes have two records"
        )
    })
}
/// The same as somebody else gives it another name, and comes by that.
fn somebody_waits_and_it_moves<const SHIPS: bool>() {
    Real::<SHIPS>::with(ONE_FILE, |files| {
        let other = on_another_cpu(files, |files| {
            assert_eq!(files.renames(1, F, G), Ok(()));
            files.keeps(What::Name(G), Use::Reads).expect("it's there")
        });
        // By whichever name it has now.
        let waits = files.keeps(What::Name(F), Use::Reads);
        let waits = waits.or_else(|_| files.keeps(What::Name(G), Use::Reads));
        let waits = waits.expect("it's there");
        let comes = other.hears();
        assert!(
            core::ptr::addr_eq(&raw const *waits.note, &raw const *comes.note),
            "who waits and who comes have two records"
        )
    })
}
/// The image has `f` and `g`.
const TWO_FILES: Image = Image(&[
    (ROOT, 'f', FileNr(2), Kind::File),
    (ROOT, 'g', FileNr(3), Kind::File),
]);
/// Somebody knows `g` by its number, and opens that. Meanwhile `f` gets its name. Once that is over, the old `g` has gone.
fn a_look_up_beside_a_rename_over_it<const SHIPS: bool>() {
    Real::<SHIPS>::with(TWO_FILES, |layer| {
        let old = FileNr(3);
        let over = Arc::new(AtomicBool::new(false));
        let was = over.clone();
        let other = on_another_cpu(layer, move |layer| {
            let was_over = was.load(SeqCst);
            let found = layer.keeps(What::Looked(old), Use::Reads);
            (was_over, found.map(|it| it.nr()))
        });
        assert_eq!(layer.renames(0, F, G), Ok(()));
        over.store(true, SeqCst);
        let (was_over, found) = other.hears();
        let is_right = found == Err(No::NotThere) || !was_over && found == Ok(old);
        assert!(
            is_right,
            "it was replaced, and somebody finds it: {found:?}"
        );
        assert_eq!(layer.finds(G), Ok(FileNr(2)), "who has the name now")
    })
}
/// `f` gets the name of `g`. Somebody opens `g` by its name meanwhile, in two steps. The name is there all the time, so they have one of the two.
fn an_open_beside_a_rename_over_it<const SHIPS: bool>() {
    Real::<SHIPS>::with(TWO_FILES, |layer| {
        let other = on_another_cpu(layer, |layer| layer.finds_and_opens(G));
        assert_eq!(layer.renames(0, F, G), Ok(()));
        let opened = other.hears();
        let is_right = matches!(opened, Ok(Some(FileNr(2 | 3))));
        assert!(is_right, "a name is missing for a moment: {opened:?}")
    })
}
/// Somebody has `f` open and will remove it, wherever it is then. Meanwhile somebody else moves it. Whichever comes first, in the end it has no name.
fn a_rename_beside_a_removal_by_its_entry<const SHIPS: bool>() {
    Real::<SHIPS>::with(ONE_FILE, |layer| {
        let has = layer.keeps(What::Name(F), Use::Reads).expect("it's there");
        let other = on_another_cpu(layer, |layer| layer.renames(1, F, G));
        let goes = layer.removes_what_is_open(&has, F);
        let moves = other.hears();
        let is_right = goes == Ok(()) && matches!(moves, Ok(()) | Err(No::NotThere));
        assert!(is_right, "a removal finds no name: {goes:?}, {moves:?}");
        let found = [F, G].map(|name| layer.finds(name));
        assert_eq!(
            found,
            [Err(No::NotThere); 2],
            "a name that was removed is there"
        );
        drop(has);
        finishes::<SHIPS>()
    })
}
/// Somebody has looked up `f`, and somebody else keeps it as its name goes. Its record is there, and still nobody comes to it.
fn nobody_finds_a_kept_file<const SHIPS: bool>() {
    Real::<SHIPS>::with(ONE_FILE, |layer| {
        let has = layer.keeps(What::Name(F), Use::Reads).expect("it's there");
        assert_eq!(layer.removes(F), Ok(()));
        let found = layer.keeps(What::Looked(has.nr()), Use::Reads);
        assert_eq!(
            found.map(|it| it.nr()).err(),
            Some(No::NotThere),
            "it has no name any more, and somebody finds it"
        );
        drop(has)
    })
}
/// Somebody knows `f` by its number, and opens that. Meanwhile somebody else who has it open changes it with `first`, removes it, and lets go. Once that is
/// over, nobody finds it.
fn looked_up_beside_a_remove<const SHIPS: bool>(first: fn(&Real<SHIPS>, FileNr)) {
    Real::<SHIPS>::with(ONE_FILE, move |layer| {
        let nr = layer.finds(F).expect("it's there");
        let over = Arc::new(AtomicBool::new(false));
        let was = over.clone();
        let other = on_another_cpu(layer, move |layer| {
            let before = was.load(SeqCst);
            let found = layer.keeps(What::Looked(nr), Use::Reads);
            (before, found.map(|it| it.nr()))
        });
        let has = layer.keeps(What::Name(F), Use::Reads).expect("it's there");
        first(layer, nr);
        assert_eq!(layer.removes(F), Ok(()));
        drop(has);
        finishes::<SHIPS>();
        over.store(true, SeqCst);
        let (was_over, found) = other.hears();
        let is_right = found == Err(No::NotThere) || !was_over && found == Ok(nr);
        assert!(is_right, "it has gone, and somebody finds it: {found:?}")
    })
}
fn a_look_up_beside_a_remove<const SHIPS: bool>() {
    looked_up_beside_a_remove::<SHIPS>(|_, _| ())
}
/// Here the layer has something of its own to say of the file, and that goes with it.
fn a_look_up_beside_a_change_and_a_remove<const SHIPS: bool>() {
    looked_up_beside_a_remove::<SHIPS>(|layer, nr| {
        let change = Change {
            runnable: Some(true),
            ..Change::default()
        };
        assert_eq!(layer.changes(nr, change), Ok(()))
    })
}
/// A file of the image gets one more name, and somebody removes its only one. Either it had two meanwhile, or it has gone and gets none. Its new name can go
/// too, though the image knows nothing of it.
fn one_more_name<const SHIPS: bool>() {
    Real::<SHIPS>::with(ONE_FILE, |layer| {
        let has = layer.keeps(What::Name(F), Use::Reads).expect("it's there");
        let nr = has.nr();
        let other = on_another_cpu(layer, move |layer| {
            assert_eq!(layer.removes(F), Ok(()));
            layer.attr(nr, over::Has::ItsNumber).map(|attr| attr.links)
        });
        let linked = layer.links(nr, G);
        let between = other.hears();
        let links = layer.attr(nr, over::Has::TheFile).map(|attr| attr.links);
        let found = layer.finds(G);
        let is_right = match linked {
            // It may have got its second name only after they looked.
            Ok(()) => between == Ok(1) && (links, found) == (Ok(1), Ok(nr)),
            Err(No::NotThere) => between.is_err() && (links, found) == (Ok(0), Err(No::NotThere)),
            Err(_) => false,
        };
        assert!(
            is_right,
            "a file without a name gets one: {linked:?}, {between:?} and then {links:?}, {found:?}"
        );
        drop(has);
        finishes::<SHIPS>();
        layer.is_right();
        if linked.is_ok() {
            assert_eq!(layer.removes(G), Ok(()), "its last name goes")
        }
        assert_eq!(layer.finds(G), Err(No::NotThere));
        let found = layer.keeps(What::Looked(nr), Use::Reads);
        assert_eq!(found.map(|it| it.nr()).err(), Some(No::NotThere))
    })
}
/// The name of `f` goes while somebody has it open, and a new file gets that. Whoever had it goes on with the old one, and nobody comes to them any more. When
/// they go, `f` is still gone.
fn a_name_goes_and_comes_again<const SHIPS: bool>() {
    Real::<SHIPS>::with(ONE_FILE, |layer| {
        let has = layer.keeps(What::Name(F), Use::Reads).expect("it's there");
        let old = has.nr();
        let other = on_another_cpu(layer, move |layer| {
            assert_eq!(layer.removes(F), Ok(()));
            let made = layer.makes(F, Kind::File);
            assert!(matches!(made, Ok(Made::New(_))), "{made:?}");
            let comes = layer.keeps(What::Name(F), Use::Reads).expect("it's there");
            assert_ne!(comes.nr(), old, "who comes has the old file")
        });
        drop(has);
        finishes::<SHIPS>();
        other.hears();
        let found = layer.keeps(What::Looked(old), Use::Reads);
        assert_eq!(
            found.map(|it| it.nr()).err(),
            Some(No::NotThere),
            "it has gone, and somebody finds it"
        )
    })
}
/// Two programs open `f` with `O_CREAT`, and one of them removes it after that. Both have a file each time: the one that they have found, or a new one. Nobody hears
/// that there is none, because that is never so for somebody who would make it.
fn an_open_or_make_beside_a_remove<const SHIPS: bool>() {
    Real::<SHIPS>::with(ONE_FILE, |layer| {
        let opens_or_makes = |layer: &Real<SHIPS>| {
            let opened = layer.finds_and_opens(F);
            assert!(
                opened.is_ok(),
                "a name was found, and its file can't be opened: {opened:?}"
            );
            if let Ok(None) = opened {
                let made = layer.makes(F, Kind::File);
                assert!(made.is_ok(), "{made:?}")
            }
        };
        let other = on_another_cpu(layer, move |layer| {
            opens_or_makes(layer);
            layer.removes(F)
        });
        opens_or_makes(layer);
        assert_eq!(other.hears(), Ok(()))
    })
}
