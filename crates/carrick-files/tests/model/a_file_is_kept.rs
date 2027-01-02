//! Who keeps a file of the image, and who finds which record of it.
use super::{
    layers::{FileNr, Image, Kind, Made, No, Use, What},
    machine::{Root, on_another_cpu},
    over,
    real::{Real, finishes},
};
use carrick_files::Change;
use carrick_kernel::model::platform::{drain, top, whole};
use loom::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;

carrick_kernel::scenarios! {
    a_last_user_beside_the_next_one = a_last_user_beside_the_next_one::<SHIPS>, Some(3), Some(3);
    a_refused_one_beside_a_last_user = a_refused_one_beside_a_last_user::<SHIPS>, Some(3), Some(3);
    it_runs_or_it_is_written = it_runs_or_it_is_written::<SHIPS>, Some(3), Some(3);
    an_open_or_make_beside_a_remove = an_open_or_make_beside_a_remove::<SHIPS>, Some(3), Some(3);
    a_look_up_beside_a_remove = a_look_up_beside_a_remove::<SHIPS>, Some(2), Some(2);
    one_more_name_beside_the_last_remove = one_more_name::<SHIPS>, Some(3), Some(3);
    two_first_names_in_a_layer = two_first_names::<SHIPS>, Some(3), Some(3);
    a_name_goes_and_comes_again = a_name_goes_and_comes_again::<SHIPS>, Some(3), Some(3);
    a_look_up_beside_a_write_and_a_remove = a_look_up_beside_a_write::<SHIPS>, Some(3), Some(3);
    a_write_beside_a_last_user = a_write_beside_a_last_user::<SHIPS>, Some(3), Some(3);
    somebody_waits_and_its_rights_change = somebody_waits_and_it_changes::<SHIPS>, Some(3), Some(3);
    somebody_waits_and_it_gets_another_name = somebody_waits_and_it_moves::<SHIPS>, Some(3), Some(3);
    somebody_waits_and_its_name_goes = somebody_waits_and_it_goes::<SHIPS>, Some(3), Some(3);
    somebody_who_may_not_beside_a_last_user = somebody_who_may_not::<SHIPS>, Some(3), Some(3);
    somebody_who_may_not_beside_a_writer = somebody_who_may_not_beside_a_writer::<SHIPS>, Some(3), Some(3);
    a_look_up_beside_a_rename_over_it = a_look_up_beside_a_rename_over_it::<SHIPS>, Some(3), Some(3);
    nobody_finds_a_kept_file_without_a_name = nobody_finds_a_kept_file::<SHIPS>, None, None;
    a_writer_goes_and_it_runs = a_writer_goes_and_it_runs::<SHIPS>, None, None;
}

const ROOT: FileNr = Image::<char>::ROOT;
const F: (FileNr, char) = (ROOT, 'f');
const G: (FileNr, char) = (ROOT, 'g');
const H: (FileNr, char) = (ROOT, 'h');
/// The image has one file, `f`.
const ONE_FILE: Image<char> = Image(&[(ROOT, 'f', FileNr(2), Kind::File)]);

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
/// Somebody looks up `f`, and then opens what they have found. Meanwhile somebody else writes to it, removes it and lets go. So the first one finds what
/// was written, or nothing, or what the image has if they came before the write. They never find that once it has gone.
fn a_look_up_beside_a_write<const SHIPS: bool>() {
    Root::<SHIPS>::with(ONE_FILE, |root| {
        let nr = root.layer.finds(&mut top(), F).expect("it's there");
        let other = on_another_cpu(root, move |root| {
            let before = root.over();
            let it = root.keeps(What::Looked(nr), Use::Reads);
            let found = it.map(|it| it.record().reads(&mut top()));
            (before, found)
        });
        let writer = root.keeps(What::Name(F), Use::Writes).expect("it's there");
        root.writes_and_goes(writer, 7);
        assert_eq!(root.layer.removes(&mut top(), F), Ok(()));
        drain();
        root.is_over();
        let (was_over, found) = other.hears();
        let late = was_over && found != Err(No::NotThere);
        assert!(!late, "it has gone, and somebody finds it: {found:?}");
        assert!(matches!(found, Ok(0 | 7) | Err(No::NotThere)), "{found:?}")
    })
}
/// Somebody writes to `f` and lets go, as the only other user goes. Whoever comes then reads what was written.
fn a_write_beside_a_last_user<const SHIPS: bool>() {
    Root::<SHIPS>::with(ONE_FILE, |root| {
        let _other = on_another_cpu(root, |root| {
            drop(root.keeps(What::Name(F), Use::Reads).expect("it's there"));
            drain()
        });
        let writer = root.keeps(What::Name(F), Use::Writes).expect("it's there");
        root.writes_and_goes(writer, 7);
        let reader = root.keeps(What::Name(F), Use::Reads).expect("it's there");
        let found = reader.record().reads(&mut top());
        assert_eq!(found, 7, "what was written is lost")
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
/// Somebody has opened `f` and waits there, as with a pipe that has a name. Somebody else changes it, and then comes by the name `then`. The two meet only if
/// they have one record.
fn somebody_waits_and<const SHIPS: bool>(does: fn(&Root<SHIPS>), then: (FileNr, char)) {
    Root::<SHIPS>::with(ONE_FILE, move |root| {
        let other = on_another_cpu(root, move |root| {
            does(root);
            root.keeps(What::Name(then), Use::Reads)
                .expect("it's there")
        });
        // By whichever name it has now.
        let waits = root.keeps(What::Name(F), Use::Reads);
        let waits = waits.or_else(|_| root.keeps(What::Name(then), Use::Reads));
        let waits = waits.expect("it's there");
        let comes = other.hears();
        assert!(
            core::ptr::eq(waits.record(), comes.record()),
            "who waits and who comes have two records"
        )
    })
}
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
fn somebody_waits_and_it_moves<const SHIPS: bool>() {
    somebody_waits_and::<SHIPS>(|root| assert_eq!(root.renames(1, F, G), Ok(())), G)
}
/// Its name goes, and a new file gets that. Whoever waits goes on with the old one, and nobody comes to them any more. When they go, `f` is still gone.
fn somebody_waits_and_it_goes<const SHIPS: bool>() {
    Root::<SHIPS>::with(ONE_FILE, |root| {
        let waits = root.keeps(What::Name(F), Use::Reads).expect("it's there");
        let old = waits.nr();
        let _other = on_another_cpu(root, move |root| {
            assert_eq!(root.layer.removes(&mut top(), F), Ok(()));
            let made = root.layer.makes(&mut top(), F, Kind::File);
            assert!(matches!(made, Ok(Made::New(_))), "{made:?}");
            drain();
            let comes = root.keeps(What::Name(F), Use::Reads).expect("it's there");
            assert_ne!(comes.nr(), old, "who comes has the old file")
        });
        assert_eq!(waits.record().reads(&mut top()), 0);
        drop(waits);
        drain();
        carrick_kernel::model::machine::join_all::<SHIPS>();
        let found = root.keeps(What::Looked(old), Use::Reads);
        let found = found.map(|it| it.nr());
        assert_eq!(
            found,
            Err(No::NotThere),
            "it has gone, and somebody finds it"
        )
    })
}
/// The look refuses somebody, as another user of the file goes. If the record came only for the one who was refused, it goes again. If
/// the other one still has the file, it stays.
fn somebody_who_may_not<const SHIPS: bool>() {
    Root::<SHIPS>::with(ONE_FILE, |root| {
        let reads = root.keeps(What::Name(F), Use::Reads).expect("it's there");
        let other = on_another_cpu(root, |root| root.keeps(What::Name(F), Use::Refused).err());
        drop(reads);
        drain();
        assert_eq!(other.hears(), Some(No::Refused));
        drain();
        let left = root.layer.records();
        assert_eq!(left, 0, "nobody has the file, and its record is there")
    })
}
/// Somebody writes to `f` and goes. The look refuses somebody else, before that or after it. What was written is still there.
fn somebody_who_may_not_beside_a_writer<const SHIPS: bool>() {
    Root::<SHIPS>::with(ONE_FILE, |root| {
        let other = on_another_cpu(root, |root| root.keeps(What::Name(F), Use::Refused).err());
        let writer = root.keeps(What::Name(F), Use::Writes).expect("it's there");
        root.writes_and_goes(writer, 7);
        assert_eq!(other.hears(), Some(No::Refused));
        let reader = root.keeps(What::Name(F), Use::Reads).expect("it's there");
        let found = reader.record().reads(&mut top());
        assert_eq!(found, 7, "who may not have it takes along what was written")
    })
}
/// The image has `f` and `g`.
const TWO_FILES: Image<char> = Image(&[
    (ROOT, 'f', FileNr(2), Kind::File),
    (ROOT, 'g', FileNr(3), Kind::File),
]);
/// Somebody has looked up `g`, and opens what they have found. Meanwhile `f` gets its name. Once that is over, the old `g` has gone.
fn a_look_up_beside_a_rename_over_it<const SHIPS: bool>() {
    Root::<SHIPS>::with(TWO_FILES, |root| {
        let old = root.layer.finds(&mut top(), G).expect("it's there");
        let other = on_another_cpu(root, move |root| {
            let was_over = root.over();
            let found = root.keeps(What::Looked(old), Use::Reads);
            (was_over, found.map(|it| it.nr()))
        });
        assert_eq!(root.renames(0, F, G), Ok(()));
        root.is_over();
        let (was_over, found) = other.hears();
        let is_right = found == Err(No::NotThere) || !was_over && found == Ok(old);
        assert!(
            is_right,
            "it was replaced, and somebody finds it: {found:?}"
        );
        let now = root.layer.finds(&mut top(), G);
        assert_eq!(now, Ok(FileNr(2)), "who has the name now")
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
/// Somebody writes to `f` and goes, and then it runs. When that has ended, somebody writes to it again.
fn a_writer_goes_and_it_runs<const SHIPS: bool>() {
    Root::<SHIPS>::with(ONE_FILE, |root| {
        for what in [7, 8] {
            let writer = root.keeps(What::Name(F), Use::Writes);
            let writer = writer.expect("it runs no more");
            assert!(root.keeps(What::Name(F), Use::Runs).is_err());
            root.writes_and_goes(writer, what);
            let runs = root.keeps(What::Name(F), Use::Runs);
            assert!(
                runs.is_ok(),
                "nobody writes to it any more, and it can't run"
            );
            assert!(root.keeps(What::Name(F), Use::Writes).is_err());
            drop(runs);
            drain()
        }
    })
}
/// Somebody looks up `f`, and then opens what they have found. Meanwhile somebody else who has it open removes it, and lets go. Once that is over, nobody
/// finds it.
fn a_look_up_beside_a_remove<const SHIPS: bool>() {
    Real::<SHIPS>::with(ONE_FILE, |layer| {
        let nr = layer.finds(F).expect("it's there");
        let over = Arc::new(AtomicBool::new(false));
        let was = over.clone();
        let other = on_another_cpu(layer, move |layer| {
            let before = was.load(SeqCst);
            let found = layer.keeps(What::Looked(nr), Use::Reads);
            (before, found.map(|it| it.nr()))
        });
        let has = layer.keeps(What::Name(F), Use::Reads).expect("it's there");
        assert_eq!(layer.removes(F), Ok(()));
        drop(has);
        finishes::<SHIPS>();
        over.store(true, SeqCst);
        let (was_over, found) = other.hears();
        let is_right = found == Err(No::NotThere) || !was_over && found == Ok(nr);
        assert!(is_right, "it has gone, and somebody finds it: {found:?}")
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
/// Two give a file without a name its first one, and one of them removes theirs again. Each lets go of the file at its end. Either it still has the other name,
/// or its last one has gone, and then it never gets one more.
fn two_first_names<const SHIPS: bool>() {
    Real::<SHIPS>::with(ONE_FILE, |layer| {
        let has = layer.makes_nameless();
        let (nr, its) = (has.file(), has.clone());
        let other = on_another_cpu(layer, move |layer| {
            let first = layer.links(nr, G);
            if first.is_ok() {
                assert_eq!(layer.removes(G), Ok(()))
            }
            let links = layer.links_of(nr);
            drop(its);
            finishes::<SHIPS>();
            (first, links)
        });
        let linked = layer.links(nr, H);
        let (first, then) = other.hears();
        assert!(first.is_ok(), "nobody takes its names away: {first:?}");
        let found = layer.finds(H);
        drop(has);
        finishes::<SHIPS>();
        let is_right = matches!(
            (&linked, then, &found),
            (Ok(()), 1, Ok(_)) | (Err(No::NotThere), 0, Err(No::NotThere))
        );
        assert!(
            is_right,
            "its last name has gone, and it gets one more: {linked:?}, {then} links and then {found:?}"
        );
        layer.is_right();
        assert_eq!(layer.finds(H), found, "it goes with its last name")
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
            let made = layer.makes(F, carrick_files::Kind::File);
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
                let made = layer.makes(F, carrick_files::Kind::File);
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
