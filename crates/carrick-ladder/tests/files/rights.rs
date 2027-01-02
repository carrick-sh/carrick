//! Somebody changes the rights, the owner or the times of a file of an image. The container has a record of the file then, and its bytes are still the image's.
//! A change beside a first write is in the model of `carrick-files`, `a_first_write.rs`.
use super::{
    super::{
        ABOUT, Cx, Node, at as path,
        bytes::{Program, written},
        here, in_the_kernel, packed, root_of,
    },
    layer, over, pieces,
};
use carrick_arch::Pages;
use carrick_files::{
    Asker, Change, ChangeEnd, FileEnd, Kind, NewTimes, NoLayer, OwnerBytes, Refused, Seen,
    WallTime, Whose, WriteAt,
};
use carrick_ladder::fake_cpu::{Fake, Refuse};
use carrick_mem::Tally;
use carrick_sync::{At, TreeL, Until};

/// What is in `folder/file`.
const TEXT: &[u8] = b"some bytes";
fn image() -> Node {
    root_of(&packed(|packer| {
        packer.folder(&path("/folder"), ABOUT).expect("new");
        let name = path("/folder/file");
        packer.file(&name, ABOUT, here(TEXT)).expect("new");
        packer
            .same_file(&path("/same"), &path("/folder/file"))
            .expect("new")
    }))
}
fn owner(n: u64) -> OwnerBytes {
    OwnerBytes::of(&[n, n, n])
}
/// Somebody else may run it or may not, and it has another owner from the 5th on.
fn another(runnable: bool) -> Change {
    Change {
        runnable: Some(!runnable),
        owner: Some(owner(7)),
        times: NewTimes {
            changed: Some(WallTime(5)),
            ..NewTimes::default()
        },
    }
}
impl Cx<'_, '_, '_> {
    fn changes(&mut self, file: &Node, change: Change) -> Result<(), ChangeEnd> {
        let by = &Asker::nobody(self.me);
        file.change(self.at, by, Until::default(), &mut |_, _| Ok(change))
    }
}

/// Only what somebody changed is another then, for everybody in this container and by each of its names. No page is copied for it.
#[test]
fn a_change_of_rights_copies_nothing() {
    in_the_kernel("layer::rights::a_change_of_rights_copies_nothing", |cx| {
        let image = image();
        let [root, beside] = [(); 2].map(|()| over(cx, &image));
        for (way, other) in [("folder/file", "same"), ("folder", "folder")] {
            let looked_up = cx.go(&root, way);
            let before = cx.attr(&looked_up).expect("it's there");
            let kept = cx.keeps(&looked_up, None).expect("it's there");
            let bytes = cx.space(&root).bytes;
            let change = another(before.runnable);
            cx.changes(&kept, change).expect("nobody refuses");
            let mut want = before;
            want.runnable = !before.runnable;
            want.owner = owner(7);
            want.times.changed = WallTime(5);
            drop(kept);
            cx.settles();
            for it in [looked_up, cx.go(&root, other)] {
                assert_eq!(cx.attr(&it).expect("it's there"), want, "what has changed")
            }
            assert_eq!(cx.space(&root).bytes, bytes, "it takes pages");
            let theirs = cx.go(&beside, way);
            let mut is = cx.attr(&theirs).expect("it's there");
            is.id = before.id;
            assert_eq!(is, before, "another container has it");
            if before.kind == Kind::File {
                let file = cx.go(&root, way);
                assert_eq!(cx.look_at(&file, 0, 99).expect("a file"), TEXT)
            }
        }
        let folder = cx.go(&root, "folder");
        assert_eq!(cx.names(&folder), ["file"], "what is in the folder")
    })
}
/// The times alone, as `touch -a` has it. All else stays, and so it does without any change at all.
#[test]
fn what_nobody_says_stays() {
    in_the_kernel("layer::rights::what_nobody_says_stays", |cx| {
        let root = over(cx, &image());
        let file = cx.keeps(&root, Some("same")).expect("it's there");
        let before = cx.attr(&file).expect("it's there");
        cx.changes(&file, Change::default())
            .expect("nobody refuses");
        assert_eq!(cx.attr(&file).expect("it's there"), before);
        let times = NewTimes {
            read: Some(WallTime(3)),
            ..NewTimes::default()
        };
        let change = Change {
            times,
            ..Change::default()
        };
        cx.changes(&file, change).expect("nobody refuses");
        let mut want = before;
        want.times.read = WallTime(3);
        assert_eq!(cx.attr(&file).expect("it's there"), want)
    })
}
/// A file that has other rights gets its own bytes at its first open for writing as any other. The open brings no time, because the change has brought one.
#[test]
fn a_first_write_keeps_the_rights() {
    in_the_kernel("layer::rights::a_first_write_keeps_the_rights", |cx| {
        let program = Program::new(cx, Pages(1));
        let root = over(cx, &image());
        let file = cx.keeps(&root, Some("same")).expect("it's there");
        let change = another(cx.attr(&file).expect("it's there").runnable);
        cx.changes(&file, change).expect("nobody refuses");
        let changed = cx.attr(&file).expect("it's there");
        let by = &Asker::nobody(cx.me);
        let later = &|| NewTimes {
            changed: Some(WallTime(9)),
            ..NewTimes::default()
        };
        file.for_writing(cx.at, by, later, Until::default())
            .expect("there is room");
        assert_eq!(cx.attr(&file).expect("it's there"), changed, "an open");
        let done = program.writes(cx, &file, (WriteAt::Place(0), written(11)), b"S");
        assert_eq!(done.expect("there is room").count, 1);
        let is = cx.attr(&file).expect("it's there");
        assert_eq!((is.runnable, is.owner), (changed.runnable, owner(7)));
        assert_eq!(cx.look_at(&file, 0, 99).expect("a file"), b"Some bytes");
        // And the other way round.
        cx.changes(&file, another(is.runnable))
            .expect("nobody refuses");
        let is = cx.attr(&file).expect("it's there");
        assert_eq!(is.size, TEXT.len() as u64, "how long it is");
        assert_eq!(cx.look_at(&file, 0, 99).expect("a file"), b"Some bytes")
    })
}
/// What one personality says of the owner is for itself only.
#[test]
fn a_change_is_for_one_personality() {
    in_the_kernel("layer::rights::a_change_is_for_one_personality", |cx| {
        let root = over(cx, &image());
        let file = cx.keeps(&root, Some("same")).expect("it's there");
        let first = cx.attr(&file).expect("it's there").owner;
        let (me, until) = (cx.me, Until::default());
        let second = &Asker {
            whose: Whose::Second,
            ..Asker::nobody(me)
        };
        let change = Change {
            owner: Some(owner(8)),
            ..Change::default()
        };
        let mut saw = None;
        let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            saw = seen.node.map(|node| node.attr.owner);
            Ok(change)
        };
        file.change(cx.at, second, until, look)
            .expect("nobody refuses");
        assert_eq!(saw, Some(first), "what the image says is for both");
        let theirs = file.attr(cx.at, second, until).expect("it's there").owner;
        assert_eq!(theirs, owner(8), "what they said");
        let is = cx.attr(&file).expect("it's there").owner;
        assert_eq!(is, first, "the other one's")
    })
}
/// Somebody has it open, and its last name has gone. They can still change it, and a look sees that no entry is left.
#[test]
fn what_has_no_name_can_change() {
    in_the_kernel("layer::rights::what_has_no_name_can_change", |cx| {
        let root = over(cx, &image());
        let folder = cx.go(&root, "folder");
        let of_image = cx.keeps(&folder, Some("file")).expect("it's there");
        let new = cx.file(&root, "new");
        for file in [&of_image, &new] {
            let mut saw = None;
            let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                saw = seen.node.map(|it| it.entry.is_some());
                Err(Refused)
            };
            let by = &Asker::nobody(cx.me);
            let no = file.change(cx.at, by, Until::default(), look);
            assert!(no.is_err(), "the look has refused");
            assert_eq!(saw, Some(true), "the entry by which it's open")
        }
        cx.removes(&root, Some("same")).expect("it's there");
        cx.removes(&folder, Some("file")).expect("it's there");
        cx.removes(&root, Some("new")).expect("it's there");
        for file in [of_image, new] {
            let change = another(cx.attr(&file).expect("it's open").runnable);
            let mut saw = None;
            let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                saw = seen.node.map(|it| (it.entry.is_some(), it.attr.links));
                Ok(change)
            };
            let by = &Asker::nobody(cx.me);
            file.change(cx.at, by, Until::default(), look)
                .expect("it's open");
            assert_eq!(saw, Some((false, 0)), "no entry is left");
            assert_eq!(cx.attr(&file).expect("it's open").owner, owner(7))
        }
    })
}
/// A look that refuses leaves nothing: the next open for writing is still the first change, and brings its time.
#[test]
fn a_refused_change_is_none() {
    in_the_kernel("layer::rights::a_refused_change_is_none", |cx| {
        let root = over(cx, &image());
        let file = cx.keeps(&root, Some("same")).expect("it's there");
        let before = cx.attr(&file).expect("it's there");
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let no = file.change(cx.at, by, until, &mut |_, _| Err(Refused));
        assert!(matches!(no, Err(ChangeEnd::Refused(_))), "{no:?}");
        assert_eq!(cx.attr(&file).expect("it's there"), before);
        let times = &|| NewTimes {
            changed: Some(WallTime(9)),
            ..NewTimes::default()
        };
        file.for_writing(cx.at, by, times, until)
            .expect("there is room");
        let is = cx.attr(&file).expect("it's there").times.changed;
        assert_eq!(is, WallTime(9), "nothing had changed it")
    })
}
/// Each request for memory finds none, one after the other. Then the file is as it was. However often somebody changes a file, it has one record, and that goes
/// with its container.
#[test]
fn without_memory_nothing_changes() {
    in_the_kernel("layer::rights::without_memory_nothing_changes", |cx| {
        let image = image();
        drop(over(cx, &image));
        cx.settles();
        let before = pieces();
        let round = |cx: &mut Cx<'_, '_, '_>| -> Result<(), ChangeEnd> {
            // Many of each, because a page that has pieces to spare serves a few without a request.
            let mut all = Vec::new();
            for _ in 0..40 {
                let by = Tally::<Fake>::new(cx.at).map_err(FileEnd::from)?;
                let root = layer(cx, &image, by).map_err(|why| match why {
                    NoLayer::Memory(why) => ChangeEnd::from(FileEnd::from(why)),
                    NoLayer::NotFrozen => panic!("nobody changes an image"),
                })?;
                let file = cx.keeps(&root, Some("same"))?;
                for _ in 0..2 {
                    let was = cx.attr(&file)?;
                    let done = cx.changes(&file, another(was.runnable));
                    assert_eq!(was != cx.attr(&file)?, done.is_ok(), "half a change");
                    done?
                }
                all.push((root, file))
            }
            Ok(())
        };
        let (done, asked) = Refuse::nothing(|| round(cx));
        done.expect("there is memory");
        cx.settles();
        assert!(asked > 5, "only {asked} requests for memory");
        for which in 0..asked {
            let (done, refused) = Refuse::From(which).during(|| round(cx));
            cx.settles();
            if refused {
                let is_none = matches!(done, Err(ChangeEnd::File(FileEnd::NoMemory)));
                assert!(is_none, "without request {which}: {done:?}")
            }
            assert_eq!(
                pieces(),
                before,
                "pieces stayed behind, without request {which}"
            )
        }
    })
}
