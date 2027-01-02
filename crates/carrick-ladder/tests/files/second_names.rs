//! A file of a container's root gets more names, one of the image as one of the layer's own. It copies no bytes. That somebody removes its only name meanwhile,
//! or copies the file, is in the model of `carrick-files`.
use super::{
    super::{ABOUT, Cx, Node, at as path, here, in_the_kernel, memory, packed, root_of},
    files_in, layer, links, may, name, over, pieces,
};
use carrick_files::{
    Asker, ChangeEnd, IfThere, Keeps, Kind, Layers, NewTimes, Refused, SeenMove, Stamps, Target,
    WallTime, Whose,
};
use carrick_ladder::fake_cpu::{Fake, Refuse};
use carrick_mem::Tally;
use carrick_sync::{At, TreeL, Until};

const TEXT: &[u8] = b"some bytes";
/// Two folders and a file in each, a link, and one more file with two names.
fn image() -> Node {
    root_of(&packed(|packer| {
        for folder in ["/one", "/two"] {
            packer.folder(&path(folder), ABOUT).expect("new");
            let file = path(&format!("{folder}/file"));
            packer.file(&file, ABOUT, here(TEXT)).expect("new")
        }
        packer.link(&path("/link"), ABOUT, b"one").expect("new");
        let twice = path("/twice");
        packer.file(&twice, ABOUT, here(TEXT)).expect("new");
        packer.same_file(&path("/again"), &twice).expect("new")
    }))
}

/// Whoever goes by another name finds the same file. Each name goes by itself, and the last one takes the file along. That is so for a file of the image, for a
/// link, and for one that is new.
#[test]
fn a_file_has_more_than_one_name() {
    in_the_kernel("layer::second_names::a_file_has_more_than_one_name", |cx| {
        let image = image();
        let [root, beside] = [(); 2].map(|()| over(cx, &image));
        let [one, two] = ["one", "two"].map(|called| cx.go(&root, called));
        drop(cx.file(&one, "new"));
        for (folder, called) in [(&one, "file"), (&root, "link"), (&one, "new")] {
            let found = cx.go(folder, called);
            let before = cx.attr(&found).expect("it's there");
            let (all, bytes) = (files_in(cx, &root), cx.space(&root).bytes);
            let file = cx.keeps(folder, Some(called)).expect("it's there");
            cx.links(&file, (&two, "second")).expect("it's free");
            cx.links(&file, (folder, "third")).expect("it's free");
            drop(file);
            cx.settles();
            for (folder, called) in [(folder, called), (&two, "second"), (folder, "third")] {
                let is = cx.go(folder, called);
                assert!(is.same(&found), "another file has the name {called}");
                let mut want = before;
                want.links = 3;
                assert_eq!(
                    cx.attr(&is).expect("it's there"),
                    want,
                    "how many names it has"
                );
                assert!(cx.names(folder).contains(&called.to_owned()), "{called}")
            }
            let now = (files_in(cx, &root), cx.space(&root).bytes);
            assert_eq!(now, (all, bytes), "it's one file, and nobody has copied it");

            // The name that it had first goes first.
            cx.removes(folder, Some(called)).expect("it's there");
            cx.removes(folder, Some("third")).expect("it's there");
            assert_eq!(links(cx, &found), 1);
            let last = cx.go(&two, "second");
            assert!(last.same(&found));
            if before.kind == Kind::File {
                let now = cx.look_at(&last, 0, 99).expect("a file");
                assert_eq!(now.len() as u64, before.size)
            }
            assert_eq!(files_in(cx, &root), all, "it still has a name");
            cx.removes(&two, Some("second")).expect("it's there");
            assert_eq!(links(cx, &found), 0, "{called} has no name any more");
            drop((found, last));
            cx.settles();
            assert_eq!(files_in(cx, &root), all - 1)
        }
        assert_eq!(cx.names(&two), ["file"]);
        let theirs = cx.go(&beside, "one/file");
        assert_eq!(links(cx, &theirs), 1, "another container has it")
    })
}
/// A name that is there, a folder, a folder that has gone, and a file whose last name has gone: no second name comes of any of these. A file that has others may
/// get more, also if the one by which it was opened has gone.
#[test]
fn not_every_file_gets_a_second_name() {
    in_the_kernel(
        "layer::second_names::not_every_file_gets_a_second_name",
        |cx| {
            let root = over(cx, &image());
            let [one, two] = ["one", "two"].map(|called| cx.go(&root, called));
            let file = cx.keeps(&one, Some("file")).expect("it's there");
            let no = cx.links(&file, (&two, "file"));
            assert!(matches!(no, Err(ChangeEnd::Taken)), "{no:?}");
            let folder = cx.keeps(&root, Some("one")).expect("it's there");
            let no = cx.links(&folder, (&two, "x"));
            assert!(matches!(no, Err(ChangeEnd::NotThisKind)), "{no:?}");
            let no = cx.links(&file, (&file, "x"));
            assert!(matches!(no, Err(ChangeEnd::NoFolder)), "{no:?}");
            cx.removes(&two, Some("file")).expect("it's there");
            // It was gone, and now the name is another file's.
            cx.links(&file, (&two, "file")).expect("it's free again");
            assert!(cx.go(&two, "file").same(&file));
            cx.removes(&two, Some("file")).expect("it's there");
            cx.removes(&root, Some("two")).expect("it's empty");
            let no = cx.links(&file, (&two, "x"));
            assert!(matches!(no, Err(ChangeEnd::FolderGone)), "{no:?}");
            cx.links(&file, (&root, "other")).expect("it's free");
            cx.removes(&one, Some("file")).expect("it's there");
            cx.links(&file, (&one, "more")).expect("it has another one");
            assert_eq!(links(cx, &file), 2);
            cx.removes(&root, Some("other")).expect("it's there");
            cx.removes(&one, Some("more")).expect("it's there");
            assert_eq!(links(cx, &file), 0);
            let no = cx.links(&file, (&root, "late"));
            assert!(
                matches!(no, Err(ChangeEnd::Missing)),
                "a file without a name gets one: {no:?}"
            );
            // Of two names of the image one has gone.
            let twice = cx.keeps(&root, Some("again")).expect("it's there");
            cx.removes(&root, Some("twice")).expect("it's there");
            cx.links(&twice, (&one, "twice")).expect("it's free");
            cx.removes(&root, Some("again")).expect("it's there");
            assert_eq!(links(cx, &twice), 1);
            cx.removes(&one, Some("twice")).expect("it's there");
            assert_eq!(links(cx, &twice), 0)
        },
    )
}
/// A file has two names in the image, and gets a third one. They go in any order, and the file goes with the last one: without memory, also if that one was its
/// third.
#[test]
fn a_file_of_two_names_gets_a_third() {
    in_the_kernel(
        "layer::second_names::a_file_of_two_names_gets_a_third",
        |cx| {
            for order in [
                ["twice", "again", "third"],
                ["third", "again", "twice"],
                ["again", "third", "twice"],
            ] {
                let root = over(cx, &image());
                let all = files_in(cx, &root);
                let file = cx.keeps(&root, Some("twice")).expect("it's there");
                cx.links(&file, (&root, "third")).expect("it's free");
                let mut left: Vec<_> = order.into();
                for (gone, names) in order.into_iter().zip([3, 2, 1]) {
                    assert_eq!(links(cx, &file), names, "each of its names counts once");
                    for called in &left {
                        assert!(cx.go(&root, called).same(&file), "{called} is another file")
                    }
                    left.remove(0);
                    let (by, until) = (&Asker::nobody(cx.me), Until::default());
                    let called = Some(name(gone.as_bytes()));
                    let kept = root.ask(cx.at, by, called, Keeps::FileAndName, until, &mut may);
                    let kept = kept.expect("it's there");
                    let mut at = cx.at.lend();
                    let what =
                        || kept.remove_now(&mut at, Whose::First, Stamps::default(), &mut may);
                    let (done, asked) = Refuse::nothing(what);
                    done.expect("its name is there");
                    assert_eq!(asked, 0, "a name asks for memory to go")
                }
                assert_eq!(links(cx, &file), 0);
                let now = cx.look_at(&file, 0, 99).expect("somebody has it open");
                assert_eq!(now, TEXT);
                drop(file);
                cx.settles();
                assert_eq!(files_in(cx, &root), all - 1, "it goes with its last name")
            }
        },
    )
}
/// Two programs have the same file open, each by another of its names. Whoever removes it takes the own name, and the other one stays, whether the image has it
/// or the layer.
#[test]
fn each_name_goes_by_its_own_entry() {
    in_the_kernel(
        "layer::second_names::each_name_goes_by_its_own_entry",
        |cx| {
            for (one, other) in [("twice", "again"), ("third", "twice"), ("fourth", "third")] {
                let root = over(cx, &image());
                let file = cx.keeps(&root, Some("twice")).expect("it's there");
                for called in ["third", "fourth"] {
                    cx.links(&file, (&root, called)).expect("it's free")
                }
                drop(file);
                let (by, until) = (&Asker::nobody(cx.me), Until::default());
                let [first, second] = [one, other].map(|called| {
                    let called = Some(name(called.as_bytes()));
                    let kept = root.ask(cx.at, by, called, Keeps::FileAndName, until, &mut may);
                    kept.expect("it's there")
                });
                assert!(first.same(&second));
                for (kept, goes, left) in [(&first, one, 3), (&second, other, 2)] {
                    let none = memory::at(20, 30);
                    kept.remove(cx.at, by, (None, none), until, &mut may)
                        .expect("its name is there");
                    let found = cx.lookup(&root, goes.as_bytes()).expect("a folder");
                    assert!(found.is_none(), "another name than {goes} has gone");
                    assert_eq!(links(cx, kept), left);
                    let again = kept.remove(cx.at, by, (None, none), until, &mut may);
                    assert!(
                        matches!(again, Err(ChangeEnd::Missing)),
                        "{goes} goes twice: {again:?}"
                    )
                }
            }
        },
    )
}
/// The image knows nothing of a second name. As a program ends, its removal asks for no memory all the same, whatever had changed about the file before.
#[test]
fn a_last_name_goes_without_memory() {
    in_the_kernel(
        "layer::second_names::a_last_name_goes_without_memory",
        |cx| {
            for had_a_record in [false, true] {
                let root = over(cx, &image());
                let (by, until) = (&Asker::nobody(cx.me), Until::default());
                let one = cx.go(&root, "one");
                let file = cx.keeps(&one, Some("file")).expect("it's there");
                if had_a_record {
                    let times = &NewTimes::default;
                    file.for_writing(cx.at, by, times, until)
                        .expect("nobody runs it")
                }
                cx.links(&file, (&root, "second")).expect("it's free");
                drop(file);
                cx.removes(&one, Some("file")).expect("it's there");
                let called = Some(name(b"second"));
                let keeps = Keeps::FileAndName;
                let kept = root.ask(cx.at, by, called, keeps, until, &mut may);
                let kept = kept.expect("it's there");
                let mut at = cx.at.lend();
                let stamps = Stamps::default();
                let what = || kept.remove_now(&mut at, Whose::First, stamps, &mut may);
                let (done, asked) = Refuse::nothing(what);
                done.expect("its name is there");
                assert_eq!(asked, 0, "a last name asks for memory to go");
                assert_eq!(links(cx, &kept), 0);
                let found = cx.lookup(&root, b"second").expect("a folder");
                assert!(found.is_none())
            }
        },
    )
}
/// A look sees the file and the folder as they are. If it says no, nothing has changed. Otherwise both get their times, and an open for writing brings no other
/// one after that.
#[test]
fn a_look_decides_on_a_second_name() {
    in_the_kernel(
        "layer::second_names::a_look_decides_on_a_second_name",
        |cx| {
            let root = over(cx, &image());
            let two = cx.go(&root, "two");
            let file = cx.go(&root, "one/file");
            let file = cx.keeps(&file, None).expect("it's there");
            let (by, until) = (&Asker::nobody(cx.me), Until::default());
            let before = [&file, &two].map(|it| cx.attr(it).expect("it's there"));
            for says in [Err(Refused), Ok(())] {
                let mut heard = 0;
                let look = &mut |_: &mut At<'_, TreeL>, seen: SeenMove<'_>| {
                    heard += 1;
                    assert!(seen.from.is_none() && seen.there.is_none());
                    assert_eq!([*seen.node.attr, *seen.to], before, "what a look sees");
                    assert!(seen.node.entry.is_none() && seen.node.notes.is_some());
                    says
                };
                let to = Target {
                    folder: &two,
                    name: name(b"second"),
                    there: IfThere::Refuse,
                    stamps: memory::at(5, 7),
                };
                let done = file.link(cx.at, by, to, until, look);
                assert_eq!(heard, 1, "a look comes once");
                assert_eq!(done.is_ok(), says.is_ok(), "{done:?}");
                if says.is_err() {
                    let now = [&file, &two].map(|it| cx.attr(it).expect("it's there"));
                    assert_eq!(now, before, "a no has changed something");
                    assert_eq!(cx.names(&two), ["file"])
                }
            }
            let times = &|| NewTimes {
                changed: Some(WallTime(99)),
                ..NewTimes::default()
            };
            file.for_writing(cx.at, by, times, until)
                .expect("nobody runs it");
            let changed = [&two, &file].map(|it| cx.attr(it).expect("it's there").times.changed);
            assert_eq!(
                changed,
                [5, 7].map(WallTime),
                "the times after one more name"
            );
            assert_eq!(links(cx, &two), 2, "a file in it is no folder in it")
        },
    )
}
/// Each name counts for the container, also if it's one more for the same file. After 2,000 rounds there is as much as after 1,000.
#[test]
fn second_names_count_and_leave_nothing() {
    in_the_kernel(
        "layer::second_names::second_names_count_and_leave_nothing",
        |cx| {
            const MANY: usize = 256;
            let by = Tally::new(cx.at).expect("there is memory");
            let root = layer(cx, &image(), by.clone()).expect("nobody changes an image");
            let file = cx.go(&root, "one/file");
            let file = cx.keeps(&file, None).expect("it's there");
            cx.links(&file, (&root, "first")).expect("it's free");
            cx.settles();
            let before = by.held().0;
            let names: Vec<_> = (0..MANY).map(|n| format!("{n:0>4}")).collect();
            for name in &names {
                cx.links(&file, (&root, name)).expect("it's free")
            }
            cx.settles();
            let each = Layers::<Fake>::A_SECOND_NAME + Layers::<Fake>::A_NAME + 4;
            let (more, all) = (by.held().0 - before, (MANY * each).div_ceil(4096));
            assert!(
                more.abs_diff(all) <= 1,
                "{MANY} second names count: {more} pages, and not {all}"
            );
            for name in &names {
                cx.removes(&root, Some(name)).expect("it's there")
            }
            cx.settles();
            assert_eq!(by.held().0, before, "the names have gone");
            let rounds = |cx: &mut Cx<'_, '_, '_>| {
                for _ in 0..1000 {
                    cx.links(&file, (&root, "once more")).expect("it's free");
                    cx.removes(&root, Some("once more")).expect("it's there");
                    cx.settles()
                }
                pieces()
            };
            let after = rounds(cx);
            assert_eq!(rounds(cx), after, "pieces stayed behind")
        },
    )
}
