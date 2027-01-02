//! Names of a container's root move, those of the image too. No byte is copied, and a folder takes along all that is in it. What only some orders of two CPUs break
//! is in the model of `carrick-files`.
use super::{
    super::{
        ABOUT, Cx, Node, at as path, folder_of_links, here, in_the_kernel, memory, packed, root_of,
    },
    MANY_NAMES, files_in, is_gone, layer, links, may, name, over, pieces,
};
use carrick_files::{
    Asker, ChangeEnd, FileEnd, IfThere, Keeps, Kind, NewTimes, NoLayer, Note, Refused, SeenMove,
    SeenThere, Stamps, Target, WallTime, Whose,
};
use carrick_ladder::fake_cpu::{Fake, Refuse};
use carrick_mem::{Ref, Tally, as_dyn};
use carrick_sync::{At, TreeL, Until};

const TEXT: &[u8] = b"some bytes";
/// `/d/in/deep`, `/e` and `/e/there`, and files: `/one`, `/two`, and `/first` and `/second`, which are the same one. `/link` leads to `d`.
fn image() -> Node {
    root_of(&packed(|packer| {
        for folder in ["/d", "/d/in", "/d/in/deep", "/e", "/e/there"] {
            packer.folder(&path(folder), ABOUT).expect("new")
        }
        for file in ["/one", "/two", "/first", "/d/in/file"] {
            packer.file(&path(file), ABOUT, here(TEXT)).expect("new")
        }
        packer
            .same_file(&path("/second"), &path("/first"))
            .expect("new");
        packer.link(&path("/link"), ABOUT, b"d").expect("new")
    }))
}
const REPLACE: IfThere = IfThere::Replace;
/// The top's own names, in the order of its list.
const ALL: [&str; 7] = ["d", "e", "first", "link", "one", "second", "two"];

/// The names of a folder, without what the packer adds to each image.
fn names_in(cx: &mut Cx<'_, '_, '_>, folder: &Node) -> Vec<String> {
    let mut names = cx.names(folder);
    names.retain(|name| !["dev", "etc", "proc", "sys", "tmp"].contains(&&**name));
    names
}

/// A file, a link and a folder of the image get other names, in the same folder and in another one, and so does what is new. All of it is the same as before, and
/// another container has it where it was.
#[test]
fn a_name_moves_and_nothing_else() {
    in_the_kernel("layer::moves::a_name_moves_and_nothing_else", |cx| {
        let image = image();
        let [root, beside] = [(); 2].map(|()| over(cx, &image));
        assert_eq!(names_in(cx, &root), ALL);
        let e = cx.go(&root, "e");
        drop(cx.file(&root, "new"));
        drop(cx.folder(&root, "newer"));
        let (all, bytes) = (files_in(cx, &root), cx.space(&root).bytes);
        for called in ["one", "link", "d", "new", "newer"] {
            let was = cx.go(&root, called);
            let before = cx.attr(&was).expect("it's there");
            let counts = [&root, &e].map(|folder| links(cx, folder));
            let places = [(&root, "x"), (&e, "y"), (&e, "z"), (&root, called)];
            let mut from = (&root, called);
            for to in places {
                cx.renames(from, to, REPLACE).expect("it's free");
                let (folder, called) = to;
                let now = cx.go(folder, called);
                assert!(now.same(&was), "another file is {called}");
                assert_eq!(cx.attr(&now).expect("it's there"), before, "{called}");
                let old = cx.lookup(from.0, from.1.as_bytes()).expect("a folder");
                assert!(old.is_none(), "the old name is still there");
                let is_last = names_in(cx, folder)
                    .last()
                    .is_some_and(|last| last == called);
                assert!(is_last, "a name that comes is the last one of a list");
                assert!(!names_in(cx, from.0).contains(&from.1.to_owned()));
                let more = u32::from(before.kind == Kind::Folder && folder.same(&e));
                assert_eq!(
                    [&root, &e].map(|folder| links(cx, folder)),
                    [counts[0] - more, counts[1] + more],
                    "how many folders are in a folder"
                );
                let it = cx.called(&now).expect("it's there").expect("no root");
                assert!(it.above.same(folder) && *it.name == *called.as_bytes());
                if before.kind == Kind::Folder {
                    assert!(cx.parent(&now).expect("it's there").same(folder))
                }
                from = to
            }
        }
        let text = cx.go(&root, "d/in/file");
        assert_eq!(cx.look_at(&text, 0, 99).expect("a file"), TEXT);
        cx.settles();
        let now = (files_in(cx, &root), cx.space(&root).bytes);
        assert_eq!(
            now,
            (all, bytes),
            "nothing was copied, and nothing has gone"
        );
        assert_eq!(names_in(cx, &beside), ALL, "another container")
    })
}
/// What has the new name goes, if that's a file or an empty folder. Who has it open still has it. The name keeps its place in the list, one of the image's in its
/// half too.
#[test]
fn what_had_the_name_goes() {
    in_the_kernel("layer::moves::what_had_the_name_goes", |cx| {
        let root = over(cx, &image());
        let (before, folders) = (files_in(cx, &root), links(cx, &root));
        let old = cx.keeps(&root, Some("one")).expect("it's there");
        let two = cx.go(&root, "two");
        cx.renames((&root, "two"), (&root, "one"), REPLACE)
            .expect("a file takes the name of another one");
        assert!(cx.go(&root, "one").same(&two));
        assert_eq!([links(cx, &old), links(cx, &two)], [0, 1]);
        assert_eq!(cx.look_at(&old, 0, 99).expect("it's open"), TEXT);
        assert!(is_gone(&cx.called(&old)));
        assert_eq!(
            names_in(cx, &root),
            ["d", "e", "first", "link", "one", "second"],
            "where a name is in the list"
        );
        assert_eq!(files_in(cx, &root), before - 1);
        // The same over a file of the layer's own, and that is behind the image's.
        for called in ["new", "last"] {
            drop(cx.file(&root, called))
        }
        cx.renames((&root, "one"), (&root, "new"), REPLACE)
            .expect("a file takes the name of another one");
        let names = ["d", "e", "first", "link", "second", "new", "last"];
        assert_eq!(names_in(cx, &root), names, "where a name is in the list");
        // A list says what it is now, and not what the image had there.
        cx.removes(&root, Some("link")).expect("it's there");
        cx.renames((&root, "new"), (&root, "second"), REPLACE)
            .expect("a file takes the name of another one");
        let e = cx.go(&root, "e");
        cx.removes(&e, Some("there")).expect("empty");
        cx.renames((&root, "d"), (&root, "e"), REPLACE)
            .expect("it's empty by now");
        assert!(is_gone(&cx.called(&e)));
        let now = [links(cx, &e), links(cx, &root)];
        assert_eq!(now, [0, folders - 1], "how many folders are in a folder");
        let inside = cx.go(&root, "e/in/file");
        assert_eq!(cx.look_at(&inside, 0, 99).expect("a file"), TEXT);
        assert_eq!(names_in(cx, &root), ["e", "first", "second", "last"]);
        drop((old, e, inside));
        cx.settles();
        let first = cx.go(&root, "first");
        assert_eq!(links(cx, &first), 1)
    })
}
/// Each of these says why, and nothing has changed.
#[test]
fn not_every_name_moves() {
    in_the_kernel("layer::moves::not_every_name_moves", |cx| {
        let root = over(cx, &image());
        let [d, e, deep, one] = ["d", "e", "d/in/deep", "one"].map(|called| cx.go(&root, called));
        let gone = cx.keeps(&e, Some("there")).expect("it's there");
        cx.removes(&e, Some("there")).expect("it's empty");
        let no = |cx: &mut Cx<'_, '_, '_>, from, to, there| {
            let end = cx.renames(from, to, there);
            end.expect_err("this can't be")
        };
        for to in [(&deep, "x"), (&d, "x")] {
            let end = no(cx, (&root, "d"), to, REPLACE);
            assert!(matches!(end, ChangeEnd::IntoItself), "{end:?}")
        }
        // The layer says where the folder is, and not the image any more.
        cx.renames((&d, "in"), (&e, "in"), REPLACE)
            .expect("it's free");
        let end = no(cx, (&root, "e"), (&deep, "x"), REPLACE);
        assert!(matches!(end, ChangeEnd::IntoItself), "{end:?}");
        cx.renames((&e, "in"), (&d, "in"), REPLACE)
            .expect("it's free");
        drop(cx.folder(&root, "empty"));
        for full in ["d", "d/in"] {
            let (folder, called) = match full.split_once('/') {
                Some((_, called)) => (&d, called),
                None => (&root, full),
            };
            let end = no(cx, (&root, "empty"), (folder, called), REPLACE);
            assert!(matches!(end, ChangeEnd::NotEmpty), "{full}: {end:?}")
        }
        let end = no(cx, (&root, "one"), (&root, "two"), IfThere::Refuse);
        assert!(matches!(end, ChangeEnd::Taken), "{end:?}");
        let end = no(cx, (&root, "one"), (&root, "two"), IfThere::Swap);
        assert!(matches!(end, ChangeEnd::NotThisKind), "{end:?}");
        let end = no(cx, (&root, "nobody"), (&root, "two"), REPLACE);
        assert!(matches!(end, ChangeEnd::Missing), "{end:?}");
        for (from, to) in [(&gone, &root), (&root, &gone)] {
            let end = no(cx, (from, "one"), (to, "one"), REPLACE);
            assert!(matches!(end, ChangeEnd::FolderGone), "{end:?}")
        }
        for (from, to) in [(&one, &root), (&root, &one)] {
            let end = no(cx, (from, "two"), (to, "x"), REPLACE);
            assert!(matches!(end, ChangeEnd::NoFolder), "{end:?}")
        }
        let mut names: Vec<_> = ALL.into();
        names.push("empty");
        assert_eq!(names_in(cx, &root), names);
        assert_eq!(names_in(cx, &d), ["in"])
    })
}
/// Two names of one file: a look hears that it is the same file, and of its entry. If it says no, both names stay. Its own name is nothing to do.
#[test]
fn two_names_of_one_file() {
    in_the_kernel("layer::moves::two_names_of_one_file", |cx| {
        let root = over(cx, &image());
        let one = cx.keeps(&root, Some("one")).expect("it's there");
        cx.links(&one, (&root, "once more")).expect("it's free");
        for (called, other, is_entry) in [
            ("first", "second", false),
            ("one", "once more", false),
            ("two", "two", true),
        ] {
            let (by, until) = (&Asker::nobody(cx.me), Until::default());
            let mut heard = None;
            let look = &mut |_: &mut At<'_, TreeL>, seen: SeenMove<'_>| {
                let Some(SeenThere::ItIsTheSame(entry)) = seen.there else {
                    panic!("two names of one file are two files")
                };
                heard = Some(seen.node.entry == Some(entry.nr));
                let both = [seen.node.name, entry.name];
                let both = both.map(|it| it.expect("an entry has a name").bytes());
                assert_eq!(
                    both,
                    [called, other].map(str::as_bytes),
                    "what both are called"
                );
                if is_entry { Ok(()) } else { Err(Refused) }
            };
            let to = Target {
                folder: &root,
                name: name(other.as_bytes()),
                there: REPLACE,
                stamps: memory::at(5, 7),
            };
            let called_so = Some(name(called.as_bytes()));
            let before = names_in(cx, &root);
            let done = root.rename(cx.at, by, called_so, to, until, look);
            assert_eq!(heard, Some(is_entry), "{called}");
            assert_eq!(done.is_ok(), is_entry, "{done:?}");
            assert_eq!(names_in(cx, &root), before, "a no has changed something");
            let time = cx.attr(&root).expect("it's there").times.changed;
            assert_ne!(time, WallTime(5), "nothing has moved")
        }
    })
}
/// The look sees both folders and both files, with their notes. If it says no, nothing has changed. Otherwise all four get their times, and an open for writing
/// brings no other one after that.
#[test]
fn a_look_decides_on_a_move() {
    in_the_kernel("layer::moves::a_look_decides_on_a_move", |cx| {
        let root = over(cx, &image());
        let e = cx.go(&root, "e");
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let runs = Ref::new(cx.at, &super::RUNS, super::Runs).expect("there is memory");
        let mut note = Some(as_dyn!(runs, dyn Note));
        let leaves = &mut |_: &mut At<'_, TreeL>, seen: carrick_files::Seen<'_>| {
            let notes = seen.node.and_then(|node| node.notes).expect("a place");
            *notes.of(Whose::First) = note.take();
            Ok(())
        };
        let called = Some(name(b"one"));
        let file = root.ask(cx.at, by, called, Keeps::File, until, leaves);
        let file = file.expect("it's there");
        cx.renames((&root, "two"), (&e, "two"), REPLACE)
            .expect("free");
        let two = cx.go(&e, "two");
        let of = [&root, &e, &file, &two];
        let before = of.map(|it| cx.attr(it).expect("it's there"));
        for says in [Err(Refused), Ok(())] {
            let mut heard = 0;
            let look = &mut |_: &mut At<'_, TreeL>, seen: SeenMove<'_>| {
                heard += 1;
                let Some(SeenThere::Another(there)) = seen.there else {
                    panic!("somebody has the name")
                };
                let sees = [*seen.from.expect("it has a folder"), *seen.to];
                assert_eq!(sees, [before[0], before[1]], "what a look sees");
                let sees = [*seen.node.attr, *there.attr];
                assert_eq!(sees, [before[2], before[3]], "what a look sees");
                assert!(seen.node.entry.is_some() && there.entry.is_some());
                let both = [seen.node.name, there.name];
                let both = both.map(|it| it.expect("an entry has a name").bytes());
                assert_eq!(both, [&b"one"[..], b"two"], "what both are called");
                let notes = seen.node.notes.expect("a layer has them");
                assert!(notes.of(Whose::First).is_some(), "its note has gone");
                assert!(there.notes.is_some());
                says
            };
            let to = Target {
                folder: &e,
                name: name(b"two"),
                there: REPLACE,
                stamps: memory::at(5, 7),
            };
            let done = root.rename(cx.at, by, called, to, until, look);
            assert_eq!(heard, 1, "a look comes once");
            assert_eq!(done.is_ok(), says.is_ok(), "{done:?}");
            if says.is_err() {
                let now = of.map(|it| cx.attr(it).expect("it's there"));
                assert_eq!(now, before, "a no has changed something")
            }
        }
        let times = &|| NewTimes {
            changed: Some(WallTime(99)),
            ..NewTimes::default()
        };
        file.for_writing(cx.at, by, times, until)
            .expect("nobody runs it");
        let changed = of.map(|it| cx.attr(it).expect("it's there").times.changed);
        assert_eq!(
            changed,
            [5, 5, 7, 7].map(WallTime),
            "the times after a move"
        );
        let mut has_it = false;
        let look = &mut |_: &mut At<'_, TreeL>, seen: carrick_files::Seen<'_>| {
            let notes = seen.node.and_then(|node| node.notes).expect("a place");
            has_it = notes.of(Whose::First).is_some();
            Ok(())
        };
        drop(file.ask(cx.at, by, None, Keeps::File, until, look));
        assert!(has_it, "its note has gone")
    })
}
/// The image knows nothing of a name that somebody has given. As a program ends, its removal asks for no memory all the same. That is so for a file, for a folder in
/// which something has changed before, and for what is back where the image has it.
#[test]
fn a_moved_name_goes_without_memory() {
    in_the_kernel("layer::moves::a_moved_name_goes_without_memory", |cx| {
        for called in ["one", "link", "d", "e", "first"] {
            for back in [false, true] {
                let root = over(cx, &image());
                let (by, until) = (&Asker::nobody(cx.me), Until::default());
                if ["d", "e"].contains(&called) {
                    // Now it has a record, and that knows nothing of an end.
                    let it = cx.go(&root, called);
                    drop(cx.file(&it, "new"));
                    cx.removes(&it, Some("new")).expect("it's there")
                }
                cx.renames((&root, called), (&root, "x"), REPLACE)
                    .expect("free");
                if called == "first" {
                    // The image has another name for it. That one brings its own room, and goes while the file stays.
                    cx.removes(&root, Some("second")).expect("it's there")
                }
                let keeps = Keeps::FileAndName;
                let kept = root.ask(cx.at, by, Some(name(b"x")), keeps, until, &mut may);
                let kept = kept.expect("it's there");
                if back {
                    cx.renames((&root, "x"), (&root, called), REPLACE)
                        .expect("free")
                }
                for (folder, inside) in [
                    ("d/in", "deep"),
                    ("d/in", "file"),
                    ("d", "in"),
                    ("e", "there"),
                ] {
                    let (top, rest) = folder.split_once('/').unwrap_or((folder, ""));
                    if top != called {
                        continue;
                    }
                    let mut folder = kept.clone();
                    if !rest.is_empty() {
                        folder = cx.go(&folder, rest)
                    }
                    cx.removes(&folder, Some(inside)).expect("it's empty")
                }
                cx.settles();
                let mut at = cx.at.lend();
                let what = || kept.remove_now(&mut at, Whose::First, Stamps::default(), &mut may);
                let (done, asked) = Refuse::nothing(what);
                assert!(
                    done.is_ok(),
                    "{called} is back, and nobody finds its entry: {done:?}"
                );
                assert_eq!(asked, 0, "a last name asks for memory to go");
                assert_eq!(links(cx, &kept), 0);
                for name in ["x", called] {
                    let found = cx.lookup(&root, name.as_bytes()).expect("a folder");
                    assert!(found.is_none(), "{name} is still there")
                }
                drop(kept);
                cx.settles()
            }
        }
    })
}
/// Each request for memory finds none, one after the other. Then a name has moved, or nothing has changed: no folder has lost one, got one, or counts another.
#[test]
fn without_memory_nothing_moves() {
    in_the_kernel("layer::moves::without_memory_nothing_moves", |cx| {
        const STEPS: [(&str, &str); 5] = [
            ("one", "x"),
            ("two", "x"),
            ("d", "y"),
            ("e", "y/in/deep"),
            ("first", "link"),
        ];
        let image = image();
        let shows = |cx: &mut Cx<'_, '_, '_>, root: &Node| {
            let mut all = vec![(names_in(cx, root), links(cx, root))];
            for folder in ["d", "e", "y"] {
                if let Some(it) = cx.lookup(root, folder.as_bytes()).expect("a folder") {
                    all.push((names_in(cx, &it), links(cx, &it)))
                }
            }
            all
        };
        let wants: Vec<_> = {
            let root = over(cx, &image);
            let mut wants = vec![shows(cx, &root)];
            for (from, to) in STEPS {
                let (folder, to) = to.rsplit_once('/').unwrap_or(("", to));
                let folder = if folder.is_empty() {
                    root.clone()
                } else {
                    cx.go(&root, folder)
                };
                cx.renames((&root, from), (&folder, to), REPLACE)
                    .expect("there is memory");
                wants.push(shows(cx, &root))
            }
            wants
        };
        cx.settles();
        let before = pieces();
        // Many of each, because a page that has pieces to spare serves a few without a request.
        let round = |cx: &mut Cx<'_, '_, '_>, all: &mut Vec<(Node, usize)>| {
            for _ in 0..40 {
                let by = Tally::<Fake>::new(cx.at).map_err(FileEnd::from)?;
                let root = layer(cx, &image, by).map_err(|why| match why {
                    NoLayer::Memory(why) => ChangeEnd::from(FileEnd::from(why)),
                    NoLayer::NotFrozen => panic!("nobody changes an image"),
                })?;
                all.push((root.clone(), 0));
                for (from, to) in STEPS {
                    let mut folder = root.clone();
                    let mut way = to.split('/').peekable();
                    while let Some(called) = way.next() {
                        if way.peek().is_none() {
                            cx.renames((&root, from), (&folder, called), REPLACE)?
                        } else {
                            let found = cx.lookup(&folder, called.as_bytes())?;
                            folder = found.expect("it's there")
                        }
                    }
                    all.last_mut().expect("this one").1 += 1
                }
            }
            Ok::<_, ChangeEnd>(())
        };
        let mut all = Vec::new();
        let (done, asked) = Refuse::nothing(|| round(cx, &mut all));
        done.expect("there is memory");
        all.clear();
        cx.settles();
        assert!(asked > 5, "only {asked} requests for memory");
        for which in 0..asked {
            let (done, refused) = Refuse::From(which).during(|| round(cx, &mut all));
            if refused {
                let is_none = matches!(done, Err(ChangeEnd::File(FileEnd::NoMemory)));
                assert!(is_none, "without request {which}: {done:?}")
            }
            for (root, moves) in all.drain(..) {
                assert_eq!(
                    shows(cx, &root),
                    wants[moves],
                    "half a move, without request {which}"
                )
            }
            cx.settles();
            assert_eq!(
                pieces(),
                before,
                "pieces stayed behind, without request {which}"
            )
        }
    })
}
/// A folder is empty once all that it had has gone somewhere else, or has come and gone. Otherwise it stays.
#[test]
fn a_folder_counts_what_moves() {
    in_the_kernel("layer::moves::a_folder_counts_what_moves", |cx| {
        let root = over(cx, &image());
        let e = cx.go(&root, "e");
        let full = |cx: &mut Cx<'_, '_, '_>, what: &str| {
            let end = cx.removes(&root, Some("e"));
            assert!(matches!(end, Err(ChangeEnd::NotEmpty)), "{what}: {end:?}")
        };
        full(cx, "the image has a name in it");
        cx.removes(&root, Some("link")).expect("it's there");
        cx.renames((&root, "first"), (&e, "first"), REPLACE)
            .expect("free");
        cx.renames((&e, "there"), (&root, "there"), REPLACE)
            .expect("free");
        full(cx, "a name has come");
        cx.renames((&root, "there"), (&e, "there"), REPLACE)
            .expect("free");
        cx.renames((&e, "first"), (&root, "first"), REPLACE)
            .expect("free");
        full(cx, "a name has come back");
        // Another folder takes the name of the image's.
        drop(cx.folder(&root, "new"));
        cx.renames((&root, "new"), (&e, "there"), REPLACE)
            .expect("empty");
        full(cx, "its name has another folder");
        cx.removes(&e, Some("there")).expect("it's empty");
        cx.removes(&root, Some("e")).expect("nothing is in it")
    })
}
/// A name of the image goes, comes again and goes once more. That is one name less and not two, so the folder isn't empty as long as the image has another one there.
#[test]
fn a_name_that_goes_twice_counts_once() {
    in_the_kernel("layer::moves::a_name_that_goes_twice_counts_once", |cx| {
        let root = over(cx, &image());
        let (d, folder) = (cx.go(&root, "d"), cx.go(&root, "d/in"));
        cx.removes(&folder, Some("file")).expect("it's there");
        drop(cx.file(&folder, "file"));
        cx.removes(&folder, Some("file")).expect("it's there again");
        assert_eq!(names_in(cx, &folder), ["deep"]);
        let end = cx.removes(&d, Some("in"));
        let is_full = matches!(end, Err(ChangeEnd::NotEmpty));
        assert!(is_full, "a folder goes with a name in it: {end:?}");
        cx.removes(&folder, Some("deep")).expect("it's empty");
        cx.removes(&d, Some("in")).expect("nothing is in it")
    })
}
/// Somebody is killed while their folder climbs far. They hear of it between two holds, and nothing has moved.
#[test]
fn a_climb_in_a_layer_hears_a_kill() {
    in_the_kernel("layer::moves::a_climb_in_a_layer_hears_a_kill", |cx| {
        let root = over(cx, &image());
        let mut deep = cx.go(&root, "d/in/deep");
        for _ in 0..100 {
            deep = cx.folder(&deep, "x")
        }
        Fake::kill(cx.at, carrick_arch::CpuId(0));
        let end = cx.renames((&root, "e"), (&deep, "e"), REPLACE);
        let is_killed = matches!(end, Err(ChangeEnd::File(FileEnd::Ended(_))));
        assert!(is_killed, "a climb goes on after a kill: {end:?}");
        assert!(names_in(cx, &root).contains(&"e".to_owned()))
    })
}
/// After 2,000 rounds there is as much as after 1,000, and as soon as the layer has gone the container pays for nothing.
#[test]
fn moves_leave_nothing() {
    in_the_kernel("layer::moves::moves_leave_nothing", |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        let root = layer(cx, &image(), by.clone()).expect("nobody changes an image");
        let rounds = |cx: &mut Cx<'_, '_, '_>| {
            for _ in 0..1000 {
                let (d, e) = (cx.go(&root, "d"), cx.go(&root, "e"));
                let steps = [
                    ((&root, "one"), (&e, "one")),
                    ((&e, "one"), (&root, "one")),
                    ((&root, "d"), (&e, "d")),
                    ((&e, "d"), (&root, "d")),
                    ((&d, "in"), (&root, "in")),
                    ((&root, "in"), (&d, "in")),
                ];
                for (from, to) in steps {
                    cx.renames(from, to, REPLACE).expect("it's free")
                }
                drop((cx.file(&root, "new"), cx.folder(&root, "folder")));
                drop((cx.file(&root, "newer"), cx.folder(&root, "another")));
                cx.renames((&root, "new"), (&root, "newer"), REPLACE)
                    .expect("a file");
                cx.renames((&root, "folder"), (&root, "another"), REPLACE)
                    .expect("empty");
                for called in ["newer", "another"] {
                    cx.removes(&root, Some(called)).expect("it's there")
                }
                cx.settles()
            }
            (pieces(), by.held().0)
        };
        let after = rounds(cx);
        assert_eq!(rounds(cx), after, "pieces stayed behind");
        drop(root);
        cx.settles();
        assert_eq!(by.held().0, 0, "the layer has gone")
    })
}
/// The longest holds of a rename: over what the image has, over what is new, and with the records of both folders still to make or already there. Names of 250 bytes
/// that differ only at their end, and as if each map were as large as a map can be.
#[test]
fn a_move_is_a_short_hold() {
    in_the_kernel("layer::moves::a_move_is_a_short_hold", |cx| {
        /// As in `a_hold_is_short`.
        const HIGHEST: u64 = 47;
        let long = |n: usize, with: char| {
            let end = n.to_string();
            let mut name: String = core::iter::repeat_n(with, 250 - end.len()).collect();
            name.push_str(&end);
            name
        };
        let names: Vec<_> = (0..MANY_NAMES).map(|n| long(n, 'i')).collect();
        let image = packed(|packer| {
            folder_of_links(packer, "/f", &names);
            folder_of_links(packer, "/g", &names);
            for folder in ["/from0", "/to0", "/from1", "/to1"] {
                folder_of_links(packer, folder, &names[..2]);
                let it = format!("{folder}/{}", long(1, 'd'));
                packer.folder(&path(&it), ABOUT).expect("new")
            }
            for n in 0..MANY_NAMES / 8 {
                for folder in ["/f", "/g"] {
                    let it = format!("{folder}/{}", long(n, 'd'));
                    packer.folder(&path(&it), ABOUT).expect("new")
                }
            }
        });
        let image = root_of(&image);
        let mut most = Vec::new();
        let root = over(cx, &image);
        let [f, g] = ["f", "g"].map(|folder| cx.go(&root, folder));
        for (n, called) in names.iter().enumerate() {
            let mut counts = |what, from, to: (&Node, &str)| {
                let (done, steps) = Fake::longest_hold(|| cx.renames(from, to, REPLACE));
                done.expect("it's there, and may go");
                most.push((what, steps))
            };
            let new = long(n, 'n');
            counts(
                "a name of the image over another one",
                (&f, called),
                (&g, called),
            );
            counts("a new name over nothing", (&g, called), (&f, &new));
            if n % 2 == 1 {
                let other = long(n - 1, 'n');
                counts("a new name over a new one", (&f, &new), (&f, &other))
            }
            if n < MANY_NAMES / 8 {
                let dir = long(n, 'd');
                counts("a folder over another one", (&f, &dir), (&g, &dir))
            }
        }
        // Nothing has changed in these two, and each time the layer has all the others written down.
        for (n, called) in [(0, long(1, 'd')), (1, names[1].clone())] {
            let [from, to] = ["from", "to"].map(|folder| cx.go(&root, &format!("{folder}{n}")));
            let move_it = || cx.renames((&from, &called), (&to, &called), REPLACE);
            let (done, steps) = Fake::longest_hold(move_it);
            done.expect("it's there, and may go");
            most.push(("the first change of both folders", steps))
        }
        let mut worst = std::collections::BTreeMap::new();
        for (what, steps) in most {
            let it = worst.entry(what).or_insert(0);
            *it = steps.max(*it)
        }
        let levels = u64::from(MANY_NAMES.ilog2());
        for (what, steps) in worst {
            let at_most = (steps * HIGHEST).div_ceil(levels);
            println!(
                "{what}: {steps} steps with {MANY_NAMES} names, and never more than {at_most}"
            );
            assert!(
                at_most <= carrick_mem::STEPS_IN_ONE_HOLD.into(),
                "{what}: {at_most}"
            )
        }
    })
}
