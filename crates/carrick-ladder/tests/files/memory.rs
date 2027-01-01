//! The tree in memory (`DESIGN.md` 4.11): names come, go and move, and nothing stays behind. What only some orders of two CPUs break is in the model of
//! `carrick-files`, and how long a hold is in `fake_names.rs`.
use super::{Cx, Node, in_the_kernel};
use carrick_files::{
    Asker, ChangeEnd, FileEnd, HasNames, IfThere, Kind, Limits, Made, Mark, MemoryTrees, Name, New,
    NewKind, NewTimes, NewTree, Note, OwnerBytes, Refused, Seen, SeenMove, SeenThere, Stamps,
    Target, TreeId, WallTime, Whose,
};
use carrick_kernel::{Secret, finishes};
use carrick_ladder::{
    fake_cpu::{Fake, Refuse},
    one_each::own_errands,
};
use carrick_linux::{Device, Gid, Mode, Uid};
use carrick_linux_abi::Owner;
use carrick_mem::{Pool, Pooled, Ref, Tally, as_dyn};
use carrick_sync::{At, Drain, TreeL, Until};
use carrick_wire::Count;

static TREES: MemoryTrees<Fake> = MemoryTrees::new();
const NO_LIMIT: Limits = Limits { files: None };
fn name(name: &[u8]) -> Name<'_> {
    Name::new(name).expect("a name")
}
fn new<'a>(called: &'a [u8], kind: NewKind<'a>) -> New<'a> {
    New {
        name: name(called),
        kind,
        runnable: false,
        owner: OwnerBytes::ZERO,
        stamps: Stamps::default(),
    }
}
fn to<'a>(folder: &'a Node, called: &'a [u8], there: IfThere) -> Target<'a, Fake> {
    Target {
        folder,
        name: name(called),
        there,
        stamps: Stamps::default(),
    }
}
fn may(_: &mut At<'_, TreeL>, _: Seen<'_>) -> Result<(), Refused> {
    Ok(())
}
fn may_move(_: &mut At<'_, TreeL>, _: SeenMove<'_>) -> Result<(), Refused> {
    Ok(())
}
fn grows(cx: &mut Cx<'_, '_, '_>, limits: Limits) -> Result<Node, FileEnd> {
    let by = Tally::new(cx.at)?;
    let new = NewTree {
        id: TreeId::new(9200),
        limits,
        by,
        secret: Secret::new([1, 2]),
        owner: (Whose::First, OwnerBytes::ZERO),
        times: NewTimes::default(),
    };
    Ok(TREES.grow(cx.at, new)?)
}
impl Cx<'_, '_, '_> {
    fn tree(&mut self) -> Node {
        grows(self, NO_LIMIT).expect("there is memory")
    }
    fn makes(
        &mut self,
        folder: &Node,
        called: &str,
        kind: NewKind<'_>,
    ) -> Result<Made<Node>, ChangeEnd> {
        let by = &Asker::nobody(self.me);
        let new = new(called.as_bytes(), kind);
        folder.make(self.at, by, new, Until::default(), &mut may)
    }
    fn has(&mut self, folder: &Node, called: &str, kind: NewKind<'_>) -> Node {
        match self.makes(folder, called, kind) {
            Ok(Made::New(node)) => node,
            Ok(Made::There(_)) => panic!("{called} is there already"),
            Err(why) => panic!("{called}: {why:?}"),
        }
    }
    fn file(&mut self, folder: &Node, called: &str) -> Node {
        self.has(folder, called, NewKind::File)
    }
    fn folder(&mut self, folder: &Node, called: &str) -> Node {
        self.has(folder, called, NewKind::Folder)
    }
    /// A name in a folder, or the entry by which something was opened.
    fn removes(&mut self, of: &Node, called: Option<&str>) -> Result<(), ChangeEnd> {
        let by = &Asker::nobody(self.me);
        let called = called.map(|called| name(called.as_bytes()));
        let what = (called, Stamps::default());
        of.remove(self.at, by, what, Until::default(), &mut may)
    }
    fn renames(
        &mut self,
        (of, called): (&Node, &str),
        (folder, new): (&Node, &str),
        there: IfThere,
    ) -> Result<(), ChangeEnd> {
        let by = &Asker::nobody(self.me);
        let called = Some(name(called.as_bytes()));
        let target = to(folder, new.as_bytes(), there);
        of.rename(self.at, by, called, target, Until::default(), &mut may_move)
    }
    fn names(&mut self, folder: &Node) -> Vec<String> {
        let (all, _) = (self.list(folder, Mark::default(), usize::MAX)).expect("it's there");
        let text = |(name, _, _)| String::from_utf8(name).expect("a test's own");
        all.into_iter().map(text).collect()
    }
    /// What has been let go ends now, all of it.
    fn settles(&mut self) {
        own_errands(&mut self.at.lend());
        finishes::<Fake>(&mut self.at.lend());
        own_errands(&mut self.at.lend())
    }
}
/// How many pieces of the heap are out.
fn pieces() -> u64 {
    let counts = Fake::counts();
    counts[Count::PieceOut as usize] - counts[Count::PieceBack as usize]
}

#[test]
fn names_come_and_go() {
    in_the_kernel("memory::names_come_and_go", |cx| {
        let root = cx.tree();
        assert_eq!(cx.attr(&root).expect("it's there").links, 2);
        let dir = cx.folder(&root, "dir");
        let file = cx.file(&dir, "file");
        assert!(cx.go(&root, "dir/file").same(&file), "a look finds it");
        let nobody = cx.lookup(&dir, b"fil").expect("a folder");
        assert!(nobody.is_none(), "nobody has that name");
        let in_a_file = cx.lookup(&file, b"x");
        assert!(matches!(in_a_file, Err(FileEnd::OtherKind)));
        let in_a_file = cx.makes(&file, "x", NewKind::File);
        assert!(matches!(in_a_file, Err(ChangeEnd::NoFolder)));
        let link = cx.makes(&dir, "link", NewKind::Link(b"file"));
        assert!(matches!(link, Err(ChangeEnd::NotThisKind)));

        // Each folder in it is one more, as on Linux.
        assert_eq!(cx.attr(&root).expect("it's there").links, 3);
        assert_eq!(cx.attr(&dir).expect("it's there").links, 2);
        let full = cx.removes(&root, Some("dir"));
        assert!(matches!(full, Err(ChangeEnd::NotEmpty)), "a full folder");
        cx.removes(&dir, Some("file")).expect("it's there");
        assert_eq!(cx.attr(&file).expect("it's open").links, 0);
        cx.removes(&root, Some("dir")).expect("it's empty");
        assert_eq!(cx.attr(&root).expect("it's there").links, 2);

        // Somebody still has the folder that has gone. Nothing gets into it, and it still knows where it was.
        let late = cx.makes(&dir, "late", NewKind::File);
        assert!(
            matches!(late, Err(ChangeEnd::FolderGone)),
            "a folder that has gone"
        );
        let above = cx.parent(&dir);
        assert!(above.is_ok_and(|it| it.same(&root)), "where it was");
        assert!(cx.called(&dir).is_err(), "it has no name any more");

        // The way up goes on, whatever else has been removed meanwhile.
        let one = cx.folder(&root, "one");
        let two = cx.folder(&one, "two");
        let three = cx.folder(&two, "three");
        cx.removes(&two, Some("three")).expect("it's empty");
        cx.removes(&one, Some("two")).expect("it's empty");
        let up = cx.parent(&three);
        let up = up.expect("the way up from one that was in one that has gone too");
        assert!(up.same(&two), "the folder above, which has gone");
        assert_eq!(cx.attr(&up).expect("somebody has it").links, 0);
        let up = cx.parent(&up).expect("that one is there");
        assert!(up.same(&one), "two up");
        cx.removes(&root, Some("one")).expect("it's empty");
        drop((one, two, up));
        let mut up = three;
        for _ in 0..3 {
            up = cx.parent(&up).expect("only the last one keeps them all")
        }
        assert!(up.same(&root), "all the way up");
        assert!(cx.names(&root).is_empty(), "nothing is left");
    })
}

#[test]
fn a_rename_takes_all_along() {
    in_the_kernel("memory::a_rename_takes_all_along", |cx| {
        let root = cx.tree();
        let [a, b] = ["a", "b"].map(|name| cx.folder(&root, name));
        let inner = cx.folder(&a, "inner");
        let file = cx.file(&inner, "file");
        cx.renames((&a, "inner"), (&b, "other"), IfThere::Refuse)
            .expect("the name is free");
        assert!(
            cx.go(&root, "b/other/file").same(&file),
            "what is in it goes along"
        );
        let called = cx
            .called(&inner)
            .expect("it's there")
            .expect("not the root");
        assert!(
            called.above.same(&b) && &*called.name == b"other",
            "where it is now"
        );
        let above = cx.parent(&inner).expect("it's there");
        assert!(above.same(&b), "where it is now");
        let links = |cx: &mut Cx<'_, '_, '_>, of| cx.attr(of).expect("it's there").links;
        assert_eq!(
            [links(cx, &a), links(cx, &b)],
            [2, 3],
            "how many are in each"
        );

        let into = cx.renames((&root, "b"), (&inner, "b"), IfThere::Replace);
        assert!(
            matches!(into, Err(ChangeEnd::IntoItself)),
            "below itself: {into:?}"
        );
        let itself = cx.renames((&root, "b"), (&b, "b"), IfThere::Replace);
        assert!(
            matches!(itself, Err(ChangeEnd::IntoItself)),
            "into itself: {itself:?}"
        );
        let taken = cx.renames((&root, "a"), (&root, "b"), IfThere::Refuse);
        assert!(
            matches!(taken, Err(ChangeEnd::Taken)),
            "it's taken: {taken:?}"
        );
        let full = cx.renames((&root, "a"), (&root, "b"), IfThere::Replace);
        assert!(
            matches!(full, Err(ChangeEnd::NotEmpty)),
            "a full folder: {full:?}"
        );
        // To its own name: a look hears that, and then nothing happens.
        cx.renames((&root, "b"), (&root, "b"), IfThere::Replace)
            .expect("nothing to do");
        let mut saw = None;
        let looks = &mut |_: &mut At<'_, TreeL>, seen: SeenMove<'_>| {
            saw = match seen.there {
                Some(SeenThere::ItIsTheSame(entry)) => Some(seen.node.entry == Some(entry)),
                Some(SeenThere::Another(_)) | None => None,
            };
            Ok(())
        };
        let by = &Asker::nobody(cx.me);
        let target = to(&root, b"b", IfThere::Replace);
        let done = root.rename(cx.at, by, Some(name(b"b")), target, Until::default(), looks);
        done.expect("nothing to do");
        assert_eq!(saw, Some(true), "it's the same entry");
        assert_eq!(cx.names(&root), ["a", "b"]);

        // The open node goes with it, and so can take it away wherever it is.
        let other = cx.file(&a, "x");
        cx.renames((&inner, "file"), (&a, "x"), IfThere::Replace)
            .expect("a file for a file");
        assert!(cx.go(&root, "a/x").same(&file), "the new one is there");
        assert_eq!(cx.attr(&other).expect("it's open").links, 0);
        let gone = cx.removes(&other, None);
        assert!(
            matches!(gone, Err(ChangeEnd::Missing)),
            "its entry has gone"
        );
        cx.removes(&file, None).expect("its entry is there");
        assert!(cx.names(&a).is_empty() && cx.names(&inner).is_empty());
    })
}

/// A personality can say something else about a folder that isn't empty. So it's asked first.
#[test]
fn a_look_comes_before_the_folder_is_full() {
    in_the_kernel("memory::a_look_comes_before_the_folder_is_full", |cx| {
        let root = cx.tree();
        let [full, _empty] = ["full", "empty"].map(|name| cx.folder(&root, name));
        cx.file(&full, "file");
        let by = &Asker::nobody(cx.me);
        let until = Until::default();
        let mut saw = None;
        let refuses = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            saw = seen.node.map(|node| node.names);
            Err(Refused)
        };
        let what = (Some(name(b"full")), Stamps::default());
        let end = root.remove(cx.at, by, what, until, refuses);
        assert_eq!(
            saw,
            Some(HasNames::Yes),
            "a look sees that it's full: {end:?}"
        );
        assert!(matches!(end, Err(ChangeEnd::Refused(Refused))), "{end:?}");
        let mut saw = None;
        let refuses = &mut |_: &mut At<'_, TreeL>, seen: SeenMove<'_>| {
            saw = match seen.there {
                Some(SeenThere::Another(there)) => Some((seen.node.names, there.names)),
                Some(SeenThere::ItIsTheSame(_)) | None => None,
            };
            Err(Refused)
        };
        let to = to(&root, b"full", IfThere::Replace);
        let end = root.rename(cx.at, by, Some(name(b"empty")), to, until, refuses);
        assert!(matches!(end, Err(ChangeEnd::Refused(Refused))), "{end:?}");
        assert_eq!(saw, Some((HasNames::No, HasNames::Yes)), "a look sees both");
        assert_eq!(cx.names(&root), ["full", "empty"], "nothing has changed");
    })
}

struct Mine;
impl Note for Mine {}
impl Pooled for Mine {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
static NOTES: Pool<Mine> = Pool::new::<Fake>();
/// What a personality has put there stays with the file, and the other one never sees it.
#[test]
fn a_file_keeps_what_each_personality_says() {
    in_the_kernel("memory::a_file_keeps_what_each_personality_says", |cx| {
        let root = cx.tree();
        let file = cx.file(&root, "file");
        let until = Until::default();
        let [first, second] = [Whose::First, Whose::Second].map(|it| Asker::of(it, cx.me, &()));
        let theirs = OwnerBytes::of(&Owner::new(Device::NONE, Uid(7), Gid(8), Mode(0o640)));
        let owner = Some(theirs);
        let note = Ref::new(cx.at, &NOTES, Mine).expect("there is memory");
        let mut note = Some(as_dyn!(note, dyn Note));
        let marks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            *seen.node.expect("it's there").notes.of(Whose::Second) = note.take();
            Ok(())
        };
        let times = NewTimes {
            written: Some(WallTime(5)),
            ..NewTimes::default()
        };
        let change = carrick_files::Change {
            runnable: Some(true),
            owner,
            times,
        };
        file.change(cx.at, &second, change, until, marks)
            .expect("nobody refuses");
        cx.renames((&root, "file"), (&root, "other"), IfThere::Replace)
            .expect("the name is free");
        let its = file.attr(cx.at, &second, until).expect("it's there");
        assert_eq!((its.owner, its.runnable), (theirs, true));
        assert_eq!([its.times.written, its.times.read].map(|it| it.0), [5, 0]);
        let its = file.attr(cx.at, &first, until).expect("it's there");
        assert_eq!(its.owner, OwnerBytes::ZERO, "that is the other one's");
        let mut saw = None;
        let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            let notes = seen.node.expect("it's there").notes;
            saw = Some([Whose::First, Whose::Second].map(|it| notes.of(it).is_some()));
            Ok(())
        };
        root.ask(cx.at, &first, Some(name(b"other")), until, looks)
            .expect("it's there");
        assert_eq!(saw, Some([false, true]), "whose note is there");
    })
}

/// A name that stays comes once, also if whoever lists breaks off in the middle of a hold, and others come and go.
#[test]
fn a_list_goes_on_where_it_was() {
    in_the_kernel("memory::a_list_goes_on_where_it_was", |cx| {
        let root = cx.tree();
        let all: Vec<String> = (0..50).map(|n| format!("name {n}")).collect();
        for name in &all {
            cx.file(&root, name);
        }
        assert_eq!(cx.names(&root), all, "in the order in which they came");
        for most in [1, 7, 8, 9] {
            let (mut after, mut got) = (Mark::default(), Vec::new());
            loop {
                let (some, next) = cx.list(&root, after, most).expect("it's there");
                got.extend(some.iter().map(|(name, _, _)| name.clone()));
                if some.len() < most {
                    break;
                }
                after = next;
                // One that was there, and one that is new.
                cx.file(&root, "new");
                cx.removes(&root, Some("new")).expect("it's there")
            }
            let got: Vec<_> = (got.iter()).filter(|name| *name != b"new").collect();
            assert!(
                got.iter()
                    .eq(&all.iter().map(|it| it.as_bytes()).collect::<Vec<_>>()),
                "{most} at once"
            );
        }
    })
}

#[test]
fn a_tree_has_no_more_files_than_it_may() {
    in_the_kernel("memory::a_tree_has_no_more_files_than_it_may", |cx| {
        let root = grows(cx, Limits { files: Some(2) }).expect("there is memory");
        let (one, _two) = (cx.file(&root, "one"), cx.folder(&root, "two"));
        cx.settles();
        let full = cx.makes(&root, "three", NewKind::File);
        assert!(
            matches!(full, Err(ChangeEnd::NoRoom)),
            "a full tree takes one more"
        );
        // What is there can still be opened.
        let there = cx.makes(&root, "one", NewKind::File);
        assert!(
            matches!(&there, Ok(Made::There(it)) if it.same(&one)),
            "what is there can still be opened"
        );
        drop(there);
        // It counts until its last user has gone.
        cx.removes(&root, Some("one")).expect("it's there");
        cx.settles();
        let full = cx.makes(&root, "three", NewKind::File);
        assert!(
            matches!(full, Err(ChangeEnd::NoRoom)),
            "somebody has it open"
        );
        drop((one, full));
        cx.settles();
        cx.file(&root, "three");
    })
}

/// A round of everything, and after a thousand more of them just as much is out.
#[test]
fn nothing_is_left_behind() {
    in_the_kernel("memory::nothing_is_left_behind", |cx| {
        let root = cx.tree();
        let round = |cx: &mut Cx<'_, '_, '_>| {
            let [a, b] = ["a", "b"].map(|name| cx.folder(&root, name));
            let [one, _two] = ["one", "two"].map(|name| cx.file(&a, name));
            cx.renames((&a, "one"), (&a, "two"), IfThere::Replace)
                .expect("both are there");
            cx.renames((&root, "a"), (&b, "a"), IfThere::Refuse)
                .expect("it's free");
            cx.removes(&one, None).expect("it's there");
            cx.removes(&b, Some("a")).expect("it's empty");
            cx.removes(&root, Some("b")).expect("it's empty");
            drop((a, b, one));
            cx.settles()
        };
        let after = |cx: &mut Cx<'_, '_, '_>, rounds| {
            (0..rounds).for_each(|_| round(cx));
            pieces()
        };
        let before = after(cx, 1000);
        assert_eq!(after(cx, 1000), before, "pieces stayed behind")
    })
}

/// The end of a tree, with files in it and one that is still open. That one keeps the tree.
#[test]
fn a_tree_ends_with_its_last_user() {
    in_the_kernel("memory::a_tree_ends_with_its_last_user", |cx| {
        // So that what stays for the machine's life is there already.
        drop(cx.tree());
        cx.settles();
        let before = pieces();
        let root = cx.tree();
        for folder in 0..40 {
            let folder = cx.folder(&root, &format!("folder {folder}"));
            (0..40).for_each(|n| drop(cx.file(&folder, &format!("file {n}"))));
        }
        let open = cx.go(&root, "folder 3/file 5");
        drop(root);
        cx.settles();
        assert!(pieces() > before + 1600, "an open file keeps its tree");
        drop(open);
        cx.settles();
        assert_eq!(pieces(), before, "pieces stayed behind")
    })
}

/// Each request for memory finds none, one after the other. Then nothing has changed, and nothing stays behind.
#[test]
fn without_memory_nothing_changes() {
    in_the_kernel("memory::without_memory_nothing_changes", |cx| {
        drop(cx.tree());
        cx.settles();
        let before = pieces();
        // A page full of pieces may still have some, so the requests are of a whole round.
        let round = |cx: &mut Cx<'_, '_, '_>| -> Result<(), FileEnd> {
            let file = |why| {
                let ChangeEnd::File(why) = why else {
                    panic!("nobody expects this: {why:?}")
                };
                why
            };
            let root = grows(cx, NO_LIMIT)?;
            let long = "n".repeat(255);
            for n in 0..40 {
                let name = format!("{n}{}", &long[3..]);
                let kind = if n % 2 == 0 {
                    NewKind::File
                } else {
                    NewKind::Folder
                };
                let count = cx.names(&root).len();
                if let Err(why) = cx.makes(&root, &name, kind) {
                    assert_eq!(cx.names(&root).len(), count, "half a file");
                    return Err(file(why));
                }
                let other = format!("{n} other");
                let done = cx.renames((&root, &name), (&root, &other), IfThere::Refuse);
                if let Err(why) = done {
                    assert!(cx.names(&root).contains(&name), "its name has gone");
                    return Err(file(why));
                }
            }
            Ok(())
        };
        let (done, asked) = Refuse::nothing(|| round(cx));
        done.expect("there is memory");
        cx.settles();
        assert!(asked > 10, "only {asked} requests for memory");
        for which in 0..asked {
            let (done, refused) = Refuse::From(which).during(|| round(cx));
            cx.settles();
            if refused {
                let is_none = matches!(done, Err(FileEnd::NoMemory));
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

/// Somebody is killed while their folder climbs far. They hear of it between two holds, and nothing has moved.
#[test]
fn a_climb_hears_a_kill() {
    in_the_kernel("memory::a_climb_hears_a_kill", |cx| {
        let root = cx.tree();
        cx.folder(&root, "folder");
        let deep = (0..200).fold(root.clone(), |above, _| cx.folder(&above, "deep"));
        Fake::kill(cx.at, carrick_arch::CpuId(0));
        let end = cx.renames((&root, "folder"), (&deep, "folder"), IfThere::Refuse);
        let is_killed = matches!(end, Err(ChangeEnd::File(FileEnd::Ended(_))));
        assert!(is_killed, "a climb goes on after a kill: {end:?}");
        assert_eq!(cx.names(&root), ["folder", "deep"], "nothing has moved");
        // A file needs no turn and no climb.
        let kind = cx.attr(&deep).expect("it's there").kind;
        assert_eq!(kind, Kind::Folder)
    })
}
