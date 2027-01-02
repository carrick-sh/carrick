//! The tree in memory (`DESIGN.md` 4.11): names come, go and move, and nothing stays behind. What only some orders of two CPUs break is in the model of
//! `carrick-files`, and how long a hold is in `fake_names.rs`.
use super::{Cx, Node, in_the_kernel};
use carrick_arch::PAGE;
use carrick_files::{
    Asker, ChangeEnd, FileEnd, Finds, Gives, HasNames, IfThere, Keeps, Kind, Letter, Limits, Made,
    Mark, MayGetAName, MemoryTrees, Name, New, NewKind, NewNameless, NewTimes, NewTree, Note,
    OwnerBytes, Refused, SameNames, Seen, SeenMove, SeenThere, Stamps, Target, TreeId, WallTime,
    Whose, WriteAt, WriteEnd, WriteTo,
};
use carrick_kernel::{Secret, finishes};
use carrick_ladder::{
    fake_cpu::{Fake, Refuse},
    one_each::own_errands,
};
use carrick_linux::{Device, Gid, Mode, Uid};
use carrick_linux_abi::Owner;
use carrick_mem::{AccessError, Pool, Pooled, Ref, Tally, TreeRoom, as_dyn};
use carrick_sync::{At, Current, Drain, StreamL, TreeL, Until};
use carrick_wire::{Count, Racy, image::LONGEST_TARGET};

static TREES: MemoryTrees<Fake> = MemoryTrees::new();
pub const NO_LIMIT: Limits = Limits {
    files: None,
    bytes: None,
};
fn name(name: &[u8]) -> Name<'_> {
    Name::new(name).expect("a name")
}
pub fn new<'a>(called: &'a [u8], kind: NewKind<'a>) -> New<'a> {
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
pub fn grows(cx: &mut Cx<'_, '_, '_>, limits: Limits) -> Result<Node, FileEnd> {
    let by = Tally::new(cx.at)?;
    grows_for(cx, by, limits)
}
pub fn grows_for(
    cx: &mut Cx<'_, '_, '_>,
    by: Ref<Tally<Fake>>,
    limits: Limits,
) -> Result<Node, FileEnd> {
    grows_with(cx, by, (limits, SameNames::Bytes))
}
fn grows_with(
    cx: &mut Cx<'_, '_, '_>,
    by: Ref<Tally<Fake>>,
    (limits, same): (Limits, SameNames),
) -> Result<Node, FileEnd> {
    let new = NewTree {
        id: TreeId::new(9200),
        limits,
        by,
        secret: Secret::new([1, 2]),
        same,
        owner: (Whose::First, OwnerBytes::ZERO),
        times: NewTimes::default(),
    };
    Ok(TREES.grow(cx.at, new)?)
}
impl Cx<'_, '_, '_> {
    pub fn tree(&mut self) -> Node {
        grows(self, NO_LIMIT).expect("there is memory")
    }
    pub fn makes(
        &mut self,
        folder: &Node,
        called: &str,
        kind: NewKind<'_>,
    ) -> Result<Made<Node>, ChangeEnd> {
        let by = &Asker::nobody(self.me);
        let new = new(called.as_bytes(), kind);
        folder.make(self.at, by, new, Until::default(), &mut may)
    }
    pub fn has(&mut self, folder: &Node, called: &str, kind: NewKind<'_>) -> Node {
        match self.makes(folder, called, kind) {
            Ok(Made::New(node)) => node,
            Ok(Made::There(_)) => panic!("{called} is there already"),
            Err(why) => panic!("{called}: {why:?}"),
        }
    }
    pub fn file(&mut self, folder: &Node, called: &str) -> Node {
        self.has(folder, called, NewKind::File)
    }
    pub fn folder(&mut self, folder: &Node, called: &str) -> Node {
        self.has(folder, called, NewKind::Folder)
    }
    /// A name in a folder, or the entry by which something was opened.
    pub fn removes(&mut self, of: &Node, called: Option<&str>) -> Result<(), ChangeEnd> {
        let by = &Asker::nobody(self.me);
        let called = called.map(|called| name(called.as_bytes()));
        let what = (called, Stamps::default());
        of.remove(self.at, by, what, Until::default(), &mut may)
    }
    pub fn renames(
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
    fn links(&mut self, file: &Node, (folder, new): (&Node, &str)) -> Result<(), ChangeEnd> {
        let by = &Asker::nobody(self.me);
        let target = to(folder, new.as_bytes(), IfThere::Refuse);
        file.link(self.at, by, target, Until::default(), &mut may_move)
    }
    fn nameless(&mut self, folder: &Node, later: MayGetAName) -> Result<Node, ChangeEnd> {
        let by = &Asker::nobody(self.me);
        let new = NewNameless {
            runnable: false,
            owner: OwnerBytes::ZERO,
            times: at(5, 7).node,
            later,
        };
        folder.make_nameless(self.at, by, new, Until::default(), &mut may)
    }
    pub fn names(&mut self, folder: &Node) -> Vec<String> {
        let (all, _) = (self.list(folder, Mark::default(), usize::MAX)).expect("it's there");
        let text = |(name, _, _)| String::from_utf8(name).expect("a test's own");
        all.into_iter().map(text).collect()
    }
    /// What has been let go ends now, all of it.
    pub fn settles(&mut self) {
        own_errands(&mut self.at.lend());
        finishes::<Fake>(&mut self.at.lend());
        own_errands(&mut self.at.lend())
    }
}
/// How many pieces of the heap are out.
pub fn pieces() -> u64 {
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
        let device = cx.has(&root, "device", NewKind::Special);
        let attr = cx.attr(&device).expect("it's there");
        assert_eq!((attr.kind, attr.links), (Kind::Special, 1), "a device");
        cx.removes(&root, Some("device")).expect("it's there");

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
                Some(SeenThere::ItIsTheSame(its)) => Some(seen.node.entry == Some(its.nr)),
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
        let times = NewTimes {
            written: Some(WallTime(5)),
            ..NewTimes::default()
        };
        let change = carrick_files::Change {
            runnable: Some(true),
            owner,
            times,
        };
        let marks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            *seen
                .node
                .expect("it's there")
                .notes
                .expect("it takes them")
                .of(Whose::Second) = note.take();
            Ok(change)
        };
        file.change(cx.at, &second, until, marks)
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
            let notes = notes.expect("it takes them");
            saw = Some([Whose::First, Whose::Second].map(|it| notes.of(it).is_some()));
            Ok(())
        };
        root.ask(
            cx.at,
            &first,
            Some(name(b"other")),
            Keeps::File,
            until,
            looks,
        )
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

/// A program lists a folder, and renames each file that it gets. The new names are behind the others, and aren't in its list.
#[test]
fn a_list_ends_where_the_folder_ended() {
    in_the_kernel("memory::a_list_ends_where_the_folder_ended", |cx| {
        let root = cx.tree();
        let ends = |cx: &mut Cx<'_, '_, '_>, of: &Node| {
            let by = &Asker::nobody(cx.me);
            (of.last_mark(cx.at, by, Until::default())).expect("it's there")
        };
        for name in ["a", "b", "c"] {
            cx.file(&root, name);
        }
        let last = ends(cx, &root);
        let (mut after, mut got) = (Mark::default(), Vec::new());
        // One more than there are, if it goes wrong.
        while got.len() <= 3 {
            let (some, mark) = cx.list(&root, after, 1).expect("it's there");
            let Some((name, ..)) = some.into_iter().next().filter(|_| mark <= last) else {
                break;
            };
            let name = String::from_utf8(name).expect("a test's own");
            cx.renames(
                (&root, &name),
                (&root, &format!("{name} new")),
                IfThere::Refuse,
            )
            .expect("nobody has that name");
            got.push(name);
            after = mark;
        }
        assert_eq!(
            got,
            ["a", "b", "c"],
            "a list ends after the names there were"
        );
        assert_eq!(cx.names(&root), ["a new", "b new", "c new"]);
        assert!(ends(cx, &root) > last, "the next list has the new names");
        let empty = cx.folder(&root, "empty");
        assert_eq!(ends(cx, &empty), Mark::FIRST, "nothing is in it");
    })
}

#[test]
fn a_tree_has_no_more_files_than_it_may() {
    in_the_kernel("memory::a_tree_has_no_more_files_than_it_may", |cx| {
        let root = grows(
            cx,
            Limits {
                files: Some(2),
                ..NO_LIMIT
            },
        )
        .expect("there is memory");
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

/// Each name of a file has a place there, whichever of them goes first. The last one's place goes with the file.
#[test]
fn each_name_is_one_of_its_files() {
    in_the_kernel("memory::each_name_is_one_of_its_files", |cx| {
        let limits = Limits {
            files: Some(3),
            ..NO_LIMIT
        };
        let root = grows(cx, limits).expect("there is memory");
        let file = cx.file(&root, "one");
        cx.links(&file, (&root, "two")).expect("there is room");
        cx.links(&file, (&root, "three")).expect("there is room");
        let full = cx.links(&file, (&root, "four"));
        assert!(
            matches!(full, Err(ChangeEnd::NoRoom)),
            "a full tree takes one more name"
        );
        let taken = cx.links(&file, (&root, "two"));
        assert!(
            matches!(taken, Err(ChangeEnd::Taken)),
            "a taken name comes before a full tree"
        );
        for (goes, comes) in [("one", "four"), ("two", "five")] {
            cx.removes(&root, Some(goes)).expect("it's there");
            cx.links(&file, (&root, comes)).expect("one place is free");
            let full = cx.makes(&root, "another", NewKind::File);
            assert!(matches!(full, Err(ChangeEnd::NoRoom)), "only one was free")
        }
        for name in ["three", "four", "five"] {
            cx.removes(&root, Some(name)).expect("it's there")
        }
        let taken = cx.links(&file, (&root, "late"));
        assert!(matches!(taken, Err(ChangeEnd::Missing)));
        // It's open, and has one place still.
        let [_a, _b] = ["a", "b"].map(|name| cx.file(&root, name));
        let full = cx.makes(&root, "c", NewKind::File);
        assert!(
            matches!(full, Err(ChangeEnd::NoRoom)),
            "somebody has it open"
        );
        drop((file, full));
        cx.settles();
        cx.file(&root, "c");
    })
}
/// An open file says where its name is now, whoever has changed that since. So does a folder. When the name has gone, both say so.
#[test]
fn an_open_file_knows_its_name() {
    in_the_kernel("memory::an_open_file_knows_its_name", |cx| {
        let root = cx.tree();
        let (dir, file) = (cx.folder(&root, "dir"), cx.file(&root, "file"));
        let is = |cx: &mut Cx<'_, '_, '_>, file: &Node| {
            let called = cx.called(file).expect("a file knows what it's called");
            let called = called.expect("it isn't the root");
            (
                called.above,
                String::from_utf8_lossy(&called.name).into_owned(),
            )
        };
        let (above, name) = is(cx, &file);
        assert!(
            above.same(&root) && name == "file",
            "as it was made: {name}"
        );
        cx.renames((&root, "file"), (&dir, "moved"), IfThere::Refuse)
            .expect("the name is free");
        let (above, name) = is(cx, &file);
        assert!(above.same(&dir) && name == "moved", "after a move: {name}");
        // Its folder gets another name, and the file is still in that one.
        cx.renames((&root, "dir"), (&root, "other"), IfThere::Refuse)
            .expect("the name is free");
        let (above, name) = is(cx, &file);
        assert!(
            above.same(&dir) && name == "moved",
            "its folder moved: {name}"
        );
        assert_eq!(is(cx, &above).1, "other");
        // Somebody else gets its name, and it has none any more.
        cx.file(&root, "new");
        cx.renames((&root, "new"), (&dir, "moved"), IfThere::Replace)
            .expect("it's replaced");
        let gone = cx.called(&file);
        assert!(matches!(gone, Err(FileEnd::Gone)), "a name that has gone");
    })
}

/// How much fits goes by the limit, and by how much the machine still has.
#[test]
fn a_limit_is_no_more_than_there_is() {
    in_the_kernel("memory::a_limit_is_no_more_than_there_is", |cx| {
        const SMALL: u64 = 1 << 16;
        const HUGE: u64 = 1 << 40;
        let [all, small, huge] = [None, Some(SMALL), Some(HUGE)].map(|bytes| {
            let root = grows(cx, Limits { bytes, ..NO_LIMIT });
            let root = root.expect("there is memory");
            let by = Asker::nobody(cx.me);
            let size = root.whole_tree(cx.at, &by, Until::default());
            size.expect("it's there").free
        });
        assert!((SMALL..HUGE).contains(&all), "all memory: {all}");
        assert_eq!(small, SMALL, "a small limit");
        assert!(huge <= all, "a limit behind all memory: {huge} of {all}");
    })
}

/// A link knows where it leads, and that is its size. It has no bytes, and no names.
#[test]
fn a_link_leads_somewhere() {
    in_the_kernel("memory::a_link_leads_somewhere", |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        let root = grows_for(cx, by.clone(), NO_LIMIT).expect("there is memory");
        let most = [b'x'; LONGEST_TARGET];
        let ways: [(&str, &[u8]); 3] = [("short", b"a"), ("up", b"../b/"), ("long", &most)];
        for (called, way) in ways {
            let link = cx.has(&root, called, NewKind::Link(way));
            let attr = cx.attr(&link).expect("it's there");
            assert_eq!(attr.kind, Kind::Link);
            assert_eq!(attr.links, 1);
            assert_eq!(attr.size, way.len() as u64, "a link's size");
            let found = cx.go(&root, called);
            assert!(found.same(&link));
            let target = cx.target(&found).expect("it's a link");
            assert_eq!(&*target, way, "where a link leads");
            let inside = cx.lookup(&link, b"x");
            assert!(matches!(inside, Err(FileEnd::OtherKind)));
        }
        let taken = cx.makes(&root, "up", NewKind::Link(b"elsewhere"));
        let Ok(Made::There(there)) = taken else {
            panic!("the name is taken")
        };
        assert_eq!(&*cx.target(&there).expect("it's a link"), b"../b/");
        let file = cx.file(&root, "file");
        let of_a_file = cx.target(&file);
        assert!(matches!(of_a_file, Err(FileEnd::OtherKind)));
        for way in [&b""[..], b"a\0b", &[b'x'; LONGEST_TARGET + 1]] {
            let link = cx.makes(&root, "wrong", NewKind::Link(way));
            assert!(
                matches!(link, Err(ChangeEnd::NotThisKind)),
                "no link leads there"
            );
        }
        drop((file, there));
        cx.settles();
        let before = by.held().0;
        let names = ["1", "2", "3", "4"];
        for name in names {
            drop(cx.has(&root, name, NewKind::Link(&most)))
        }
        cx.settles();
        let held = by.held().0;
        assert!(
            held >= before + 3,
            "whose memory a link's way is: {before} pages, and {held}"
        );
        for name in names {
            cx.removes(&root, Some(name)).expect("it's there")
        }
        cx.settles();
        assert_eq!(by.held().0, before, "the links have gone");
        drop(root);
        cx.settles();
        assert_eq!(by.held().0, 0, "the tree has gone")
    })
}
/// One file has several names, in several folders. It goes with the last of them, and with whoever has it open.
#[test]
fn a_file_has_more_than_one_name() {
    in_the_kernel("memory::a_file_has_more_than_one_name", |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        let root = grows_for(cx, by.clone(), NO_LIMIT).expect("there is memory");
        let dir = cx.folder(&root, "dir");
        let file = cx.file(&root, "one");
        cx.links(&file, (&root, "two")).expect("the name is free");
        cx.links(&file, (&dir, "three")).expect("the name is free");
        for path in ["one", "two", "dir/three"] {
            let found = cx.go(&root, path);
            assert!(found.same(&file), "{path} is another file");
        }
        let links = |cx: &mut Cx<'_, '_, '_>| cx.attr(&file).expect("it's open").links;
        assert_eq!(links(cx), 3, "how many names it has");
        assert_eq!(cx.names(&root), ["dir", "one", "two"]);
        let links_of_dir = cx.attr(&dir).expect("it's there").links;
        assert_eq!(links_of_dir, 2, "a file in it is no folder in it");

        let taken = cx.links(&file, (&root, "two"));
        assert!(matches!(taken, Err(ChangeEnd::Taken)), "{taken:?}");
        let a_folder = cx.links(&dir, (&root, "again"));
        assert!(matches!(a_folder, Err(ChangeEnd::NotThisKind)));
        let in_a_file = cx.links(&file, (&file, "x"));
        assert!(matches!(in_a_file, Err(ChangeEnd::NoFolder)));
        let gone = cx.folder(&root, "gone");
        cx.removes(&root, Some("gone")).expect("it's empty");
        let in_it = cx.links(&file, (&gone, "x"));
        assert!(matches!(in_it, Err(ChangeEnd::FolderGone)));

        // The name by which it was opened goes first. It still has two, and may get more.
        cx.removes(&root, Some("one")).expect("it's there");
        cx.links(&file, (&root, "four")).expect("it has others");
        cx.renames((&root, "two"), (&dir, "two"), IfThere::Refuse)
            .expect("the name is free");
        for (folder, name) in [(&dir, "two"), (&dir, "three"), (&root, "four")] {
            cx.removes(folder, Some(name)).expect("it's there")
        }
        assert_eq!(links(cx), 0);
        let late = cx.links(&file, (&root, "late"));
        assert!(
            matches!(late, Err(ChangeEnd::Missing)),
            "a file without a name gets one: {late:?}"
        );
        let taken = cx.links(&file, (&root, "dir"));
        assert!(
            matches!(taken, Err(ChangeEnd::Taken)),
            "a taken name comes first"
        );

        // Names take memory, and their bytes do too.
        const MANY: usize = 200;
        let file = cx.file(&root, "file");
        cx.settles();
        let before = by.held().0;
        let names: Vec<_> = (0..MANY).map(|n| format!("{n}")).collect();
        for name in &names {
            cx.links(&file, (&root, name)).expect("the name is free")
        }
        cx.settles();
        let held = by.held().0;
        assert!(
            held >= before + MANY * 200 / 4096,
            "what more names take: {before} pages, and {held}"
        );
        for name in &names {
            cx.removes(&root, Some(name)).expect("it's there")
        }
        cx.settles();
        assert_eq!(by.held().0, before, "the names have gone")
    })
}
/// A file is in no folder, and somebody has it. It gets one name if it may, and from then on it's a file like any other.
#[test]
fn a_file_without_a_name_may_get_one() {
    in_the_kernel("memory::a_file_without_a_name_may_get_one", |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        let root = grows_for(cx, by.clone(), NO_LIMIT).expect("there is memory");
        let dir = cx.folder(&root, "dir");
        cx.settles();
        let (before, its_folder) = (by.held(), changed(cx, &dir));
        for later in [MayGetAName::No, MayGetAName::Yes] {
            let file = cx.nameless(&dir, later).expect("there is room");
            let attr = cx.attr(&file).expect("it's open");
            assert_eq!((attr.kind, attr.links), (Kind::File, 0));
            assert_eq!(changed(cx, &file), 7, "its own times");
            assert!(cx.names(&dir).is_empty(), "no folder has it");
            assert!(cx.called(&file).is_err(), "it's in no folder");
            let end = cx.removes(&file, None);
            assert!(matches!(end, Err(ChangeEnd::Missing)), "{end:?}");

            let taken = cx.links(&file, (&root, "dir"));
            let taken = matches!(taken, Err(ChangeEnd::Taken));
            assert!(taken, "a taken name comes first");
            let by = &Asker::nobody(cx.me);
            let target = to(&root, b"one", IfThere::Refuse);
            let refuses = &mut |_: &mut At<'_, TreeL>, _: SeenMove<'_>| Err(Refused);
            file.link(cx.at, by, target, Until::default(), refuses)
                .expect_err("the look or the tree says no");
            let end = cx.links(&file, (&root, "one"));
            if later == MayGetAName::No {
                let refused = matches!(end, Err(ChangeEnd::Missing));
                assert!(refused, "this one never gets a name: {end:?}");
                continue;
            }
            end.expect("it may get one");
            assert!(cx.go(&root, "one").same(&file), "it has that name");
            cx.links(&file, (&root, "two")).expect("it has one");
            assert_eq!(cx.attr(&file).expect("it's open").links, 2);
            for name in ["one", "two"] {
                cx.removes(&root, Some(name)).expect("it's there")
            }
            let late = cx.links(&file, (&root, "late"));
            let refused = matches!(late, Err(ChangeEnd::Missing));
            assert!(refused, "its last name has gone: {late:?}")
        }
        assert_eq!(changed(cx, &dir), its_folder, "its folder hears nothing");
        cx.settles();
        assert_eq!(by.held(), before, "they go with their last user");

        // Each counts as much as one with a name does, but for that name and its entry. Those take less than 100 bytes.
        let takes = |cx: &mut Cx<'_, '_, '_>,
                     makes: &dyn Fn(&mut Cx<'_, '_, '_>, usize) -> Node| {
            let all: Vec<_> = (0..200).map(|n| makes(cx, n)).collect();
            let held = by.held().0 - before.0;
            drop(all);
            held
        };
        let nameless = takes(cx, &|cx, _| {
            cx.nameless(&root, MayGetAName::Yes).expect("there is room")
        });
        cx.settles();
        let named = takes(cx, &|cx, n| cx.file(&dir, &n.to_string()));
        assert!(
            nameless + 200 * 100 / PAGE + 1 >= named,
            "200 files: {nameless} frames, {named}"
        );
        for name in cx.names(&dir) {
            cx.removes(&dir, Some(&name)).expect("it's there")
        }
        cx.settles();

        // The folder is only there for the look, so it may have gone.
        cx.removes(&root, Some("dir")).expect("it's empty");
        let file = cx.nameless(&dir, MayGetAName::Yes);
        cx.links(&file.expect("nobody asks for more"), (&root, "one"))
            .expect("it may get one");
        let file = cx.go(&root, "one");
        let none = cx.nameless(&file, MayGetAName::Yes);
        assert!(matches!(none.map(drop), Err(ChangeEnd::NoFolder)));
    })
}
/// A look sees the folder, and may refuse. Then there is no file.
#[test]
fn a_look_decides_on_a_file_without_a_name() {
    in_the_kernel("memory::a_look_decides_on_a_file_without_a_name", |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        let root = grows_for(cx, by.clone(), NO_LIMIT).expect("there is memory");
        cx.settles();
        let (before, its) = (by.held(), cx.attr(&root).expect("it's there").id);
        let new = NewNameless {
            runnable: false,
            owner: OwnerBytes::ZERO,
            times: NewTimes::default(),
            later: MayGetAName::Yes,
        };
        let mut asked = 0;
        let refuses = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            asked += 1;
            assert!(seen.node.is_none() && seen.new.is_none());
            assert_eq!(seen.folder.expect("there is one").id, its);
            Err(Refused)
        };
        let who = &Asker::nobody(cx.me);
        let end = root.make_nameless(cx.at, who, new, Until::default(), refuses);
        let refused = matches!(end.map(drop), Err(ChangeEnd::Refused(Refused)));
        assert!(refused && asked == 1, "a look comes once");
        cx.settles();
        assert_eq!(by.held(), before, "nothing has changed")
    })
}
/// It has a place among the files of its tree from the start. Its first name takes that one, and each further name takes one more *(asked once: a tmpfs of
/// Linux 6.12)*.
#[test]
fn a_full_tree_of_files_without_a_name() {
    in_the_kernel("memory::a_full_tree_of_files_without_a_name", |cx| {
        let limits = Limits {
            files: Some(2),
            ..NO_LIMIT
        };
        let root = grows(cx, limits).expect("there is memory");
        let [one, _two] = [(); 2].map(|()| {
            cx.nameless(&root, MayGetAName::Yes)
                .expect("there is room for two")
        });
        let third = cx.nameless(&root, MayGetAName::Yes);
        assert!(
            matches!(third.map(drop), Err(ChangeEnd::NoRoom)),
            "one without a name takes a place too"
        );
        let named = cx.links(&one, (&root, "one"));
        assert!(
            named.is_ok(),
            "its first name takes no other place: {named:?}"
        );
        let second = cx.links(&one, (&root, "again"));
        assert!(matches!(second, Err(ChangeEnd::NoRoom)), "{second:?}");
        // The place goes with its name, and then with the file.
        cx.removes(&root, Some("one")).expect("it's there");
        cx.settles();
        let full = cx.makes(&root, "three", NewKind::File);
        assert!(matches!(full.map(drop), Err(ChangeEnd::NoRoom)));
        drop(one);
        cx.settles();
        cx.file(&root, "three");
    })
}
/// What a personality sees of one more name, and what its times are. It may refuse, and then nothing has changed.
#[test]
fn a_look_decides_on_a_second_name() {
    in_the_kernel("memory::a_look_decides_on_a_second_name", |cx| {
        let root = cx.tree();
        let dir = cx.folder(&root, "dir");
        let file = cx.file(&root, "file");
        let [before, its_folder] = [&file, &dir].map(|it| changed(cx, it));
        let by = &Asker::nobody(cx.me);
        let target = |stamps| Target {
            stamps,
            ..to(&dir, b"second", IfThere::Refuse)
        };
        let mut asked = 0;
        let refused = {
            let look = &mut |_: &mut At<'_, TreeL>, seen: SeenMove<'_>| {
                asked += 1;
                assert!(seen.from.is_none() && seen.there.is_none());
                assert_eq!(seen.to.kind, Kind::Folder);
                assert_eq!((seen.node.attr.kind, seen.node.attr.links), (Kind::File, 1));
                Err(Refused)
            };
            file.link(cx.at, by, target(at(5, 7)), Until::default(), look)
        };
        assert!(matches!(refused, Err(ChangeEnd::Refused(Refused))));
        assert_eq!(asked, 1, "a look comes once");
        assert!(cx.names(&dir).is_empty(), "nothing has changed");
        let now = [&file, &dir].map(|it| changed(cx, it));
        assert_eq!(now, [before, its_folder], "nothing has changed");
        file.link(cx.at, by, target(at(5, 7)), Until::default(), &mut may_move)
            .expect("the name is free");
        let now = [&dir, &file].map(|it| changed(cx, it));
        assert_eq!(now, [5, 7], "the times after one more name")
    })
}
/// Names and folders take memory too. Whoever owns the tree pays for all of it, and gets all of it back.
#[test]
fn every_byte_is_counted() {
    in_the_kernel("memory::every_byte_is_counted", |cx| {
        const MANY: usize = 200;
        let by = Tally::new(cx.at).expect("there is memory");
        let root = grows_for(cx, by.clone(), NO_LIMIT).expect("there is memory");
        let names: Vec<_> = (0..MANY).map(|n| format!("{n:0>3}")).collect();
        let held = |cx: &mut Cx<'_, '_, '_>| {
            cx.settles();
            by.held().0
        };
        let empty = held(cx);
        names.iter().for_each(|name| drop(cx.file(&root, name)));
        let short = held(cx);
        let long = |name: &str| format!("{name:x<250}");
        for name in &names {
            cx.renames((&root, name), (&root, &long(name)), IfThere::Refuse)
                .expect("the name is free")
        }
        let now = held(cx);
        // 247 bytes more for each.
        let more = MANY * 247 / 4096;
        assert!(
            now >= short + more,
            "a longer name after a rename: {short} pages, and now {now}"
        );
        for name in &names {
            cx.renames((&root, &long(name)), (&root, name), IfThere::Refuse)
                .expect("the name is free")
        }
        assert_eq!(held(cx), short, "the old names have gone");
        for name in &names {
            cx.removes(&root, Some(name)).expect("it's there")
        }
        assert_eq!(held(cx), empty, "the files have gone");
        names.iter().for_each(|name| drop(cx.folder(&root, name)));
        let folders = held(cx);
        // A folder has a record of its own beside that, with two maps in it.
        assert!(
            folders >= short + MANY * 128 / 4096,
            "a folder takes more than a file: {short} pages, and {folders}"
        );
        drop(root);
        assert_eq!(held(cx), 0, "the tree has gone")
    })
}

/// So many zeros for a file.
struct Zeros(usize);
impl Gives<Fake> for Zeros {
    fn left(&self) -> usize {
        self.0
    }
    fn gives(
        &mut self,
        _: &mut At<'_, StreamL>,
        _: &Current<'_, Fake>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError> {
        to.copy_from(&std::vec![0; to.len()]);
        self.0 -= to.len();
        Ok(())
    }
}
impl Cx<'_, '_, '_> {
    /// The file grows until all files in memory together have as much as they may.
    pub fn fills_all(&mut self, large: &Node) {
        let all = TreeRoom::<Fake>::of_all().0;
        let by = &Asker::nobody(self.me);
        loop {
            let to = WriteTo {
                at: WriteAt::End,
                most: u64::MAX,
                times: &NewTimes::default,
            };
            let zeros = &mut Zeros(all * PAGE);
            match large.write(self.at, by, to, zeros, Until::default()) {
                Ok(_) => {}
                Err(WriteEnd::Change(ChangeEnd::NoRoom)) => break,
                Err(why) => panic!("{why:?}"),
            }
        }
    }
}
/// Names and records count among what all files in memory may have together. If that is full, nothing new comes and no name gets longer. What is there
/// still opens, gets a shorter name, and goes.
#[test]
fn names_take_room_as_pages_do() {
    in_the_kernel("memory::names_take_room_as_pages_do", |cx| {
        const MANY: usize = 200;
        let taken = || TreeRoom::<Fake>::taken_of_all().0;
        let all = TreeRoom::<Fake>::of_all().0;
        let root = cx.tree();
        let (empty, names) = (taken(), (0..MANY).map(|n| format!("{n:0>200}")));
        let names: Vec<_> = names.collect();
        names.iter().for_each(|name| drop(cx.file(&root, name)));
        // Each name alone has 200 bytes.
        let least = empty + MANY * 200 / PAGE;
        assert!(taken() > least, "{MANY} files take room: {}", taken());
        let large = cx.file(&root, "large");
        let nameless = cx.nameless(&root, MayGetAName::Yes);
        let nameless = nameless.expect("there is room");
        let by = &Asker::nobody(cx.me);
        // In its own tree only pages count, as a program sees it.
        let size = root.whole_tree(cx.at, by, Until::default());
        assert_eq!(size.expect("it's there").bytes, 0, "names are no bytes");
        cx.fills_all(&large);
        assert!(taken() <= all && taken() + 2 > all, "it's full");

        let more = (0..MANY).map(|n| cx.makes(&root, &format!("new {n}"), NewKind::File));
        let more: Vec<_> = more.map(|made| made.map(drop)).collect();
        let made = more.iter().take_while(|made| made.is_ok()).count();
        assert!(made < 30, "there is always room for one more: {made}");
        assert!(
            matches!(more[made], Err(ChangeEnd::NoRoom)),
            "{:?}",
            more[made]
        );
        let end = cx.links(&nameless, (&root, &"n".repeat(250)));
        let refused = matches!(end, Err(ChangeEnd::NoRoom));
        assert!(refused, "a first name needs room too: {end:?}");
        drop(nameless);
        let there = cx.makes(&root, &names[0], NewKind::File);
        assert!(matches!(there, Ok(Made::There(_))), "what is there opens");
        drop(there);
        let longer = names.iter().map(|name| {
            let long = format!("{name:x<250}");
            cx.renames((&root, name), (&root, &long), IfThere::Refuse)
        });
        let moved = longer.take_while(|moved| moved.is_ok()).count();
        assert!(
            moved < 100,
            "there is always room for a longer name: {moved}"
        );
        cx.settles();
        assert!(
            taken() <= all,
            "never more than there is: {} of {all}",
            taken()
        );
        for name in &names[moved..] {
            cx.renames((&root, name), (&root, &name[100..]), IfThere::Refuse)
                .expect("a shorter name needs nothing")
        }
        for name in &names[moved..] {
            cx.removes(&root, Some(&name[100..])).expect("it's there")
        }
        cx.settles();
        drop(cx.file(&root, "one more"));
        drop((large, root));
        cx.settles();
        assert_eq!(taken(), 0, "the tree has gone")
    })
}

/// Somebody stands at the bottom of many folders that have all been removed. As they leave, all of those end, one in each part.
#[test]
fn a_long_way_up_ends_in_parts() {
    in_the_kernel("memory::a_long_way_up_ends_in_parts", |cx| {
        let root = cx.tree();
        cx.settles();
        let before = pieces();
        let mut here = root.clone();
        let mut all = Vec::new();
        for _ in 0..300 {
            here = cx.folder(&here, "deep");
            all.push(here.clone())
        }
        while let Some(folder) = all.pop() {
            cx.removes(&folder, None).expect("it's empty")
        }
        cx.settles();
        let kept = pieces();
        assert!(kept >= before + 300, "the last one keeps all above it");
        drop(here);
        own_errands(&mut cx.at.lend());
        let gone = kept - pieces();
        assert!(gone < 10, "the way up ends in one go: {gone} pieces");
        cx.settles();
        assert_eq!(pieces(), before, "pieces stayed behind")
    })
}

/// What a file and its folder say about when they were changed.
fn changed(cx: &mut Cx<'_, '_, '_>, of: &Node) -> i64 {
    cx.attr(of).expect("somebody has it").times.changed.0
}
pub fn at(folder: i64, node: i64) -> Stamps {
    let changed = |at| NewTimes {
        changed: Some(WallTime(at)),
        ..NewTimes::default()
    };
    Stamps {
        folder: changed(folder),
        node: changed(node),
    }
}
#[test]
fn a_change_of_a_name_sets_the_times() {
    in_the_kernel("memory::a_change_of_a_name_sets_the_times", |cx| {
        let root = cx.tree();
        let [a, b] = ["a", "b"].map(|name| cx.folder(&root, name));
        let [one, two] = ["one", "two"].map(|name| cx.file(&a, name));
        let by = &Asker::nobody(cx.me);
        let until = Until::default();
        let what = (Some(name(b"one")), at(5, 6));
        a.remove(cx.at, by, what, until, &mut may)
            .expect("it's there");
        let after = [changed(cx, &a), changed(cx, &one)];
        assert_eq!(after, [5, 6], "a file has gone: its folder's time, its own");
        let three = cx.file(&b, "three");
        let target = Target {
            stamps: at(7, 8),
            ..to(&b, b"three", IfThere::Replace)
        };
        a.rename(cx.at, by, Some(name(b"two")), target, until, &mut may_move)
            .expect("both are there");
        let after = [&a, &b, &two, &three].map(|it| changed(cx, it));
        assert_eq!(
            after,
            [7, 7, 8, 8],
            "a rename over a file: both folders' times, and both files'"
        );
    })
}

/// A folder's move takes two tries, and a personality hears only of the one in which it happens.
#[test]
fn a_look_comes_once() {
    in_the_kernel("memory::a_look_comes_once", |cx| {
        let root = cx.tree();
        let [_a, b] = ["a", "b"].map(|name| cx.folder(&root, name));
        let mut looks = 0;
        let counts = &mut |_: &mut At<'_, TreeL>, _: SeenMove<'_>| {
            looks += 1;
            Ok(())
        };
        let by = &Asker::nobody(cx.me);
        let target = to(&b, b"a", IfThere::Refuse);
        root.rename(
            cx.at,
            by,
            Some(name(b"a")),
            target,
            Until::default(),
            counts,
        )
        .expect("the name is free");
        assert_eq!(looks, 1, "how often a personality is asked")
    })
}

/// At a drain point nobody asks for themselves. So the look gets the bytes of whoever they said.
#[test]
fn what_goes_later_is_looked_at_for_its_own() {
    in_the_kernel("memory::what_goes_later_is_looked_at_for_its_own", |cx| {
        let root = cx.tree();
        let file = cx.file(&root, "file");
        let theirs = OwnerBytes::of(&Owner::new(Device::NONE, Uid(7), Gid(8), Mode(0o640)));
        let second = Asker::of(Whose::Second, cx.me, &());
        let change = carrick_files::Change {
            owner: Some(theirs),
            ..carrick_files::Change::default()
        };
        file.change(cx.at, &second, Until::default(), &mut |_, _| Ok(change))
            .expect("nobody refuses");
        let mut saw = None;
        let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            saw = seen.node.map(|node| node.attr.owner);
            Ok(())
        };
        file.remove_now(&mut cx.at.lend(), Whose::Second, Stamps::default(), looks)
            .expect("it's there");
        assert_eq!(saw, Some(theirs), "whose bytes a late look sees");
        assert!(cx.names(&root).is_empty())
    })
}

/// A personality with a table of its own writes down who has a new file open before anybody else can find it. So the look that says yes hears both
/// numbers, and they are true. After a no, the file's number is lost and the entry's isn't. Nobody hears of numbers where nothing is made. The look also
/// decides whose the new one is, because only there its folder is as it is.
#[test]
fn a_look_knows_what_is_made() {
    in_the_kernel("memory::a_look_knows_what_is_made", |cx| {
        let root = cx.tree();
        cx.file(&root, "before");
        let by = &Asker::nobody(cx.me);
        let until = Until::default();
        let mut heard = Vec::new();
        let theirs = OwnerBytes::of(&Owner::new(Device::NONE, Uid(7), Gid(8), Mode(0o640)));
        let mut makes = |cx: &mut Cx<'_, '_, '_>, called: &str, says: Result<(), Refused>| {
            let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                assert_eq!(seen.new.is_some(), seen.node.is_none(), "{called}");
                if let Some(new) = seen.new {
                    assert_eq!(*new.owner, OwnerBytes::ZERO, "whose it was to be");
                    *new.owner = theirs;
                    heard.push((new.file, new.entry))
                }
                says
            };
            let new = new(called.as_bytes(), NewKind::Folder);
            root.make(cx.at, by, new, until, looks).map(drop)
        };
        let no = makes(cx, "new", Err(Refused));
        assert!(matches!(no, Err(ChangeEnd::Refused(Refused))), "{no:?}");
        makes(cx, "new", Ok(())).expect("nobody refuses");
        makes(cx, "new", Ok(())).expect("it's there, and the look hears no numbers");
        let [refused, made] = heard[..] else {
            panic!("how often a look heard numbers: {heard:?}")
        };
        let mut is = None;
        let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            assert_eq!(seen.new, None, "nothing is made");
            is = seen
                .node
                .map(|node| (node.attr.id, node.entry, node.attr.owner));
            Ok(())
        };
        root.ask(cx.at, by, Some(name(b"new")), Keeps::File, until, looks)
            .expect("it's there");
        let (file, entry, owner) = is.expect("it's there");
        assert_eq!(owner, theirs, "whose the look made it");
        assert_eq!(
            Some(made),
            entry.map(|entry| (file, entry)),
            "what the look heard"
        );
        assert_ne!(refused.0, made.0, "the file's number is lost after a no");
        assert_eq!(refused.1, made.1, "the entry's number isn't");
    })
}

/// A look sees what an entry is called, as it's written in its folder: what is removed, what moves, and what had the name before. It asks for the entry, and
/// not for the file, which may have other names.
#[test]
fn a_look_shows_the_name_of_its_entry() {
    in_the_kernel("memory::a_look_shows_the_name_of_its_entry", |cx| {
        let owned = |name: Option<Name<'_>>| name.map(|it| it.bytes().escape_ascii().to_string());
        let is = |name: &str| Some(name.to_owned());
        let by = Tally::new(cx.at).expect("there is memory");
        let same = (NO_LIMIT, SameNames::Letters(large));
        let root = grows_with(cx, by, same).expect("there is memory");
        let file = cx.file(&root, "one");
        cx.links(&file, (&root, "two")).expect("the name is free");
        let two = cx.go(&root, "two");
        let other = cx.file(&root, "other");
        let (by, until) = (&Asker::nobody(cx.me), Until::default());

        // By an open file, or by a name that somebody writes in other letters.
        let asks = |cx: &mut Cx<'_, '_, '_>, of: &Node, called: Option<&str>| {
            let mut saw = None;
            let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                saw = seen.node.and_then(|node| owned(node.name));
                Ok(())
            };
            let called = called.map(|called| name(called.as_bytes()));
            of.ask(cx.at, by, called, Keeps::File, until, looks)
                .expect("it's open, or there");
            saw
        };
        assert_eq!(asks(cx, &two, None), is("two"), "the name of this entry");
        assert_eq!(asks(cx, &file, None), is("one"), "the name of this entry");
        assert_eq!(
            asks(cx, &root, Some("TWO")),
            is("two"),
            "as it's written in the folder"
        );
        assert_eq!(asks(cx, &root, None), None, "a root has no name");

        // What moves, and what had the name before. Nobody has moved it yet.
        let mut saw = None;
        let looks = &mut |_: &mut At<'_, TreeL>, seen: SeenMove<'_>| {
            let there = match seen.there {
                Some(SeenThere::ItIsTheSame(there)) => owned(there.name),
                Some(SeenThere::Another(_)) | None => None,
            };
            saw = Some((owned(seen.node.name), there));
            Err(Refused)
        };
        let target = to(&root, b"ONE", IfThere::Replace);
        let end = two.rename(cx.at, by, None, target, until, looks);
        assert!(matches!(end, Err(ChangeEnd::Refused(Refused))), "{end:?}");
        assert_eq!(
            saw,
            Some((is("two"), is("one"))),
            "a file moves onto its own other name"
        );
        let mut saw = None;
        let looks = &mut |_: &mut At<'_, TreeL>, seen: SeenMove<'_>| {
            let there = match seen.there {
                Some(SeenThere::Another(there)) => owned(there.name),
                Some(SeenThere::ItIsTheSame(_)) | None => None,
            };
            saw = Some((owned(seen.node.name), there));
            Ok(())
        };
        let target = to(&root, b"OTHER", IfThere::Replace);
        two.rename(cx.at, by, None, target, until, looks)
            .expect("a file for a file");
        assert_eq!(
            saw,
            Some((is("two"), is("other"))),
            "what moves, and what was there"
        );
        assert_eq!(
            asks(cx, &two, None),
            is("OTHER"),
            "as whoever moved it has written it"
        );
        assert_eq!(asks(cx, &other, None), None, "its name has gone");

        // What is removed by an open file, wherever that is by now.
        let mut saw = None;
        let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            saw = seen.node.and_then(|node| owned(node.name));
            Ok(())
        };
        two.remove(cx.at, by, (None, Stamps::default()), until, looks)
            .expect("it's there");
        assert_eq!(saw, is("OTHER"), "what goes");
        assert_eq!(asks(cx, &file, None), is("one"), "its other name stays")
    })
}

/// What is open stays what it is, also without a name. A look gets no entry for it then.
#[test]
fn an_open_file_without_a_name() {
    in_the_kernel("memory::an_open_file_without_a_name", |cx| {
        let root = cx.tree();
        let file = cx.file(&root, "file");
        let by = &Asker::nobody(cx.me);
        let until = Until::default();
        let found = root.ask(cx.at, by, Some(name(b"file")), Keeps::File, until, &mut may);
        assert!(
            found.is_ok_and(|it| it.same(&file)),
            "what has the name is kept"
        );
        let mut saw = None;
        let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            saw = seen
                .node
                .map(|node| (node.entry.is_some(), node.attr.links));
            Ok(())
        };
        file.ask(cx.at, by, None, Keeps::File, until, looks)
            .expect("it has a name");
        assert_eq!(saw, Some((true, 1)), "it has an entry");
        cx.removes(&root, Some("file")).expect("it's there");
        let mut saw = None;
        let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            saw = seen
                .node
                .map(|node| (node.entry.is_some(), node.attr.links));
            Ok(())
        };
        let kept = file.ask(cx.at, by, None, Keeps::File, until, looks);
        let kept = kept.expect("its name has gone, and it's open");
        assert!(kept.same(&file));
        let change = carrick_files::Change {
            runnable: Some(true),
            ..carrick_files::Change::default()
        };
        assert_eq!(saw, Some((false, 0)), "no entry is left");
        let mut saw = None;
        let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            saw = seen.node.map(|node| node.entry.is_some());
            Ok(change)
        };
        file.change(cx.at, by, until, looks)
            .expect("its name has gone, and it's open");
        assert_eq!(saw, Some(false), "no entry is left");
        assert!(cx.attr(&file).expect("it's open").runnable);
        let gone = cx.removes(&file, None);
        assert!(matches!(gone, Err(ChangeEnd::Missing)), "{gone:?}")
    })
}

/// Small and large letters are the same here, as on Windows. And `\u{e9}` is the same as `E`, which is shorter.
fn large(rest: &[u8]) -> Letter {
    match rest {
        [0xc3, 0xa9, ..] => Letter {
            is: u32::from(b'E'),
            long: 2,
        },
        [first, ..] => Letter {
            is: first.to_ascii_uppercase().into(),
            long: 1,
        },
        [] => panic!("nothing is left of this name"),
    }
}
/// A personality asks the tree once and then relies on it. So what it says is what a look-up does, for both kinds of tree.
#[test]
fn a_tree_says_which_names_it_finds() {
    in_the_kernel("memory::a_tree_says_which_names_it_finds", |cx| {
        for (same, finds) in [
            (SameNames::Bytes, Finds::TheExactName),
            (SameNames::Letters(large), Finds::NamesInAnyLetters),
        ] {
            let by = Tally::new(cx.at).expect("there is memory");
            let root = grows_with(cx, by, (NO_LIMIT, same)).expect("there is memory");
            let file = cx.file(&root, "name");
            let by = &Asker::nobody(cx.me);
            let until = Until::default();
            let there = root.ask(cx.at, by, Some(name(b"NAME")), Keeps::File, until, &mut may);
            let does = match there {
                Ok(it) if it.same(&file) => Finds::NamesInAnyLetters,
                Err(ChangeEnd::Missing) => Finds::TheExactName,
                other => panic!("neither: {:?}", other.map(drop)),
            };
            assert_eq!(
                (root.can().finds, does),
                (finds, finds),
                "what it says, and what it does"
            );
        }
    })
}
/// In such a tree each name is there once, however somebody writes it. It stays as it was made, until somebody gives it other letters.
#[test]
fn letters_that_are_the_same() {
    in_the_kernel("memory::letters_that_are_the_same", |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        let same = (NO_LIMIT, SameNames::Letters(large));
        let root = grows_with(cx, by, same).expect("there is memory");
        let file = cx.file(&root, "one\u{e9}");
        for other in ["ONEE", "oneE"] {
            let there = cx.makes(&root, other, NewKind::File);
            assert!(
                matches!(&there, Ok(Made::There(it)) if it.same(&file)),
                "one name in other letters is two: {other}"
            );
        }
        let other = cx.file(&root, "two");
        assert_eq!(cx.names(&root), ["one\u{e9}", "two"], "as they were made");

        // Other letters for the same name. It's never taken by itself, and keeps its place.
        let target = Target {
            stamps: at(5, 6),
            ..to(&root, b"OneE", IfThere::Refuse)
        };
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        root.rename(cx.at, by, Some(name(b"ONEE")), target, until, &mut may_move)
            .expect("its own name isn't taken");
        assert_eq!(changed(cx, &root), 5, "other letters set the folder's time");
        assert_eq!(changed(cx, &file), 6, "other letters set the file's time");
        assert_eq!(
            cx.names(&root),
            ["OneE", "two"],
            "a name gets other letters"
        );
        let taken = cx.renames((&root, "onee"), (&root, "OneE"), IfThere::Refuse);
        assert!(
            matches!(taken, Err(ChangeEnd::Taken)),
            "with the same letters it's as on Linux: {taken:?}"
        );
        let folder = cx.folder(&root, "folder");
        cx.renames((&root, "folder"), (&root, "FOLDER"), IfThere::Replace)
            .expect("its own name isn't taken");
        let called = cx.called(&folder).expect("it's there");
        assert_eq!(&*called.expect("not the root").name, b"FOLDER");

        // Something else gets a name that is there. The new one is written as whoever renames says.
        cx.renames((&root, "two"), (&root, "ONEe"), IfThere::Replace)
            .expect("a file for a file");
        assert_eq!(
            cx.names(&root),
            ["ONEe", "FOLDER"],
            "a replaced name has the new letters"
        );
        assert!(cx.go(&root, "onee").same(&other));
        cx.removes(&other, None).expect("its entry is there");
        cx.removes(&root, Some("Folder")).expect("it's empty");
        assert!(cx.names(&root).is_empty(), "nothing is left");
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
                match cx.makes(&root, &name, kind) {
                    Ok(Made::New(it) | Made::There(it)) => {
                        cx.has_an_attribute_or_none(&it).map_err(file)?
                    }
                    Err(why) => {
                        assert_eq!(cx.names(&root).len(), count, "half a file");
                        return Err(file(why));
                    }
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
