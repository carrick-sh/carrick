//! A layer over an image (plan of 6.6 on #5819). As long as nobody changes anything it says what its image says: `files.rs` asks all of it through one too.
//! Here is what the image hasn't: who keeps a file, names that come and go, and what may not stay behind. What only some orders of two CPUs break is in the
//! model of `carrick-files`.
use super::{
    ABOUT, Cx, Node, at as path, folder_of_links, here, in_the_kernel,
    memory::{self, makes_links},
    one_of_each, packed, root_of,
};
use carrick_files::{
    Asker, Change, ChangeEnd, FileEnd, FileId, HasNames, IfThere, Keeps, Kind, Layers, Limits,
    Made, Mark, MayGetAName, MayWrite, MemoryTrees, Name, New, NewKind, NewLayer, NewNameless,
    NewTimes, NewTree, NoLayer, Note, Notes, OwnerBytes, Refused, SameNames, Seen, SeenNode,
    Stamps, TakesNotes, Target, TreeId, Whose,
};
use carrick_kernel::Secret;
use carrick_ladder::{
    fake_cpu::{Fake, Refuse},
    one_each::own_errands,
};
use carrick_mem::{Pool, Pooled, Ref, Tally, as_dyn};
use carrick_sync::{At, Drain, TreeL, Until};
use carrick_wire::Count;

#[path = "first_open.rs"]
mod first_open;
#[path = "rights.rs"]
mod rights;
#[path = "second_names.rs"]
mod second_names;

static LAYERS: Layers<Fake> = Layers::new();
/// No image has it, and no other tree here.
const ITS_NUMBER: TreeId = TreeId::new(9400);

/// A new empty layer over this tree, which counts for `by`.
pub fn layer(cx: &mut Cx<'_, '_, '_>, below: &Node, by: Ref<Tally<Fake>>) -> Result<Node, NoLayer> {
    let new = NewLayer {
        id: ITS_NUMBER,
        by,
        secret: Secret::new([3, 4]),
    };
    LAYERS.over(cx.at, below, new)
}
/// The same for whoever doesn't ask what it takes.
pub fn over(cx: &mut Cx<'_, '_, '_>, below: &Node) -> Node {
    let by = Tally::new(cx.at).expect("there is memory");
    layer(cx, below, by).expect("nobody changes an image")
}
fn name(name: &[u8]) -> Name<'_> {
    Name::new(name).expect("a name")
}
fn may(_: &mut At<'_, TreeL>, _: Seen<'_>) -> Result<(), Refused> {
    Ok(())
}
/// How many pieces of the heap are out.
fn pieces() -> u64 {
    taken() - Fake::counts()[Count::PieceBack as usize]
}
/// How many have been taken by now, whatever has come back since.
fn taken() -> u64 {
    Fake::counts()[Count::PieceOut as usize]
}
impl Cx<'_, '_, '_> {
    /// Somebody keeps what has this name, or what they have already.
    pub fn keeps(&mut self, of: &Node, called: Option<&str>) -> Result<Node, ChangeEnd> {
        let by = &Asker::nobody(self.me);
        let called = called.map(|called| name(called.as_bytes()));
        of.ask(self.at, by, called, Keeps::File, Until::default(), &mut may)
    }
    /// What a look sees of it.
    fn sees<R>(&mut self, of: &Node, called: &str, mut f: impl FnMut(SeenNode<'_>) -> R) -> R {
        let (by, until) = (&Asker::nobody(self.me), Until::default());
        let mut is = None;
        let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            is = seen.node.map(&mut f);
            Ok(())
        };
        let called = Some(name(called.as_bytes()));
        let kept = of.ask(self.at, by, called, Keeps::File, until, look);
        kept.expect("it's there");
        is.expect("it's there")
    }
}

/// A note that somebody leaves at a file.
struct Runs;
impl Note for Runs {}
impl Pooled for Runs {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
static RUNS: Pool<Runs> = Pool::new::<Fake>();

/// Whoever finds a file keeps it as long as they go on with it. However often somebody looks something up, nothing is left of that.
#[test]
fn a_look_up_leaves_nothing() {
    in_the_kernel("layer::a_look_up_leaves_nothing", |cx| {
        let image = root_of(&packed(one_of_each));
        let round = |cx: &mut Cx<'_, '_, '_>, root: &Node| {
            for path in ["a", "a/b", "a/b/c", "a/file", "a/link", "a/null", "z"] {
                let there = cx.go(root, path);
                cx.attr(&there).expect("it's there");
            }
            let folder = cx.go(root, "a/b");
            cx.parent(&folder).expect("it's in `a`");
            cx.list(&folder, Mark::FIRST, usize::MAX).expect("one name");
            let nobody = cx.lookup(&folder, b"nobody").expect("a folder");
            assert!(nobody.is_none(), "nobody has that name");
            drop(folder);
            cx.settles()
        };
        // After this, what stays for the machine's life is there.
        let another = over(cx, &image);
        round(cx, &another);
        let root = over(cx, &image);
        let before = pieces();
        for _ in 0..100 {
            round(cx, &root);
            assert_eq!(pieces(), before, "a look-up leaves something behind")
        }
    })
}
/// Somebody has found a file, and then its name goes, as another program removes it or gives the name to a new one. Whoever has found it opens the old one all the
/// same, and hears that it has no name any more. That is so for what the image has and for what is new.
#[test]
fn what_was_found_can_be_opened() {
    in_the_kernel("layer::what_was_found_can_be_opened", |cx| {
        let root = over(cx, &root_of(&packed(one_of_each)));
        let a = cx.go(&root, "a");
        drop(cx.file(&a, "new"));
        for called in ["file", "link", "null", "new"] {
            let found = cx.go(&a, called);
            let before = cx.attr(&found).expect("it's there");
            cx.removes(&a, Some(called)).expect("it's there");
            drop(cx.file(&a, called));
            let now = cx.attr(&found);
            let mut want = before;
            want.links = 0;
            assert_eq!(
                now.ok(),
                Some(want),
                "{called} was found, and nobody can ask about it"
            );
            let opened = cx.keeps(&found, None);
            assert!(opened.is_ok(), "{called} was found, and nobody can open it");
            assert!(!cx.go(&a, called).same(&found), "{called} is a new file")
        }
    })
}
/// Of 2,000 opens as much is left as of 1,000, and that is nothing. Some have left a note, some were refused, and some had the file twice.
#[test]
fn opens_leave_nothing_behind() {
    in_the_kernel("layer::opens_leave_nothing_behind", |cx| {
        const PATHS: [&str; 4] = ["file", "b", "link", "null"];
        let root = over(cx, &root_of(&packed(one_of_each)));
        let folder = cx.go(&root, "a");
        let round = |cx: &mut Cx<'_, '_, '_>, n: usize| {
            let called = PATHS[n % PATHS.len()];
            let note = Ref::new(cx.at, &RUNS, Runs).expect("there is memory");
            let (by, until) = (&Asker::nobody(cx.me), Until::default());
            let mut note = Some(as_dyn!(note, dyn Note));
            let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                let notes = seen.node.and_then(|node| node.notes);
                *notes.expect("it has a place").of(Whose::First) = note.take();
                if n.is_multiple_of(3) {
                    Err(Refused)
                } else {
                    Ok(())
                }
            };
            let called_so = Some(name(called.as_bytes()));
            let kept = folder.ask(cx.at, by, called_so, Keeps::File, until, look);
            assert_eq!(kept.is_err(), n.is_multiple_of(3));
            let again = cx.keeps(&folder, Some(called)).expect("it's there");
            let same = cx.keeps(&again, None).expect("it's open");
            drop((kept, again, same));
            cx.settles()
        };
        let after = |cx: &mut Cx<'_, '_, '_>, rounds| {
            (0..rounds).for_each(|n| round(cx, n));
            pieces()
        };
        let before = after(cx, 1000);
        assert_eq!(after(cx, 1000), before, "pieces stayed behind");
        assert_eq!(RUNS.live(), 0, "a note stayed behind")
    })
}
/// A note is there for whoever comes by any name of that file, until the last one who keeps it has gone. Another container over the same image has files
/// of its own.
#[test]
fn a_note_stays_as_long_as_somebody_has_the_file() {
    in_the_kernel(
        "layer::a_note_stays_as_long_as_somebody_has_the_file",
        |cx| {
            let image = root_of(&packed(|packer| {
                packer
                    .file(&path("/one"), ABOUT, here(b"bytes"))
                    .expect("new");
                packer
                    .same_file(&path("/other"), &path("/one"))
                    .expect("new")
            }));
            let [root, beside] = [(); 2].map(|()| over(cx, &image));
            assert_eq!(root.can().notes, TakesNotes::Yes);
            let note = Ref::new(cx.at, &RUNS, Runs).expect("there is memory");
            let mut note = Some(as_dyn!(note, dyn Note));
            let (by, until) = (&Asker::nobody(cx.me), Until::default());
            let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                let node = seen.node.expect("it's there");
                let notes = node.notes.expect("it has a place for them");
                *notes.of(Whose::Second) = note.take();
                Ok(())
            };
            let first = root.ask(
                cx.at,
                by,
                Some(name(b"one")),
                Keeps::FileAndName,
                until,
                look,
            );
            let first = first.expect("it's there");
            let second = cx.keeps(&root, Some("other")).expect("it's there");
            assert!(first.same(&second), "one file by two names");
            assert!(cx.go(&root, "other").same(&first), "a look-up finds it");
            let has_one = |cx: &mut Cx<'_, '_, '_>, root: &Node| {
                cx.sees(root, "one", |node| {
                    let notes = node.notes.expect("it has a place for them");
                    assert!(notes.of(Whose::First).is_none(), "the other one's");
                    notes.of(Whose::Second).is_some()
                })
            };
            assert!(has_one(cx, &root));
            assert!(!has_one(cx, &beside), "another container sees the note");
            drop(first);
            cx.settles();
            assert!(has_one(cx, &root), "somebody still has the file");
            drop(second);
            cx.settles();
            assert!(!has_one(cx, &root), "nobody has the file any more");
            assert_eq!(RUNS.live(), 0)
        },
    )
}
/// A note is at one file and at no other. Whoever has that file open sees it, and who asks for it once more keeps it as the first one did.
#[test]
fn each_file_has_its_own_note() {
    in_the_kernel("layer::each_file_has_its_own_note", |cx| {
        let root = over(cx, &root_of(&packed(one_of_each)));
        let folder = cx.go(&root, "a");
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let note = Ref::new(cx.at, &RUNS, Runs).expect("there is memory");
        let mut note = Some(as_dyn!(note, dyn Note));
        let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            let notes = seen.node.and_then(|node| node.notes);
            *notes.expect("it has a place").of(Whose::First) = note.take();
            Ok(())
        };
        let called = Some(name(b"file"));
        let first = folder.ask(cx.at, by, called, Keeps::File, until, look);
        let first = first.expect("it's there");
        let has_one =
            |node: SeenNode<'_>| (node.notes).is_some_and(|notes| notes.of(Whose::First).is_some());
        for other in ["b", "link", "null"] {
            assert!(
                !cx.sees(&folder, other, has_one),
                "another file has the note"
            )
        }
        let mut sees_it = false;
        let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            sees_it = seen.node.is_some_and(has_one);
            Ok(())
        };
        let again = first.ask(cx.at, by, None, Keeps::File, until, look);
        let again = again.expect("it's open");
        assert!(sees_it, "whoever has it open sees the note");
        drop(first);
        cx.settles();
        let is_there = cx.sees(&folder, "file", has_one);
        assert!(is_there, "who asked once more keeps it too");
        drop(again);
        cx.settles();
        assert_eq!(RUNS.live(), 0)
    })
}
/// By a folder's owner and rights a personality decides who may open or remove a name there. So a look sees that one, and a name that isn't there is
/// missing and nothing else.
#[test]
fn a_look_sees_the_folder() {
    in_the_kernel("layer::a_look_sees_the_folder", |cx| {
        let root = over(cx, &root_of(&packed(one_of_each)));
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        for (path, called) in [("a", "file"), ("a", "b"), ("a/b", "c")] {
            let folder = cx.go(&root, path);
            let want = cx.attr(&folder).expect("it's whole");
            assert_eq!(want.id.tree, ITS_NUMBER);
            let mut its = None;
            let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                its = seen.folder.copied();
                Ok(())
            };
            let called = Some(name(called.as_bytes()));
            let kept = folder.ask(cx.at, by, called, Keeps::File, until, look);
            kept.expect("it's there");
            assert_eq!(its, Some(want), "the folder that a look sees");
            let no = cx.keeps(&folder, Some("nobody")).map(drop);
            assert!(
                matches!(no, Err(ChangeEnd::Missing)),
                "nobody has that name: {no:?}"
            )
        }
    })
}
/// A file is the same whether it's open or only looked up. Its tree is the layer, and all else that a look sees is the image's.
#[test]
fn what_is_kept_is_what_was_looked_up() {
    in_the_kernel("layer::what_is_kept_is_what_was_looked_up", |cx| {
        let image = root_of(&packed(one_of_each));
        let root = over(cx, &image);
        let (folder, below) = (cx.go(&root, "a"), cx.go(&image, "a"));
        for called in ["b", "file", "link", "null"] {
            let found = cx.go(&folder, called);
            let kept = cx.keeps(&folder, Some(called)).expect("it's there");
            assert!(found.same(&kept) && kept.same(&found), "{called}");
            assert_eq!(found.id(), kept.id());
            let want = cx.go(&below, called);
            let nr = want.id().nr;
            let id = FileId {
                tree: ITS_NUMBER,
                nr,
            };
            assert_eq!(kept.id(), id, "a container has a tree of its own");
            assert!(!kept.same(&want), "it's in another tree");
            let mut want = cx.attr(&want).expect("it's whole");
            want.id = id;
            assert_eq!(cx.attr(&kept).expect("it's whole"), want);
            cx.sees(&folder, called, |node| {
                assert_eq!(*node.attr, want, "what a look sees");
                assert_eq!(node.names == HasNames::Yes, want.kind == Kind::Folder);
                assert!(node.entry.is_some(), "its name can go")
            })
        }
        // What is open leads on as what is only a number does.
        let open = cx.keeps(&folder, Some("b")).expect("it's there");
        assert!(cx.go(&open, "c").same(&cx.go(&root, "a/b/c")));
        assert!(cx.parent(&open).expect("a folder").same(&folder));
        let file = cx.keeps(&folder, Some("file")).expect("it's there");
        assert_eq!(cx.look_at(&file, 5, 9).expect("a file"), b"bytes");
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let pages = file.object(cx.at, by, MayWrite::No, until);
        assert!(pages.is_ok(), "the image's own pages");
        let pages = open.object(cx.at, by, MayWrite::No, until);
        let is_other = matches!(pages, Err(ChangeEnd::File(FileEnd::OtherKind)));
        assert!(is_other, "a folder has none")
    })
}
/// What isn't built yet says what the image says.
#[test]
fn all_other_changes_are_still_to_come() {
    in_the_kernel("layer::all_other_changes_are_still_to_come", |cx| {
        let root = over(cx, &root_of(&packed(one_of_each)));
        let folder = cx.keeps(&root, Some("a")).expect("it's there");
        let file = cx.keeps(&folder, Some("file")).expect("it's there");
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let stamps = Stamps::default();
        let to = || Target {
            folder: &folder,
            name: name(b"new"),
            there: IfThere::Replace,
            stamps,
        };
        let nameless = NewNameless {
            runnable: false,
            owner: OwnerBytes::ZERO,
            times: NewTimes::default(),
            later: MayGetAName::Yes,
        };
        let called = Some(name(b"file"));
        let all = [
            (folder.make_nameless(cx.at, by, nameless, until, &mut may)).map(drop),
            folder.rename(cx.at, by, called, to(), until, &mut |_, _| Ok(())),
        ];
        for (which, end) in all.into_iter().enumerate() {
            assert!(
                matches!(end, Err(ChangeEnd::ReadOnly)),
                "change {which}: {end:?}"
            )
        }
        assert_eq!(cx.look_at(&file, 0, 99).expect("a file"), b"some bytes")
    })
}
/// What lies below has to stay as it is for ever.
#[test]
fn a_layer_lies_over_what_nobody_changes() {
    static TREES: MemoryTrees<Fake> = MemoryTrees::new();
    in_the_kernel("layer::a_layer_lies_over_what_nobody_changes", |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        let new = NewTree {
            id: TreeId::new(9401),
            limits: Limits {
                files: None,
                bytes: None,
            },
            by: by.clone(),
            secret: Secret::new([1, 2]),
            same: SameNames::Bytes,
            owner: (Whose::First, OwnerBytes::ZERO),
            times: NewTimes::default(),
        };
        let tree = TREES.grow(cx.at, new).expect("there is memory");
        let no = layer(cx, &tree, by.clone()).map(drop);
        assert!(
            matches!(no, Err(NoLayer::NotFrozen)),
            "somebody can change what is below: {no:?}"
        );
        // Another layer neither, because it has notes.
        let root = over(cx, &root_of(&packed(one_of_each)));
        let no = layer(cx, &root, by).map(drop);
        assert!(matches!(no, Err(NoLayer::NotFrozen)), "{no:?}")
    })
}
/// Whoever keeps a file pays for it, and an open file keeps its layer. With the last one all of it has gone.
#[test]
fn an_open_file_counts_and_keeps_its_layer() {
    in_the_kernel("layer::an_open_file_counts_and_keeps_its_layer", |cx| {
        const MANY: usize = 200;
        let image = root_of(&packed(one_of_each));
        // So that what stays for the machine's life is there already.
        drop(over(cx, &image));
        cx.settles();
        let before = pieces();
        let by = Tally::new(cx.at).expect("there is memory");
        let root = layer(cx, &image, by.clone()).expect("nobody changes an image");
        assert_eq!(by.held().0, 0, "nobody has a file yet");
        let all: Vec<_> = (0..MANY)
            .map(|_| cx.keeps(&root, Some("a")).expect("it's there"))
            .collect();
        let [theirs, record] = Layers::<Fake>::AN_OPEN_FILE;
        // A record has at least the number of its file, two notes and a count.
        assert!(record >= size_of::<(u64, Notes, u32)>());
        assert!(theirs >= size_of::<(u64, Ref<Tally<Fake>>)>());
        let (held, all_bytes) = (by.held().0, MANY * (theirs + record));
        assert_eq!(held, all_bytes.div_ceil(4096), "{MANY} opens count");
        drop(root);
        cx.settles();
        assert!(
            cx.attr(&all[0]).is_ok() && cx.lookup(&all[0], b"b").is_ok(),
            "an open file keeps its layer"
        );
        drop(all);
        cx.settles();
        assert_eq!(by.held().0, 0, "nobody has a file any more");
        drop(by);
        cx.settles();
        assert_eq!(pieces(), before, "pieces stayed behind")
    })
}
/// Each request for memory finds none, one after the other. Then nobody has the file, and nothing stays behind.
#[test]
fn without_memory_nobody_keeps_a_file() {
    in_the_kernel("layer::without_memory_nobody_keeps_a_file", |cx| {
        let image = root_of(&packed(one_of_each));
        drop(over(cx, &image));
        cx.settles();
        let before = pieces();
        let round = |cx: &mut Cx<'_, '_, '_>| -> Result<(), ChangeEnd> {
            // Many of each, because a page that has pieces to spare serves a few without a request.
            let mut all = Vec::new();
            for _ in 0..40 {
                let by = Tally::new(cx.at).map_err(FileEnd::from)?;
                let root = layer(cx, &image, by).map_err(|why| match why {
                    NoLayer::Memory(why) => ChangeEnd::from(FileEnd::from(why)),
                    NoLayer::NotFrozen => panic!("nobody changes an image"),
                })?;
                for path in ["a", "a/b", "a/b/c", "a/file", "z"] {
                    let mut there = root.clone();
                    for called in path.split('/') {
                        let found = cx.lookup(&there, called.as_bytes())?;
                        there = found.expect("it's there")
                    }
                    all.push(cx.keeps(&there, None)?)
                }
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
/// However many files somebody keeps, a hold goes over the records a few times at most.
#[test]
fn a_hold_is_short() {
    in_the_kernel("layer::a_hold_is_short", |cx| {
        const MANY: u32 = if cfg!(miri) { 64 } else { 4096 };
        /// A map with so many levels has more than 2^32 entries: it's never higher than 1.44 times the logarithm.
        const HIGHEST: u64 = 47;
        let names: Vec<_> = (0..MANY).map(|n| n.to_string()).collect();
        let image = packed(|packer| folder_of_links(packer, "/f", &names));
        let root = over(cx, &root_of(&image));
        let folder = cx.go(&root, "f");
        let all: Vec<_> = (names.iter())
            .map(|name| cx.keeps(&folder, Some(name)).expect("it's there"))
            .collect();
        let steps = (names.iter().zip(&all)).map(|(name, open)| {
            let (_, steps) = Fake::longest_hold(|| {
                cx.keeps(open, None).expect("it's open");
                cx.keeps(&folder, Some(name)).expect("it's there");
                cx.settles()
            });
            steps
        });
        let steps = steps.max().expect("there are some");
        let levels = u64::from(MANY.ilog2());
        let at_most = (steps * HIGHEST).div_ceil(levels);
        println!("{steps} steps with {MANY} files, and never more than {at_most}");
        assert!(
            at_most <= carrick_mem::STEPS_IN_ONE_HOLD.into(),
            "{at_most}"
        )
    })
}

/// The names of one folder, in the order of the list.
fn names_of(cx: &mut Cx<'_, '_, '_>, root: &Node, path: &str) -> Vec<String> {
    let folder = cx.go(root, path);
    cx.names(&folder)
}
/// Bare: what a tree says of how many files it has.
fn files_in(cx: &mut Cx<'_, '_, '_>, root: &Node) -> u64 {
    let by = &Asker::nobody(cx.me);
    let size = root.whole_tree(cx.at, by, Until::default());
    size.expect("it isn't damaged").files
}
fn links(cx: &mut Cx<'_, '_, '_>, of: &Node) -> u32 {
    cx.attr(of).expect("it's there").links
}
fn is_gone<T>(end: &Result<T, FileEnd>) -> bool {
    matches!(end, Err(FileEnd::Gone))
}
/// Files and folders are made and removed, those of the image too. The image and another container over it have what they had.
#[test]
fn names_come_and_go_in_a_layer() {
    in_the_kernel("layer::names_come_and_go_in_a_layer", |cx| {
        let image = root_of(&packed(one_of_each));
        let [root, beside] = [(); 2].map(|()| over(cx, &image));
        let before = files_in(cx, &root);
        let a = cx.go(&root, "a");
        // Something new comes behind the image's names, and has a number that the image hasn't.
        let new = cx.file(&a, "0");
        assert_eq!(names_of(cx, &root, "a"), ["b", "file", "link", "null", "0"]);
        assert!(new.same(&cx.go(&a, "0")) && new.id().tree == ITS_NUMBER);
        assert!(new.id().nr > before, "a number of the image's");
        let attr = cx.attr(&new).expect("it's there");
        assert_eq!((attr.kind, attr.size, attr.links), (Kind::File, 0, 1));
        assert_eq!(cx.look_at(&new, 0, 9).expect("a file"), b"");
        let device = cx.has(&a, "device", NewKind::Special);
        let attr = cx.attr(&device).expect("it's there");
        assert_eq!((attr.kind, attr.links), (Kind::Special, 1), "a device");
        cx.removes(&a, Some("device")).expect("it's there");
        // What is there is opened.
        let there = cx.makes(&a, "file", NewKind::File);
        let Ok(Made::There(open)) = there else {
            panic!("the image has that name")
        };
        let looked = cx.go(&a, "file");
        assert!(open.same(&looked));
        // It goes. Who has it open still has it, and so does who has found it by its name.
        cx.removes(&a, Some("file")).expect("it's there");
        assert_eq!(names_of(cx, &root, "a"), ["b", "link", "null", "0"]);
        assert!(cx.lookup(&a, b"file").expect("a folder").is_none());
        assert_eq!([links(cx, &looked), links(cx, &open)], [0, 0]);
        assert_eq!(cx.look_at(&open, 5, 9).expect("it's open"), b"bytes");
        let no = cx.removes(&a, Some("file"));
        assert!(matches!(no, Err(ChangeEnd::Missing)), "{no:?}");
        // It comes again, and is another file at the end of the list.
        let again = cx.file(&a, "file");
        assert!(!again.same(&open));
        assert_eq!(names_of(cx, &root, "a"), ["b", "link", "null", "0", "file"]);
        cx.removes(&a, Some("file")).expect("it's there");
        cx.removes(&new, None)
            .expect("by the entry that it was opened by");
        assert_eq!(names_of(cx, &root, "a"), ["b", "link", "null"]);
        // A folder goes only when it's empty, and a new one has nothing of the old one.
        let b = cx.keeps(&a, Some("b")).expect("it's there");
        let full = cx.removes(&a, Some("b"));
        assert!(matches!(full, Err(ChangeEnd::NotEmpty)), "{full:?}");
        cx.removes(&b, Some("c")).expect("it's empty");
        assert_eq!((links(cx, &b), links(cx, &a)), (2, 3));
        cx.removes(&a, Some("b")).expect("it's empty by now");
        assert_eq!((links(cx, &b), links(cx, &a)), (0, 2));
        let end = cx.makes(&b, "late", NewKind::File).map(drop);
        assert!(matches!(end, Err(ChangeEnd::FolderGone)), "{end:?}");
        let new = cx.folder(&a, "b");
        assert!(cx.names(&new).is_empty(), "what the image had");
        assert!(cx.lookup(&new, b"c").expect("a folder").is_none());
        assert!(cx.parent(&new).expect("it's in `a`").same(&a));
        assert_eq!(links(cx, &a), 3);
        let inside = cx.file(&new, "inside");
        let end = cx.makes(&inside, "x", NewKind::File).map(drop);
        assert!(matches!(end, Err(ChangeEnd::NoFolder)), "{end:?}");
        // Gone are `file`, `b` and `c`. `b` and `inside` are new.
        drop((open, looked, b));
        cx.settles();
        assert_eq!(files_in(cx, &root), before - 3 + 2);
        for other in [&image, &beside] {
            assert_eq!(names_of(cx, other, "a"), ["b", "file", "link", "null"]);
            assert_eq!(names_of(cx, other, "a/b"), ["c"]);
            let file = cx.go(other, "a/file");
            assert_eq!(cx.look_at(&file, 0, 99).expect("a file"), b"some bytes")
        }
    })
}
/// The same as in a tree in memory.
#[test]
fn a_link_leads_somewhere() {
    in_the_kernel("layer::a_link_leads_somewhere", |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        let image = root_of(&packed(one_of_each));
        let root = layer(cx, &image, by.clone()).expect("nobody changes an image");
        makes_links(cx, root, &by)
    })
}
/// A file of the image has two names, and one of them goes. It's the same file by the other one, and says that it has one name now.
#[test]
fn a_file_loses_one_of_two_names() {
    in_the_kernel("layer::a_file_loses_one_of_two_names", |cx| {
        let image = root_of(&packed(|packer| {
            let one = path("/one");
            packer.file(&one, ABOUT, here(b"bytes")).expect("new");
            packer.same_file(&path("/other"), &one).expect("new")
        }));
        let root = over(cx, &image);
        let other = cx.go(&root, "other");
        assert_eq!(links(cx, &other), 2);
        let all = files_in(cx, &root);
        cx.removes(&root, Some("one")).expect("it's there");
        assert_eq!(links(cx, &other), 1);
        assert_eq!(files_in(cx, &root), all, "the file is still there");
        assert!(cx.go(&root, "other").same(&other));
        assert!(cx.names(&root).contains(&"other".to_owned()));
        assert!(!cx.names(&root).contains(&"one".to_owned()));
        cx.removes(&root, Some("other")).expect("it's there");
        assert_eq!(links(cx, &other), 0, "both names have gone");
        assert_eq!(files_in(cx, &root), all - 1);
        assert!(!cx.names(&root).contains(&"other".to_owned()))
    })
}
/// An open file says where its name is, one of the image as one of the layer's own. Once the name has gone it says so, also if another file has it or if the
/// folder has gone too. Whoever has found a file by its name hears the same.
#[test]
fn an_open_file_knows_its_name() {
    in_the_kernel("layer::an_open_file_knows_its_name", |cx| {
        let root = over(cx, &root_of(&packed(one_of_each)));
        let a = cx.go(&root, "a");
        drop(cx.file(&a, "new"));
        for called in ["file", "new"] {
            let looked = cx.go(&a, called);
            let open = cx.keeps(&a, Some(called)).expect("it's there");
            for it in [&looked, &open] {
                let is = cx.called(it).expect("a file knows what it's called");
                let is = is.expect("it isn't the root");
                assert!(is.above.same(&a) && *is.name == *called.as_bytes())
            }
            cx.removes(&a, Some(called)).expect("it's there");
            for it in [&looked, &open] {
                assert!(is_gone(&cx.called(it)), "{called} has gone")
            }
            drop(cx.file(&a, called));
            assert!(is_gone(&cx.called(&open)), "another one is {called}")
        }
        let b = cx.keeps(&a, Some("b")).expect("it's there");
        let c = cx.keeps(&b, Some("c")).expect("it's there");
        for (folder, of) in [(&c, &b), (&b, &a)] {
            let is = cx.called(folder).expect("it's there").expect("no root");
            assert!(is.above.same(of))
        }
        let inside = cx.file(&b, "inside");
        let inside = cx.keeps(&b, Some("inside")).map(|open| (open, inside));
        let (open, _) = inside.expect("it's there");
        for (folder, called) in [(&b, "inside"), (&b, "c"), (&a, "b")] {
            cx.removes(folder, Some(called)).expect("it's there")
        }
        assert!(is_gone(&cx.called(&open)), "its folder has gone too")
    })
}
/// A file of the image has two names, and the layer has one of its own. A look sees the name of the very entry that is meant, also if an open file is removed.
#[test]
fn a_look_shows_the_name_of_its_entry() {
    in_the_kernel("layer::a_look_shows_the_name_of_its_entry", |cx| {
        let owned = |name: Option<Name<'_>>| name.map(|it| it.bytes().escape_ascii().to_string());
        let image = root_of(&packed(|packer| {
            let one = path("/one");
            packer.file(&one, ABOUT, here(b"bytes")).expect("new");
            packer.same_file(&path("/other"), &one).expect("new")
        }));
        let root = over(cx, &image);
        drop(cx.file(&root, "new"));
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        for called in ["one", "other", "new"] {
            let is = Some(called.to_owned());
            let saw = cx.sees(&root, called, |node| owned(node.name));
            assert_eq!(saw, is, "the name of this entry");
            let open = cx.keeps(&root, Some(called)).expect("it's there");
            let mut saw = Vec::new();
            let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                saw.push(seen.node.and_then(|node| owned(node.name)));
                Ok(())
            };
            open.ask(cx.at, by, None, Keeps::File, until, look)
                .expect("it's open");
            let change = &mut |at: &mut At<'_, TreeL>, seen: Seen<'_>| {
                look(at, seen)?;
                Ok(Change::default())
            };
            open.change(cx.at, by, until, change).expect("it's there");
            open.remove(cx.at, by, (None, memory::at(20, 30)), until, look)
                .expect("it's there");
            open.ask(cx.at, by, None, Keeps::File, until, look)
                .expect("it's open");
            let all = [is.clone(), is.clone(), is, None];
            assert_eq!(saw, all, "before, as it changes, as it goes, and then")
        }
    })
}
/// Somebody has a file of the image open. Its name goes, and then its folder, which takes along that the name has gone. By the entry nobody finds it all the
/// same.
#[test]
fn an_entry_goes_before_its_folder() {
    in_the_kernel("layer::an_entry_goes_before_its_folder", |cx| {
        let root = over(cx, &root_of(&packed(one_of_each)));
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let (a, b) = (cx.go(&root, "a"), cx.go(&root, "a/b"));
        let c = Some(name(b"c"));
        let open = b.ask(cx.at, by, c, Keeps::FileAndName, until, &mut may);
        let open = open.expect("it's there");
        cx.removes(&b, Some("c")).expect("it's there");
        cx.removes(&a, Some("b")).expect("it's empty");
        let all = files_in(cx, &root);
        let mut entry = None;
        let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            entry = seen.node.and_then(|node| node.entry);
            Ok(())
        };
        let again = open.ask(cx.at, by, None, Keeps::FileAndName, until, look);
        drop(again.expect("somebody has it"));
        assert_eq!(entry, None, "its entry is there again");
        let now = open.remove_now(&mut cx.at.lend(), Whose::First, Stamps::default(), &mut may);
        for no in [now, cx.removes(&open, None)] {
            assert!(
                matches!(no, Err(ChangeEnd::Missing)),
                "its entry is there again: {no:?}"
            )
        }
        assert_eq!(files_in(cx, &root), all, "how many files there are")
    })
}
/// Somebody works in a folder of the image that goes, and then those above it go too. `..` still leads up, one after the other.
#[test]
fn the_way_up_out_of_folders_that_have_gone() {
    in_the_kernel("layer::the_way_up_out_of_folders_that_have_gone", |cx| {
        let image = root_of(&packed(one_of_each));
        // After the first time, what stays for the machine's life is there.
        let [first, second] = [(); 2].map(|()| {
            let root = over(cx, &image);
            goes_up_from_what_has_gone(cx, root);
            cx.settles();
            pieces()
        });
        assert_eq!(first, second, "pieces stayed behind")
    })
}
fn goes_up_from_what_has_gone(cx: &mut Cx<'_, '_, '_>, root: Node) {
    let a = cx.go(&root, "a");
    for called in ["file", "link", "null"] {
        cx.removes(&a, Some(called)).expect("it's there")
    }
    let b = cx.go(&a, "b");
    let stands = cx.keeps(&b, Some("c")).expect("it's there");
    let (nr_of_a, nr_of_b) = (a.id(), b.id());
    let called = cx.called(&stands).expect("it's there");
    let number = called.expect("it isn't the root").above;
    cx.removes(&stands, None).expect("it's empty");
    cx.removes(&a, Some("b")).expect("it's empty");
    cx.removes(&root, Some("a")).expect("it's empty");
    cx.settles();
    let above = cx.parent(&stands).expect("where it was");
    assert_eq!(above.id(), nr_of_b);
    let above = cx.parent(&above).expect("where that one was");
    assert_eq!(above.id(), nr_of_a);
    assert!(cx.parent(&above).expect("that one is there").same(&root));
    assert!(is_gone(&cx.parent(&number)), "a mere number leads nowhere");
    let after = cx.names(&root);
    assert!(!after.contains(&"a".to_owned()));
}
/// Of 2,000 rounds as much is left as of 1,000. In each of them names come and go, in folders of the image and in new ones, while somebody has them open.
#[test]
fn names_leave_nothing_behind() {
    in_the_kernel("layer::names_leave_nothing_behind", |cx| {
        let image = root_of(&packed(one_of_each));
        let by = Tally::new(cx.at).expect("there is memory");
        let root = layer(cx, &image, by.clone()).expect("nobody changes an image");
        let round = |cx: &mut Cx<'_, '_, '_>| {
            let a = cx.go(&root, "a");
            let folder = cx.folder(&a, "new");
            let file = cx.file(&folder, "file");
            cx.removes(&file, None).expect("it's there");
            let deep = cx.folder(&folder, "deep");
            cx.removes(&folder, Some("deep")).expect("it's empty");
            cx.removes(&folder, None).expect("it's empty by now");
            drop((file, folder));
            cx.parent(&deep).expect("somebody has it");
            // The first time it's the image's, and then the one of the round before.
            cx.removes(&a, Some("file")).expect("it's there");
            cx.file(&a, "file");
            drop(deep);
            cx.settles()
        };
        let after = |cx: &mut Cx<'_, '_, '_>, rounds| {
            (0..rounds).for_each(|_| round(cx));
            (pieces(), by.held().0)
        };
        let rounds = if cfg!(miri) { 20 } else { 1000 };
        let before = after(cx, rounds);
        assert_eq!(after(cx, rounds), before, "pieces stayed behind");
        assert_eq!(names_of(cx, &root, "a"), ["b", "link", "null", "file"])
    })
}
/// Each request for memory finds none, one after the other. Then no name has come or gone, and nothing stays behind.
#[test]
fn without_memory_no_name_changes() {
    in_the_kernel("layer::without_memory_no_name_changes", |cx| {
        let many: Vec<_> = (0..20).map(|n| n.to_string()).collect();
        let image = root_of(&packed(|packer| {
            folder_of_links(packer, "/f", &many);
            for n in &many {
                packer
                    .folder(&path(&format!("/f/d{n}")), ABOUT)
                    .expect("new")
            }
        }));
        drop(over(cx, &image));
        cx.settles();
        let before = pieces();
        let round = |cx: &mut Cx<'_, '_, '_>| -> Result<(), ChangeEnd> {
            let by = Tally::new(cx.at).map_err(FileEnd::from)?;
            let root = layer(cx, &image, by).map_err(|why| match why {
                NoLayer::Memory(why) => ChangeEnd::from(FileEnd::from(why)),
                NoLayer::NotFrozen => panic!("nobody changes an image"),
            })?;
            let folder = cx.go(&root, "f");
            for n in &many {
                let (dir, new) = (format!("d{n}"), format!("new{n}"));
                // Each of these changes the folder by one name, or not at all.
                type Step<'a> = &'a dyn Fn(&mut Cx<'_, '_, '_>) -> Result<(), ChangeEnd>;
                let second = format!("second{n}");
                let steps: [Step<'_>; 7] = [
                    &|cx| {
                        let file = cx.keeps(&folder, Some(n))?;
                        cx.links(&file, (&folder, &second))
                    },
                    &|cx| cx.makes(&folder, &new, NewKind::Folder).map(drop),
                    &|cx| cx.removes(&folder, Some(n)),
                    &|cx| cx.makes(&folder, n, NewKind::File).map(drop),
                    &|cx| cx.removes(&folder, Some(&dir)),
                    &|cx| cx.removes(&folder, Some(&new)),
                    &|cx| cx.removes(&folder, Some(&second)),
                ];
                for step in steps {
                    let was = cx.names(&folder).len();
                    let done = step(cx);
                    let is = cx.names(&folder).len();
                    assert_eq!(was.abs_diff(is), usize::from(done.is_ok()), "half a change");
                    done?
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
/// As a program ends, there is no memory to ask for. So whoever keeps a file and its name has all that it takes, also for "gone". The name can go only once.
#[test]
fn a_name_goes_at_a_drain_point() {
    in_the_kernel("layer::a_name_goes_at_a_drain_point", |cx| {
        let root = over(cx, &root_of(&packed(one_of_each)));
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let a = cx.go(&root, "a");
        cx.file(&a, "new");
        cx.removes(&a, Some("link")).expect("it's there");
        cx.file(&a, "link");
        for called in ["new", "link", "file", "null"] {
            let asks = Some(name(called.as_bytes()));
            let first = a.ask(cx.at, by, asks, Keeps::File, until, &mut may);
            let first = first.expect("it's there");
            // Only now they say that they want to remove it.
            let kept = first.ask(cx.at, by, None, Keeps::FileAndName, until, &mut may);
            let kept = kept.expect("it's open");
            let goes = |cx: &mut Cx<'_, '_, '_>, look: &mut carrick_files::Look<'_>| {
                let stamps = Stamps::default();
                let mut at = cx.at.lend();
                let what = || kept.remove_now(&mut at, Whose::First, stamps, look);
                let (done, asked) = Refuse::nothing(what);
                assert_eq!(asked, 0, "{called} asks for memory");
                done
            };
            goes(cx, &mut may).expect("its name is there");
            assert!(
                cx.lookup(&a, called.as_bytes())
                    .expect("a folder")
                    .is_none()
            );
            let twice = goes(cx, &mut may);
            assert!(matches!(twice, Err(ChangeEnd::Missing)), "{twice:?}");
            let twice = cx.removes(&first, None);
            assert!(matches!(twice, Err(ChangeEnd::Missing)), "{twice:?}")
        }
        assert_eq!(cx.names(&a), ["b"]);
        // By the entry of one that has gone nobody removes the new one.
        let old = cx.keeps(&a, Some("b")).expect("it's there");
        cx.removes(&old, Some("c")).expect("it's empty");
        cx.removes(&old, None).expect("it's empty");
        cx.folder(&a, "b");
        let no = cx.removes(&old, None);
        assert!(matches!(no, Err(ChangeEnd::Missing)), "{no:?}");
        assert_eq!(cx.names(&a), ["b"])
    })
}
/// A look sees the folder and the numbers of what comes, and whether there are names in what goes. If it says no, nothing has happened. Otherwise the folder and
/// the file get the times that somebody gives them.
#[test]
fn a_look_decides_over_a_name() {
    in_the_kernel("layer::a_look_decides_over_a_name", |cx| {
        let root = over(cx, &root_of(&packed(one_of_each)));
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let a = cx.go(&root, "a");
        let was = cx.attr(&a).expect("it's there");
        let mut heard = Vec::new();
        let theirs = OwnerBytes::of(&[7_u64, 8, 9]);
        for says in [Err(Refused), Ok(())] {
            let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                assert_eq!(seen.folder, Some(&was), "the folder");
                assert!(seen.node.is_none());
                let new = seen.new.expect("nobody has the name");
                assert_eq!(*new.owner, OwnerBytes::ZERO, "whose it was to be");
                *new.owner = theirs;
                heard.push((new.file, new.entry));
                says
            };
            let new = New {
                stamps: memory::at(20, 30),
                ..memory::new(b"new", NewKind::Folder)
            };
            let made = a.make(cx.at, by, new, until, look).map(drop);
            assert_eq!(made.is_ok(), says.is_ok());
            assert_eq!(cx.names(&a).len(), 4 + usize::from(says.is_ok()))
        }
        let new = cx.keeps(&a, Some("new")).expect("it's there");
        let [refused, made] = heard[..] else {
            panic!("how often a look heard numbers: {heard:?}")
        };
        assert_eq!(made.0, new.id(), "what the look heard");
        assert_ne!(refused.0, made.0, "nobody gets its number after a no");
        assert_eq!(refused.1, made.1);
        let its = cx.attr(&new).expect("it's there");
        assert_eq!(its.owner, theirs, "whose the look made it");
        let changed =
            |cx: &mut Cx<'_, '_, '_>, of: &Node| cx.attr(of).expect("it's there").times.changed.0;
        assert_eq!((changed(cx, &a), changed(cx, &new)), (20, 30));
        cx.file(&new, "inside");
        for (called, full) in [("new", true), ("b", true), ("file", false)] {
            let kept = cx.keeps(&a, Some(called)).expect("it's there");
            for says in [Err(Refused), Ok(())] {
                let mut saw = None;
                let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                    saw = seen.node.map(|node| node.names == HasNames::Yes);
                    says
                };
                let what = (Some(name(called.as_bytes())), memory::at(40, 50));
                let done = a.remove(cx.at, by, what, until, look);
                assert_eq!(saw, Some(full), "what a look sees of {called}");
                match says {
                    Err(Refused) => assert!(matches!(done, Err(ChangeEnd::Refused(Refused)))),
                    Ok(()) if full => assert!(matches!(done, Err(ChangeEnd::NotEmpty))),
                    Ok(()) => done.expect("nobody is in the way"),
                }
            }
            let times = (changed(cx, &a), changed(cx, &kept));
            assert_eq!(times == (40, 50), !full, "{called}: {times:?}")
        }
    })
}
/// The container pays for each new name and for each that has gone, also for a long one. When the layer has gone, it pays for nothing.
#[test]
fn names_count_for_the_container() {
    in_the_kernel("layer::names_count_for_the_container", |cx| {
        const MANY: usize = 200;
        let names: Vec<_> = (0..MANY).map(|n| format!("{n:0>200}")).collect();
        let image = root_of(&packed(|packer| folder_of_links(packer, "/f", &names)));
        let by = Tally::new(cx.at).expect("there is memory");
        let root = layer(cx, &image, by.clone()).expect("nobody changes an image");
        let held = |cx: &mut Cx<'_, '_, '_>| {
            cx.settles();
            by.held().0
        };
        names.iter().for_each(|name| drop(cx.file(&root, name)));
        let made = held(cx);
        assert!(made >= MANY * 300 / 4096, "{MANY} new files: {made} pages");
        for name in &names {
            cx.removes(&root, Some(name)).expect("it's there")
        }
        // What the root has of its own stays.
        assert!(held(cx) <= 1, "they have gone");
        let folder = cx.go(&root, "f");
        for name in &names {
            cx.removes(&folder, Some(name)).expect("it's there")
        }
        let gone = held(cx);
        assert!(
            gone >= MANY * 250 / 4096,
            "{MANY} names have gone: {gone} pages"
        );
        cx.removes(&root, Some("f")).expect("it's empty");
        // Nobody works in it any more.
        drop(folder);
        // Of each only that the file has gone is left.
        assert!(held(cx) <= gone / 4, "the folder has gone");
        drop(root);
        assert_eq!(held(cx), 0, "the layer has gone")
    })
}
/// Each record of the layer's own counts, whatever it's for.
#[test]
fn each_record_counts_for_the_container() {
    in_the_kernel("layer::each_record_counts_for_the_container", |cx| {
        const MANY: usize = 256;
        let names: Vec<_> = (0..MANY).map(|n| format!("{n:0>4}")).collect();
        let image = root_of(&packed(|packer| folder_of_links(packer, "/f", &names)));
        let by = Tally::new(cx.at).expect("there is memory");
        let root = layer(cx, &image, by.clone()).expect("nobody changes an image");
        let folder = cx.go(&root, "f");
        // What the two folders have for themselves comes with their first change.
        for folder in [&root, &folder] {
            drop(cx.file(folder, "first"))
        }
        let is_right = |cx: &mut Cx<'_, '_, '_>, what: &str, each: usize, before: usize| {
            cx.settles();
            let more = by.held().0 - before;
            let all = (MANY * each).div_ceil(4096);
            assert!(
                more.abs_diff(all) <= 1,
                "{MANY} {what} count: {more} pages, and not {all}"
            )
        };
        let a_name = Layers::<Fake>::A_NAME + 4;
        let [file, a_folder, gone, later] = Layers::<Fake>::RECORDS;
        let before = by.held().0;
        names.iter().for_each(|name| drop(cx.file(&root, name)));
        is_right(cx, "new files", file + a_name, before);
        for name in &names {
            cx.removes(&root, Some(name)).expect("it's there")
        }
        cx.settles();
        let before = by.held().0;
        names.iter().for_each(|name| drop(cx.folder(&root, name)));
        is_right(cx, "new folders", a_folder + a_name, before);
        for name in &names {
            cx.removes(&root, Some(name)).expect("it's empty")
        }
        cx.settles();
        let (asker, until) = (&Asker::nobody(cx.me), Until::default());
        let before = by.held().0;
        let open: Vec<_> = (names.iter())
            .map(|called| {
                let called = Some(name(called.as_bytes()));
                let keeps = Keeps::FileAndName;
                let open = folder.ask(cx.at, asker, called, keeps, until, &mut may);
                open.expect("it's there")
            })
            .collect();
        let an_open_file: usize = Layers::<Fake>::AN_OPEN_FILE.iter().sum();
        is_right(
            cx,
            "removals for later",
            later + a_name + an_open_file,
            before,
        );
        drop(open);
        cx.settles();
        let before = by.held().0;
        for name in &names {
            cx.removes(&folder, Some(name)).expect("it's there")
        }
        is_right(cx, "names that have gone", gone + a_name, before)
    })
}
/// The second personality makes a file, and what it says of the owner is for itself only.
#[test]
fn each_personality_has_its_own_owner() {
    in_the_kernel("layer::each_personality_has_its_own_owner", |cx| {
        let root = over(cx, &root_of(&packed(one_of_each)));
        let first = &Asker::nobody(cx.me);
        let second = &Asker {
            whose: Whose::Second,
            ..Asker::nobody(cx.me)
        };
        let owner = OwnerBytes::of(&[7_u64, 8, 9]);
        let new = New {
            owner,
            ..memory::new(b"new", NewKind::File)
        };
        let made = root.make(cx.at, second, new, Until::default(), &mut may);
        let Ok(Made::New(made)) = made else {
            panic!("it wasn't there")
        };
        for (who, owner) in [(second, owner), (first, OwnerBytes::ZERO)] {
            let attr = made.attr(cx.at, who, Until::default());
            assert_eq!(attr.expect("it's there").owner, owner, "whose owner it is")
        }
    })
}
const MANY_NAMES: usize = if cfg!(miri) { 64 } else { 2048 };
/// A layer over an image with very many names in `f`, and that folder.
fn very_many(cx: &mut Cx<'_, '_, '_>) -> (Vec<String>, Node, Node) {
    let names: Vec<_> = (0..MANY_NAMES).map(|n| n.to_string()).collect();
    let image = packed(|packer| folder_of_links(packer, "/f", &names));
    let root = over(cx, &root_of(&image));
    let folder = cx.go(&root, "f");
    (names, root, folder)
}
/// All names of a large folder have gone, and now it goes too. So does a layer with very many new files. Both take many parts, and in between others may have
/// the CPU.
#[test]
fn a_folder_with_many_gone_names_ends_in_parts() {
    in_the_kernel("layer::a_folder_with_many_gone_names_ends_in_parts", |cx| {
        let (names, root, folder) = very_many(cx);
        for name in &names {
            cx.removes(&folder, Some(name)).expect("it's there")
        }
        assert!(cx.names(&folder).is_empty());
        cx.settles();
        // So many go in one part, each with at most four pieces.
        const A_PART: u64 = 32 * 4;
        let many = pieces();
        cx.removes(&root, Some("f")).expect("it's empty");
        drop(folder);
        own_errands(&mut cx.at.lend());
        let gone = many.saturating_sub(pieces());
        assert!(gone <= A_PART, "it ends in one go: {gone} pieces");
        cx.settles();
        let gone = many - pieces();
        assert!(gone > MANY_NAMES as u64, "only {gone} pieces have gone");
        for name in &names {
            cx.file(&root, name);
        }
        cx.settles();
        let many = pieces();
        drop(root);
        own_errands(&mut cx.at.lend());
        let gone = many.saturating_sub(pieces());
        assert!(
            gone <= 2 * A_PART,
            "the layer ends in one go: {gone} pieces"
        );
        cx.settles();
        assert!(pieces() < 32, "pieces stayed behind: {}", pieces())
    })
}
/// However many names there are, a change, a list and each part of an end hold the lock for a few steps only.
#[test]
fn no_change_in_a_layer_is_a_long_hold() {
    in_the_kernel("layer::no_change_in_a_layer_is_a_long_hold", |cx| {
        /// As in `a_hold_is_short`.
        const HIGHEST: u64 = 47;
        let (names, root, folder) = very_many(cx);
        let mut most: Vec<(&str, u64)> = Vec::new();
        let mut counts = |what, steps| match most.iter_mut().find(|it| it.0 == what) {
            Some(it) => it.1 = it.1.max(steps),
            None => most.push((what, steps)),
        };
        for (n, name) in names.iter().enumerate() {
            let long = format!("{name:x>250}");
            let kind = if n % 2 == 0 {
                NewKind::File
            } else {
                NewKind::Folder
            };
            let (_, steps) = Fake::longest_hold(|| cx.makes(&folder, &long, kind).map(drop));
            counts("make", steps);
            if n % 4 == 0 {
                let file = cx.keeps(&folder, Some(name)).expect("it's there");
                let second = format!("{name:y>250}");
                let (done, steps) = Fake::longest_hold(|| cx.links(&file, (&folder, &second)));
                done.expect("it's free");
                counts("a second name", steps)
            }
            let (done, steps) = Fake::longest_hold(|| cx.removes(&folder, Some(name)));
            done.expect("it's there");
            counts("a name of the image goes", steps)
        }
        let (all, steps) = Fake::longest_hold(|| cx.names(&folder));
        assert_eq!(all.len(), MANY_NAMES + MANY_NAMES / 4);
        counts("list", steps);
        for name in names.iter().step_by(4) {
            let second = format!("{name:y>250}");
            let (done, steps) = Fake::longest_hold(|| cx.removes(&folder, Some(&second)));
            done.expect("it's there");
            counts("the last name of a file of the image goes", steps)
        }
        for name in names.iter().step_by(2) {
            let long = format!("{name:x>250}");
            let (done, steps) = Fake::longest_hold(|| cx.removes(&folder, Some(&long)));
            done.expect("it's there");
            counts("a new name goes", steps)
        }
        let ((), steps) = Fake::longest_hold(|| {
            drop((folder, root));
            cx.settles()
        });
        counts("the end", steps);
        let levels = u64::from(MANY_NAMES.ilog2());
        for (what, steps) in most {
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
/// Nobody hears of a name that has gone, and there may be very many of them in a row. Whoever is killed meanwhile goes no further.
#[test]
fn a_list_over_gone_names_hears_a_kill() {
    in_the_kernel("layer::a_list_over_gone_names_hears_a_kill", |cx| {
        let (names, _root, folder) = very_many(cx);
        for name in &names {
            cx.removes(&folder, Some(name)).expect("it's there")
        }
        Fake::kill(cx.at, carrick_arch::CpuId(0));
        let end = cx.list(&folder, Mark::FIRST, usize::MAX);
        let is_killed = matches!(end, Err(FileEnd::Ended(_)));
        assert!(is_killed, "a list goes on after a kill: {end:?}")
    })
}
