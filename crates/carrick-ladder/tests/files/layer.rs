//! An empty layer over an image (plan of 6.6 on #5819). It says what its image says: `files.rs` asks all of it through one too. Here is what the image
//! hasn't, and what may not stay behind. What only some orders of two CPUs break is in the model of `carrick-files`.
use super::{ABOUT, Cx, Node, at as path, here, in_the_kernel, one_of_each, packed, root_of};
use carrick_files::{
    Asker, Change, ChangeEnd, FileEnd, FileId, HasNames, IfThere, Keeps, Kind, Layers, Limits,
    Mark, MayGetAName, MayWrite, MemoryTrees, Name, New, NewKind, NewLayer, NewNameless, NewTimes,
    NewTree, NoLayer, Note, Notes, OwnerBytes, Refused, SameNames, Seen, SeenNode, Stamps,
    TakesNotes, Target, TreeId, Whose,
};
use carrick_kernel::{Secret, finishes};
use carrick_ladder::{
    fake_cpu::{Fake, Refuse},
    one_each::own_errands,
};
use carrick_mem::{Pool, Pooled, Ref, Tally, as_dyn};
use carrick_sync::{At, Drain, TreeL, Until};
use carrick_wire::Count;

static LAYERS: Layers<Fake> = Layers::new();
/// No image has it, and no other tree here.
const ITS_NUMBER: TreeId = TreeId::new(9400);

/// A new empty layer over this tree, which counts for `by`.
pub fn layer(cx: &mut Cx<'_, '_, '_>, below: &Node, by: Ref<Tally<Fake>>) -> Result<Node, NoLayer> {
    let new = NewLayer { id: ITS_NUMBER, by };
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
/// What has been let go ends now, all of it.
fn settles(cx: &mut Cx<'_, '_, '_>) {
    own_errands(&mut cx.at.lend());
    finishes::<Fake>(&mut cx.at.lend());
    own_errands(&mut cx.at.lend())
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

/// Whoever looks something up gets a number. However often they do, no memory is asked for, and the layer has no record of any file.
#[test]
fn a_look_up_takes_nothing() {
    in_the_kernel("layer::a_look_up_takes_nothing", |cx| {
        let root = over(cx, &root_of(&packed(one_of_each)));
        settles(cx);
        let before = taken();
        let ((), asked) = Refuse::nothing(|| {
            for path in ["a", "a/b", "a/b/c", "a/file", "a/link", "a/null", "z"] {
                let there = cx.go(&root, path);
                cx.attr(&there).expect("it's there");
            }
            let folder = cx.go(&root, "a/b");
            cx.parent(&folder).expect("it's in `a`");
            cx.list(&folder, Mark::FIRST, usize::MAX).expect("one name");
            let nobody = cx.lookup(&folder, b"nobody").expect("a folder");
            assert!(nobody.is_none(), "nobody has that name");
        });
        assert_eq!((taken() - before, asked), (0, 0), "a look-up takes memory")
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
            settles(cx)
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
            settles(cx);
            assert!(has_one(cx, &root), "somebody still has the file");
            drop(second);
            settles(cx);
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
        settles(cx);
        let is_there = cx.sees(&folder, "file", has_one);
        assert!(is_there, "who asked once more keeps it too");
        drop(again);
        settles(cx);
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
                assert!(node.entry.is_none(), "nobody can take a name away")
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
/// Nothing can be changed yet, as in the image itself.
#[test]
fn nobody_changes_an_empty_layer() {
    in_the_kernel("layer::nobody_changes_an_empty_layer", |cx| {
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
        let new = New {
            name: name(b"new"),
            kind: NewKind::File,
            runnable: false,
            owner: OwnerBytes::ZERO,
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
            (folder.make(cx.at, by, new, until, &mut may)).map(drop),
            (folder.make_nameless(cx.at, by, nameless, until, &mut may)).map(drop),
            folder.remove(cx.at, by, (called, stamps), until, &mut may),
            file.remove(cx.at, by, (None, stamps), until, &mut may),
            file.remove_now(&mut cx.at.lend(), Whose::First, stamps, &mut may),
            folder.rename(cx.at, by, called, to(), until, &mut |_, _| Ok(())),
            file.link(cx.at, by, to(), until, &mut |_, _| Ok(())),
            file.change(cx.at, by, until, &mut |_, _| Ok(Change::default())),
            file.cut(cx.at, by, (0, NewTimes::default()), until, &mut |_, _| {
                Ok(())
            }),
            (file.object(cx.at, by, MayWrite::Yes, until)).map(drop),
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
        settles(cx);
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
        settles(cx);
        assert!(
            cx.attr(&all[0]).is_ok() && cx.lookup(&all[0], b"b").is_ok(),
            "an open file keeps its layer"
        );
        drop(all);
        settles(cx);
        assert_eq!(by.held().0, 0, "nobody has a file any more");
        drop(by);
        settles(cx);
        assert_eq!(pieces(), before, "pieces stayed behind")
    })
}
/// Each request for memory finds none, one after the other. Then nobody has the file, and nothing stays behind.
#[test]
fn without_memory_nobody_keeps_a_file() {
    in_the_kernel("layer::without_memory_nobody_keeps_a_file", |cx| {
        let image = root_of(&packed(one_of_each));
        drop(over(cx, &image));
        settles(cx);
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
                    let there = cx.go(&root, path);
                    all.push(cx.keeps(&there, None)?)
                }
            }
            Ok(())
        };
        let (done, asked) = Refuse::nothing(|| round(cx));
        done.expect("there is memory");
        settles(cx);
        assert!(asked > 5, "only {asked} requests for memory");
        for which in 0..asked {
            let (done, refused) = Refuse::From(which).during(|| round(cx));
            settles(cx);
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
        let image = packed(|packer| super::folder_of_links(packer, "/f", &names));
        let root = over(cx, &root_of(&image));
        let folder = cx.go(&root, "f");
        let all: Vec<_> = (names.iter())
            .map(|name| cx.keeps(&folder, Some(name)).expect("it's there"))
            .collect();
        let steps = (names.iter().zip(&all)).map(|(name, open)| {
            let (_, steps) = Fake::longest_hold(|| {
                cx.keeps(open, None).expect("it's open");
                cx.keeps(&folder, Some(name)).expect("it's there");
                settles(cx)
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
