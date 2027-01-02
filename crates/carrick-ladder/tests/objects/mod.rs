//! Mappings of an image's files. The host maps the image as it does for a real machine, so Miri can't run these.
use super::*;
use carrick_arch::Rights;
use carrick_files::{Name, Node};
use carrick_linux::{About, Contents, Gid, Image, Mode, Packer, TreePath, Uid, WallTime};
use carrick_mem::{KeptByAMapping, Leaves, Part, Pool, Pooled, Shows, Whose, WriteAt, as_dyn};
use carrick_sync::{At, Drain, Until};
use shared_tests::{dares, fork, glances, read, write};
use space_tests::{ALL, extend, first_in, forget, from_the_first, get, map_again, put, relocate};
use std::{env, fs, fs::File, ops::Range, os::unix::fs::FileExt, process, sync::LazyLock};

mod pauses;
mod random;
mod soon;

/// The bytes of a file whose name is one letter. No two files begin alike, and neither do two of its pages that are close together or a few
/// times 2 MiB apart.
fn text(name: char, len: usize) -> Vec<u8> {
    let byte = |n: usize| match n % PAGE {
        0 => text_at(name, n / PAGE),
        within => (n / PAGE + within % 251) as u8,
    };
    (0..len).map(byte).collect()
}
/// An image with these files in its root, and what the kernel finds there.
struct Files {
    image: Image,
    root: Node<Fake>,
}
impl Files {
    fn new(files: &[(char, Vec<u8>)]) -> Files {
        let about = About {
            user: Uid(0),
            group: Gid(0),
            mode: Mode(0o644),
            modified: WallTime(0),
        };
        let mut packer = Packer::new();
        for (name, bytes) in files {
            let at = TreePath::new(format!("/{name}")).expect("a path");
            let file = packer.file(&at, about, Contents::Here(bytes[..].into()));
            file.expect("nobody has that name")
        }
        let image = Image::of(packer).expect("room for a small file");
        let root = Node::root_of(FakeCpu::image(image.file())).expect("a good image");
        Files { image, root }
    }
    fn node(&self, cx: &mut Cx, name: char) -> Node<Fake> {
        let mut text = [0; 4];
        let name = Name::new(name.encode_utf8(&mut text).as_bytes()).expect("a name");
        let asker = carrick_files::Asker::nobody(&cx.me);
        let file = (self.root).lookup(&mut cx.at, &asker, name, Until::default());
        file.expect("it isn't damaged").expect("it's there")
    }
    fn object(&self, cx: &mut Cx, name: char) -> Ref<MemObject<Fake>> {
        let file = self.node(cx, name);
        file.object(
            &mut cx.at,
            &carrick_files::Asker::nobody(&cx.me),
            carrick_files::MayWrite::No,
            carrick_sync::Until::default(),
        )
        .expect("it's a file")
    }
    /// All that is in the host's file.
    fn bytes(&self) -> Vec<u8> {
        let file = self.image.file();
        let mut all = vec![0; file.metadata().expect("its length").len() as usize];
        file.read_exact_at(&mut all, 0).expect("its bytes");
        all
    }
    /// The same image, but with this byte behind the end of a file that has these bytes.
    fn damaged(&self, file: &[u8], behind: usize, byte: u8) -> Node<Fake> {
        let mut all = self.bytes();
        let at = all.windows(file.len()).position(|some| some == file);
        let there = at.expect("the file is there") + file.len() + behind;
        assert_eq!(all[there], 0, "nothing is behind the end");
        all[there] = byte;
        let path = env::temp_dir().join(format!("carrick-damaged-{}-{behind}", process::id()));
        let mut how = File::options();
        let new = how.read(true).write(true).create_new(true).open(&path);
        fs::remove_file(&path).expect("nobody else needs its name");
        let new = new.expect("a new file");
        new.write_all_at(&all, 0).expect("room for it");
        Node::root_of(FakeCpu::image(&new)).expect("the head and the root are as they were")
    }
    /// Private pages over a file, from its page `first` on.
    fn map(
        &self,
        cx: &mut Cx,
        space: &Space,
        (name, first): (char, u64),
        to: VaRange,
        rights: Rights,
    ) {
        let source = Source {
            object: self.object(cx, name),
            first: PageNr(first),
            most: ALL,
            keeps: None,
        };
        let new = NewMapping {
            rights: Some(rights),
            mark: Mark::default(),
            what: Mapped::Private(Some(source)),
        };
        map_at(cx, space, Some(to.start), to.pages.0, new).expect("room");
    }
}
impl Files {
    /// The file's own pages, for all who map them, with at most these rights.
    fn share(
        &self,
        cx: &mut Cx,
        space: &Space,
        (name, first): (char, u64),
        to: VaRange,
        rights: Rights,
        most: Rights,
    ) -> Result<(), MapError> {
        let source = Source {
            object: self.object(cx, name),
            first: PageNr(first),
            most,
            keeps: None,
        };
        let new = NewMapping {
            rights: Some(rights),
            mark: Mark::default(),
            what: Mapped::Shared(source),
        };
        map_at(cx, space, Some(to.start), to.pages.0, new).map(drop)
    }
}
/// Frames that somebody has, pages that were copied, and flushes.
fn costs(cx: &mut Cx, step: impl FnOnce(&mut Cx)) -> [u64; 3] {
    let now = || {
        let counts = Fake::counts();
        [
            out(Count::FrameOut, Count::FrameBack),
            counts[Count::PageCopied as usize],
            counts[Count::Flush as usize],
        ]
    };
    cx.drain();
    let before = now();
    step(cx);
    cx.drain();
    let after = now();
    array::from_fn(|n| after[n] - before[n])
}
fn alone_with_files(name: &str, test: impl Fn(&mut Cx) + Sync) {
    alone(name, || {
        once(32 << 20, |cx| {
            test(cx);
            nothing_is_out(cx, "all that")
        })
    })
}
fn place(n: usize) -> u64 {
    pages(n as u64, 1).start.get()
}

/// Whoever reads gets the image's own page, whether it's the program or the kernel, and may the program write there or not.
/// What it takes is a place in the set and three page tables, once.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_page_that_is_only_read_takes_no_frame() {
    alone_with_files("objects::a_page_that_is_only_read_takes_no_frame", |cx| {
        let long = text('a', 8 * PAGE);
        let files = Files::new(&[('a', long.clone())]);
        for rights in [READ, WRITE, RUN, ALL] {
            let space = Active::own(cx);
            files.map(cx, &space, ('a', 0), pages(0, 8), rights);
            let first = costs(cx, |cx| {
                let was = read(cx, &space, va(place(0) + 1)).expect("it may be read");
                assert_eq!(was, (long[1], 1), "one fault brings the page")
            });
            assert_eq!(first, [4, 0, 0], "a block and three tables: {rights:?}");
            let next = costs(cx, |cx| {
                let was = read(cx, &space, va(place(1))).expect("it may be read");
                assert_eq!(was.0, long[PAGE], "what the program finds")
            });
            assert_eq!(next, [0, 0, 0], "another page of the file");
            // The kernel's own reads for the program that runs, and for another one. Some of the pages are there, others not.
            let finds = |cx: &mut Cx, space: &Space, from: usize| {
                let cost = costs(cx, |cx| {
                    let mut was = vec![0; (8 - from) * PAGE];
                    get(cx, space, place(from), &mut was).expect("it may be read");
                    assert!(was == long[from * PAGE..], "what the kernel finds")
                });
                assert_eq!(cost, [0, 0, 0], "pages that the kernel reads")
            };
            finds(cx, &space, 4);
            let space = space.leave();
            finds(cx, &space, 0)
        }
        cx.drain();
    })
}

/// How somebody writes to a page.
#[derive(Clone, Copy, Debug)]
enum Writes {
    /// The program, and it has read the page before.
    AfterARead,
    /// The program, with its first touch.
    AtOnce,
    /// The kernel for the program that runs, over the end of the page.
    Kernel,
    /// The kernel for another program.
    FromElsewhere,
}
/// Whoever writes gets a copy with all the other bytes of the page. Another program of the same file sees nothing of it, and
/// the image is as it was.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_write_copies_and_the_image_stays() {
    alone_with_files("objects::a_write_copies_and_the_image_stays", |cx| {
        let long = text('a', 4 * PAGE);
        let files = Files::new(&[('a', long.clone()), ('b', text('b', PAGE))]);
        let before = files.bytes();
        let other = Active::own(cx).leave();
        files.map(cx, &other, ('a', 0), pages(0, 4), WRITE);
        for how in [
            Writes::AfterARead,
            Writes::AtOnce,
            Writes::Kernel,
            Writes::FromElsewhere,
        ] {
            let space = Active::own(cx).leave();
            files.map(cx, &space, ('a', 0), pages(0, 4), WRITE);
            // Something of the file is there, so what follows costs the copy and no more.
            Active::with(cx, &space, |cx, space| {
                read(cx, space, va(place(0))).expect("it may be read");
            });
            let mut wants = long.clone();
            let mut new = |from: usize, len: usize| {
                wants[from..from + len].fill(0xee);
                (SOMEWHERE + from as u64, vec![0xee; len])
            };
            let (cost, copies) = match how {
                Writes::AfterARead | Writes::AtOnce => {
                    let (at, _) = new(PAGE + 5, 1);
                    let cost = Active::with(cx, &space, |cx, space| {
                        if matches!(how, Writes::AfterARead) {
                            read(cx, space, va(at)).expect("it may be read");
                        }
                        costs(cx, |cx| {
                            let faults = write(cx, space, va(at), 0xee).expect("it may be written");
                            assert_eq!(faults, 1, "faults of a write: {how:?}");
                        })
                    });
                    (cost, 1)
                }
                Writes::Kernel | Writes::FromElsewhere => {
                    let (at, mut bytes) = new(2 * PAGE - 3, 7);
                    let cost = if matches!(how, Writes::Kernel) {
                        Active::with(cx, &space, |cx, space| {
                            costs(cx, |cx| {
                                put(cx, space, at, &mut bytes).expect("it may be written")
                            })
                        })
                    } else {
                        costs(cx, |cx| {
                            put(cx, &space, at, &mut bytes).expect("it may be written")
                        })
                    };
                    (cost, 2)
                }
            };
            assert_eq!(cost[..2], [copies, copies], "frames and copies: {how:?}");
            for (space, wants, who) in [(&space, &wants, "who wrote"), (&other, &long, "another")] {
                let mut was = vec![0; 4 * PAGE];
                get(cx, space, place(0), &mut was).expect("it may be read");
                assert!(was == *wants, "what {who} sees: {how:?}")
            }
        }
        assert!(files.bytes() == before, "somebody has changed the image");
        drop(other);
        cx.drain();
    })
}

/// After a fork both have one list, with what the parent has written and with the image's pages. Whoever changes it, also by
/// reading another page of the image, gets a list of its own. That counts what the parent has written once more, and nothing of
/// the image's. So the page that nobody has written to is the image's in both, and each gets its own copy when it writes.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_child_shares_what_it_should() {
    const READ_BEFORE: usize = 0;
    const WRITTEN: usize = 1;
    const UNTOUCHED: usize = 2;
    alone_with_files("objects::a_child_shares_what_it_should", |cx| {
        let long = text('a', 3 * PAGE);
        let files = Files::new(&[('a', long.clone())]);
        let its = |n: usize| long[n * PAGE];
        let sees = |cx: &mut Cx, space: &Ref<Space>, wants: [u8; 3], who: &str| {
            Active::with(cx, space, |cx, space| {
                let was = [0, 1, 2].map(|n| read(cx, space, va(place(n))).expect("it may").0);
                assert_eq!(was, wants, "what the {who} has")
            })
        };
        for child_first in [false, true] {
            let parent = Active::own(cx);
            files.map(cx, &parent, ('a', 0), pages(0, 3), WRITE);
            read(cx, &parent, va(place(READ_BEFORE))).expect("it may be read");
            write(cx, &parent, va(place(WRITTEN)), 0xee).expect("it may be written");
            let mut child = None;
            let cost = costs(cx, |cx| child = Some(fork(cx, &parent)));
            assert_eq!(cost, [1, 0, 1], "a root and a flush");
            let (parent, child) = (parent.leave(), child.expect("it was made just now"));
            for (space, who) in [(&child, "child"), (&parent, "parent")] {
                sees(cx, space, [its(0), 0xee, its(2)], who)
            }
            let mut turns = [(&parent, "parent", 0xa0), (&child, "child", 0xb0)];
            if child_first {
                turns.reverse()
            }
            for (space, who, byte) in turns {
                Active::with(cx, space, |cx, space| {
                    for n in [READ_BEFORE, WRITTEN, UNTOUCHED] {
                        write(cx, space, va(place(n)), byte + n as u8).expect("it may be written");
                    }
                });
                sees(cx, space, [byte, byte + 1, byte + 2], who)
            }
            for (space, who, byte) in turns {
                sees(cx, space, [byte, byte + 1, byte + 2], who)
            }
        }
        cx.drain();
    })
}

/// What a page of a program's is.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Is {
    Nothing,
    Zeros,
    /// Page number `.1` of the file with that name.
    Of(char, usize),
}
/// Mappings of two files and of none are cut anywhere, some get other rights, and others take their place. Parts of them move or get
/// longer. Each page goes on showing the same, and a new one what comes next in its file. There are more pages than a change does at
/// once.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_cut_shows_the_same_bytes() {
    const PAGES: usize = 200;
    const OF: usize = 230;
    alone_with_files("objects::a_cut_shows_the_same_bytes", |cx| {
        let files = Files::new(&['a', 'b'].map(|name| (name, text(name, OF * PAGE))));
        let (mut moved, mut grown) = (0, 0);
        for round in 0..6 {
            // The same in every run, so that a planted mistake is always noticed at the same place.
            cx.always_as(round as u32);
            // A page alone, or with its neighbours.
            Fake::brings(Pages([1, 16][round % 2]));
            let space = Active::own(cx);
            let mut is = [Is::Nothing; PAGES];
            for _ in 0..60 {
                let first = cx.below(PAGES);
                let many = [1, 3, PAGES][cx.below(3)].min(PAGES - first);
                let to = pages(first as u64, many);
                match cx.below(7) {
                    0 | 1 => {
                        let (name, from) = (['a', 'b'][cx.below(2)], cx.below(OF - many + 1));
                        // Where it was, so that it may become one with what is beside it.
                        let from = [first, from][cx.below(2)];
                        files.map(cx, &space, (name, from as u64), to, READ);
                        for (n, page) in is[first..][..many].iter_mut().enumerate() {
                            *page = Is::Of(name, from + n)
                        }
                    }
                    2 => {
                        map(cx, &space, Some(to.start), many, READ).expect("room");
                        is[first..][..many].fill(Is::Zeros)
                    }
                    3 => {
                        unmap(cx, &space, to).expect("whole pages");
                        is[first..][..many].fill(Is::Nothing)
                    }
                    // What isn't all one mapping stays where it is, and what is longer goes on in its file.
                    4 => {
                        let old = cx.below(PAGES);
                        let its = 1 + cx.below(many).min(PAGES - 1 - old);
                        let from = pages(old as u64, its);
                        if relocate(cx, &space, from, to, Leaves::Nothing).is_ok() {
                            let goes: Vec<_> = (0..many).map(|n| is[old].behind(n)).collect();
                            is[old..][..its].fill(Is::Nothing);
                            is[first..][..many].copy_from_slice(&goes);
                            moved += 1
                        }
                    }
                    // Behind the next mapping that has room there.
                    5 => {
                        let is_free = |n: usize| is[n] == Is::Nothing;
                        let ends = (1..PAGES).cycle().skip(first).take(PAGES);
                        let Some(first) = { ends }.find(|n| !is_free(n - 1) && is_free(*n)) else {
                            continue;
                        };
                        let room = (first..PAGES).take_while(|n| is_free(*n)).count();
                        let more = 1 + cx.below(room);
                        let last = is[first - 1];
                        extend(cx, &space, pages(first as u64, more)).expect("there is room");
                        for (n, page) in is[first..][..more].iter_mut().enumerate() {
                            *page = last.behind(1 + n)
                        }
                        grown += 1
                    }
                    _ => {
                        let rights = [READ, WRITE][cx.below(2)];
                        let there = is[first..][..many].iter();
                        let there = there.take_while(|page| **page != Is::Nothing).count();
                        if there > 0 {
                            let to = range(to.start, there);
                            protect(cx, &space, to, Some(rights)).expect("it's mapped")
                        }
                    }
                }
                // Only some, so that others haven't been touched when the next change comes.
                for _ in 0..30 {
                    let n = cx.below(PAGES);
                    let was = read(cx, &space, va(place(n))).ok().map(|(byte, _)| byte);
                    let wants = match is[n] {
                        Is::Nothing => None,
                        Is::Zeros => Some(0),
                        Is::Of(name, page) => (page < OF).then(|| text_at(name, page)),
                    };
                    assert_eq!(was, wants, "page {n}, which is {:?}", is[n])
                }
            }
        }
        assert!(
            moved > 10 && grown > 10,
            "{moved} moved, {grown} got longer"
        );
        cx.drain();
    })
}
impl Is {
    /// What the page has that is so many behind it in the same mapping.
    fn behind(self, pages: usize) -> Is {
        match self {
            Is::Nothing | Is::Zeros => self,
            Is::Of(name, page) => Is::Of(name, page + pages),
        }
    }
}
/// The first byte of that page.
fn text_at(name: char, page: usize) -> u8 {
    ((page + page / 256) as u8).wrapping_mul(7) ^ name as u8
}

/// Neighbours become one only if the second one goes on in the same file where the first one ends.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn strangers_stay_apart() {
    alone_with_files("objects::strangers_stay_apart", |cx| {
        let files = Files::new(&['a', 'b'].map(|name| (name, text(name, 6 * PAGE))));
        let ways = [
            (('a', 0), ('a', 2), true, "it goes on"),
            (('a', 0), ('a', 3), false, "a page is left out"),
            (('a', 0), ('a', 1), false, "a page is there twice"),
            (('a', 0), ('b', 2), false, "another file"),
        ];
        for (one, next, is_one, how) in ways {
            // Which of them comes first makes no difference.
            for turned in [false, true] {
                let space = Active::own(cx);
                let mut both = [(one, pages(0, 2)), (next, pages(2, 2))];
                if turned {
                    both.reverse()
                }
                for (from, to) in both {
                    files.map(cx, &space, from, to, READ)
                }
                let first = first_in(cx, &space, pages(0, 4)).expect("both are there");
                assert_eq!(first.range.pages.0 == 4, is_one, "one mapping: {how}");
                for (n, (name, from)) in [one, next].into_iter().enumerate() {
                    for page in 0..2 {
                        let was = read(cx, &space, va(place(2 * n + page))).expect("it may");
                        let wants = text_at(name, from as usize + page);
                        assert_eq!(was.0, wants, "page {page} of {name} from {from} on: {how}")
                    }
                }
            }
        }
        // And one without a file.
        let space = Active::own(cx);
        map(cx, &space, Some(pages(0, 2).start), 2, READ).expect("room");
        files.map(cx, &space, ('a', 2), pages(2, 2), READ);
        let first = first_in(cx, &space, pages(0, 4)).expect("both are there");
        assert_eq!(first.range, pages(0, 2), "zeros, and then a file");
        drop(space);
        cx.drain();
    })
}

/// Files that lie at the same place in two images aren't one file.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn two_images_stay_apart() {
    alone_with_files("objects::two_images_stay_apart", |cx| {
        let one = Files::new(&[('a', text('a', 4 * PAGE))]);
        let other = Files::new(&[('a', text('c', 4 * PAGE))]);
        let space = Active::own(cx);
        one.map(cx, &space, ('a', 0), pages(0, 2), READ);
        other.map(cx, &space, ('a', 2), pages(2, 2), READ);
        for (n, name) in [(0, 'a'), (1, 'a'), (2, 'c'), (3, 'c')] {
            let was = read(cx, &space, va(place(n))).expect("it may be read").0;
            assert_eq!(was, text_at(name, n), "page {n}: a page of another image")
        }
        drop(space);
        cx.drain();
    })
}
/// Each byte of a file is one place for all who have mapped it, from wherever, and whether for themselves or for all. Another file's isn't,
/// also if it lies at the same place in another image.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn whose_a_place_in_a_file_is() {
    alone_with_files("objects::whose_a_place_in_a_file_is", |cx| {
        let one = Files::new(&[('a', text('a', 3 * PAGE)), ('b', text('b', 3 * PAGE))]);
        let other = Files::new(&[('a', text('c', 3 * PAGE)), ('b', text('d', 3 * PAGE))]);
        let space = Active::own(cx);
        one.map(cx, &space, ('a', 0), pages(0, 4), WRITE);
        one.map(cx, &space, ('a', 1), pages(10, 1), READ);
        one.share(cx, &space, ('a', 1), pages(20, 1), READ, READ)
            .expect("room");
        one.map(cx, &space, ('b', 1), pages(30, 1), READ);
        other.map(cx, &space, ('a', 1), pages(40, 1), READ);
        let mut whose = |page: usize| {
            let found = space.whose(&mut cx.at, &cx.me, va(place(page) + 9));
            found.map(|(whose, _)| whose)
        };
        let Some(Whose::CopyOf(its)) = whose(1) else {
            panic!("a private page of a file: {:?}", whose(1))
        };
        assert_eq!(
            whose(10),
            Some(Whose::CopyOf(its)),
            "the same byte at another address"
        );
        assert_eq!(whose(20), Some(Whose::Shared(its)), "the same byte for all");
        for (page, what) in [
            (0, "another page"),
            (30, "another file"),
            (40, "a file of another image"),
        ] {
            let Some(Whose::CopyOf(another)) = whose(page) else {
                panic!("a private page of a file: {:?}", whose(page))
            };
            assert_ne!(another, its, "{what}")
        }
        assert_eq!(whose(3), None, "behind the file");
        drop(space);
        cx.drain();
    })
}
/// Two shared mappings of one file, and one may never have as much as the other. Side by side they stay two.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn limits_stay_apart() {
    alone_with_files("objects::limits_stay_apart", |cx| {
        let files = Files::new(&[('a', text('a', 4 * PAGE))]);
        for turned in [false, true] {
            let space = Active::own(cx);
            let mut both = [(0, RUN), (2, READ)];
            if turned {
                both.reverse()
            }
            for (first, most) in both {
                let to = pages(first, 2);
                files
                    .share(cx, &space, ('a', first), to, READ, most)
                    .expect("room");
            }
            let more = protect(cx, &space, pages(2, 2), Some(RUN));
            assert_eq!(more, Err(MapError::Refused), "it got more than its limit");
            protect(cx, &space, pages(0, 2), Some(RUN)).expect("this one may")
        }
        cx.drain();
    })
}
/// What a mapping keeps in these tests. Its pool counts those that are there.
struct Opened;
impl Pooled for Opened {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl KeptByAMapping for Opened {}
static OPENED: LazyLock<Pool<Opened>> = LazyLock::new(Pool::new::<Fake>);
fn opens(cx: &mut Cx) -> Ref<Opened> {
    Ref::new(&mut cx.at, &OPENED, Opened).expect("room")
}
/// The page `nr` of the file comes to the page `nr` of the space, and its mapping keeps this.
fn keeps(cx: &mut Cx, space: &Space, file: &Ref<MemObject<Fake>>, nr: u64, opened: &Ref<Opened>) {
    let source = Source {
        object: file.clone(),
        first: PageNr(nr),
        most: ALL,
        keeps: Some(as_dyn!(opened.clone(), dyn KeptByAMapping)),
    };
    let new = NewMapping {
        rights: Some(READ),
        mark: Mark::default(),
        what: Mapped::Private(Some(source)),
    };
    map_at(cx, space, Some(pages(nr, 1).start), 1, new).expect("room");
}
/// Two mappings go on in one file. They become one only if both keep the same, and nobody lets go of what they keep.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn what_two_keep_stays_apart() {
    alone_with_files("objects::what_two_keep_stays_apart", |cx| {
        let files = Files::new(&[('a', text('a', 2 * PAGE))]);
        let file = files.object(cx, 'a');
        for (same, turned) in [(true, false), (false, false), (true, true), (false, true)] {
            let space = Active::own(cx);
            let one = opens(cx);
            let other = if same { one.clone() } else { opens(cx) };
            let mut both = [(0, &one), (1, &other)];
            if turned {
                both.reverse()
            }
            for (nr, opened) in both {
                keeps(cx, &space, &file, nr, opened)
            }
            let first = first_in(cx, &space, pages(0, 2)).expect("both are there");
            let wants = if same { 2 } else { 1 };
            let why = if same {
                "one mapping"
            } else {
                "two mappings, and each keeps its own"
            };
            assert_eq!(first.range.pages.0, wants, "{why}");
            drop((one, other));
            cx.drain();
            assert_eq!(OPENED.live(), 3 - wants, "nobody else has them");
            unmap(cx, &space, pages(0, 1)).expect("it's mapped");
            cx.drain();
            assert_eq!(OPENED.live(), 1, "the other page is still mapped");
            drop(space);
            cx.drain();
            assert_eq!(OPENED.live(), 0, "nothing is mapped any more")
        }
    })
}
/// A mapping is cut in the middle, and a child has both parts too. What the mapping kept goes with the last of the four, whichever that is.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn the_last_part_lets_go() {
    alone_with_files("objects::the_last_part_lets_go", |cx| {
        let files = Files::new(&[('a', text('a', 3 * PAGE))]);
        let file = files.object(cx, 'a');
        for last in 0..4 {
            let space = Active::own(cx);
            let opened = opens(cx);
            for nr in 0..3 {
                keeps(cx, &space, &file, nr, &opened)
            }
            drop(opened);
            unmap(cx, &space, pages(1, 1)).expect("it's mapped");
            let child = fork(cx, &space);
            for n in (0..4).filter(|n| *n != last) {
                goes(cx, (&space, &child), n);
                cx.drain();
                assert_eq!(OPENED.live(), 1, "a part is still mapped")
            }
            goes(cx, (&space, &child), last);
            cx.drain();
            assert_eq!(OPENED.live(), 0, "that was the last part")
        }
    })
}
/// The first or the last page of the parent, or one of its child.
fn goes(cx: &mut Cx, (parent, child): (&Space, &Space), n: u64) {
    let page = pages(2 * (n % 2), 1);
    let space = if n < 2 { parent } else { child };
    unmap(cx, space, page).expect("it's mapped")
}
/// A `munmap` of more than goes in one hold: all of them let go, and not only the first ones.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn each_of_many_lets_go() {
    const MANY: u64 = 1_200;
    alone_with_files("objects::each_of_many_lets_go", |cx| {
        let files = Files::new(&[('a', text('a', PAGE))]);
        let file = files.object(cx, 'a');
        let space = Active::own(cx);
        for nr in 0..MANY {
            let opened = opens(cx);
            keeps(cx, &space, &file, nr, &opened)
        }
        cx.drain();
        assert_eq!(OPENED.live(), MANY as usize, "each keeps its own");
        unmap(cx, &space, pages(0, MANY as usize)).expect("it's mapped");
        cx.drain();
        assert_eq!(OPENED.live(), 0, "nothing is mapped any more");
        drop(space);
        cx.drain();
    })
}
/// Only the length of the first one of two mappings says where the second one has to go on.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_long_one_goes_on_behind_a_short_one() {
    alone_with_files("objects::a_long_one_goes_on_behind_a_short_one", |cx| {
        let files = Files::new(&[('a', text('a', 6 * PAGE))]);
        for (from, is_one) in [(1, true), (3, false)] {
            let space = Active::own(cx);
            files.map(cx, &space, ('a', 0), pages(0, 1), READ);
            files.map(cx, &space, ('a', from), pages(1, 3), READ);
            let first = first_in(cx, &space, pages(0, 4)).expect("both are there");
            assert_eq!(
                first.range.pages.0 == 4,
                is_one,
                "one mapping, from page {from}"
            );
            for n in 0..3 {
                let was = read(cx, &space, va(place(1 + n)))
                    .expect("it may be read")
                    .0;
                assert_eq!(
                    was,
                    text_at('a', from as usize + n),
                    "page {n} from {from} on"
                )
            }
        }
        cx.drain();
    })
}
/// A copy of an image's page isn't shared. So nobody gets a shared mapping of it to write, neither at first nor later, even if
/// whoever maps it allows that. Two that may be read show the same.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn nobody_shares_an_image_to_write() {
    alone_with_files("objects::nobody_shares_an_image_to_write", |cx| {
        let files = Files::new(&[('a', text('a', 2 * PAGE))]);
        let space = Active::own(cx);
        for first in [0, 4] {
            let to = pages(first, 2);
            let mut share = |rights| files.share(cx, &space, ('a', 0), to, rights, ALL);
            assert_eq!(share(WRITE), Err(MapError::Refused), "a new one");
            share(READ).expect("it may be read");
            assert_eq!(
                protect(cx, &space, to, Some(WRITE)),
                Err(MapError::Refused),
                "later"
            );
            let its = first_in(cx, &space, to).expect("it's there");
            assert_eq!(
                (its.rights, its.most),
                (Some(READ), Some(RUN)),
                "what it can have"
            );
        }
        for page in [1, 5] {
            let was = read(cx, &space, va(place(page))).expect("it may be read").0;
            assert_eq!(was, text_at('a', 1), "page {page}")
        }
        drop(space);
        cx.drain();
    })
}

/// Which of the first `N` places have an entry, and what each has at its beginning.
fn there<const N: usize>() -> [Option<u8>; N] {
    array::from_fn(|n| glances(va(place(n))))
}
/// Whoever reads a page gets those around it for the same price: no frame and no flush, and no fault later. Whoever writes gets only
/// that page. If somebody writes to a neighbour, it's copied like any other page.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_page_brings_its_neighbours() {
    const PAGES: usize = 40;
    const TOUCHED: usize = 11;
    alone_with_files("objects::a_page_brings_its_neighbours", |cx| {
        let files = Files::new(&[('a', text('a', PAGES * PAGE))]);
        for (at_once, first) in [(1, TOUCHED), (8, 8), (32, 0)] {
            Fake::brings(Pages(at_once));
            let came = |among: Range<usize>| {
                array::from_fn(|n| among.contains(&n).then(|| text_at('a', n)))
            };
            let space = Active::own(cx);
            files.map(cx, &space, ('a', 0), pages(0, PAGES), WRITE);
            let cost = costs(cx, |cx| {
                let was = read(cx, &space, va(place(TOUCHED))).expect("it may be read");
                assert_eq!(was, (text_at('a', TOUCHED), 1), "one fault")
            });
            assert_eq!(cost, [4, 0, 0], "a block and three tables, with {at_once}");
            let want: [_; PAGES] = came(first..first + at_once);
            assert_eq!(there(), want, "what came with a page, {at_once} at once");
            if at_once > 1 {
                let cost = costs(cx, |cx| {
                    let faults = write(cx, &space, va(place(first)), 0xee).expect("it may");
                    assert_eq!(faults, 1, "a neighbour is still the image's")
                });
                assert_eq!(cost, [1, 1, 1], "a copy of a neighbour");
            }

            let space = Active::own(cx);
            files.map(cx, &space, ('a', 0), pages(0, PAGES), WRITE);
            write(cx, &space, va(place(TOUCHED)), 0xee).expect("it may be written");
            let mut want: [_; PAGES] = came(0..0);
            want[TOUCHED] = Some(0xee);
            assert_eq!(there(), want, "what came with a write, {at_once} at once");
        }
        cx.drain();
    })
}
/// Beside a mapping there is nothing, or another mapping, or a part of it that has lost its rights. None of these gets a page.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn neighbours_stop_at_the_mapping() {
    alone_with_files("objects::neighbours_stop_at_the_mapping", |cx| {
        let files = Files::new(&['a', 'b'].map(|name| (name, text(name, 16 * PAGE))));
        Fake::brings(Pages(16));
        for behind in ["nothing", "another file", "no rights"] {
            let space = Active::own(cx);
            files.map(cx, &space, ('a', 4), pages(4, 6), READ);
            let mut end = 10;
            match behind {
                "another file" => files.map(cx, &space, ('b', 10), pages(10, 3), READ),
                "no rights" => {
                    protect(cx, &space, pages(8, 2), None).expect("it's mapped");
                    end = 8
                }
                _ => {}
            }
            read(cx, &space, va(place(5))).expect("it may be read");
            let want: [_; 16] = array::from_fn(|n| (4..end).contains(&n).then(|| text_at('a', n)));
            assert_eq!(
                there(),
                want,
                "what came with page 5, and behind it is {behind}"
            );
        }
        cx.drain();
    })
}
/// Behind the file's last page nothing comes. Nor does the last page itself, if there is something in it that isn't the file's: it's
/// copied when somebody touches it.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn neighbours_stop_at_the_end_of_the_file() {
    const LAST: usize = 5;
    const REST: usize = 100;
    alone_with_files("objects::neighbours_stop_at_the_end_of_the_file", |cx| {
        let file = text('a', LAST * PAGE + REST);
        let good = Files::new(&[('a', file.clone())]);
        let root = good.damaged(&file, 7, 0xbb);
        let image = good.image.clone();
        let bad = Files { image, root };
        Fake::brings(Pages(8));
        for (files, comes, how) in [(&good, LAST + 1, "whole"), (&bad, LAST, "damaged")] {
            let space = Active::own(cx);
            files.map(cx, &space, ('a', 0), pages(0, 8), READ);
            read(cx, &space, va(place(0))).expect("it may be read");
            let want: [_; 8] = array::from_fn(|n| (n < comes).then(|| text_at('a', n)));
            assert_eq!(
                there(),
                want,
                "what came with page 0, and the image is {how}"
            );
            let mut last = vec![1; PAGE];
            get(cx, &space, place(LAST), &mut last).expect("it may be read");
            assert!(last[..REST] == file[LAST * PAGE..], "the end of the file");
            assert!(
                last[REST..].iter().all(|byte| *byte == 0),
                "behind it: {how}"
            );
            let no = read(cx, &space, va(place(LAST + 1)));
            assert!(
                matches!(no, Err(TouchError::PastTheEnd)),
                "behind the last page"
            )
        }
        cx.drain();
    })
}
/// What a program has written stays, whoever reads beside it: the program itself, or a child, which has no entries yet.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn neighbours_stop_at_a_page_of_its_own() {
    const OWN: usize = 3;
    alone_with_files("objects::neighbours_stop_at_a_page_of_its_own", |cx| {
        let files = Files::new(&[('a', text('a', 8 * PAGE))]);
        Fake::brings(Pages(8));
        let parent = Active::own(cx);
        files.map(cx, &parent, ('a', 0), pages(0, 8), WRITE);
        write(cx, &parent, va(place(OWN)), 0xee).expect("it may be written");
        let child = fork(cx, &parent);
        let parent = parent.leave();
        for (space, who) in [(&child, "child"), (&parent, "parent")] {
            Active::with(cx, space, |cx, space| {
                read(cx, space, va(place(OWN + 1))).expect("it may be read");
                for n in 0..8 {
                    let was = read(cx, space, va(place(n))).expect("it may be read").0;
                    let want = if n == OWN { 0xee } else { text_at('a', n) };
                    assert_eq!(
                        was, want,
                        "a page of its own is {OWN}, and page {n} of the {who}"
                    )
                }
            })
        }
        drop((parent, child));
        cx.drain();
    })
}

/// A thread reads a page of a file, and has found nothing there. Meanwhile another one of the same program unmaps the page beside
/// it. The neighbours that come are those that are still mapped.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn neighbours_are_what_is_mapped_by_then() {
    static UNMAP: Meeting = Meeting::new("an unmap comes in the middle of a touch");
    const GONE: usize = 3;
    alone("objects::neighbours_are_what_is_mapped_by_then", || {
        on(2, 32 << 20, 100, |cx| {
            let files = Files::new(&[('a', text('a', 8 * PAGE))]);
            Fake::brings(Pages(8));
            let mut touches = (cx.cpu.0 == 0).then(|| UNMAP.stays(cx.rounds()));
            let mut unmaps = (cx.cpu.0 == 1).then(|| UNMAP.comes(cx.rounds()));
            for _ in 0..cx.rounds() {
                let space = Active::shared(cx);
                if cx.cpu.0 == 0 {
                    files.map(cx, &space, ('a', 0), pages(0, 6), READ)
                }
                cx.meet();
                if let Some(unmap) = &mut touches {
                    // Its block and its page tables, and it holds nothing while it takes them.
                    let has_a_frame = Place::Counts(Count::FrameOut);
                    let was = OneEach::during(has_a_frame, &mut || unmap.stay(), || {
                        read(cx, &space, va(place(GONE - 1)))
                    });
                    assert_eq!(was.expect("it may be read").0, text_at('a', GONE - 1))
                } else if let Some(touch) = &mut unmaps {
                    touch.wait();
                    unmap(cx, &space, pages(GONE as u64, 1)).expect("nobody kills it");
                    touch.come()
                }
                cx.meet();
                // The others are the first part's, which ends there.
                let want: [_; 8] = array::from_fn(|n| (n < GONE).then(|| text_at('a', n)));
                assert_eq!(there(), want, "what came beside an unmap");
                cx.meet();
                drop(space);
                cx.drain();
                cx.meet();
                cx.round_done()
            }
        })
    })
}

/// A page that makes a call with this number.
fn code(n: u64) -> Vec<u8> {
    let mut page = bytes_of(&Step::Call([n, 0, 0]).words()).to_vec();
    page.resize(PAGE, 0);
    page
}
/// Runs the page there, whose code says its number. Returns how many faults that took.
fn runs(cx: &mut Cx, space: &Space, n: usize) -> usize {
    let at = va(place(n));
    for faults in 0..3 {
        let (trap, regs) = space_tests::run(at);
        match trap {
            Trap::PageFault { va, access } => {
                let done = space.resolve(&mut cx.at, &cx.me, va, access);
                done.expect("it may be run");
            }
            Trap::Syscall { .. } => {
                assert_eq!(regs.call[0], n as u64 + 1, "it runs other code");
                return faults;
            }
            Trap::Fault(_) | Trap::Pending => panic!("it runs other code: {trap:?}"),
        }
    }
    panic!("a fault that never ends")
}
/// A program has written code into a file in memory, and runs it from there: a page that it touches first, one that comes along, and those that could
/// only be read before.
#[test]
fn a_files_code_runs() {
    alone("objects::a_files_code_runs", || {
        once(16 << 20, |cx| {
            let room = file_tests::room(cx, None);
            let file = file_tests::file(cx, &room, None);
            let bytes = [code(1), code(2), code(3), code(4)].concat();
            file_tests::write(cx, &file, WriteAt::End, &bytes).expect("there is room");
            Fake::brings(Pages(2));
            let space = Active::own(cx);
            object_tests::show(cx, &space, pages(0, 2), RUN, file.clone());
            let first = Source {
                object: file,
                first: PageNr(2),
                most: ALL,
                keeps: None,
            };
            let new = NewMapping {
                rights: Some(READ),
                mark: Mark::default(),
                what: Mapped::Shared(first),
            };
            map_at(cx, &space, Some(va(place(2))), 2, new).expect("room");
            assert_eq!(runs(cx, &space, 0), 1, "a fault for a page");
            runs(cx, &space, 1);
            for n in [2, 3] {
                read(cx, &space, va(place(n))).expect("it may be read");
            }
            protect(cx, &space, pages(2, 2), Some(RUN)).expect("it's mapped");
            for n in [2, 3] {
                assert_eq!(runs(cx, &space, n), 0, "it was there")
            }
        })
    })
}

/// The CPU runs what is in the image, also after the program was forked, and when the page could only be read before.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn an_images_code_runs() {
    alone_with_files("objects::an_images_code_runs", |cx| {
        let files = Files::new(&[('a', [code(1), code(2), code(3)].concat())]);
        // A page that comes with another one is code too.
        Fake::brings(Pages(4));
        let space = Active::own(cx);
        files.map(cx, &space, ('a', 0), pages(0, 3), RUN);
        assert_eq!(runs(cx, &space, 0), 1, "a fault for a page");
        for n in 1..3 {
            assert_eq!(runs(cx, &space, n), 0, "it came with its neighbour")
        }
        drop(space);
        Fake::brings(Pages(1));
        let parent = Active::own(cx);
        files.map(cx, &parent, ('a', 0), pages(0, 2), RUN);
        files.map(cx, &parent, ('a', 2), pages(2, 1), READ);
        assert_eq!(runs(cx, &parent, 0), 1, "a fault for a page");
        read(cx, &parent, va(place(2))).expect("it may be read");
        protect(cx, &parent, pages(2, 1), Some(RUN)).expect("it's mapped");
        assert_eq!(runs(cx, &parent, 2), 0, "it was there");
        let child = fork(cx, &parent);
        drop(parent);
        Active::with(cx, &child, |cx, child| {
            for n in 0..3 {
                runs(cx, child, n);
            }
        });
        drop(child);
        cx.drain();
    })
}

/// A shared mapping of a file that nobody may write to can't get that right, neither at first nor later.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn protect_cant_give_more() {
    alone_with_files("objects::protect_cant_give_more", |cx| {
        let files = Files::new(&[('a', text('a', 2 * PAGE))]);
        let space = Active::own(cx);
        let shared =
            |cx: &mut Cx, rights| files.share(cx, &space, ('a', 0), pages(0, 2), rights, RUN);
        assert_eq!(shared(cx, WRITE), Err(MapError::Refused), "a new one");
        assert_eq!(first_in(cx, &space, pages(0, 2)), None, "nothing is there");
        shared(cx, READ).expect("it may be read");
        let was = read(cx, &space, va(place(1))).expect("it may be read").0;
        assert_eq!(was, text_at('a', 1));
        let to = |cx: &mut Cx, rights| protect(cx, &space, pages(0, 2), rights);
        assert_eq!(to(cx, Some(WRITE)), Err(MapError::Refused), "later");
        let its = first_in(cx, &space, pages(0, 2)).expect("it's there");
        assert_eq!((its.rights, its.most), (Some(READ), Some(RUN)));
        assert!(write(cx, &space, va(place(1)), 1).is_err(), "nobody may");
        for rights in [Some(RUN), None, Some(READ)] {
            to(cx, rights).expect("less than it can have")
        }
        drop(space);
        cx.drain();
    })
}

/// How somebody uses a page.
#[derive(Clone, Copy, Debug)]
enum Uses {
    Reads,
    Writes,
    KernelReads,
    KernelWrites,
}
/// A file has pages up to its end and no more, however long the mapping is. The program hears that from the page itself: it isn't
/// a mistake in its addresses. A copy of the kernel's stops there, and says how far it came. Nobody pays for it.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn behind_the_end_is_sigbus() {
    alone_with_files("objects::behind_the_end_is_sigbus", |cx| {
        let long = text('a', 2 * PAGE + 5);
        // Another file comes behind it in the image, and one that has no page at all.
        let files = Files::new(&[('a', long.clone()), ('b', text('b', PAGE)), ('e', vec![])]);
        // The mapping's first page of the file, and how many pages the file has from there on.
        for (from, there) in [
            (('a', 0), 3),
            (('a', 2), 1),
            (('a', 3), 0),
            (('a', 1 << 40), 0),
            (('a', u64::MAX), 0),
            (('b', 0), 1),
            (('e', 0), 0),
        ] {
            let space = Active::own(cx);
            files.map(cx, &space, from, pages(0, 6), WRITE);
            for n in 0..there {
                read(cx, &space, va(place(n))).expect("the file has this page");
            }
            for uses in [
                Uses::Writes,
                Uses::Reads,
                Uses::KernelWrites,
                Uses::KernelReads,
            ] {
                for n in there..6 {
                    let at = place(n) + 9;
                    let cost = costs(cx, |cx| {
                        let end = match uses {
                            Uses::Reads => read(cx, &space, va(at)).map(drop),
                            Uses::Writes => write(cx, &space, va(at), 1).map(drop),
                            Uses::KernelReads => {
                                assert_eq!(get(cx, &space, at, &mut [0; 3]), Err(0));
                                return;
                            }
                            Uses::KernelWrites => {
                                assert_eq!(put(cx, &space, at, &mut [1; 3]), Err(0));
                                return;
                            }
                        };
                        let past = matches!(end, Err(TouchError::PastTheEnd));
                        assert!(
                            past,
                            "{uses:?}: page {n} of a mapping with {there}: {end:?}"
                        )
                    });
                    assert_eq!(cost, [0, 0, 0], "{uses:?} behind the end")
                }
                // Over the end.
                if there > 0 {
                    let at = place(there) - 2;
                    let end = match uses {
                        Uses::Reads | Uses::KernelReads => get(cx, &space, at, &mut [0; 5]),
                        Uses::Writes | Uses::KernelWrites => put(cx, &space, at, &mut [0; 5]),
                    };
                    assert_eq!(end, Err(2), "{uses:?}: bytes before the end")
                }
            }
            // Whoever may not write there makes a mistake of its own.
            protect(cx, &space, pages(0, 6), Some(READ)).expect("it's mapped");
            let end = write(cx, &space, va(place(5)), 1);
            assert!(
                matches!(end, Err(TouchError::Fault(_))),
                "it may not write: {end:?}"
            );
        }
        cx.drain();
    })
}

/// Behind the last byte of a file, its page has zeros. If an image is damaged and has something else there, it may be another
/// file's, and no program sees it: it gets a copy of what is the file's. It makes no difference for all other pages.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn the_rest_of_the_last_page_is_zero() {
    alone_with_files("objects::the_rest_of_the_last_page_is_zero", |cx| {
        for len in [1, 5, 8, PAGE - 1, PAGE] {
            let long = text('a', PAGE + len);
            let files = Files::new(&[('a', long.clone()), ('b', text('b', PAGE))]);
            let mut wants = long.clone();
            wants.resize(2 * PAGE, 0);
            for rights in [READ, WRITE] {
                let space = Active::own(cx);
                files.map(cx, &space, ('a', 0), pages(0, 2), rights);
                let mut was = vec![1; 2 * PAGE];
                get(cx, &space, place(0), &mut was).expect("it may be read");
                assert!(was == wants, "a file with {len} bytes in its last page");
                if rights == WRITE {
                    // What somebody writes there is only in its own page.
                    let last = va(place(2) - 1);
                    write(cx, &space, last, 7).expect("it may be written");
                    assert_eq!(read(cx, &space, last).expect("it may be read").0, 7)
                }
            }
            for behind in [0, (PAGE - len) / 2, PAGE.saturating_sub(len + 1)] {
                if behind >= PAGE - len {
                    continue;
                }
                let root = files.damaged(&long, behind, 0x55);
                let files = Files {
                    root,
                    ..Files::new(&[])
                };
                for (rights, access) in [(READ, Access::Read), (WRITE, Access::Write)] {
                    let space = Active::own(cx);
                    files.map(cx, &space, ('a', 0), pages(0, 2), rights);
                    read(cx, &space, va(place(0))).expect("this page is whole");
                    let cost = costs(cx, |cx| {
                        let there = space.resolve(&mut cx.at, &cx.me, va(place(1)), access);
                        there.expect("the file has this page");
                    });
                    assert_eq!(cost, [1, 1, 0], "a copy, and nobody has to hear of it");
                    let mut was = vec![1; 2 * PAGE];
                    get(cx, &space, place(0), &mut was).expect("it may be read");
                    assert!(was == wants, "a byte {behind} behind the end, {access:?}")
                }
            }
        }
        cx.drain();
    })
}

/// A program may write to a page of its private mapping, then not, then again, and it may fork anywhere on the way. As long as
/// nobody writes, the page stays the image's. Whoever does gets a page of its own, and all of them come back.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_right_that_comes_and_goes() {
    /// When the program forks.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Forks {
        AfterTheRead,
        OnceItMayWrite,
        OnceItMayNot,
    }
    alone_with_files("objects::a_right_that_comes_and_goes", |cx| {
        let long = text('a', PAGE);
        let files = Files::new(&[('a', long.clone())]);
        let before = files.bytes();
        let at = va(place(0) + 3);
        let its = long[3];
        for when in [
            Forks::AfterTheRead,
            Forks::OnceItMayWrite,
            Forks::OnceItMayNot,
        ] {
            let parent = Active::own(cx);
            files.map(cx, &parent, ('a', 0), pages(0, 1), READ);
            assert_eq!(read(cx, &parent, at).expect("it may be read").0, its);
            let mut child = None;
            let mut step = |cx: &mut Cx, now: Forks, to: Rights| {
                if now == when {
                    child = Some(fork(cx, &parent))
                }
                protect(cx, &parent, pages(0, 1), Some(to)).expect("it's mapped");
                assert_eq!(read(cx, &parent, at).expect("it may be read").0, its);
            };
            step(cx, Forks::AfterTheRead, WRITE);
            step(cx, Forks::OnceItMayWrite, READ);
            let end = write(cx, &parent, at, 1);
            assert!(
                matches!(end, Err(TouchError::Fault(_))),
                "it may not any more: {end:?}"
            );
            step(cx, Forks::OnceItMayNot, WRITE);
            let (parent, child) = (parent.leave(), child.expect("it forked"));
            // Both have one list, so the first one that writes needs a list of its own as well.
            for (space, byte, lists) in [(&child, 0xc0, 1), (&parent, 0xa0, 0)] {
                Active::with(cx, space, |cx, space| {
                    protect(cx, space, pages(0, 1), Some(WRITE)).expect("it's mapped");
                    assert_eq!(
                        read(cx, space, at).expect("it may be read").0,
                        its,
                        "{when:?}"
                    );
                    let cost = costs(cx, |cx| {
                        write(cx, space, at, byte).expect("it may be written");
                    });
                    let want = [1 + lists, 1];
                    assert_eq!(cost[..2], want, "a page of its own, and a copy: {when:?}");
                    protect(cx, space, pages(0, 1), Some(READ)).expect("it's mapped");
                    let end = write(cx, space, at, 1);
                    assert!(
                        matches!(end, Err(TouchError::Fault(_))),
                        "not any more: {end:?}"
                    );
                })
            }
            for (space, byte) in [(&child, 0xc0), (&parent, 0xa0)] {
                let mut was = vec![0; PAGE];
                get(cx, space, place(0), &mut was).expect("it may be read");
                let mut wants = long.clone();
                wants[3] = byte;
                assert!(
                    was == wants,
                    "what it wrote, and the rest of the file's page: {when:?}"
                )
            }
            drop((parent, child));
            nothing_is_out(cx, "a parent and its child")
        }
        assert!(files.bytes() == before, "somebody has changed the image")
    })
}

/// A thread reads an image's page all the time, so its CPU remembers it. Another one of the same program writes there, or the
/// kernel does for it, which makes it another page. From then on nobody reads the image's.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_reader_never_sees_the_images_page() {
    alone("objects::a_reader_never_sees_the_images_page", || {
        static SAID: AtomicU32 = AtomicU32::new(0);
        on(2, 32 << 20, 200, |cx| {
            let long = text('a', PAGE);
            let at = va(place(0));
            let space = Active::shared(cx);
            if cx.cpu.0 == 1 {
                for round in 1..=cx.rounds() {
                    cx.meet();
                    assert_eq!(read(cx, &space, at).expect("it may be read").0, long[0]);
                    let was = shared_tests::glances(at);
                    assert_eq!(was, Some(long[0]), "it remembers the page");
                    cx.meet();
                    loop {
                        let said = SAID.load(SeqCst);
                        let now = read(cx, &space, at).expect("it may be read").0;
                        if said == round {
                            assert_eq!(now, 2, "it reads the image's page");
                            break;
                        }
                        assert!(now == long[0] || now == 2)
                    }
                    cx.meet();
                    cx.round_done()
                }
                return;
            }
            let files = Files::new(&[('a', long.clone())]);
            for round in 1..=cx.rounds() {
                files.map(cx, &space, ('a', 0), pages(0, 1), WRITE);
                cx.meet();
                cx.meet();
                if round % 2 == 0 {
                    write(cx, &space, at, 2).expect("it may be written");
                } else {
                    put(cx, &space, place(0), &mut [2]).expect("it may be written")
                }
                SAID.store(round, SeqCst);
                cx.meet();
                cx.round_done()
            }
        })
    })
}

/// Two independent spaces mapping the same file of one image touch its first page at the same moment:
/// CPU 0 pauses inside `Space::with_page` via `Meeting` while CPU 1 completes its first read (zero copies)
/// and private write (one copy), then CPU 0 finishes its first read (zero copies) and sees the untouched
/// image byte.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn two_spaces_touch_an_image_page_together() {
    static BOTH: Meeting = Meeting::new("two spaces touch one image page at once");
    alone("objects::two_spaces_touch_an_image_page_together", || {
        on(2, 32 << 20, 0, |cx| {
            let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(1));
            let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(1));
            let long = text('a', 4 * PAGE);
            static IMAGE: Mutex<Option<Files>> = Mutex::new(None);
            if cx.cpu.0 == 0 {
                *IMAGE.lock().expect("nobody panics") = Some(Files::new(&[('a', long.clone())]));
            }
            cx.meet();
            let space = Active::own(cx);
            {
                let guard = IMAGE.lock().expect("nobody panics");
                let files = guard.as_ref().expect("image mapped");
                files.map(cx, &space, ('a', 0), pages(0, 4), WRITE);
            }
            cx.drain();
            cx.meet();
            if let Some(both) = &mut stays {
                let copies_before = Fake::counts()[Count::PageCopied as usize];
                let mut met = false;
                let on_frame = || {
                    if !met {
                        met = true;
                        both.stay();
                    }
                    false
                };
                let was = Fake::during_if(Place::Counts(Count::FrameOut), on_frame, || {
                    read(cx, &space, va(place(0)))
                })
                .expect("it may be read");
                assert!(met, "CPU 0 paused inside first touch");
                assert_eq!(was, (long[0], 1), "CPU 0 sees untouched image byte");
                assert_eq!(
                    Fake::counts()[Count::PageCopied as usize] - copies_before,
                    1,
                    "only CPU 1's private write copies the image page"
                );
            } else if let Some(both) = &mut comes {
                both.wait();
                let copies_before = Fake::counts()[Count::PageCopied as usize];
                let was = read(cx, &space, va(place(0))).expect("CPU 1 reads image page");
                assert_eq!(was, (long[0], 1), "CPU 1 reads image byte");
                assert_eq!(
                    Fake::counts()[Count::PageCopied as usize],
                    copies_before,
                    "CPU 1 first read takes zero copies"
                );
                write(cx, &space, va(place(0)), 0xee).expect("CPU 1 private write");
                assert_eq!(
                    glances(va(place(0))),
                    Some(0xee),
                    "CPU 1 sees its own write"
                );
                assert_eq!(
                    read(cx, &space, va(place(1))).expect("page 1").0,
                    long[PAGE],
                    "neighbour page unchanged"
                );
                both.come();
            }
            cx.meet();
            drop(space);
            cx.drain();
            cx.meet();
            if cx.cpu.0 == 0 {
                drop(IMAGE.lock().expect("nobody panics").take());
                cx.drain();
                nothing_is_out(cx, "two spaces on one image");
            }
            cx.meet()
        })
    })
}
/// No mistake: measures spinlock holds for an image's pages (first read in a cold block, read in a warm block,
/// and private write that copies the image page).
#[test]
fn an_images_page_takes_no_extra_holds() {
    alone("objects::an_images_page_takes_no_extra_holds", || {
        on(1, 64 << 20, 1, |cx| {
            let files = Files::new(&[('a', text('a', PAGE * 4))]);
            let space = Active::own(cx);
            let at = VaRange {
                start: va(1 << 21),
                pages: Pages(4),
            };
            files.map(cx, &space, ('a', 0), at, WRITE);
            let (_, cold_read) = OneEach::holds_of(|| {
                space
                    .resolve(&mut cx.at, &cx.me, va(1 << 21), Access::Read)
                    .expect("cold read")
            });
            let (_, warm_read) = OneEach::holds_of(|| {
                space
                    .resolve(
                        &mut cx.at,
                        &cx.me,
                        va((1 << 21) + PAGE as u64),
                        Access::Read,
                    )
                    .expect("warm read")
            });
            let (_, copy_write) = OneEach::holds_of(|| {
                space
                    .resolve(&mut cx.at, &cx.me, va(1 << 21), Access::Write)
                    .expect("copy write")
            });
            // In a planted build, image reads also run the object-page wait hook. Two of the first read's are for a
            // piece of 64 bytes: it's the first one to want such a piece, and has to cut a frame. One more says that the frame is cut, because
            // whoever stands in line for memory waits for the other pieces.
            let want = if cfg!(carrick_planted) {
                (10, 1, 1)
            } else {
                (9, 0, 1)
            };
            assert_eq!(
                (cold_read, warm_read, copy_write),
                want,
                "image page holds (cold_read, warm_read, copy_write)"
            );
            drop((space, files));
            cx.drain();
            cx.round_done()
        })
    })
}
