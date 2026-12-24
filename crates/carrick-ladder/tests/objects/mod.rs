//! Mappings of an image's files. The host maps the image as it does for a real machine, so Miri can't run these.
use super::*;
use carrick_arch::Rights;
use carrick_files::{Name, Node};
use carrick_linux::{About, Contents, Gid, Image, Mode, Packer, TreePath, Uid, WallTime};
use carrick_mem::{MemObject, PageNr, Source};
use carrick_sync::Until;
use shared_tests::{fork, read, write};
use space_tests::{ALL, get, map_at, put};
use std::os::unix::fs::FileExt;

/// The bytes of a file whose name is one letter. No two of its pages begin alike, and no two files.
fn text(name: char, len: usize) -> Vec<u8> {
    let first = |page: usize| (page as u8).wrapping_mul(7) ^ name as u8;
    let byte = |n: usize| match n % PAGE {
        0 => first(n / PAGE),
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
    fn object(&self, cx: &mut Cx, name: char) -> Ref<MemObject<Fake>> {
        let mut text = [0; 4];
        let name = Name::new(name.encode_utf8(&mut text).as_bytes()).expect("a name");
        let file = (self.root).lookup(&mut cx.at, &cx.me, name, Until::default());
        let file = file.expect("it isn't damaged").expect("it's there");
        file.object(&mut cx.at).expect("it's a file")
    }
    /// All that is in the host's file.
    fn bytes(&self) -> Vec<u8> {
        let file = self.image.file();
        let mut all = vec![0; file.metadata().expect("its length").len() as usize];
        file.read_exact_at(&mut all, 0).expect("its bytes");
        all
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
        };
        let new = NewMapping {
            rights: Some(rights),
            mark: Mark::default(),
            what: Mapped::Private(Some(source)),
        };
        map_at(cx, space, Some(to.start), to.pages.0, new).expect("room");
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

/// A fork shares what the parent has written, and of the image's pages there is nothing to share: it copies their places, and
/// counts none. So the page that nobody has written to is the image's in both, and each gets its own copy when it writes.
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
            assert_eq!(cost, [2, 0, 1], "a root, a block and a flush");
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
/// Mappings of two files and of none are cut anywhere, some get other rights, and others take their place. Each page goes on
/// showing the same. There are more pages than a change does at once.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_cut_shows_the_same_bytes() {
    const PAGES: usize = 200;
    const OF: usize = 230;
    alone_with_files("objects::a_cut_shows_the_same_bytes", |cx| {
        let files = Files::new(&['a', 'b'].map(|name| (name, text(name, OF * PAGE))));
        for _ in 0..6 {
            let space = Active::own(cx);
            let mut is = [Is::Nothing; PAGES];
            for _ in 0..30 {
                let first = cx.below(PAGES);
                let many = [1, 3, PAGES][cx.below(3)].min(PAGES - first);
                let to = pages(first as u64, many);
                match cx.below(5) {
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
                        Is::Of(name, page) => Some(text_at(name, page)),
                    };
                    assert_eq!(was, wants, "page {n}, which is {:?}", is[n])
                }
            }
        }
        cx.drain();
    })
}
/// The first byte of that page.
fn text_at(name: char, page: usize) -> u8 {
    (page as u8).wrapping_mul(7) ^ name as u8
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

/// The CPU runs what is in the image, also after the program was forked, and when the page could only be read before.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn an_images_code_runs() {
    alone_with_files("objects::an_images_code_runs", |cx| {
        let code = |n: u64| {
            let mut page = bytes_of(&Step::Call([n, 0, 0]).words()).to_vec();
            page.resize(PAGE, 0);
            page
        };
        let files = Files::new(&[('a', [code(1), code(2), code(3)].concat())]);
        let runs = |cx: &mut Cx, space: &Space, n: usize| {
            let at = va(place(n));
            for faults in 0..3 {
                let (trap, regs) = space_tests::run(at);
                match trap {
                    Trap::PageFault { va, access } => space
                        .resolve(&mut cx.at, &cx.me, va, access)
                        .expect("it may be run"),
                    Trap::Syscall { .. } => {
                        assert_eq!(regs.call[0], n as u64 + 1, "it runs other code");
                        return faults;
                    }
                    Trap::Fault(_) | Trap::Pending => panic!("it runs other code: {trap:?}"),
                }
            }
            panic!("a fault that never ends")
        };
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
        let object = files.object(cx, 'a');
        let most = Rights {
            write: false,
            execute: true,
        };
        let shared = |cx: &mut Cx, rights| {
            let source = Source {
                object: object.clone(),
                first: PageNr(0),
                most,
            };
            let new = NewMapping {
                rights: Some(rights),
                mark: Mark::default(),
                what: Mapped::Shared(source),
            };
            map_at(cx, &space, Some(pages(0, 1).start), 2, new).map(drop)
        };
        assert_eq!(shared(cx, WRITE), Err(MapError::Refused), "a new one");
        assert_eq!(first_in(cx, &space, pages(0, 2)), None, "nothing is there");
        shared(cx, READ).expect("it may be read");
        let was = read(cx, &space, va(place(1))).expect("it may be read").0;
        assert_eq!(was, text_at('a', 1));
        let to = |cx: &mut Cx, rights| protect(cx, &space, pages(0, 2), rights);
        assert_eq!(to(cx, Some(WRITE)), Err(MapError::Refused), "later");
        let its = first_in(cx, &space, pages(0, 2)).expect("it's there");
        assert_eq!((its.rights, its.most), (Some(READ), Some(most)));
        assert!(write(cx, &space, va(place(1)), 1).is_err(), "nobody may");
        for rights in [Some(RUN), None, Some(READ)] {
            to(cx, rights).expect("less than it can have")
        }
        drop((space, object));
        cx.drain();
    })
}
