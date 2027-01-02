//! What is in the files of a tree in memory. How one file's bytes, pages and turn go is in the kernel's `file_tests`. Here it's what the tree adds: names,
//! times, its limit, and whose memory it is.
use super::{
    ABOUT, Cx, Node, Through, at as path, here, in_the_kernel,
    memory::{NO_LIMIT, grows_for},
    packed, range, root_of,
};
use carrick_arch::{Arch, CpuId, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_files::{
    Asker, Change, ChangeEnd, CopyEnd, FileEnd, Gives, IfThere, Limits, Mapped, MayWrite, NewTimes,
    Part, Refused, SaysTimes, Seen, SeenCut, Stamps, TreeSize, WallTime, WriteAt, WriteEnd,
    WriteTo, Written,
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, FakeCpu, Setup},
    one_each::own_errands,
    toy::map_pages,
};
use carrick_mem::{
    AccessError, Maps, Mark, NewMapping, PageNr, Piece, Ref, Source, Space, Sys, Tally, Transfer,
};
use carrick_sync::{At, Current, PagesL, StreamL, Ticks, Top, TreeL, Until};
use carrick_wire::Racy;
use std::{
    sync::{
        Barrier, Mutex,
        atomic::{AtomicI64, Ordering::SeqCst},
    },
    thread,
};

const START: u64 = 1 << 21;
/// A program's memory, from which bytes come.
pub struct Program {
    space: Ref<Space<Fake>>,
    pub pages: Pages,
}
impl Program {
    pub fn new(cx: &mut Cx<'_, '_, '_>, pages: Pages) -> Program {
        let space = Space::new(cx.at).expect("there is memory");
        let all = VaRange {
            start: UserVa::new(START).expect("an address of a program"),
            pages,
        };
        let rights = Rights {
            write: true,
            execute: false,
        };
        map_pages(&space, cx.at, cx.me, all, rights).expect("there is memory");
        Program { space, pages }
    }
    pub fn writes(
        &self,
        cx: &mut Cx<'_, '_, '_>,
        file: &Node,
        (to, times): (WriteAt, NewTimes),
        bytes: &[u8],
    ) -> Result<Written, WriteEnd> {
        self.writes_at(cx, file, (to, &|| times), bytes)
    }
    fn writes_at(
        &self,
        cx: &mut Cx<'_, '_, '_>,
        file: &Node,
        (to, times): (WriteAt, &SaysTimes<'_>),
        bytes: &[u8],
    ) -> Result<Written, WriteEnd> {
        assert!(bytes.len() <= self.pages.0 * PAGE, "the test's own");
        let mut all = Transfer::new(&self.space, range(START, bytes.len()));
        let mut mine = bytes.to_vec();
        let put = all.put(cx.at, cx.me, &Racy::of(&mut mine));
        put.expect("it may be written");
        let mut from = Transfer::new(&self.space, range(START, bytes.len()));
        let to = WriteTo {
            at: to,
            most: u64::MAX,
            times,
        };
        let by = &Asker::nobody(cx.me);
        file.write(cx.at, by, to, &mut from, Until::default())
    }
}
/// A new time for what is written.
pub fn written(n: i64) -> NewTimes {
    NewTimes {
        written: Some(WallTime(n)),
        ..NewTimes::default()
    }
}
pub const END: (WriteAt, NewTimes) = (
    WriteAt::End,
    NewTimes {
        made: None,
        read: None,
        written: None,
        changed: None,
    },
);
impl Cx<'_, '_, '_> {
    pub fn cuts(&mut self, file: &Node, to: u64, times: NewTimes) -> (Option<SeenCut>, bool) {
        self.cuts_if(file, (to, times), Ok(()))
    }
    pub fn cuts_if(
        &mut self,
        file: &Node,
        to: (u64, NewTimes),
        says: Result<(), Refused>,
    ) -> (Option<SeenCut>, bool) {
        let mut saw = None;
        let by = &Asker::nobody(self.me);
        let look = &mut |_: &mut At<'_, PagesL>, seen: SeenCut| {
            saw = Some(seen);
            says
        };
        let (to, times) = to;
        let end = file.cut(self.at, by, (to, &|| times), Until::default(), look);
        match end {
            Ok(()) => (saw, true),
            Err(ChangeEnd::Refused(Refused)) => (saw, false),
            Err(why) => panic!("a cut: {why:?}"),
        }
    }
    pub fn when_written(&mut self, file: &Node) -> WallTime {
        self.attr(file).expect("it's there").times.written
    }
    pub fn space(&mut self, tree: &Node) -> TreeSize {
        let by = &Asker::nobody(self.me);
        tree.whole_tree(self.at, by, Until::default())
            .expect("it's there")
    }
}

/// A file's bytes belong to the file, whatever its name is and whether it has one.
#[test]
fn bytes_stay_with_the_file() {
    in_the_kernel("bytes::bytes_stay_with_the_file", |cx| {
        let program = Program::new(cx, Pages(3));
        let by = Tally::new(cx.at).expect("there is memory");
        let root = grows_for(cx, by, NO_LIMIT).expect("there is memory");
        let file = cx.file(&root, "file");
        assert_eq!(cx.look_at(&file, 0, 9).expect("it's empty"), b"");
        let text: Vec<u8> = (0..2 * PAGE + 5).map(|n| (n % 251) as u8 + 1).collect();
        let (one, two) = text.split_at(PAGE - 3);
        for part in [one, two] {
            let done = program.writes(cx, &file, END, part);
            assert_eq!(done.expect("there is room").count, part.len());
        }
        let is = |cx: &mut Cx<'_, '_, '_>, file: &Node, text: &[u8]| {
            let size = cx.attr(file).expect("it's there").size;
            assert_eq!(size, text.len() as u64, "how long it is");
            let got = cx.look_at(file, 0, 4 * PAGE).expect("it isn't damaged");
            assert!(got == text, "other bytes")
        };
        is(cx, &file, &text);
        cx.renames((&root, "file"), (&root, "other"), IfThere::Refuse)
            .expect("the name is free");
        let other = cx.go(&root, "other");
        is(cx, &other, &text);

        // Whoever takes the name away sees how long the file is.
        let mut saw = None;
        let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            saw = seen.node.map(|node| (node.attr.size, node.mapped));
            Ok(())
        };
        let object = {
            let by = &Asker::nobody(cx.me);
            let until = Until::default();
            (file.object(cx.at, by, MayWrite::Yes, until)).expect("a file can be mapped")
        };
        let by = &Asker::nobody(cx.me);
        let name = carrick_files::Name::new(b"other").expect("a name");
        let what = (Some(name), Stamps::default());
        let gone = root.remove(cx.at, by, what, Until::default(), looks);
        gone.expect("it's there");
        let want = Some((text.len() as u64, Mapped::No));
        assert_eq!(saw, want, "how long a look sees it");
        cx.settles();
        is(cx, &file, &text);
        program
            .writes(cx, &file, END, b"more")
            .expect("there is room");
        drop((file, other));
        cx.settles();

        // Nobody has it open. Whoever still has its bytes finds them.
        let mut last = Vec::new();
        let read = object.read(
            &mut cx.at.lend(),
            cx.me,
            text.len() as u64,
            9,
            &mut |_, _, piece| {
                match piece {
                    Piece::Bytes(bytes) => {
                        let mut to = vec![0; bytes.len()];
                        bytes.copy_to(&mut to);
                        last.extend(to)
                    }
                    Piece::Zeros(zeros) => last.extend(zeros),
                }
                Ok(())
            },
        );
        assert_eq!(read.expect("nothing is in the way"), 4);
        assert_eq!(last, b"more", "what was written last");
        assert_eq!(object.is_mapped(), Maps::Nobody);
        assert_eq!(cx.space(&root).bytes, 3 * PAGE as u64, "it still counts");
        drop(object);
        cx.settles();
        assert_eq!(cx.space(&root).bytes, 0, "its room is free again")
    })
}

impl Cx<'_, '_, '_> {
    /// Copies into `to`, from a place in `from` on.
    fn copies(
        &mut self,
        (to, place, times): (&Node, WriteAt, NewTimes),
        (file, at): (&Node, u64),
        len: usize,
    ) -> Result<Written, CopyEnd> {
        let to_write = WriteTo {
            at: place,
            most: u64::MAX,
            times: &|| times,
        };
        let by = &Asker::nobody(self.me);
        let from = Part { file, at, len };
        to.copies(self.at, by, to_write, from, Until::default())
    }
    fn holds(&mut self, file: &Node, want: &[u8]) {
        let size = self.attr(file).expect("it's there").size;
        assert_eq!(size, want.len() as u64, "how long it is");
        let got = self.look_at(file, 0, want.len() + 9);
        assert!(got.expect("it isn't damaged") == want, "other bytes")
    }
}
/// From one tree to another, from a file to itself, and from an image. Real Linux's answers are in the record of `filetofile`.
#[test]
fn a_file_gets_another_ones_bytes() {
    in_the_kernel("bytes::a_file_gets_another_ones_bytes", |cx| {
        const LONG: usize = 10_000;
        let program = Program::new(cx, Pages(3));
        let [one, other] = [(); 2].map(|()| {
            let by = Tally::new(cx.at).expect("there is memory");
            grows_for(cx, by, NO_LIMIT).expect("there is memory")
        });
        let (from, to) = (cx.file(&one, "from"), cx.file(&other, "to"));
        let text: Vec<u8> = (0..LONG).map(|n| (n % 251) as u8 + 1).collect();
        let done = program.writes(cx, &from, END, &text);
        assert_eq!(done.expect("there is room").count, LONG);

        // More than there is, and not from a page's beginning on either side.
        let place = WriteAt::Place(3);
        let done = cx.copies((&to, place, written(7)), (&from, 5), LONG);
        let all = Written {
            end: LONG as u64 - 2,
            count: LONG - 5,
        };
        assert_eq!(done.expect("there is room"), all, "up to the end");
        let want = [&[0; 3][..], &text[5..]].concat();
        cx.holds(&to, &want);
        assert_eq!(cx.when_written(&to), WallTime(7), "the time after a copy");
        for at in [LONG as u64, 50_000, u64::MAX] {
            let done = cx.copies((&to, WriteAt::End, written(8)), (&from, at), 10);
            assert_eq!(done.expect("nothing is in the way").count, 0);
            let when = cx.when_written(&to);
            assert_eq!(when, WallTime(7), "the time after a copy of nothing")
        }
        cx.holds(&to, &want);

        // To its own end: it goes on through what it has just written.
        let done = cx.copies((&from, END.0, END.1), (&from, 0), 3 * LONG);
        assert_eq!(done.expect("there is room").count, 3 * LONG);
        cx.holds(&from, &text.repeat(4));
    })
}
/// An image's file is copied like any other. A folder is none, on either side, and whoever copies hears on which.
#[test]
fn a_copy_says_which_file_is_at_fault() {
    in_the_kernel("bytes::a_copy_says_which_file_is_at_fault", |cx| {
        let text: Vec<u8> = (0..PAGE + 9).map(|n| (n % 251) as u8 + 1).collect();
        let image = root_of(&packed(|packer| {
            (packer.file(&path("/file"), ABOUT, here(&text))).expect("a new name")
        }));
        let old = cx.go(&image, "file");
        let by = Tally::new(cx.at).expect("there is memory");
        let root = grows_for(cx, by, NO_LIMIT).expect("there is memory");
        let new = cx.file(&root, "new");
        let to = (&new, WriteAt::End, END.1);
        let done = cx.copies(to, (&old, 0), 3 * PAGE);
        assert_eq!(done.expect("there is room").count, text.len());
        cx.holds(&new, &text);

        let end = cx.copies(to, (&root, 0), 10);
        let is_source = matches!(end, Err(CopyEnd::Source(FileEnd::OtherKind)));
        assert!(is_source, "a folder has no bytes: {end:?}");
        let end = cx.copies((&root, WriteAt::End, END.1), (&old, 0), 10);
        let other_kind = WriteEnd::Change(ChangeEnd::File(FileEnd::OtherKind));
        let Err(CopyEnd::Target(why)) = end else {
            panic!("a folder takes no bytes: {end:?}")
        };
        assert_eq!(format!("{why:?}"), format!("{other_kind:?}"));
        let end = cx.copies((&old, WriteAt::End, END.1), (&new, 0), 10);
        let read_only = matches!(
            end,
            Err(CopyEnd::Target(WriteEnd::Change(ChangeEnd::ReadOnly)))
        );
        assert!(read_only, "nobody writes to an image: {end:?}");
        cx.holds(&new, &text);
    })
}

/// A file has its new time as soon as a write to it begins, as on Linux.
#[test]
fn times_come_before_the_first_byte() {
    /// Looks at the file between two pages of a write to it.
    struct Looks<'a> {
        file: &'a Node,
        left: usize,
        saw: Vec<(u64, WallTime)>,
    }
    impl Gives<Fake> for Looks<'_> {
        fn left(&self) -> usize {
            self.left
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "only a whole stack could ask a file about itself in the middle of a write to it"
        )]
        fn gives(
            &mut self,
            _: &mut At<'_, StreamL>,
            me: &Current<'_, Fake>,
            to: &Racy<'_>,
        ) -> Result<(), AccessError> {
            let asker = Asker::nobody(me);
            // SAFETY: a tree in memory says this with a short lock of the file's record alone, and waits for nobody.
            let top = &mut unsafe { At::<Top>::enter() };
            let attr = self.file.attr(top, &asker, Until::default());
            let attr = attr.expect("it's there");
            self.saw.push((attr.size, attr.times.written));
            to.copy_from(&vec![1; to.len()]);
            self.left -= to.len();
            Ok(())
        }
    }
    in_the_kernel("bytes::times_come_before_the_first_byte", |cx| {
        let program = Program::new(cx, Pages(1));
        let root = cx.tree();
        let file = cx.file(&root, "file");
        let long = WriteTo {
            at: WriteAt::End,
            most: u64::MAX,
            times: &|| written(7),
        };
        let mut looks = Looks {
            file: &file,
            left: 2 * PAGE,
            saw: Vec::new(),
        };
        let by = &Asker::nobody(cx.me);
        let done = file.write(cx.at, by, long, &mut looks, Until::default());
        assert_eq!(done.expect("there is room").count, 2 * PAGE);
        let want = [(0, WallTime(7)), (PAGE as u64, WallTime(7))];
        assert_eq!(looks.saw, want, "the time while a write goes on");

        // A write of nothing is none. One that finds no byte in the program's memory is.
        let end = (WriteAt::End, written(8));
        program.writes(cx, &file, end, b"").expect("nothing to do");
        let mut from = Transfer::new(&program.space, range(START + PAGE as u64, 5));
        let to = WriteTo {
            times: &|| written(9),
            ..long
        };
        assert_eq!(cx.when_written(&file), WallTime(7), "nothing was to write");
        let fault = file.write(cx.at, by, to, &mut from, Until::default());
        assert!(matches!(fault, Err(WriteEnd::Memory(_))), "{fault:?}");
        assert_eq!(cx.when_written(&file), WallTime(9), "a write with a fault");

        // A cut is one, also if it's just as long as before. A no isn't.
        let seen = |from: usize, to| {
            Some(SeenCut {
                from: from as u64,
                to,
                mapped: Mapped::No,
            })
        };
        let no = cx.cuts_if(&file, (0, written(10)), Err(Refused));
        assert_eq!(no, (seen(2 * PAGE, 0), false), "what a look at a cut sees");
        let attr = cx.attr(&file).expect("it's there");
        let want = (2 * PAGE as u64, WallTime(9));
        assert_eq!((attr.size, attr.times.written), want, "after a no");
        let yes = cx.cuts(&file, 5, written(11));
        assert_eq!(yes, (seen(2 * PAGE, 5), true));
        assert_eq!(cx.when_written(&file), WallTime(11), "the time of a cut");
        let same = cx.cuts(&file, 5, written(12));
        assert_eq!(same, (seen(5, 5), true));
        assert_eq!(cx.when_written(&file), WallTime(12), "the time of a cut");
        cx.look_at(&file, 0, 9).expect("it isn't damaged");
        assert_eq!(
            cx.when_written(&file),
            WallTime(12),
            "a read writes nothing"
        )
    })
}

/// Two change one file, and one of them has its turn. The other one waits and comes later. So it brings a later time, whoever has asked first. That
/// goes for a write as for a cut.
#[test]
fn whoever_is_later_brings_a_later_time() {
    #[derive(Clone, Copy, PartialEq)]
    enum Later {
        Writes,
        Cuts,
    }
    /// The clock on the wall. It goes on as soon as somebody waits for the turn.
    static NOW: AtomicI64 = AtomicI64::new(0);
    static FILE: Mutex<Option<Node>> = Mutex::new(None);
    /// One CPU is in its turn, and the other one has done what it was to.
    static STEPS: Barrier = Barrier::new(2);
    fn now() -> NewTimes {
        written(NOW.load(SeqCst))
    }
    /// Gives its bytes as soon as the other CPU sleeps.
    struct Waits(usize);
    impl Gives<Fake> for Waits {
        fn left(&self) -> usize {
            self.0
        }
        fn gives(
            &mut self,
            _: &mut At<'_, StreamL>,
            _: &Current<'_, Fake>,
            to: &Racy<'_>,
        ) -> Result<(), AccessError> {
            STEPS.wait();
            while !FakeCpu::sleeps_on(CpuId(1)) {
                thread::yield_now()
            }
            NOW.fetch_add(1, SeqCst);
            to.copy_from(&vec![1; to.len()]);
            self.0 -= to.len();
            Ok(())
        }
    }
    const NAME: &str = "bytes::whoever_is_later_brings_a_later_time";
    alone(NAME, || {
        let setup = Setup {
            cpus: 2,
            ram: 32 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |cpu, at, me| {
            let cx = &mut Cx {
                at,
                me,
                through: Through::Nothing,
            };
            for later in [Later::Writes, Later::Cuts] {
                if cpu.0 == 0 {
                    let root = cx.tree();
                    let file = cx.file(&root, "file");
                    *FILE.lock().expect("nobody panics with it") = Some(file.clone());
                    let first = NOW.load(SeqCst);
                    let to = WriteTo {
                        at: WriteAt::End,
                        most: u64::MAX,
                        times: &now,
                    };
                    let by = &Asker::nobody(cx.me);
                    let done = file.write(cx.at, by, to, &mut Waits(5), Until::default());
                    assert_eq!(done.expect("there is room").count, 5);
                    STEPS.wait();
                    let last = WallTime(first + 1);
                    assert_eq!(
                        cx.when_written(&file),
                        last,
                        "the time of whoever came last"
                    );
                    drop((file, root));
                    cx.settles()
                } else {
                    STEPS.wait();
                    let file = FILE.lock().expect("nobody panics with it").take();
                    let file = file.expect("the other one has made it");
                    match later {
                        Later::Writes => {
                            let program = Program::new(cx, Pages(1));
                            program
                                .writes_at(cx, &file, (WriteAt::End, &now), b"x")
                                .expect("there is room");
                        }
                        Later::Cuts => {
                            let by = &Asker::nobody(cx.me);
                            let look = &mut |_: &mut At<'_, PagesL>, _| Ok(());
                            let cut = file.cut(cx.at, by, (1, &now), Until::default(), look);
                            cut.expect("nobody refuses");
                        }
                    }
                    drop(file);
                    cx.settles();
                    STEPS.wait();
                }
            }
        });
    })
}

/// Whoever wants to change a file, or a name of it, hears whether a program has it mapped.
#[test]
fn a_look_says_whether_it_is_mapped() {
    in_the_kernel("bytes::a_look_says_whether_it_is_mapped", |cx| {
        let root = cx.tree();
        let file = cx.file(&root, "file");
        cx.cuts(&file, PAGE as u64, NewTimes::default());
        let object = {
            let by = &Asker::nobody(cx.me);
            file.object(cx.at, by, MayWrite::Yes, Until::default())
        };
        let what = carrick_mem::Mapped::Shared(Source {
            object: object.expect("a file can be mapped"),
            first: PageNr(0),
            most: Rights {
                write: true,
                execute: false,
            },
            keeps: None,
        });
        let (rights, mark) = (None, Mark::default());
        let new = NewMapping { rights, mark, what };
        let all = VaRange {
            start: UserVa::new(START).expect("an address of a program"),
            pages: Pages(1),
        };
        let space = Space::<Fake>::new(cx.at).expect("there is memory");
        let (at, me) = (&mut *cx.at, cx.me);
        let mapped = space.change(at, me, |list, at| list.map(at, me, all, new));
        mapped.expect("there is memory");
        let sees = |cx: &mut Cx<'_, '_, '_>, want| {
            let mut saw = None;
            let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                saw = seen.node.map(|node| node.mapped);
                Err(Refused)
            };
            let by = &Asker::nobody(cx.me);
            let name = carrick_files::Name::new(b"file").expect("a name");
            let what = (Some(name), Stamps::default());
            let no = root.remove(cx.at, by, what, Until::default(), looks);
            assert!(matches!(no, Err(ChangeEnd::Refused(_))), "{no:?}");
            assert_eq!(saw, Some(want), "what a look sees");
            let no = (PAGE as u64, NewTimes::default());
            let (saw, _) = cx.cuts_if(&file, no, Err(Refused));
            let saw = saw.map(|seen| seen.mapped);
            assert_eq!(saw, Some(want), "what a look at a cut sees")
        };
        sees(cx, Mapped::Yes);
        drop(space);
        cx.settles();
        sees(cx, Mapped::No)
    })
}

/// A program touches a file's page through a mapping, to write there. So the file has been written, and whoever looks next knows when. It goes by the
/// touch, as on a tmpfs of Linux: one more write to a page that the program has already doesn't count.
#[test]
fn a_write_through_a_mapping_has_a_time() {
    const PAGES: usize = 5;
    let hand = |written: i64| NewTimes {
        written: Some(WallTime(written)),
        changed: Some(WallTime(written)),
        ..NewTimes::default()
    };
    in_the_kernel("bytes::a_write_through_a_mapping_has_a_time", |cx| {
        let root = cx.tree();
        let file = cx.file(&root, "file");
        cx.cuts(&file, (PAGES * PAGE) as u64, hand(-5));
        let shared = mapped(cx, &file, carrick_mem::Mapped::Shared, PAGES);
        let own = mapped(
            cx,
            &file,
            |source| carrick_mem::Mapped::Private(Some(source)),
            PAGES,
        );
        let times = |cx: &mut Cx<'_, '_, '_>| {
            let times = cx.attr(&file).expect("it's there").times;
            (times.written, times.changed)
        };
        let both = |at: i64| (WallTime(at), WallTime(at));
        // The clock stands still by itself. So each step has a time of its own only if the test sees to it.
        FakeCpu::let_the_clock_run();
        let later = || {
            let Ticks(now) = FakeCpu::now();
            FakeCpu::skip_to(Ticks(now + FakeCpu::HZ));
            Fake::wall_at(FakeCpu::now())
        };

        later();
        writes_to(cx, &own, 0);
        assert_eq!(times(cx), both(-5), "only its program sees that");

        let before = later();
        writes_to(cx, &shared, 0);
        let after = later();
        let (first, changed) = times(cx);
        assert!(
            (before..after).contains(&first) && changed == first,
            "the first write to a page: {before:?}, {first:?}, {changed:?}, {after:?}"
        );
        writes_to(cx, &shared, 0);
        assert_eq!(times(cx), (first, first), "one more to the same page");
        reads_from(cx, &shared, 1);
        later();
        writes_to(cx, &shared, 1);
        assert_eq!(times(cx), (first, first), "it has read that page before");

        // Nobody looks in between. A cut doesn't either, and `change` does.
        later();
        writes_to(cx, &shared, 2);
        cx.cuts(&file, (PAGES * PAGE) as u64, hand(7));
        assert_eq!(times(cx), both(7), "the one that was set last");
        let last = later();
        writes_to(cx, &shared, 3);
        let only_changed = NewTimes {
            changed: Some(WallTime(9)),
            ..NewTimes::default()
        };
        changes(cx, &file, only_changed);
        let (written, changed) = times(cx);
        assert!(written >= last, "the touch before that counts: {written:?}");
        assert_eq!(changed, WallTime(9), "this one was set by hand");

        drop((shared, own));
        cx.settles()
    })
}
/// Whoever reads a file looks at no lock if its last read is its newest time. A write through a mapping takes none of the file's either, and still the next
/// read counts.
#[test]
fn a_read_after_a_write_through_a_mapping() {
    in_the_kernel("bytes::a_read_after_a_write_through_a_mapping", |cx| {
        let root = cx.tree();
        let file = cx.file(&root, "file");
        let old = || NewTimes {
            read: Some(WallTime(-9)),
            written: Some(WallTime(-9)),
            changed: Some(WallTime(-9)),
            ..NewTimes::default()
        };
        cx.cuts(&file, (2 * PAGE) as u64, old());
        let shared = mapped(cx, &file, carrick_mem::Mapped::Shared, 2);
        FakeCpu::let_the_clock_run();
        // Each is a second later than the one before, and a time of reading holds for ten nanoseconds only once it's the newest.
        let later = || {
            let Ticks(now) = FakeCpu::now();
            FakeCpu::skip_to(Ticks(now + FakeCpu::HZ));
            Fake::wall_at(FakeCpu::now())
        };
        let WallTime(first) = later();
        let twice = [first, first + 1].map(|at| cx.read_moves(&file, at));
        assert_eq!(twice, [true, false], "nobody has written yet");
        writes_to(cx, &shared, 0);
        // So soon after the first one that only the write is a reason.
        let after = cx.read_moves(&file, first + 2);
        assert!(after, "a read after a write through a mapping");
        let WallTime(last) = later();
        let twice = [last, last + 1].map(|at| cx.read_moves(&file, at));
        assert_eq!(twice, [true, false], "nobody has written since");
        drop(shared);
        cx.settles()
    })
}
/// All of a file, for a program that may write there.
fn mapped(
    cx: &mut Cx<'_, '_, '_>,
    file: &Node,
    kind: impl FnOnce(Source<Fake>) -> carrick_mem::Mapped<Fake>,
    pages: usize,
) -> Ref<Space<Fake>> {
    let by = &Asker::nobody(cx.me);
    let object = file.object(cx.at, by, MayWrite::Yes, Until::default());
    let most = Rights {
        write: true,
        execute: false,
    };
    let source = Source {
        object: object.expect("a file can be mapped"),
        first: PageNr(0),
        most,
        keeps: None,
    };
    let new = NewMapping {
        rights: Some(most),
        mark: Mark::default(),
        what: kind(source),
    };
    let all = VaRange {
        start: UserVa::new(START).expect("an address of a program"),
        pages: Pages(pages),
    };
    let space = Space::<Fake>::new(cx.at).expect("there is memory");
    let (at, me) = (&mut *cx.at, cx.me);
    let done = space.change(at, me, |list, at| list.map(at, me, all, new));
    done.expect("there is memory");
    space
}
/// The first bytes of this page of the program's.
fn of_page(
    space: &Space<Fake>,
    page: usize,
) -> Transfer<'_, Fake, impl Iterator<Item = carrick_mem::UserRange>> {
    Transfer::new(space, range(START + (page * PAGE) as u64, 1))
}
fn writes_to(cx: &mut Cx<'_, '_, '_>, space: &Space<Fake>, page: usize) {
    let done = of_page(space, page).put(cx.at, cx.me, &Racy::of(&mut [1]));
    done.expect("the program may write there")
}
fn reads_from(cx: &mut Cx<'_, '_, '_>, space: &Space<Fake>, page: usize) {
    let done = of_page(space, page).get(cx.at, cx.me, &Racy::of(&mut [0]));
    done.expect("the program may read there")
}
fn changes(cx: &mut Cx<'_, '_, '_>, file: &Node, times: NewTimes) {
    let by = &Asker::nobody(cx.me);
    let change = Change {
        times,
        ..Change::default()
    };
    let done = file.change(cx.at, by, Until::default(), &mut |_, _| Ok(change));
    done.expect("nobody refuses")
}

/// A tree has so many pages and no more, and they are the memory of whoever it was made for.
#[test]
fn bytes_have_a_limit_and_an_owner() {
    in_the_kernel("bytes::bytes_have_a_limit_and_an_owner", |cx| {
        const MOST: usize = 10;
        let program = Program::new(cx, Pages(MOST + 1));
        let by = Tally::new(cx.at).expect("there is memory");
        let limits = Limits {
            bytes: Some((MOST * PAGE) as u64),
            ..NO_LIMIT
        };
        let root = grows_for(cx, by.clone(), limits).expect("there is memory");
        let whole = (MOST * PAGE) as u64;
        let file = cx.file(&root, "file");
        cx.settles();
        let empty = by.held().0;
        let size = cx.space(&root);
        assert_eq!((size.bytes, size.free), (0, whole), "an empty tree");

        let too_much = vec![1; (MOST + 1) * PAGE];
        let done = program.writes(cx, &file, END, &too_much);
        let Written { count, .. } = done.expect("some of it goes in");
        let size = cx.space(&root);
        assert_eq!(size.bytes, count as u64, "what is in it");
        assert!(size.free < 2 * PAGE as u64, "a full tree: {size:?}");
        let more = program.writes(cx, &file, END, b"x");
        let full = matches!(more, Err(WriteEnd::Change(ChangeEnd::NoRoom)));
        assert!(full, "a full tree: {more:?}");
        cx.settles();
        let held = by.held().0 - empty;
        assert!(held >= count / PAGE, "whose memory the bytes are: {held}");
        // A file without bytes needs no room.
        cx.file(&root, "another");

        cx.cuts(&file, 1, NewTimes::default());
        cx.settles();
        let size = cx.space(&root);
        assert_eq!(size.bytes, PAGE as u64, "after a cut");
        program
            .writes(cx, &file, END, b"x")
            .expect("there is room again");
        cx.removes(&root, Some("file")).expect("it's there");
        drop(file);
        cx.settles();
        assert_eq!(cx.space(&root).free, whole, "the file has gone");
        drop(root);
        cx.settles();
        assert_eq!(by.held().0, 0, "the tree has gone")
    })
}

/// A file has an end that it can't pass, and nothing but a file has bytes.
#[test]
fn what_cant_be_written() {
    in_the_kernel("bytes::what_cant_be_written", |cx| {
        let program = Program::new(cx, Pages(1));
        let root = cx.tree();
        let (folder, file) = (cx.folder(&root, "folder"), cx.file(&root, "file"));
        let end = program.writes(cx, &folder, END, b"x");
        let other = matches!(
            end,
            Err(WriteEnd::Change(ChangeEnd::File(FileEnd::OtherKind)))
        );
        assert!(other, "a folder: {end:?}");
        let end = cx.look_at(&folder, 0, 1);
        assert!(matches!(end, Err(FileEnd::OtherKind)), "a folder: {end:?}");
        let by = &Asker::nobody(cx.me);
        let end = folder.object(cx.at, by, MayWrite::No, Until::default());
        let other = matches!(end, Err(ChangeEnd::File(FileEnd::OtherKind)));
        assert!(other, "a folder");
        let end = (WriteAt::Place(u64::MAX), NewTimes::default());
        let end = program.writes(cx, &file, end, b"x");
        let long = matches!(end, Err(WriteEnd::Change(ChangeEnd::TooLarge)));
        assert!(long, "behind the last place: {end:?}");
        // Whoever writes may say how long the file gets by it.
        let mut from = Transfer::new(&program.space, range(START, 5));
        let to = WriteTo {
            at: WriteAt::End,
            most: 3,
            times: &NewTimes::default,
        };
        let empty = cx.attr(&file).expect("it's there").size;
        assert_eq!(empty, 0);
        let by = &Asker::nobody(cx.me);
        let some = file.write(cx.at, by, to, &mut from, Until::default());
        let some = some.expect("three have room");
        assert_eq!(
            (some.count, some.end),
            (3, 3),
            "up to the end that it may have"
        );
        cx.cuts(&file, 0, NewTimes::default());
        assert_eq!(cx.attr(&file).expect("it's there").size, 0)
    })
}

/// Somebody asks for a limit that ends inside of a page, and the tree has all of that page.
#[test]
fn a_limit_ends_with_a_page() {
    in_the_kernel("bytes::a_limit_ends_with_a_page", |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        for (bytes, pages) in [(1, 1), (PAGE, 1), (PAGE + 1, 2)] {
            let limits = Limits {
                bytes: Some(bytes as u64),
                ..NO_LIMIT
            };
            let root = grows_for(cx, by.clone(), limits).expect("there is memory");
            let free = cx.space(&root).free;
            assert_eq!(
                free,
                (pages * PAGE) as u64,
                "{bytes} bytes, more than one page or not"
            )
        }
    })
}

/// What a tree says is free is no more than what the files of all trees may still have, and no more than what the machine has.
#[test]
fn what_others_have_isnt_free() {
    in_the_kernel("bytes::what_others_have_isnt_free", |cx| {
        const FEW: usize = 20;
        // A small one, so that the machine has more left than files may have.
        let program = Program::new(cx, Pages(128));
        let root = cx.tree();
        let other = cx.tree();
        let file = cx.file(&other, "file");
        let some = vec![1; program.pages.0 * PAGE];
        while program.writes(cx, &file, END, &some).is_ok() {}
        cx.settles();
        let free = cx.space(&root).free;
        assert!(
            free < PAGE as u64,
            "the other tree has all that files may have, and {free} are free"
        );
        drop(file);
        cx.removes(&other, Some("file")).expect("it's there");
        cx.settles();
        let frames = &Fake::memory().frames;
        let mut all = Vec::new();
        while frames.free(&mut cx.at.lend()) > Pages(FEW) {
            all.push(frames.take(cx.at).expect("it's free"))
        }
        let free = cx.space(&root).free;
        let few = (FEW * PAGE) as u64;
        assert!(
            free <= few,
            "nobody has more than a few pages, and {free} are free"
        );
        drop(all)
    })
}
