//! What is in the files of a tree in memory. How one file's bytes, pages and turn go is in the kernel's `file_tests`. Here it's what the tree adds: names,
//! times, its limit, and whose memory it is.
use super::{
    Cx, Node, in_the_kernel,
    memory::{NO_LIMIT, grows_for},
    range,
};
use carrick_arch::{PAGE, Pages, Rights, UserVa, VaRange};
use carrick_files::{
    Asker, ChangeEnd, FileEnd, Gives, IfThere, Limits, Mapped, MayWrite, NewTimes, Refused, Seen,
    SeenCut, Stamps, TreeSize, WallTime, WriteAt, WriteEnd, WriteTo, Written,
};
use carrick_ladder::{fake_cpu::Fake, toy::map_pages};
use carrick_mem::{AccessError, Maps, Piece, Ref, Space, Tally, Transfer};
use carrick_sync::{At, Current, PagesL, SizeL, Top, TreeL, Until};
use carrick_wire::Racy;

const START: u64 = 1 << 21;
/// A program's memory, from which bytes come.
struct Program {
    space: Ref<Space<Fake>>,
    pages: Pages,
}
impl Program {
    fn new(cx: &mut Cx<'_, '_, '_>, pages: Pages) -> Program {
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
    fn writes(
        &self,
        cx: &mut Cx<'_, '_, '_>,
        file: &Node,
        (to, times): (WriteAt, NewTimes),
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
fn written(n: i64) -> NewTimes {
    NewTimes {
        written: Some(WallTime(n)),
        ..NewTimes::default()
    }
}
const END: (WriteAt, NewTimes) = (
    WriteAt::End,
    NewTimes {
        made: None,
        read: None,
        written: None,
        changed: None,
    },
);
impl Cx<'_, '_, '_> {
    fn cuts(&mut self, file: &Node, to: u64, times: NewTimes) -> (Option<SeenCut>, bool) {
        self.cuts_if(file, (to, times), Ok(()))
    }
    fn cuts_if(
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
        let end = file.cut(self.at, by, to, Until::default(), look);
        match end {
            Ok(()) => (saw, true),
            Err(ChangeEnd::Refused(Refused)) => (saw, false),
            Err(why) => panic!("a cut: {why:?}"),
        }
    }
    fn when_written(&mut self, file: &Node) -> WallTime {
        self.attr(file).expect("it's there").times.written
    }
    fn space(&mut self, tree: &Node) -> TreeSize {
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
            _: &mut At<'_, SizeL>,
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
            times: written(7),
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
            times: written(9),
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
        assert_eq!(cx.attr(&file).expect("it's there").size, 0)
    })
}
