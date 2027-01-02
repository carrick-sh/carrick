//! A file of an image gets bytes of its own: who copies it, what of it is another then, and what is left if that fails. What only some orders of two CPUs break is in
//! the model of `carrick-files`, `a_first_write.rs`.
use super::{
    super::{
        ABOUT, Cx, Node, at as path,
        bytes::{END, Program, written},
        here, in_the_kernel,
        memory::{NO_LIMIT, grows_for},
        packed, root_of,
    },
    layer, over, pieces,
};
use carrick_arch::{CpuId, PAGE, Pages};
use carrick_files::{
    Asker, ChangeEnd, FileEnd, Mapped, MayWrite, NewTimes, NoLayer, Refused, SeenCut, WallTime,
    WriteAt,
};
use carrick_ladder::fake_cpu::{Fake, Refuse};
use carrick_mem::{MemObject, Ref, Tally};
use carrick_sync::{At, Ended, PagesL, Until};

#[path = "breaks_off.rs"]
mod breaks_off;
use breaks_off::{Breaks, breaks_off};

/// How long the image's files are.
const LONG: usize = 3 * PAGE + 5;
/// They have this in them.
fn text() -> Vec<u8> {
    (0..LONG).map(|n| (n % 251) as u8 + 1).collect()
}
/// `file` and `same` are one file, and `other` is another one.
fn image() -> Node {
    root_of(&packed(|packer| {
        for name in ["/file", "/other"] {
            packer.file(&path(name), ABOUT, here(&text())).expect("new")
        }
        packer
            .same_file(&path("/same"), &path("/file"))
            .expect("new")
    }))
}
/// The time of a file's last change.
fn changed(n: i64) -> NewTimes {
    NewTimes {
        changed: Some(WallTime(n)),
        ..NewTimes::default()
    }
}
impl Cx<'_, '_, '_> {
    /// Somebody has it open already, and may write to it from now on.
    fn may_write(&mut self, file: &Node, times: NewTimes) -> Result<(), ChangeEnd> {
        let by = &Asker::nobody(self.me);
        file.for_writing(self.at, by, &|| times, Until::default())
    }
    fn maps(&mut self, file: &Node, writes: MayWrite) -> Ref<MemObject<Fake>> {
        let by = &Asker::nobody(self.me);
        let object = file.object(self.at, by, writes, Until::default());
        object.expect("a file can be mapped")
    }
    fn all_of(&mut self, file: &Node) -> Vec<u8> {
        self.look_at(file, 0, 9 * PAGE).expect("it isn't damaged")
    }
    /// So many pages are free for files afterwards. The file that has all others stays as long as somebody has it.
    fn leaves(&mut self, program: &Program, pages: usize) -> Node {
        let by = Tally::new(self.at).expect("there is memory");
        let tree = grows_for(self, by, NO_LIMIT).expect("there is memory");
        let file = self.file(&tree, "most");
        let free = |cx: &mut Cx<'_, '_, '_>| cx.space(&tree).free as usize / PAGE;
        let most = vec![b'm'; program.pages.0 * PAGE];
        loop {
            // A page may need a list of pages too.
            let more = free(self).saturating_sub(pages);
            if more == 0 {
                break;
            }
            let some = (more.div_ceil(2) * PAGE).min(most.len());
            let done = program.writes(self, &file, END, &most[..some]);
            assert_eq!(done.expect("there is room").count, some)
        }
        assert_eq!(free(self), pages, "the test's own");
        file
    }
}

/// The first open for writing brings the time of the last change, and nothing else is another. A later one brings nothing, and neither does one after another
/// change. Only the container has what is written.
#[test]
fn an_open_for_writing_copies_once() {
    in_the_kernel("layer::first_open::an_open_for_writing_copies_once", |cx| {
        let program = Program::new(cx, Pages(4));
        let image = image();
        let [root, beside] = [(); 2].map(|()| over(cx, &image));
        let file = cx.keeps(&root, Some("other")).expect("it's there");
        let before = cx.attr(&file).expect("it's there");
        cx.may_write(&file, changed(5)).expect("there is room");
        let mut copied = before;
        copied.times.changed = WallTime(5);
        let now = cx.attr(&file).expect("it's there");
        assert_eq!(now, copied, "an open changes the file");
        cx.may_write(&file, changed(9)).expect("it was there");
        let now = cx.attr(&file).expect("it's there");
        assert_eq!(now, copied, "an open changes a file that has its own bytes");
        assert!(cx.all_of(&file) == text(), "other bytes");

        let at = (WriteAt::Place(PAGE as u64 - 1), written(7));
        let done = program.writes(cx, &file, at, b"new");
        assert_eq!(done.expect("there is room").count, 3);
        let mut new = text();
        new[PAGE - 1..PAGE + 2].copy_from_slice(b"new");
        drop(file);
        cx.settles();
        let again = cx.go(&root, "other");
        assert!(cx.all_of(&again) == new, "what was written has gone");
        let when = cx.attr(&again).expect("it's there").times.written;
        assert_eq!(when, WallTime(7));
        let theirs = cx.go(&beside, "other");
        assert!(cx.all_of(&theirs) == text(), "another container has it");

        // It had another change before.
        cx.removes(&root, Some("same")).expect("it's there");
        let file = cx.keeps(&root, Some("file")).expect("it's there");
        let before = cx.attr(&file).expect("it's there");
        cx.may_write(&file, changed(5)).expect("there is room");
        let now = cx.attr(&file).expect("it's there");
        assert_eq!(now, before, "an open changes a file that has changed")
    })
}
/// Whoever maps a file before its first open for writing has the image's pages. Whoever does later has what is written, also if they only read.
#[test]
fn a_mapping_agrees_with_whoever_writes() {
    in_the_kernel(
        "layer::first_open::a_mapping_agrees_with_whoever_writes",
        |cx| {
            let program = Program::new(cx, Pages(1));
            let root = over(cx, &image());
            let file = cx.keeps(&root, Some("other")).expect("it's there");
            let old = cx.maps(&file, MayWrite::No);
            cx.may_write(&file, changed(5)).expect("there is room");
            let [reads, writes] = [MayWrite::No, MayWrite::Yes].map(|it| cx.maps(&file, it));
            let done = program.writes(cx, &file, (WriteAt::Place(0), written(7)), b"N");
            assert_eq!(done.expect("there is room").count, 1);
            let own: *const _ = &raw const *writes;
            assert!(
                core::ptr::eq(own, &raw const *reads),
                "what the mapping has"
            );
            assert!(
                !core::ptr::eq(own, &raw const *old),
                "the image has changed"
            );
            let later = cx.go(&root, "other");
            let later = cx.maps(&later, MayWrite::No);
            assert!(
                core::ptr::eq(own, &raw const *later),
                "what a later one has"
            );
            assert_eq!(cx.all_of(&file)[0], b'N')
        },
    )
}
/// A cut as the first change copies what stays and no more. The look sees how long the image's file is, and behind the new end there are zeros, also in the
/// page that is cut in two.
#[test]
fn a_cut_copies_what_stays() {
    in_the_kernel("layer::first_open::a_cut_copies_what_stays", |cx| {
        let program = Program::new(cx, Pages(64));
        let root = over(cx, &image());
        let file = cx.keeps(&root, Some("other")).expect("it's there");
        // Two pages, and the list of a file's pages.
        let most = cx.leaves(&program, 3);
        let to = PAGE + 7;
        let by = &Asker::nobody(cx.me);
        let mut saw = None;
        let look = &mut |_: &mut At<'_, PagesL>, seen: SeenCut| {
            saw = Some((seen.from, seen.to, seen.mapped));
            Ok(())
        };
        let end = file.cut(
            cx.at,
            by,
            (to as u64, &|| written(8)),
            Until::default(),
            look,
        );
        assert!(end.is_ok(), "a cut needs room for what stays: {end:?}");
        assert_eq!(
            saw,
            Some((LONG as u64, to as u64, Mapped::No)),
            "what a look sees"
        );
        assert!(cx.all_of(&file) == text()[..to], "other bytes");
        let attr = cx.attr(&file).expect("it's there");
        assert_eq!((attr.size, attr.times.written), (to as u64, WallTime(8)));
        drop(most);
        assert!(cx.cuts(&file, LONG as u64, written(9)).1);
        let mut zeros = text();
        zeros[to..].fill(0);
        assert!(cx.all_of(&file) == zeros, "what was cut off is there again");
        cx.settles();

        // It had another change before, and its time of writing is a new one all the same.
        cx.removes(&root, Some("same")).expect("it's there");
        let file = cx.keeps(&root, Some("file")).expect("it's there");
        assert!(cx.cuts(&file, 1, written(8)).1);
        let when = cx.attr(&file).expect("it's there").times.written;
        assert_eq!(when, WallTime(8), "when it was cut")
    })
}
/// As truncate(2) has it: a walk gives out a number, and whoever changes the file keeps it first. The container's file is shorter then, and the image's isn't.
#[test]
fn what_was_looked_up_is_kept_and_cut() {
    in_the_kernel(
        "layer::first_open::what_was_looked_up_is_kept_and_cut",
        |cx| {
            let image = image();
            let [root, beside] = [(); 2].map(|()| over(cx, &image));
            let looked_up = cx.go(&root, "other");
            let kept = cx.keeps(&looked_up, None).expect("it's there");
            assert!(cx.cuts(&kept, 7, written(8)).1);
            drop(kept);
            cx.settles();
            for it in [looked_up, cx.go(&root, "other")] {
                assert!(cx.all_of(&it) == text()[..7], "the container's file")
            }
            for it in [cx.go(&beside, "other"), cx.go(&image, "other")] {
                assert!(cx.all_of(&it) == text(), "the image has changed")
            }
        },
    )
}
/// There is room for a part of a file. Nobody can write, all its room is back, and the file is what it was. The same if the look at a cut refuses. Then there is
/// room, and it goes.
#[test]
fn a_copy_that_fails_changes_nothing() {
    in_the_kernel(
        "layer::first_open::a_copy_that_fails_changes_nothing",
        |cx| {
            let program = Program::new(cx, Pages(64));
            let root = over(cx, &image());
            let file = cx.keeps(&root, Some("other")).expect("it's there");
            let before = cx.attr(&file).expect("it's there");
            let is_as_before = |cx: &mut Cx<'_, '_, '_>, free: u64| {
                // What a program lets go of is back when its call ends.
                cx.settles();
                assert_eq!(
                    cx.attr(&file).expect("it's there"),
                    before,
                    "it has changed"
                );
                assert!(cx.all_of(&file) == text(), "other bytes");
                assert_eq!(cx.space(&root).free, free, "how much room there is")
            };
            let most = cx.leaves(&program, 3);
            let free = cx.space(&root).free;
            let no = cx.may_write(&file, changed(5));
            assert!(
                matches!(no, Err(ChangeEnd::NoRoom)),
                "there is no room: {no:?}"
            );
            is_as_before(cx, free);
            drop(most);
            cx.settles();
            let free = cx.space(&root).free;
            let (_, done) = cx.cuts_if(&file, (9, written(8)), Err(Refused));
            assert!(!done, "the look refuses");
            is_as_before(cx, free);
            cx.may_write(&file, changed(5)).expect("there is room");
            assert!(cx.all_of(&file) == text(), "other bytes")
        },
    )
}
impl Cx<'_, '_, '_> {
    /// The tree below gives one page of a file and then does this. What an open and a cut say to that, and that nothing of the copy has stayed.
    fn copies_what_breaks_off(&mut self, breaks: Breaks) -> [ChangeEnd; 2] {
        let root = breaks_off(self, LONG as u64, breaks);
        let root = over(self, &root);
        let file = self.keeps(&root, Some("file")).expect("it's there");
        let before = self.attr(&file).expect("it's there");
        // The turn to copy stays as long as the file is open, so an open that fails comes first.
        let free = self.space(&root).free;
        let open = self.may_write(&file, changed(5));
        let (by, until) = (&Asker::nobody(self.me), Until::default());
        let to = LONG as u64 - 1;
        let cut = file.cut(self.at, by, (to, &|| written(8)), until, &mut |_, _| Ok(()));
        self.settles();
        assert!(
            open.is_err() && cut.is_err(),
            "half a copy: {open:?}, {cut:?}"
        );
        let after = self.attr(&file).expect("it's there");
        assert_eq!(after, before, "it has changed");
        assert_eq!(self.space(&root).free, free, "how much room there is");
        [open, cut].map(|end| end.expect_err("looked at above"))
    }
}
/// The image is damaged: a file has less than it says. Or the tree below can't read a page. A program hears that, and never that there is no room.
#[test]
fn a_copy_says_why_it_failed() {
    in_the_kernel("layer::first_open::a_copy_says_why_it_failed", |cx| {
        // At a page's end, and in the middle of one.
        for more in [0, PAGE / 2] {
            for why in cx.copies_what_breaks_off(Breaks::Ends(more)) {
                let is_damage = matches!(why, ChangeEnd::File(FileEnd::Damaged));
                assert!(is_damage, "why there is no copy, {more} bytes on: {why:?}")
            }
        }
        for why in cx.copies_what_breaks_off(Breaks::Denies) {
            let is_it = matches!(why, ChangeEnd::File(FileEnd::Denied));
            assert!(is_it, "why there is no copy: {why:?}")
        }
    })
}
/// A kill comes in the middle of a copy. Nobody copies the rest, and nobody hears that there is no room.
#[test]
fn a_kill_ends_a_copy() {
    in_the_kernel("layer::first_open::a_kill_ends_a_copy", |cx| {
        let kills = Breaks::Meets(|at| Fake::kill(at, CpuId(0)));
        for why in cx.copies_what_breaks_off(kills) {
            let is_kill = matches!(why, ChangeEnd::File(FileEnd::Ended(Ended::Killed(_))));
            assert!(is_kill, "why there is no copy: {why:?}")
        }
    })
}
/// The container pays for the pages of its files, and for whoever waits to copy one.
#[test]
fn a_copy_counts_for_the_container() {
    in_the_kernel("layer::first_open::a_copy_counts_for_the_container", |cx| {
        const MANY: usize = 64;
        let program = Program::new(cx, Pages(64));
        let image = root_of(&packed(|packer| {
            for n in 0..MANY {
                let name = path(&format!("/{n}"));
                packer.file(&name, ABOUT, here(&text())).expect("new")
            }
        }));
        let by = Tally::new(cx.at).expect("there is memory");
        let root = layer(cx, &image, by.clone()).expect("nobody changes an image");
        let files: Vec<_> = (0..MANY)
            .map(|n| cx.keeps(&root, Some(&n.to_string())).expect("it's there"))
            .collect();
        cx.settles();
        let before = by.held().0;
        let empty = cx.space(&root).bytes;
        let most = cx.leaves(&program, 1);
        for file in &files {
            let no = cx.may_write(file, changed(5));
            assert!(matches!(no, Err(ChangeEnd::NoRoom)), "{no:?}")
        }
        // Whoever has the file open still has the turn.
        assert!(by.held().0 > before, "a turn counts");
        drop(most);
        cx.settles();
        for file in &files {
            cx.may_write(file, changed(5)).expect("there is room")
        }
        cx.settles();
        let more = by.held().0 - before;
        let pages = MANY * LONG.div_ceil(PAGE);
        assert!(more >= pages, "the copy counts: {more} pages");
        let new = cx.space(&root).bytes - empty;
        assert_eq!(new as usize, pages * PAGE, "how much is in it");
        drop((files, root));
        cx.settles();
        assert_eq!(by.held().0, 0, "the layer has gone")
    })
}
/// Each request for memory finds none, one after the other. Then the file is as it was, and nothing stays behind.
#[test]
fn without_memory_nobody_copies() {
    in_the_kernel("layer::first_open::without_memory_nobody_copies", |cx| {
        let image = image();
        drop(over(cx, &image));
        cx.settles();
        let before = pieces();
        let round = |cx: &mut Cx<'_, '_, '_>| -> Result<(), ChangeEnd> {
            // Many of each, because a page that has pieces to spare serves a few without a request.
            let mut all = Vec::new();
            for _ in 0..20 {
                let by = Tally::new(cx.at).map_err(FileEnd::from)?;
                let root = layer(cx, &image, by).map_err(|why| match why {
                    NoLayer::Memory(why) => ChangeEnd::from(FileEnd::from(why)),
                    NoLayer::NotFrozen => panic!("nobody changes an image"),
                })?;
                let file = cx.keeps(&root, Some("other"))?;
                let was = cx.attr(&file)?;
                let done = cx.may_write(&file, changed(5));
                let is = cx.attr(&file)?;
                assert_eq!(was != is, done.is_ok(), "half a copy");
                done?;
                all.push((root, file))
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
                let is_none = matches!(
                    done,
                    Err(ChangeEnd::NoRoom | ChangeEnd::File(FileEnd::NoMemory))
                );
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
/// A folder and a link have no bytes, whether they are the image's or the container's.
#[test]
fn only_a_file_can_be_written() {
    in_the_kernel("layer::first_open::only_a_file_can_be_written", |cx| {
        let root = over(cx, &image());
        let folder = cx.folder(&root, "folder");
        for it in [root, folder] {
            let it = cx.keeps(&it, None).expect("it's there");
            let no = cx.may_write(&it, changed(5));
            let is_none = matches!(no, Err(ChangeEnd::File(FileEnd::OtherKind)));
            assert!(is_none, "it's no file: {no:?}")
        }
    })
}
/// A new file of the container has its bytes from the first day, and nobody copies anything for them.
#[test]
fn a_new_file_can_be_written() {
    in_the_kernel("layer::first_open::a_new_file_can_be_written", |cx| {
        let program = Program::new(cx, Pages(1));
        let root = over(cx, &image());
        let file = cx.file(&root, "new");
        let before = cx.attr(&file).expect("it's there").times;
        cx.may_write(&file, changed(5)).expect("it has its bytes");
        let now = cx.attr(&file).expect("it's there").times;
        assert_eq!(now, before, "an open of a new file changes nothing");
        let done = program.writes(cx, &file, END, b"bytes");
        assert_eq!(done.expect("there is room").count, 5);
        assert_eq!(cx.all_of(&file), b"bytes");
        assert!(cx.cuts(&file, 2, written(6)).1);
        assert_eq!(cx.all_of(&file), b"by");
        let attr = cx.attr(&file).expect("it's there");
        assert_eq!((attr.size, attr.times.written), (2, WallTime(6)))
    })
}
