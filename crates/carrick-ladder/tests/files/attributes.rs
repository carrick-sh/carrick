//! Names with a value each beside a file's bytes (the plan of 6.7 on #5819), in the tree in memory. What only some orders of two CPUs break is in the
//! model of `carrick-files`, and how long a hold is in `fake_names.rs`.
use super::{Cx, Node, in_the_kernel, memory};
use carrick_arch::PAGE;
use carrick_files::{
    Asker, AttributeName, AttributeNames, Change, ChangeEnd, FileEnd, HasAttributes, IfThere,
    Limits, ListedEnd, NewAttribute, NewTimes, OwnerBytes, PutIf, Refused, Seen, TreeSize,
    WallTime, Whose,
};
use carrick_ladder::{fake_cpu::Fake, one_each::own_errands};
use carrick_mem::{Bytes, Tally, TreeRoom};
use carrick_sync::{At, TreeL, Until};
use std::ops::ControlFlow;

const NOW: i64 = 77;
fn name(name: &[u8]) -> AttributeName<'_> {
    AttributeName::new(name).expect("a name")
}
fn stamps(_: &mut At<'_, TreeL>, _: Seen<'_>) -> Result<Change, Refused> {
    let times = NewTimes {
        changed: Some(WallTime(NOW)),
        ..NewTimes::default()
    };
    Ok(Change {
        times,
        ..Change::default()
    })
}
fn refuses(_: &mut At<'_, TreeL>, _: Seen<'_>) -> Result<Change, Refused> {
    Err(Refused)
}
impl Cx<'_, '_, '_> {
    fn puts_as(
        &mut self,
        (of, whose): (&Node, Whose),
        (called, value, when): (&[u8], &[u8], PutIf),
        look: &mut carrick_files::LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        let new = NewAttribute {
            name: name(called),
            value: &mut Some(Bytes::new(self.at, value).expect("there is memory")),
            when,
        };
        let by = Asker {
            whose,
            ..Asker::nobody(self.me)
        };
        of.put_attribute(self.at, &by, new, Until::default(), look)
    }
    fn puts(&mut self, of: &Node, called: &[u8], value: &[u8]) -> Result<(), ChangeEnd> {
        let new = (called, value, PutIf::Always);
        self.puts_as((of, Whose::First), new, &mut stamps)
    }
    /// Without memory there is none of it.
    pub fn has_an_attribute_or_none(&mut self, of: &Node) -> Result<(), ChangeEnd> {
        let by = Asker::nobody(self.me);
        let value = &mut Some(Bytes::new(self.at, b"1").map_err(FileEnd::from)?);
        let new = NewAttribute {
            name: name(b"a"),
            value,
            when: PutIf::Free,
        };
        let done = of.put_attribute(self.at, &by, new, Until::default(), &mut stamps);
        let many = usize::from(done.is_ok());
        assert_eq!(self.how_long(of).many, many, "half an attribute");
        done
    }
    fn takes(&mut self, of: &Node, called: &[u8]) -> Result<(), ChangeEnd> {
        let by = Asker::nobody(self.me);
        of.take_attribute(self.at, &by, name(called), Until::default(), &mut stamps)
    }
    fn gets_as(&mut self, (of, whose): (&Node, Whose), called: &[u8]) -> Option<Vec<u8>> {
        let by = Asker {
            whose,
            ..Asker::nobody(self.me)
        };
        let (until, may) = (Until::default(), &mut |_: &mut At<'_, _>, _: Seen<'_>| {
            Ok(())
        });
        let found = of.attribute(self.at, &by, name(called), until, may);
        found.expect("it may").map(|it| it.bytes.to_vec())
    }
    fn gets(&mut self, of: &Node, called: &[u8]) -> Option<Vec<u8>> {
        self.gets_as((of, Whose::First), called)
    }
    fn lists_as(&mut self, (of, whose): (&Node, Whose)) -> Vec<String> {
        let mut all = vec![];
        let by = Asker {
            whose,
            ..Asker::nobody(self.me)
        };
        let end = of.attributes(self.at, &by, None, Until::default(), &mut |_, one| {
            all.push(String::from_utf8(one.bytes.to_vec()).expect("a test's own"));
            ControlFlow::Continue(())
        });
        assert!(matches!(end, Ok(ListedEnd::Done)));
        all
    }
    fn lists(&mut self, of: &Node) -> Vec<String> {
        self.lists_as((of, Whose::First))
    }
    fn how_long(&mut self, of: &Node) -> AttributeNames {
        self.how_long_as((of, Whose::First))
    }
    fn how_long_as(&mut self, (of, whose): (&Node, Whose)) -> AttributeNames {
        let by = Asker {
            whose,
            ..Asker::nobody(self.me)
        };
        let all = of.attribute_names(self.at, &by, Until::default());
        all.expect("it's there")
    }
    fn size(&mut self, root: &Node) -> TreeSize {
        let by = Asker::nobody(self.me);
        root.whole_tree(self.at, &by, Until::default())
            .expect("it's there")
    }
}

#[test]
fn attributes_come_and_go() {
    in_the_kernel("attributes::attributes_come_and_go", |cx| {
        let root = cx.tree();
        assert_eq!(root.can().attributes, HasAttributes::Yes);
        let file = cx.file(&root, "file");
        assert_eq!(cx.gets(&file, b"a"), None, "a new file has none");
        assert!(cx.lists(&file).is_empty());
        assert!(matches!(cx.takes(&file, b"a"), Err(ChangeEnd::Missing)));

        // In the order of their bytes, backwards. A long one comes before its own beginning.
        for called in ["b", "a", "ab", "c"] {
            let value = format!("value of {called}");
            cx.puts(&file, called.as_bytes(), value.as_bytes())
                .expect("there is room");
        }
        assert_eq!(cx.lists(&file), ["c", "b", "ab", "a"], "the order");
        assert_eq!(cx.gets(&file, b"ab").as_deref(), Some(&b"value of ab"[..]));
        let all = AttributeNames { many: 4, bytes: 5 };
        assert_eq!(cx.how_long(&file), all, "how long they are");

        // Another value, also an empty one and a long one. That's no new name.
        for value in [&b""[..], b"x", &[7; 1 << 16]] {
            cx.puts(&file, b"b", value).expect("there is room");
            assert_eq!(cx.gets(&file, b"b").as_deref(), Some(value));
        }
        assert_eq!(cx.how_long(&file), all, "how long they are");

        let first = (&file, Whose::First);
        let taken = cx.puts_as(first, (b"b", b"no", PutIf::Free), &mut stamps);
        assert!(matches!(taken, Err(ChangeEnd::Taken)), "{taken:?}");
        let missing = cx.puts_as(first, (b"no", b"no", PutIf::There), &mut stamps);
        assert!(matches!(missing, Err(ChangeEnd::Missing)), "{missing:?}");
        assert_eq!(cx.gets(&file, b"b").map(|it| it.len()), Some(1 << 16));
        cx.puts_as(first, (b"d", b"new", PutIf::Free), &mut stamps)
            .expect("it's free");
        cx.puts_as(first, (b"d", b"newer", PutIf::There), &mut stamps)
            .expect("it's there");
        assert_eq!(cx.gets(&file, b"d").as_deref(), Some(&b"newer"[..]));

        cx.takes(&file, b"b").expect("it's there");
        assert_eq!(cx.gets(&file, b"b"), None, "it has gone");
        assert!(matches!(cx.takes(&file, b"b"), Err(ChangeEnd::Missing)));
        assert_eq!(cx.lists(&file), ["d", "c", "ab", "a"]);
        let all = AttributeNames { many: 4, bytes: 5 };
        assert_eq!(cx.how_long(&file), all, "how long they are, without one");
    })
}

/// They are the file's, whatever becomes of its names. Each personality has its own.
#[test]
fn they_belong_to_the_file() {
    in_the_kernel("attributes::they_belong_to_the_file", |cx| {
        let root = cx.tree();
        let dir = cx.folder(&root, "dir");
        let file = cx.file(&root, "file");
        cx.puts(&dir, b"of", b"a folder").expect("there is room");
        cx.puts(&file, b"of", b"a file").expect("there is room");
        cx.renames((&root, "file"), (&dir, "other"), IfThere::Refuse)
            .expect("the name is free");
        let found = cx.go(&root, "dir/other");
        assert_eq!(cx.gets(&found, b"of").as_deref(), Some(&b"a file"[..]));
        assert_eq!(cx.gets(&dir, b"of").as_deref(), Some(&b"a folder"[..]));

        cx.puts_as(
            (&file, Whose::Second),
            (b"theirs", b"2", PutIf::Free),
            &mut stamps,
        )
        .expect("there is room");
        cx.puts_as(
            (&file, Whose::Second),
            (b"of", b"two", PutIf::Free),
            &mut stamps,
        )
        .expect("the other one's name is free here");
        assert_eq!(cx.lists(&file), ["of"], "only its own");
        assert_eq!(cx.gets(&file, b"theirs"), None, "only its own");
        let theirs = cx.lists_as((&file, Whose::Second));
        assert_eq!(theirs, ["theirs", "of"], "only its own");
        let all = AttributeNames { many: 1, bytes: 2 };
        assert_eq!(cx.how_long(&file), all, "only its own");
        let all = AttributeNames { many: 2, bytes: 8 };
        assert_eq!(cx.how_long_as((&file, Whose::Second)), all, "only its own");
        assert_eq!(
            cx.gets_as((&file, Whose::Second), b"of").as_deref(),
            Some(&b"two"[..])
        );

        // Its last name has gone, and somebody still has it.
        cx.removes(&dir, Some("other")).expect("it's there");
        assert_eq!(cx.gets(&file, b"of").as_deref(), Some(&b"a file"[..]));
        cx.puts(&file, b"late", b"1").expect("there is room");
        assert_eq!(cx.lists(&file), ["of", "late"]);
    })
}

/// The look comes before everything else, and only what it says becomes of the times.
#[test]
fn a_look_decides() {
    in_the_kernel("attributes::a_look_decides", |cx| {
        let root = cx.tree();
        let file = cx.file(&root, "file");
        cx.puts(&file, b"a", b"1").expect("there is room");
        let changed = |cx: &mut Cx<'_, '_, '_>| cx.attr(&file).expect("it's there").times.changed.0;
        assert_eq!(changed(cx), NOW, "a change sets the time");

        let file2 = cx.file(&root, "file2");
        let before = cx.attr(&file2).expect("it's there").times;
        let first = (&file2, Whose::First);
        for when in [PutIf::Always, PutIf::Free, PutIf::There] {
            let no = cx.puts_as(first, (b"a", b"2", when), &mut refuses);
            assert!(
                matches!(no, Err(ChangeEnd::Refused(Refused))),
                "the look comes first: {no:?}"
            );
        }
        let no = cx.puts_as(first, (b"a", b"2", PutIf::There), &mut stamps);
        assert!(matches!(no, Err(ChangeEnd::Missing)));
        let by = Asker::nobody(cx.me);
        let no = file2.take_attribute(cx.at, &by, name(b"a"), Until::default(), &mut refuses);
        assert!(
            matches!(no, Err(ChangeEnd::Refused(Refused))),
            "the look comes first: {no:?}"
        );
        let no = cx.takes(&file2, b"a");
        assert!(matches!(no, Err(ChangeEnd::Missing)));
        let after = cx.attr(&file2).expect("it's there").times;
        assert_eq!(before, after, "a refused change sets no time");
        assert!(cx.lists(&file2).is_empty(), "a refused one isn't there");

        let by = Asker::nobody(cx.me);
        let no = file.attribute(cx.at, &by, name(b"a"), Until::default(), &mut |_, _| {
            Err(Refused)
        });
        assert!(
            matches!(no, Err(ChangeEnd::Refused(Refused))),
            "nobody may read it"
        );

        // It sees the file as it is in this very hold.
        let mut owner = None;
        let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            owner = seen.node.map(|node| node.attr.owner);
            Ok(Change::default())
        };
        cx.puts_as((&file, Whose::First), (b"b", b"2", PutIf::Free), looks)
            .expect("there is room");
        assert_eq!(owner, Some(OwnerBytes::ZERO));
    })
}

/// A tree's limit of files is theirs too: 1,024 bytes of them take one.
#[test]
fn they_count_as_files() {
    in_the_kernel("attributes::they_count_as_files", |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        let limits = Limits {
            files: Some(5),
            ..memory::NO_LIMIT
        };
        let root = memory::grows_for(cx, by, limits).expect("there is memory");
        let file = cx.file(&root, "file");
        assert_eq!(cx.size(&root).files, 2, "the root and a file");
        // Of the four files that are left, this one takes nearly three.
        cx.puts(&file, b"a", &[1; 3000]).expect("there is room");
        assert_eq!(cx.size(&root).files, 5, "what they take");
        let full = cx.puts(&file, b"b", &[1; 1100]);
        assert!(matches!(full, Err(ChangeEnd::NoRoom)), "{full:?}");
        // A longer value in the place of the old one needs only what is more.
        cx.puts(&file, b"a", &[1; 4000])
            .expect("the old value makes room for the new one");
        let full = cx.puts(&file, b"a", &[2; 4096]);
        assert!(matches!(full, Err(ChangeEnd::NoRoom)), "{full:?}");
        let old = cx.gets(&file, b"a").expect("it's there");
        assert_eq!(old, [1; 4000], "the old value stays");
        let full = cx.makes(&root, "other", carrick_files::NewKind::File);
        assert!(
            matches!(full, Err(ChangeEnd::NoRoom)),
            "a new file has no room beside them"
        );
        // A shorter one gives back what it doesn't need.
        cx.puts(&file, b"a", b"1").expect("there is room");
        let other = cx.file(&root, "other");
        cx.puts(&other, b"b", &[1; 1900]).expect("there is room");
        assert_eq!(cx.size(&root).files, 5, "what they take");
        cx.takes(&other, b"b").expect("it's there");
        assert_eq!(
            cx.size(&root).files,
            4,
            "two files, the root and a small one"
        );
        cx.puts(&other, b"b", &[1; 1900])
            .expect("there is room again");
        drop(other);
        cx.removes(&root, Some("other")).expect("it's there");
        cx.settles();
        assert_eq!(cx.size(&root).files, 3, "they go with the file");
    })
}

/// What all files in memory may have together is their limit too. If that is full, no new one comes and no value gets longer. What is there can still be
/// read, gets a shorter value, and goes.
#[test]
fn they_take_room_as_pages_do() {
    in_the_kernel("attributes::they_take_room_as_pages_do", |cx| {
        const MANY: usize = 60;
        // Fewer than ten of them have what the last two frames can have left.
        const FEW: usize = 20;
        let taken = || TreeRoom::<Fake>::taken_of_all().0;
        let all = TreeRoom::<Fake>::of_all().0;
        let root = cx.tree();
        let (file, large) = (cx.file(&root, "file"), cx.file(&root, "large"));
        let old: Vec<_> = (0..MANY).map(|n| format!("old {n}")).collect();
        for name in &old {
            cx.puts(&file, name.as_bytes(), &[1; 100])
                .expect("there is room")
        }
        cx.settles();
        cx.fills_all(&large);

        let new = |n| format!("new {n}");
        let mut more = (0..MANY).map(|n| cx.puts(&file, new(n).as_bytes(), &[1; 1000]));
        let made = more.by_ref().take_while(Result::is_ok).count();
        assert!(made < FEW, "there is always room for a new one: {made}");
        let full = more.next().expect("most of them are left");
        assert!(matches!(full, Err(ChangeEnd::NoRoom)), "{full:?}");
        drop(more);
        let none = cx.gets(&file, new(MANY - 1).as_bytes());
        assert_eq!(none, None, "a refused one isn't there");

        let mut more = old
            .iter()
            .map(|name| cx.puts(&file, name.as_bytes(), &[2; 1000]));
        let longer = more.by_ref().take_while(Result::is_ok).count();
        assert!(
            longer < FEW,
            "there is always room for a longer value: {longer}"
        );
        let full = more.next().expect("most of them are left");
        assert!(matches!(full, Err(ChangeEnd::NoRoom)), "{full:?}");
        drop(more);
        let last = cx.gets(&file, old[MANY - 1].as_bytes());
        assert_eq!(last, Some(vec![1; 100]), "the old value stays");
        cx.settles();
        assert!(taken() <= all, "never more than there is: {}", taken());

        for name in &old {
            cx.puts(&file, name.as_bytes(), &[3; 99])
                .expect("a shorter value needs nothing")
        }
        for name in &old {
            cx.takes(&file, name.as_bytes()).expect("it's there")
        }
        cx.settles();
        cx.puts(&file, b"one more", &[1; 1000])
            .expect("there is room again");
        drop((file, large, root));
        cx.settles();
        assert_eq!(taken(), 0, "the tree has gone")
    })
}

/// After 2,000 rounds of whatever gives something back there is as much as after 1,000.
#[test]
fn nothing_of_them_stays() {
    in_the_kernel("attributes::nothing_of_them_stays", |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        let root = memory::grows_for(cx, by.clone(), memory::NO_LIMIT).expect("there is memory");
        let file = cx.file(&root, "file");
        cx.puts(&file, b"there", b"1").expect("there is room");
        let first = (&file, Whose::First);
        let value = &[5; 900];
        let mut held = vec![];
        for round in 0..2_000 {
            if round % 1_000 == 0 {
                cx.settles();
                held.push((by.held().0, super::memory::pieces()))
            }
            let taken = cx.puts_as(first, (b"there", value, PutIf::Free), &mut stamps);
            assert!(matches!(taken, Err(ChangeEnd::Taken)));
            let refused = cx.puts_as(first, (b"new", value, PutIf::Free), &mut refuses);
            assert!(matches!(refused, Err(ChangeEnd::Refused(_))));
            cx.puts(&file, b"new", value).expect("there is room");
            cx.puts(&file, b"new", b"").expect("there is room");
            cx.takes(&file, b"new").expect("it's there");
            let other = cx.file(&root, "other");
            cx.puts(&other, b"1", value).expect("there is room");
            cx.puts(&other, b"2", value).expect("there is room");
            drop(other);
            cx.removes(&root, Some("other")).expect("it's there");
        }
        cx.settles();
        held.push((by.held().0, super::memory::pieces()));
        assert_eq!(held[1], held[2], "after 1,000 rounds and after 2,000");

        // They count for whoever has the tree.
        let before = by.held().0;
        for n in 0..20 {
            let called = format!("{n}");
            cx.puts(&file, called.as_bytes(), &[1; 4096])
                .expect("there is room");
        }
        cx.settles();
        let held = by.held().0;
        assert!(held >= before + 20, "whose memory: {before} and {held}");
        drop((root, file));
        cx.settles();
        assert_eq!(by.held().0, 0, "the tree has gone")
    })
}

/// Names that stay come exactly once. What comes and goes meanwhile may be there or not.
#[test]
fn a_list_goes_on_beside_changes() {
    in_the_kernel("attributes::a_list_goes_on_beside_changes", |cx| {
        let root = cx.tree();
        let file = cx.file(&root, "file");
        for n in 0..50 {
            cx.puts(&file, format!("{n:02}").as_bytes(), b"1")
                .expect("there is room");
        }
        let me = cx.me;
        let (mut all, mut n) = (vec![], 0);
        let end = file.attributes(
            cx.at,
            &Asker::nobody(me),
            None,
            Until::default(),
            &mut |at, one| {
                let one = String::from_utf8(one.bytes.to_vec()).expect("a test's own");
                // The very name that the list is at goes, and so does one behind it. Another one comes in between.
                let by = &Asker::nobody(me);
                let until = Until::default();
                if n % 2 == 0 {
                    file.take_attribute(at, by, name(one.as_bytes()), until, &mut stamps)
                        .expect("it's there")
                }
                let called = [b'+', n];
                let new = NewAttribute {
                    name: name(&called),
                    value: &mut Some(Bytes::new(at, b"2").expect("there is memory")),
                    when: PutIf::Free,
                };
                if n < 40 {
                    file.put_attribute(at, by, new, until, &mut stamps)
                        .expect("it's free")
                }
                n += 1;
                all.push(one);
                ControlFlow::Continue(())
            },
        );
        assert!(matches!(end, Ok(ListedEnd::Done)));
        let stayed: Vec<_> = (0..50).rev().map(|n| format!("{n:02}")).collect();
        let heard: Vec<_> = all.iter().filter(|one| !one.starts_with('+')).collect();
        assert_eq!(
            heard,
            stayed.iter().collect::<Vec<_>>(),
            "each exactly once"
        );

        // Whoever has enough hears no more, and goes on behind the last one later, also if that one has gone meanwhile.
        let (whole, by) = (cx.lists(&file), &Asker::nobody(me));
        let (mut heard, mut last, until) = (vec![], None, Until::default());
        let end = file.attributes(cx.at, by, None, until, &mut |_, one| {
            heard.push(one.bytes.to_vec());
            if heard.len() < 5 {
                return ControlFlow::Continue(());
            }
            last = Some(one.clone());
            ControlFlow::Break(())
        });
        assert!(matches!(end, Ok(ListedEnd::Break(()))));
        let last = last.expect("there are five");
        file.take_attribute(cx.at, by, name(&last.bytes), until, &mut stamps)
            .expect("it's there");
        let end = file.attributes(cx.at, by, Some(&last), until, &mut |_, one| {
            heard.push(one.bytes.to_vec());
            ControlFlow::Continue(())
        });
        assert!(matches!(end, Ok(ListedEnd::Done)));
        let whole: Vec<_> = whole.into_iter().map(String::into_bytes).collect();
        assert_eq!(heard, whole, "in two parts");
    })
}

/// The smallest ones still take memory: two texts and a place in the list for each, and the file's first one brings a record with it. All of that counts for
/// whoever has the tree.
#[test]
fn small_ones_count_too() {
    const MANY: usize = 1_000;
    in_the_kernel("attributes::small_ones_count_too", |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        let root = memory::grows_for(cx, by.clone(), memory::NO_LIMIT).expect("there is memory");
        let files: Vec<_> = (0..MANY).map(|n| cx.file(&root, &format!("{n}"))).collect();
        let one = cx.file(&root, "one");
        let mut each = |does: &mut dyn FnMut(&mut Cx<'_, '_, '_>)| {
            cx.settles();
            let before = by.held().0;
            does(cx);
            cx.settles();
            (by.held().0 - before) * PAGE / MANY
        };
        let of_one_file = each(&mut |cx| {
            for n in 0..MANY {
                cx.puts(&one, format!("{n:04}").as_bytes(), b"")
                    .expect("there is room")
            }
        });
        let first = each(&mut |cx| {
            for file in &files {
                cx.puts(file, b"0000", b"").expect("there is room")
            }
        });
        // Two texts are about 100 bytes, its place in the list is 120, and a record is more than 100.
        assert!(of_one_file >= 200, "each: {of_one_file} bytes");
        assert!(
            first >= of_one_file + 100,
            "a file's first one: {first} bytes, and each other one {of_one_file}"
        );
    })
}

/// However many there are, a file's end goes on in parts, and somebody else gets the CPU in between.
#[test]
fn many_of_them_end_in_parts() {
    in_the_kernel("attributes::many_of_them_end_in_parts", |cx| {
        let root = cx.tree();
        cx.file(&root, "first");
        cx.removes(&root, Some("first")).expect("it's there");
        cx.settles();
        let before = memory::pieces();
        let file = cx.file(&root, "file");
        // Of both personalities, so that neither goes at once behind the other one's.
        for n in 0..1_000 {
            let whose = [Whose::First, Whose::Second][n % 2];
            let new = (format!("{n}"), b"1", PutIf::Free);
            cx.puts_as(
                (&file, whose),
                (new.0.as_bytes(), new.1, new.2),
                &mut stamps,
            )
            .expect("there is room");
        }
        cx.removes(&root, Some("file")).expect("it's there");
        cx.settles();
        let all = memory::pieces();
        assert!(all >= before + 1_000, "somebody has it open");
        drop(file);
        own_errands(&mut cx.at.lend());
        let gone = all - memory::pieces();
        assert!(gone < 200, "all of them end in one go: {gone} pieces");
        cx.settles();
        assert_eq!(memory::pieces(), before, "pieces stayed behind")
    })
}
