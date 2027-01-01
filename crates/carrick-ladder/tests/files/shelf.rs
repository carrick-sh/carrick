//! A small tree that can be written, for what [`Tree`] promises to a personality: the look, its notes, the number of an entry, and a file that
//! lives until its last user has gone. The tree in memory is another one, and comes with its own tests.
use super::{WRITE, at as path, in_the_kernel, packed, range, root_of};
use carrick_arch::{PAGE, Pages, UserVa, VaRange};
use carrick_files::{
    Asker, Asks, Attr, Can, Change, ChangeEnd, Custody, Data, Each, EntryNr, FileEnd, FileId,
    Gives, HasNames, Held, IfThere, Key, Kind, Lasts, Link, ListedEnd, Look, LookAtCut, LookAtMove,
    Made, Makes, Mapped, Mark, Move, Name, New, NewKind, NewTimes, Node, Note, Notes, OwnerBytes,
    ReadEnd, Refused, Removes, RowNr, Seen, SeenCut, SeenMove, SeenNode, SeenThere, Stamps,
    SyncLevel, Takes, Target, Times, Tree, TreeId, TreeSize, WallTime, What, Which, Whose, WriteAt,
    WriteEnd, WriteTo, Written,
};
use carrick_ladder::{fake_cpu::Fake, one_each::own_errands, toy::map_pages};
use carrick_mem::{AccessError, Bytes, MemObject, Pool, Pooled, Ref, Space, Transfer, as_dyn};
use carrick_sync::{
    At, Current, Drain, Law, Level, Locked, PagesL, PositionL, SizeL, Top, TreeL, Until,
};
use carrick_wire::Racy;
use std::{
    any::Any,
    sync::{
        Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
};

const ROOT: Key = Key::row(RowNr::new(0));

/// What the tree has of one file. Its fields are under the tree's lock, and the mutex only says so to the compiler.
struct Record {
    /// 0 until it has a name.
    nr: AtomicU64,
    kept: Mutex<Kept>,
    /// Whoever has this turn may write and change the length.
    turn: carrick_sync::Mutex<(), SizeL, Fake>,
    bytes: Locked<Contents, PagesL, Fake>,
}
/// A file's bytes.
struct Contents(Vec<u8>);
impl Law for Contents {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Record {
    fn new(attr: Attr) -> Record {
        let notes = Notes::new();
        Record {
            nr: AtomicU64::new(0),
            kept: Mutex::new(Kept { attr, notes }),
            turn: carrick_sync::Mutex::new(()),
            bytes: Locked::new(Contents(Vec::new())),
        }
    }
    fn len<H: Level>(&self, at: &mut At<'_, H>) -> u64 {
        self.bytes.with(at, |Contents(bytes), _| bytes.len() as u64)
    }
}
struct Kept {
    attr: Attr,
    notes: Notes,
}
impl Held for Record {}
static ENDED: AtomicUsize = AtomicUsize::new(0);
impl Pooled for Record {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        ENDED.fetch_add(1, Relaxed);
    }
}
struct Entry {
    nr: EntryNr,
    name: Vec<u8>,
    file: Ref<Record>,
}
/// Its only folder is the root.
struct Names {
    entries: Vec<Entry>,
    last: u64,
}
impl Law for Names {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
struct Shelf {
    id: TreeId,
    names: Locked<Names, TreeL, Fake>,
}
impl Pooled for Shelf {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
static SHELVES: Pool<Shelf> = Pool::new::<Fake>();
static RECORDS: Pool<Record> = Pool::new::<Fake>();

fn new_shelf(at: &mut At<'_, Top>, nr: u64) -> Node<Fake> {
    let names = Names {
        entries: Vec::new(),
        last: 0,
    };
    let shelf = Shelf {
        id: TreeId::new(nr),
        names: Locked::new(names),
    };
    let shelf = Ref::new(at, &SHELVES, shelf).expect("room for a tree");
    Node::of(as_dyn!(shelf, dyn Tree<Fake>), Which::Key(ROOT))
}
fn record(of: &Which) -> &Record {
    let held: &dyn Any = &**of.held().1;
    held.downcast_ref().expect("a record of this tree")
}
fn which(entry: &Entry) -> Which {
    Which::Held(entry.nr, as_dyn!(entry.file.clone(), dyn Held))
}
impl Shelf {
    fn attr_of_the_root(&self) -> Attr {
        Attr {
            id: self.id(&Which::Key(ROOT)),
            kind: Kind::Folder,
            size: 0,
            links: 2,
            times: Times::all(WallTime(0)),
            runnable: false,
            owner: OwnerBytes::ZERO,
        }
    }
}
fn place_of(names: &Names, what: What<'_>) -> Option<usize> {
    let mut entries = names.entries.iter();
    entries.position(|entry| match what {
        What::Name(_, name) => entry.name == name.bytes(),
        What::Opened(Which::Held(nr, _)) => entry.nr == *nr,
        What::Opened(Which::Key(_)) => false,
    })
}
/// What a look sees of an entry.
fn seen<R>(
    at: &mut At<'_, TreeL>,
    entry: &Entry,
    look: impl FnOnce(&mut At<'_, TreeL>, SeenNode<'_>) -> R,
) -> R {
    let size = entry.file.len(at);
    let Kept { attr, notes } = &mut *entry.file.kept.lock().expect("nobody else is here");
    attr.size = size;
    let node = SeenNode {
        attr,
        entry: Some(entry.nr),
        names: HasNames::No,
        mapped: Mapped::No,
        notes,
    };
    look(at, node)
}
impl Tree<Fake> for Shelf {
    fn can(&self) -> Can {
        Can {
            data: Data::InPlace,
            nodes: Lasts::AsLongAsItsTree,
            makes: Makes {
                files: true,
                ..Makes::NOTHING
            },
            removes_now: Removes::Yes,
        }
    }
    fn custody(&self) -> Custody {
        Custody::Owned
    }
    fn id(&self, of: &Which) -> FileId {
        FileId {
            tree: self.id,
            nr: match of {
                Which::Key(_) => 1,
                Which::Held(..) => record(of).nr.load(Relaxed) + 1,
            },
        }
    }
    fn lasts(&self, _: &Which) -> Lasts {
        Lasts::AsLongAsItsTree
    }
    fn space(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: Until,
    ) -> Result<TreeSize, FileEnd> {
        Ok(TreeSize { bytes: 0, files: 0 })
    }
    fn attr(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        of: &Which,
        _: Until,
    ) -> Result<Attr, FileEnd> {
        if matches!(of, Which::Key(_)) {
            return Ok(self.attr_of_the_root());
        }
        let it = record(of);
        Ok(self.names.with(at, |_, at| {
            let size = it.len(at);
            let attr = it.kept.lock().expect("nobody else is here").attr;
            Attr { size, ..attr }
        }))
    }
    fn alive(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: Asks,
    ) -> Result<(), FileEnd> {
        Ok(())
    }
    fn find(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        folder: &Which,
        name: Name<'_>,
        _: Until,
    ) -> Result<Option<Which>, FileEnd> {
        Ok(self.names.with(at, |names, _| {
            let place = place_of(names, What::Name(folder, name));
            place.map(|place| which(&names.entries[place]))
        }))
    }
    fn parent(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: Until,
    ) -> Result<Which, FileEnd> {
        Ok(Which::Key(ROOT))
    }
    fn above(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: Until,
    ) -> Result<Option<(Which, Bytes<Fake>)>, FileEnd> {
        Ok(None)
    }
    fn list(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: Mark,
        _: Until,
        _: &mut Each<'_>,
    ) -> Result<ListedEnd<()>, FileEnd> {
        Ok(ListedEnd::Done)
    }
    fn target(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: Until,
    ) -> Result<Bytes<Fake>, FileEnd> {
        Err(FileEnd::OtherKind)
    }
    fn read(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, Fake>,
        of: &Which,
        from: u64,
        to: &mut dyn Takes<Fake>,
        _: Until,
    ) -> Result<usize, ReadEnd> {
        let bytes = record(of).bytes.with(at, |Contents(bytes), _| {
            let behind = bytes.iter().skip(from as usize);
            behind.take(to.left()).copied().collect::<Vec<_>>()
        });
        to.takes(at, me, &bytes).map_err(ReadEnd::Memory)?;
        Ok(bytes.len())
    }
    fn object(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Which,
    ) -> Result<Ref<MemObject<Fake>>, FileEnd> {
        Err(FileEnd::OtherKind)
    }

    fn make(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        folder: &Which,
        new: New<'_>,
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<Made<Which>, ChangeEnd> {
        let NewKind::File = new.kind else {
            return Err(ChangeEnd::NotThisKind);
        };
        // Memory first, and then the hold.
        let time = new.stamps.node.made.unwrap_or(WallTime(0));
        let attr = Attr {
            kind: Kind::File,
            links: 1,
            times: Times::all(time).with(new.stamps.node),
            runnable: new.runnable,
            owner: new.owner,
            ..self.attr_of_the_root()
        };
        let file = Ref::new(at, &RECORDS, Record::new(attr))?;
        self.names.with(at, |names, at| {
            let its_folder = self.attr_of_the_root();
            let folder_seen = Some(&its_folder);
            if let Some(place) = place_of(names, What::Name(folder, new.name)) {
                let entry = &names.entries[place];
                seen(at, entry, |at, node| {
                    let node = Some(node);
                    let folder = folder_seen;
                    look(at, Seen { folder, node })
                })?;
                return Ok(Made::There(which(entry)));
            }
            let free = Seen {
                folder: folder_seen,
                node: None,
            };
            look(at, free)?;
            names.last += 1;
            let entry = Entry {
                nr: EntryNr(names.last),
                name: new.name.bytes().to_vec(),
                file,
            };
            let made = which(&entry);
            entry.file.nr.store(entry.nr.0, Relaxed);
            entry.file.kept.lock().expect("nobody else is here").attr.id = self.id(&made);
            names.entries.push(entry);
            Ok(Made::New(made))
        })
    }
    fn ask(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        what: What<'_>,
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        self.looks_at(at, what, look, |_, _| ())
    }
    fn remove(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, Fake>,
        what: What<'_>,
        stamps: Stamps,
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        self.remove_now(&mut at.lend(), by.whose, what, stamps, look)
    }
    fn remove_now(
        &self,
        at: &mut At<'_, Drain>,
        _: Whose,
        what: What<'_>,
        _: Stamps,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        // The entry ends after the hold.
        let gone = self.looks_at(at, what, look, |names, place| names.goes(place));
        gone.map(drop)
    }
    fn rename(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        what: Move<'_>,
        _: Until,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        let gone = self.names.with(at, |names, at| {
            let from = place_of(names, what.from).ok_or(ChangeEnd::Missing)?;
            let there = place_of(names, What::Name(what.folder, what.name));
            match what.there {
                IfThere::Refuse if there.is_some() => return Err(ChangeEnd::Taken),
                IfThere::Swap if there.is_none() => return Err(ChangeEnd::Missing),
                IfThere::Replace | IfThere::Refuse | IfThere::Swap => {}
            }
            let root = &self.attr_of_the_root();
            let (one, other) = (&names.entries[from], there.map(|at| &names.entries[at]));
            seen(at, one, |at, node| match other {
                Some(other) if which(other).same(&which(one)) => {
                    let there = Some(SeenThere::ItIsTheSame(other.nr));
                    look(at, moves(root, node, there))
                }
                Some(other) => seen(at, other, |at, there| {
                    look(at, moves(root, node, Some(SeenThere::Another(there))))
                }),
                None => look(at, moves(root, node, None)),
            })?;
            if there == Some(from) {
                return Ok(None);
            }
            one.stamps(what.stamps.node);
            let was = core::mem::replace(&mut names.entries[from].name, what.name.bytes().to_vec());
            if let (IfThere::Swap, Some(there)) = (what.there, there) {
                names.entries[there].name = was;
                return Ok(None);
            }
            Ok(there.map(|place| names.goes(place)))
        });
        gone.map(drop)
    }
    fn link(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        what: Link<'_>,
        _: Until,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        self.names.with(at, |names, at| {
            let from = place_of(names, What::Opened(what.file)).ok_or(ChangeEnd::Missing)?;
            if place_of(names, What::Name(what.folder, what.name)).is_some() {
                return Err(ChangeEnd::Taken);
            }
            if !matches!(what.folder, Which::Key(ROOT)) {
                return Err(ChangeEnd::NoFolder);
            }
            let root = &self.attr_of_the_root();
            let one = &names.entries[from];
            seen(at, one, |at, node| look(at, moves(root, node, None)))?;
            one.stamps(what.stamps.node);
            one.file
                .kept
                .lock()
                .expect("nobody else is here")
                .attr
                .links += 1;
            names.last += 1;
            let entry = Entry {
                nr: EntryNr(names.last),
                name: what.name.bytes().to_vec(),
                file: one.file.clone(),
            };
            names.entries.push(entry);
            Ok(())
        })
    }
    fn change(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        of: &Which,
        change: Change,
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        self.looks_at(at, What::Opened(of), look, |names, place| {
            let entry = &names.entries[place];
            entry.stamps(change.times);
            let mut kept = entry.file.kept.lock().expect("nobody else is here");
            kept.attr.runnable = change.runnable.unwrap_or(kept.attr.runnable);
            kept.attr.owner = change.owner.unwrap_or(kept.attr.owner);
        })
    }
    fn write(
        &self,
        at: &mut At<'_, Top>,
        by: &Asker<'_, Fake>,
        of: &Which,
        to: WriteTo,
        from: &mut dyn Gives<Fake>,
        until: Until,
    ) -> Result<Written, WriteEnd> {
        let it = record(of);
        let end = it.turn.with(at, by.me, until, |(), at| {
            let first = match to.at {
                WriteAt::Place(place) => place,
                WriteAt::End => it.len(at),
            };
            let (first, mut done) = (first as usize, 0);
            while from.left() > 0 {
                let before = from.left();
                let room = to.most.saturating_sub((first + done) as u64) as usize;
                let mut some = [0; 64];
                let some = &mut some[..before.min(64).min(room)];
                if some.is_empty() && done == 0 {
                    return Err(ChangeEnd::TooLarge.into());
                }
                if some.is_empty() {
                    break;
                }
                let end = from.gives(at, by.me, &Racy::of(some));
                let came = before - from.left();
                it.bytes.with(at, |Contents(bytes), _| {
                    let place = first + done;
                    bytes.resize(bytes.len().max(place + came), 0);
                    bytes[place..][..came].copy_from_slice(&some[..came]);
                });
                done += came;
                match end {
                    Err(why) if done == 0 => return Err(WriteEnd::Memory(why)),
                    Err(_) => break,
                    Ok(()) => {}
                }
            }
            self.names.with(at, |_, _| it.stamps(to.times));
            Ok(Written {
                end: (first + done) as u64,
                count: done,
            })
        });
        end.map_err(|why| ChangeEnd::File(FileEnd::Ended(why)))?
    }
    fn cut(
        &self,
        at: &mut At<'_, Top>,
        by: &Asker<'_, Fake>,
        of: &Which,
        (to, times): (u64, NewTimes),
        until: Until,
        look: &mut LookAtCut<'_>,
    ) -> Result<(), ChangeEnd> {
        let it = record(of);
        let end = it.turn.with(at, by.me, until, |(), at| {
            it.bytes.with(at, |Contents(bytes), at| {
                let from = bytes.len() as u64;
                let mapped = Mapped::No;
                look(at, SeenCut { from, to, mapped })?;
                bytes.resize(to as usize, 0);
                Ok::<_, Refused>(())
            })?;
            self.names.with(at, |_, _| it.stamps(times));
            Ok(())
        });
        end.map_err(FileEnd::Ended)?
    }
}
fn moves<'a>(root: &'a Attr, node: SeenNode<'a>, there: Option<SeenThere<'a>>) -> SeenMove<'a> {
    SeenMove {
        from: Some(root),
        to: root,
        node,
        there,
    }
}
impl Record {
    fn stamps(&self, new: NewTimes) {
        let mut kept = self.kept.lock().expect("nobody else is here");
        kept.attr.times = kept.attr.times.with(new)
    }
}
impl Entry {
    fn stamps(&self, new: NewTimes) {
        self.file.stamps(new)
    }
}
impl Names {
    /// One name less. Whoever asks for that drops it after the hold.
    fn goes(&mut self, place: usize) -> Entry {
        let entry = self.entries.remove(place);
        entry
            .file
            .kept
            .lock()
            .expect("nobody else is here")
            .attr
            .links -= 1;
        entry
    }
}
impl Shelf {
    fn looks_at<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        what: What<'_>,
        look: &mut Look<'_>,
        then: impl FnOnce(&mut Names, usize) -> R,
    ) -> Result<R, ChangeEnd> {
        self.names.with(at, |names, at| {
            let place = place_of(names, what).ok_or(ChangeEnd::Missing)?;
            let root = self.attr_of_the_root();
            seen(at, &names.entries[place], |at, node| {
                let sees = Seen {
                    folder: Some(&root),
                    node: Some(node),
                };
                look(at, sees)
            })?;
            Ok(then(names, place))
        })
    }
}

fn name(name: &[u8]) -> Name<'_> {
    Name::new(name).expect("a name")
}
fn file<'a>(called: &'a [u8]) -> New<'a> {
    New {
        name: name(called),
        kind: NewKind::File,
        runnable: false,
        owner: OwnerBytes::ZERO,
        stamps: Stamps::default(),
    }
}
fn to<'a>(folder: &'a Node<Fake>, called: &'a [u8], there: IfThere) -> Target<'a, Fake> {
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

/// A personality marks a file while it's open, and says no as somebody wants to remove it. The core knows nothing of either.
struct IsRun;
impl Note for IsRun {}
impl Pooled for IsRun {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
static NOTES: Pool<IsRun> = Pool::new::<Fake>();

#[test]
fn a_personality_looks_and_may_refuse() {
    in_the_kernel("shelf::a_personality_looks_and_may_refuse", |cx| {
        let root = new_shelf(cx.at, 9100);
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let refuses = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            assert!(seen.node.is_none(), "the name is free");
            assert_eq!(seen.folder.expect("its folder").kind, Kind::Folder);
            Err(Refused)
        };
        let end = root.make(cx.at, by, file(b"one"), until, refuses);
        assert!(matches!(end, Err(ChangeEnd::Refused(Refused))));
        let found = root.lookup(cx.at, by, name(b"one"), until);
        assert!(found.expect("it's a folder").is_none(), "nothing was made");

        let made = root.make(cx.at, by, file(b"one"), until, &mut may);
        let Ok(Made::New(one)) = made else {
            panic!("the name was free")
        };
        // The mark goes in with a look, in one step with the question.
        let mut note = Some(as_dyn!(
            Ref::new(cx.at, &NOTES, IsRun).expect("room for a note"),
            dyn Note
        ));
        let marks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            let notes = seen.node.expect("it's there").notes;
            *notes.of(Whose::Second) = note.take();
            Ok(())
        };
        root.ask(cx.at, by, Some(name(b"one")), until, marks)
            .expect("it's there");
        let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            let notes = seen.node.expect("it's there").notes;
            assert!(notes.of(Whose::First).is_none(), "that is another's place");
            let is_run = notes.of(Whose::Second).as_ref().is_some_and(|note| {
                let note: &dyn Any = &**note;
                note.is::<IsRun>()
            });
            if is_run { Err(Refused) } else { Ok(()) }
        };
        let end = one.remove(cx.at, by, (None, Stamps::default()), until, looks);
        assert!(matches!(end, Err(ChangeEnd::Refused(Refused))), "it's run");

        // "Open it or make it" is one step, and says which.
        let made = root.make(cx.at, by, file(b"one"), until, &mut may);
        let Ok(Made::There(again)) = made else {
            panic!("it's there")
        };
        assert!(again.same(&one), "the one that is there is opened");
    })
}

#[test]
fn an_entry_keeps_its_number_through_a_rename() {
    in_the_kernel("shelf::an_entry_keeps_its_number_through_a_rename", |cx| {
        let root = new_shelf(cx.at, 9101);
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let mut make = |called: &[u8]| match root.make(cx.at, by, file(called), until, &mut may) {
            Ok(Made::New(node)) => node,
            _ => panic!("the name was free"),
        };
        let (one, _two) = (make(b"one"), make(b"two"));
        let mut before = None;
        let sees = &mut |_: &mut At<'_, TreeL>, seen: SeenMove<'_>| {
            assert!(seen.there.is_some(), "a look sees what goes");
            before = seen.node.entry;
            Ok(())
        };
        let refuse = to(&root, b"two", IfThere::Refuse);
        let end = root.rename(cx.at, by, Some(name(b"one")), refuse, until, &mut may_move);
        assert!(matches!(end, Err(ChangeEnd::Taken)));
        let replace = to(&root, b"two", IfThere::Replace);
        root.rename(cx.at, by, Some(name(b"one")), replace, until, sees)
            .expect("both are there");
        let mut after = None;
        let sees = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            after = seen.node.expect("it's there").entry;
            Ok(())
        };
        root.ask(cx.at, by, Some(name(b"two")), until, sees)
            .expect("it's there");
        assert!(before.is_some() && before == after, "it's the same entry");

        // Whoever has it open removes just that entry, at a drain point too. The file lives on for them.
        let at = &mut cx.at.lend::<Drain>();
        one.remove_now(at, Whose::First, (None, Stamps::default()), &mut may)
            .expect("it's still there, by its new name");
        let found = root.lookup(cx.at, by, name(b"two"), until);
        assert!(found.expect("a folder").is_none(), "the name has gone");
        let end = one.remove(cx.at, by, (None, Stamps::default()), until, &mut may);
        assert!(matches!(end, Err(ChangeEnd::Missing)));
        let attr = one.attr(cx.at, by, until).expect("it's open");
        assert_eq!(attr.kind, Kind::File, "what is open stays");
    })
}

#[test]
fn a_file_ends_with_its_last_user() {
    in_the_kernel("shelf::a_file_ends_with_its_last_user", |cx| {
        let root = new_shelf(cx.at, 9102);
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let Ok(Made::New(one)) = root.make(cx.at, by, file(b"one"), until, &mut may) else {
            panic!("the name was free")
        };
        let other = one.clone();
        let named = (Some(name(b"one")), Stamps::default());
        root.remove(cx.at, by, named, until, &mut may)
            .expect("it's there");
        let ended = |cx: &mut super::Cx<'_, '_, '_>| {
            own_errands(&mut cx.at.lend());
            ENDED.load(Relaxed)
        };
        let before = ended(cx);
        drop(one);
        assert_eq!(ended(cx), before, "somebody still has it open");
        drop(other);
        assert_eq!(ended(cx), before + 1, "nobody has it open any more");
    })
}

#[test]
fn a_file_stays_in_its_tree() {
    in_the_kernel("shelf::a_file_stays_in_its_tree", |cx| {
        let (here, there) = (new_shelf(cx.at, 9103), new_shelf(cx.at, 9104));
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let made = here.make(cx.at, by, file(b"one"), until, &mut may);
        assert!(matches!(made, Ok(Made::New(_))));
        let away = to(&there, b"one", IfThere::Replace);
        let end = here.rename(cx.at, by, Some(name(b"one")), away, until, &mut may_move);
        assert!(
            matches!(end, Err(ChangeEnd::OtherTree)),
            "it's in another tree: {end:?}"
        );
        // A tree that nobody can write says so before anybody looks.
        let image = packed(|p| p.folder(&path("/dir"), super::ABOUT).expect("new"));
        let never = &mut |_: &mut At<'_, TreeL>, _: Seen<'_>| panic!("nobody looks");
        let end = root_of(&image).make(cx.at, by, file(b"one"), until, never);
        assert!(matches!(end, Err(ChangeEnd::ReadOnly)));
    })
}

#[test]
fn two_records_are_two_files() {
    in_the_kernel("shelf::two_records_are_two_files", |cx| {
        let shelf = Shelf {
            id: TreeId::new(9105),
            names: Locked::new(Names {
                entries: Vec::new(),
                last: 0,
            }),
        };
        let shelf = Ref::new(cx.at, &SHELVES, shelf).expect("room for a tree");
        let mut node = |shelf: &Ref<Shelf>| {
            let record = Record::new(shelf.attr_of_the_root());
            let file = Ref::new(cx.at, &RECORDS, record).expect("room for a file");
            let which = Which::Held(EntryNr(7), as_dyn!(file, dyn Held));
            Node::of(as_dyn!(shelf.clone(), dyn Tree<Fake>), which)
        };
        let (old, new) = (node(&shelf), node(&shelf));
        assert!(old.same(&old.clone()), "it's itself");
        assert!(!old.same(&new), "another file with the same number");
    })
}

/// The entry with this name.
fn entry(cx: &mut super::Cx<'_, '_, '_>, root: &Node<Fake>, called: &[u8]) -> Option<EntryNr> {
    let mut entry = None;
    let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
        entry = seen.node.expect("it's there").entry;
        Ok(())
    };
    let (by, until) = (&Asker::nobody(cx.me), Until::default());
    root.ask(cx.at, by, Some(name(called)), until, look)
        .expect("it's there");
    entry
}
fn new_file(cx: &mut super::Cx<'_, '_, '_>, root: &Node<Fake>, called: &[u8]) -> Node<Fake> {
    let by = &Asker::nobody(cx.me);
    match root.make(cx.at, by, file(called), Until::default(), &mut may) {
        Ok(Made::New(node)) => node,
        _ => panic!("the name was free"),
    }
}

#[test]
fn two_names_of_a_file_are_two_entries() {
    in_the_kernel("shelf::two_names_of_a_file_are_two_entries", |cx| {
        let root = new_shelf(cx.at, 9106);
        let one = new_file(cx, &root, b"one");
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let links = |at: &mut At<'_, Top>| one.attr(at, by, until).expect("it's open").links;
        let two = || to(&root, b"two", IfThere::Refuse);
        let refuses = &mut |_: &mut At<'_, TreeL>, seen: SeenMove<'_>| {
            assert_eq!(seen.node.attr.links, 1);
            Err(Refused)
        };
        let end = one.link(cx.at, by, two(), until, refuses);
        let refused = matches!(end, Err(ChangeEnd::Refused(Refused)));
        assert!(refused, "the look comes, and says no: {end:?}");
        assert_eq!(links(cx.at), 1);
        one.link(cx.at, by, two(), until, &mut may_move)
            .expect("the name is free");
        assert_eq!(links(cx.at), 2);
        let end = one.link(cx.at, by, two(), until, &mut may_move);
        assert!(matches!(end, Err(ChangeEnd::Taken)));

        let found = root.lookup(cx.at, by, name(b"two"), until);
        let other = found.expect("a folder").expect("it's there");
        assert!(other.same(&one) && other.id() == one.id(), "it's one file");
        let (first, second) = (entry(cx, &root, b"one"), entry(cx, &root, b"two"));
        assert!(first.is_some() && first != second, "with two entries");

        // One of its names on the other: only the personality knows what that means, so the look hears it.
        let mut theirs = None;
        let refuses = &mut |_: &mut At<'_, TreeL>, seen: SeenMove<'_>| {
            let Some(SeenThere::ItIsTheSame(entry)) = seen.there else {
                panic!("it's the same file")
            };
            theirs = Some(entry);
            Err(Refused)
        };
        let replace = || to(&root, b"two", IfThere::Replace);
        let from = Some(name(b"one"));
        let end = root.rename(cx.at, by, from, replace(), until, refuses);
        assert!(matches!(end, Err(ChangeEnd::Refused(Refused))));
        assert_eq!(theirs, second, "by its other entry");
        assert_eq!(links(cx.at), 2, "nothing has changed");
        root.rename(cx.at, by, from, replace(), until, &mut may_move)
            .expect("both are there");
        assert_eq!(links(cx.at), 1, "one name has replaced the other");
        // The name that it has already.
        root.rename(
            cx.at,
            by,
            Some(name(b"two")),
            replace(),
            until,
            &mut may_move,
        )
        .expect("it's there");
        assert_eq!(links(cx.at), 1, "nothing has changed");
        // `other` was opened by the entry that has gone, and `one` by the one that has the name now.
        let named = (None, Stamps::default());
        let end = other.remove(cx.at, by, named, until, &mut may);
        assert!(matches!(end, Err(ChangeEnd::Missing)), "{end:?}");
        one.remove(cx.at, by, named, until, &mut may)
            .expect("it's there");
        assert_eq!(links(cx.at), 0);
    })
}

#[test]
fn attributes_change_as_the_look_allows() {
    in_the_kernel("shelf::attributes_change_as_the_look_allows", |cx| {
        let root = new_shelf(cx.at, 9107);
        let one = new_file(cx, &root, b"one");
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let before = one.attr(cx.at, by, until).expect("it's open");
        let change = Change {
            runnable: Some(true),
            owner: None,
            times: NewTimes {
                changed: Some(WallTime(7)),
                ..NewTimes::default()
            },
        };
        let refuses = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            assert_eq!(*seen.node.expect("it's open").attr, before);
            Err(Refused)
        };
        let end = one.change(cx.at, by, change, until, refuses);
        assert!(matches!(end, Err(ChangeEnd::Refused(Refused))));
        assert_eq!(one.attr(cx.at, by, until).expect("it's open"), before);
        one.change(cx.at, by, change, until, &mut may)
            .expect("it's there");
        let after = Attr {
            runnable: true,
            times: Times {
                changed: WallTime(7),
                ..before.times
            },
            ..before
        };
        let now = one.attr(cx.at, by, until).expect("it's open");
        assert_eq!(now, after, "that, and nothing else");
    })
}

#[test]
fn a_write_has_a_turn_and_a_cut_has_a_look() {
    const START: u64 = 1 << 21;
    in_the_kernel("shelf::a_write_has_a_turn_and_a_cut_has_a_look", |cx| {
        let root = new_shelf(cx.at, 9108);
        let one = new_file(cx, &root, b"one");
        let space = Space::<Fake>::new(cx.at).expect("room");
        let pages = VaRange {
            start: UserVa::new(START).expect("an address of a program"),
            pages: Pages(1),
        };
        map_pages(&space, cx.at, cx.me, pages, WRITE).expect("room");
        let mut text: Vec<u8> = (0..PAGE).map(|n| (n % 251) as u8 + 1).collect();
        Transfer::new(&space, range(START, PAGE))
            .put(cx.at, cx.me, &Racy::of(&mut text))
            .expect("it may be written");
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let time = NewTimes {
            written: Some(WallTime(5)),
            ..NewTimes::default()
        };
        // More than one round of the turn, at the end and behind it, and then from memory that ends too early.
        let write = |at: &mut At<'_, Top>, to, from, len| {
            let mut from = Transfer::new(&space, range(START + from, len));
            let to = WriteTo {
                at: to,
                most: 240,
                times: time,
            };
            one.write(at, by, to, &mut from, until)
        };
        let is = |wrote: Result<Written, WriteEnd>, end, count| {
            let is = matches!(&wrote, Ok(it) if *it == Written { end, count });
            assert!(is, "{count} bytes up to {end}: {wrote:?}")
        };
        is(write(cx.at, WriteAt::End, 0, 100), 100, 100);
        is(write(cx.at, WriteAt::End, 100, 50), 150, 50);
        is(write(cx.at, WriteAt::Place(160), 0, 10), 170, 10);
        is(write(cx.at, WriteAt::End, PAGE as u64 - 40, 200), 210, 40);
        is(write(cx.at, WriteAt::End, 10, 200), 240, 30);
        let end = write(cx.at, WriteAt::End, 0, 1);
        let is_full = matches!(end, Err(WriteEnd::Change(ChangeEnd::TooLarge)));
        assert!(is_full, "nothing may go there: {end:?}");
        let end = write(cx.at, WriteAt::Place(0), PAGE as u64, 1);
        let fault = matches!(end, Err(WriteEnd::Memory(AccessError::Fault { done: 0 })));
        assert!(fault, "nothing is in: {end:?}");
        let (first, last) = (&text[..150], &text[PAGE - 40..]);
        let should = [first, &[0; 10], &text[..10], last, &text[10..40]].concat();
        let holds = |at: &mut At<'_, Top>, should: &[u8]| {
            let mut there = [0; 300];
            let len = one.look_at(at, cx.me, 0, &mut there, until);
            assert_eq!(&there[..len.expect("it's a file")], should);
        };
        holds(cx.at, &should);
        let attr = one.attr(cx.at, by, until).expect("it's open");
        assert_eq!(attr.size, 240);
        assert_eq!(attr.times.written, WallTime(5));

        let none = NewTimes::default();
        let refuses = &mut |_: &mut At<'_, PagesL>, seen: SeenCut| {
            assert_eq!((seen.from, seen.to), (240, 3));
            Err(Refused)
        };
        let end = one.cut(cx.at, by, (3, none), until, refuses);
        assert!(matches!(end, Err(ChangeEnd::Refused(Refused))));
        holds(cx.at, &should);
        let may = &mut |_: &mut At<'_, PagesL>, _: SeenCut| Ok(());
        for (to, should) in [(3, &text[..3]), (5, &[1, 2, 3, 0, 0])] {
            one.cut(cx.at, by, (to, none), until, may).expect("it may");
            holds(cx.at, should);
        }
        one.sync(cx.at, by, SyncLevel::Data, until)
            .expect("it's all here");
    })
}
