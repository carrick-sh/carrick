//! A small tree that can be written, for what [`Tree`] promises to a personality: the look, its notes, the number of an entry, and a file that
//! lives until its last user has gone. The tree in memory is another one, and comes with its own tests.
use super::{at as path, in_the_kernel, packed, root_of};
use carrick_files::{
    Asker, Asks, Attr, Can, ChangeEnd, Custody, Data, Each, EntryNr, FileEnd, FileId, HasNames,
    Held, IfThere, Key, Kind, Lasts, ListedEnd, Look, LookAtMove, Made, Makes, Mapped, Mark, Move,
    Name, New, NewKind, Node, Note, Notes, OwnerBytes, ReadEnd, Refused, Removes, RowNr, Seen,
    SeenMove, SeenNode, Stamps, Takes, Target, Times, Tree, TreeId, TreeSize, WallTime, What,
    Which, Whose,
};
use carrick_ladder::{fake_cpu::Fake, one_each::own_errands};
use carrick_mem::{Bytes, MemObject, Pool, Pooled, Ref, as_dyn};
use carrick_sync::{At, Current, Drain, Law, Level, Locked, PositionL, Top, TreeL, Until};
use std::{
    any::Any,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
};

const ROOT: Key = Key::row(RowNr::new(0));

/// What the tree has of one file. Its fields are under the tree's lock, and the mutex only says so to the compiler.
struct Record {
    kept: Mutex<Kept>,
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
        What::Opened(of) => entry.nr == of.held().0,
    })
}
/// What a look sees of an entry.
fn seen<R>(entry: &Entry, look: impl FnOnce(SeenNode<'_>) -> R) -> R {
    let Kept { attr, notes } = &mut *entry.file.kept.lock().expect("nobody else is here");
    look(SeenNode {
        attr,
        entry: Some(entry.nr),
        names: HasNames::No,
        mapped: Mapped::No,
        notes,
    })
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
                Which::Held(entry, _) => entry.0 + 1,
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
        let kept = &record(of).kept;
        Ok((self.names).with(at, |_, _| kept.lock().expect("nobody else is here").attr))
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
        _: &mut At<'_, Top>,
        _: &Current<'_, Fake>,
        _: &Which,
        _: u64,
        _: &mut dyn Takes<Fake>,
        _: Until,
    ) -> Result<usize, ReadEnd> {
        Ok(0)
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
        let kept = Kept {
            attr: Attr {
                kind: Kind::File,
                links: 1,
                times: Times::all(time),
                runnable: new.runnable,
                owner: new.owner,
                ..self.attr_of_the_root()
            },
            notes: Notes::new(),
        };
        let kept = Mutex::new(kept);
        let file = Ref::new(at, &RECORDS, Record { kept })?;
        self.names.with(at, |names, at| {
            let its_folder = self.attr_of_the_root();
            let folder_seen = Some(&its_folder);
            if let Some(place) = place_of(names, What::Name(folder, new.name)) {
                let entry = &names.entries[place];
                seen(entry, |node| {
                    let node = Some(node);
                    look(
                        at,
                        Seen {
                            folder: folder_seen,
                            node,
                        },
                    )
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
            entry.file.kept.lock().expect("nobody else is here").attr.id = self.id(&which(&entry));
            let made = which(&entry);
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
        _: &Asker<'_, Fake>,
        what: What<'_>,
        stamps: Stamps,
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        self.remove_now(&mut at.lend(), what, stamps, look)
    }
    fn remove_now(
        &self,
        at: &mut At<'_, Drain>,
        what: What<'_>,
        _: Stamps,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        // The entry ends after the hold.
        let gone = self.looks_at(at, what, look, |names, place| names.entries.remove(place));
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
            if there.is_some() && what.there == IfThere::Refuse {
                return Err(ChangeEnd::Taken);
            }
            let root = self.attr_of_the_root();
            fn sees<'a>(
                root: &'a Attr,
                node: SeenNode<'a>,
                there: Option<SeenNode<'a>>,
            ) -> SeenMove<'a> {
                SeenMove {
                    from: Some(root),
                    to: root,
                    node,
                    there,
                }
            }
            seen(&names.entries[from], |node| match there {
                Some(there) => seen(&names.entries[there], |there| {
                    look(at, sees(&root, node, Some(there)))
                }),
                None => look(at, sees(&root, node, None)),
            })?;
            names.entries[from].name = what.name.bytes().to_vec();
            Ok(there.map(|place| names.entries.remove(place)))
        });
        gone.map(drop)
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
            seen(&names.entries[place], |node| {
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
        one.remove_now(at, None, Stamps::default(), &mut may)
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
            let kept = Mutex::new(Kept {
                attr: shelf.attr_of_the_root(),
                notes: Notes::new(),
            });
            let file = Ref::new(cx.at, &RECORDS, Record { kept }).expect("room for a file");
            let which = Which::Held(EntryNr(7), as_dyn!(file, dyn Held));
            Node::of(as_dyn!(shelf.clone(), dyn Tree<Fake>), which)
        };
        let (old, new) = (node(&shelf), node(&shelf));
        assert!(old.same(&old.clone()), "it's itself");
        assert!(!old.same(&new), "another file with the same number");
    })
}
