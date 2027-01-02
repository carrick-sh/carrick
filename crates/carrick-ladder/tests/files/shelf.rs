//! A small tree that can be written, for what [`Tree`] promises to a personality: the look, its notes, the number of an entry, and a file that
//! lives until its last user has gone. The tree in memory is another one, and comes with its own tests.
use super::{ABOUT, WRITE, at as path, here, in_the_kernel, packed, range, root_of};
use carrick_arch::{PAGE, Pages, UserVa, VaRange};
use carrick_files::{
    Asker, Asks, Attr, Can, Change, ChangeEnd, CopyEnd, Custody, Data, Each, EntryNr, FileEnd,
    FileId, Finds, Gives, HasAttributes, HasNames, Held, IfThere, Keeps, KeptRoom, Key, Kind,
    Lasts, Link, ListedEnd, Look, LookAtChange, LookAtCut, LookAtMove, Made, Makes, Mapped, Mark,
    MayGetAName, MayWrite, Move, Name, New, NewKind, NewNameless, NewTimes, Node, Note, Notes,
    OwnerBytes, Part, ReadEnd, Refused, Removes, RowNr, SaysTimes, Seen, SeenCut, SeenEntry,
    SeenMove, SeenNode, SeenThere, Sought, Source, Stamps, SyncLevel, Takes, TakesNotes, Target,
    Times, Tree, TreeId, TreeSize, WallTime, What, Which, Whose, WriteAt, WriteEnd, WriteTo,
    Written, without_holes,
};
use carrick_ladder::{fake_cpu::Fake, one_each::own_errands, toy::map_pages};
use carrick_mem::{AccessError, Bytes, MemObject, Pool, Pooled, Ref, Space, Transfer, as_dyn};
use carrick_sync::{
    At, Current, Drain, Ended, Law, Level, Locked, PagesL, PositionL, SizeL, StreamL, Top, TreeL,
    Until,
};
use carrick_wire::Racy;
use std::{
    any::Any,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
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
    /// How many there are. It changes only under their lock, and a look reads it without one.
    len: AtomicU64,
    /// For a file without a name.
    later: AtomicBool,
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
            kept: Mutex::new(Kept {
                attr,
                second: OwnerBytes::ZERO,
                notes,
            }),
            turn: carrick_sync::Mutex::new(()),
            bytes: Locked::new(Contents(Vec::new())),
            len: AtomicU64::new(0),
            later: AtomicBool::new(false),
        }
    }
    fn len(&self) -> u64 {
        self.len.load(Relaxed)
    }
}
struct Kept {
    /// Its owner's bytes are those of the first personality.
    attr: Attr,
    second: OwnerBytes,
    notes: Notes,
}
impl Kept {
    fn owner(&mut self, whose: Whose) -> &mut OwnerBytes {
        match whose {
            Whose::First => &mut self.attr.owner,
            Whose::Second => &mut self.second,
        }
    }
    /// As this one sees it.
    fn attr(&mut self, whose: Whose) -> Attr {
        let owner = *self.owner(whose);
        Attr { owner, ..self.attr }
    }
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
    file: Ref<dyn Held>,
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
    root: Record,
    names: Locked<Names, TreeL, Fake>,
}
impl Pooled for Shelf {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// A change that meets another one: [`Tree::change`] does it before its own hold, once. Each test has a process of its own, and so has this.
static MEETS: Mutex<Option<OtherChange>> = Mutex::new(None);
type OtherChange = fn(&Shelf, &mut At<'_, PositionL>, &Asker<'_, Fake>, &Which);
/// From this place on, nobody can read a file.
pub static IS_DAMAGED_FROM: AtomicU64 = AtomicU64::new(u64::MAX);
/// Somebody else acts while a file is read, before its bytes go anywhere.
pub static WHILE_READ: Mutex<Option<fn()>> = Mutex::new(None);
static SHELVES: Pool<Shelf> = Pool::new::<Fake>();
static RECORDS: Pool<Record> = Pool::new::<Fake>();

pub fn new_shelf(at: &mut At<'_, Top>, nr: u64) -> Node<Fake> {
    let names = Names {
        entries: Vec::new(),
        last: 0,
    };
    let id = TreeId::new(nr);
    let root = Attr {
        id: FileId { tree: id, nr: 1 },
        kind: Kind::Folder,
        size: 0,
        links: 2,
        times: Times::all(WallTime(0)),
        runnable: false,
        owner: OwnerBytes::ZERO,
    };
    let shelf = Shelf {
        id,
        root: Record::new(root),
        names: Locked::new(names),
    };
    let shelf = Ref::new(at, &SHELVES, shelf).expect("room for a tree");
    Node::of(as_dyn!(shelf, dyn Tree<Fake>), Which::Key(ROOT))
}
/// Of a file. The root's is the tree's own.
fn record(of: &Which) -> &Record {
    its_record(of.held().1)
}
fn its_record(held: &Ref<dyn Held>) -> &Record {
    let held: &dyn Any = &**held;
    held.downcast_ref().expect("a record of this tree")
}
fn which(entry: &Entry) -> Which {
    Which::Held(entry.nr, entry.file.clone())
}
impl Shelf {
    fn record<'a>(&'a self, of: &'a Which) -> &'a Record {
        match of {
            Which::Key(_) => &self.root,
            Which::Held(..) => record(of),
        }
    }
    fn attr_of_the_root(&self, whose: Whose) -> Attr {
        self.root.kept().attr(whose)
    }
    /// A file of whoever asks, that no folder has yet.
    fn new_file(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, Fake>,
        (links, runnable): (u32, bool),
        (owner, times): (OwnerBytes, NewTimes),
    ) -> Result<Ref<Record>, ChangeEnd> {
        let time = times.made.unwrap_or(WallTime(0));
        let file = Record::new(Attr {
            kind: Kind::File,
            links,
            times: Times::all(time).with(times),
            runnable,
            owner: OwnerBytes::ZERO,
            ..self.attr_of_the_root(by.whose)
        });
        *file.kept().owner(by.whose) = owner;
        Ok(Ref::new(at, &RECORDS, file)?)
    }
}
impl Record {
    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.kept.lock().expect("nobody else is here")
    }
}
impl Names {
    /// The next number. An entry and a file never share one, and nobody gets one again.
    fn nr(&mut self) -> u64 {
        self.last += 1;
        self.last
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
/// What a look sees of a file, by this entry of it.
fn seen<R>(
    at: &mut At<'_, TreeL>,
    (file, entry): (&Record, Option<&Entry>),
    whose: Whose,
    look: impl FnOnce(&mut At<'_, TreeL>, SeenNode<'_>) -> R,
) -> R {
    let mut kept = file.kept();
    kept.attr.size = file.len();
    let attr = kept.attr(whose);
    let node = SeenNode {
        attr: &attr,
        entry: entry.map(|its| its.nr),
        name: entry.map(|its| name(&its.name)),
        names: HasNames::No,
        mapped: Mapped::No,
        notes: Some(&mut kept.notes),
    };
    look(at, node)
}
impl Tree<Fake> for Shelf {
    fn can(&self) -> Can {
        Can {
            data: Data::InPlace,
            nodes: Lasts::AsLongAsItsTree,
            notes: TakesNotes::Yes,
            makes: Makes {
                files: true,
                nameless: true,
                ..Makes::NOTHING
            },
            removes_now: Removes::Yes,
            finds: Finds::TheExactName,
            attributes: HasAttributes::No,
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
        Ok(TreeSize {
            bytes: 0,
            files: 0,
            free: u64::MAX,
        })
    }
    fn attr(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, Fake>,
        of: &Which,
        _: Until,
    ) -> Result<Attr, FileEnd> {
        let it = self.record(of);
        Ok(self.names.with(at, |_, _| Attr {
            size: it.len(),
            ..it.kept().attr(by.whose)
        }))
    }
    fn pages(&self, _: &mut At<'_, PositionL>, _: &Which) -> Option<Pages> {
        None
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
    /// Its bytes are there.
    fn wanted_soon(&self, _: &mut At<'_, Top>, _: &Which, _: u64, _: usize) {}
    fn read(
        &self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, Fake>,
        of: &Which,
        from: u64,
        to: &mut dyn Takes<Fake>,
        _: Until,
    ) -> Result<usize, ReadEnd> {
        if from >= IS_DAMAGED_FROM.load(Relaxed) {
            return Err(FileEnd::Damaged.into());
        }
        let then = *WHILE_READ.lock().expect("nobody panics with it");
        if let Some(then) = then {
            then()
        }
        let bytes = record(of).bytes.with(at, |Contents(bytes), _| {
            let behind = bytes.iter().skip(from as usize);
            behind.take(to.left()).copied().collect::<Vec<_>>()
        });
        to.takes(at, me, &bytes).map_err(ReadEnd::Memory)?;
        Ok(bytes.len())
    }
    fn finds(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        of: &Which,
        from: u64,
        sought: Sought,
        _: Until,
    ) -> Result<Option<u64>, FileEnd> {
        let len = record(of).bytes.with(at, |Contents(bytes), _| bytes.len());
        Ok(without_holes(len as u64, from, sought))
    }
    fn object(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: MayWrite,
        _: Until,
    ) -> Result<Ref<MemObject<Fake>>, ChangeEnd> {
        Err(FileEnd::OtherKind.into())
    }
    fn ask(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, Fake>,
        (what, _): (What<'_>, Keeps),
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        self.names.with(at, |names, at| {
            let place = place_of(names, what);
            let entry = place.map(|place| &names.entries[place]);
            let of = match (what, entry) {
                (What::Name(..), None) => return Err(ChangeEnd::Missing),
                (What::Name(..), Some(entry)) => which(entry),
                (What::Opened(of), _) => of.clone(),
            };
            let folder = entry.map(|_| self.attr_of_the_root(by.whose));
            let it = (self.record(&of), entry);
            seen(at, it, by.whose, |at, node| {
                let (folder, node) = (folder.as_ref(), Some(node));
                look(
                    at,
                    Seen {
                        folder,
                        node,
                        new: None,
                    },
                )
            })?;
            Ok(of)
        })
    }

    fn make(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, Fake>,
        folder: &Which,
        new: New<'_>,
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<Made<Which>, ChangeEnd> {
        let NewKind::File = new.kind else {
            return Err(ChangeEnd::NotThisKind);
        };
        // Memory first, and then the hold.
        let about = (new.owner, new.stamps.node);
        let file = self.new_file(at, by, (1, new.runnable), about)?;
        self.names.with(at, |names, at| {
            let root = self.attr_of_the_root(by.whose);
            let folder_seen = Some(&root);
            if let Some(place) = place_of(names, What::Name(folder, new.name)) {
                let entry = &names.entries[place];
                seen(at, (entry.record(), Some(entry)), by.whose, |at, node| {
                    let (folder, node) = (folder_seen, Some(node));
                    look(
                        at,
                        Seen {
                            folder,
                            node,
                            new: None,
                        },
                    )
                })?;
                return Ok(Made::There(which(entry)));
            }
            let free = Seen {
                folder: folder_seen,
                node: None,
                new: None,
            };
            look(at, free)?;
            file.nr.store(names.nr(), Relaxed);
            let entry = Entry {
                nr: EntryNr(names.nr()),
                name: new.name.bytes().to_vec(),
                file: as_dyn!(file, dyn Held),
            };
            let made = which(&entry);
            entry.record().kept().attr.id = self.id(&made);
            names.entries.push(entry);
            Ok(Made::New(made))
        })
    }
    fn make_nameless(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, Fake>,
        _: &Which,
        new: NewNameless,
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        let file = self.new_file(at, by, (0, new.runnable), (new.owner, new.times))?;
        file.later.store(new.later == MayGetAName::Yes, Relaxed);
        self.names.with(at, |names, at| {
            let root = self.attr_of_the_root(by.whose);
            let folder = Some(&root);
            look(
                at,
                Seen {
                    folder,
                    node: None,
                    new: None,
                },
            )?;
            file.nr.store(names.nr(), Relaxed);
            // An entry that it never had.
            let made = Which::Held(EntryNr(names.nr()), as_dyn!(file.clone(), dyn Held));
            file.kept().attr.id = self.id(&made);
            Ok(made)
        })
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
        self.removes(at, by.whose, what, stamps, look)
    }
    fn remove_now(
        &self,
        at: &mut At<'_, Drain>,
        whose: Whose,
        of: &Which,
        stamps: Stamps,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        self.removes(at, whose, What::Opened(of), stamps, look)
    }
    fn rename(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, Fake>,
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
            let root = &self.attr_of_the_root(by.whose);
            let (one, other) = (&names.entries[from], there.map(|at| &names.entries[at]));
            seen(
                at,
                (one.record(), Some(one)),
                by.whose,
                |at, node| match other {
                    Some(other) if self.id(&which(other)) == self.id(&which(one)) => {
                        let there = Some(SeenThere::ItIsTheSame(SeenEntry {
                            nr: other.nr,
                            name: Some(name(&other.name)),
                        }));
                        look(at, moves(root, node, there))
                    }
                    Some(other) => {
                        seen(at, (other.record(), Some(other)), by.whose, |at, there| {
                            look(at, moves(root, node, Some(SeenThere::Another(there))))
                        })
                    }
                    None => look(at, moves(root, node, None)),
                },
            )?;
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
        by: &Asker<'_, Fake>,
        what: Link<'_>,
        _: Until,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        let (_, file) = what.file.held();
        self.names.with(at, |names, at| {
            let it = record(what.file);
            if !matches!(what.folder, Which::Key(ROOT)) {
                return Err(ChangeEnd::NoFolder);
            }
            // Its first name, or one more. Whatever had names and has none gets none.
            if it.kept().attr.links == 0 && !it.later.load(Relaxed) {
                return Err(ChangeEnd::Missing);
            }
            if place_of(names, What::Name(what.folder, what.name)).is_some() {
                return Err(ChangeEnd::Taken);
            }
            let root = &self.attr_of_the_root(by.whose);
            seen(at, (it, None), by.whose, |at, node| {
                look(at, moves(root, node, None))
            })?;
            it.stamps(what.stamps.node);
            it.kept().attr.links += 1;
            it.later.store(false, Relaxed);
            // A file without a name was opened by an entry that there never was, and now that one comes.
            let is_first = it.kept().attr.links == 1;
            let nr = match what.file.held().0 {
                nr if is_first => nr,
                _ => EntryNr(names.nr()),
            };
            names.entries.push(Entry {
                nr,
                name: what.name.bytes().to_vec(),
                file: file.clone(),
            });
            Ok(())
        })
    }
    fn change(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, Fake>,
        of: &Which,
        _: Until,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        let it = self.record(of);
        let mut looks = |at: &mut At<'_, TreeL>, names: &Names| {
            let entry = place_of(names, What::Opened(of));
            let entry = entry.map(|place| &names.entries[place]);
            seen(at, (it, entry), by.whose, |at, node| {
                let (folder, node) = (None, Some(node));
                look(
                    at,
                    Seen {
                        folder,
                        node,
                        new: None,
                    },
                )
            })
        };
        let earlier = if wrong!(AChangeIsMadeFromAnEarlierLook) {
            Some(self.names.with(at, |names, at| looks(at, names))?)
        } else {
            None
        };
        // Another change comes just before the hold of this one.
        let meets = MEETS.lock().expect("nobody has failed").take();
        if let Some(other) = meets {
            other(self, at, by, of)
        }
        self.names.with(at, |names, at| {
            let change = match earlier {
                Some(change) => change,
                None => looks(at, names)?,
            };
            it.stamps(change.times);
            let mut kept = it.kept();
            kept.attr.runnable = change.runnable.unwrap_or(kept.attr.runnable);
            let owner = kept.owner(by.whose);
            *owner = change.owner.unwrap_or(*owner);
            Ok(())
        })
    }
    /// Its bytes may change from the first day.
    fn keeps_room(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: (KeptRoom, &SaysTimes<'_>),
        _: Until,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    fn for_writing(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: &SaysTimes<'_>,
        _: Until,
    ) -> Result<(), ChangeEnd> {
        Ok(())
    }
    fn write(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, Fake>,
        of: &Which,
        to: WriteTo<'_>,
        from: &mut dyn Source<Fake>,
        until: Until,
    ) -> Result<Written, WriteEnd> {
        let it = record(of);
        let writes = |at: &mut At<'_, StreamL>, from: &mut dyn Gives<Fake>| {
            let first = match to.at {
                WriteAt::Place(place) => place,
                WriteAt::End => it.len(),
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
                    it.len.store(bytes.len() as u64, Relaxed);
                });
                done += came;
                if came == 0 && end.is_ok() {
                    break;
                }
                match end {
                    Err(why) if done == 0 => return Err(WriteEnd::Memory(why)),
                    Err(_) => break,
                    Ok(()) => {}
                }
            }
            self.names.with(at, |_, _| it.stamps((to.times)()));
            Ok(Written {
                end: (first + done) as u64,
                count: done,
            })
        };
        let mut written = None;
        let turn = it.turn.with(at, by.me, until, |(), at| {
            from.in_its_turn(at, by.me, &mut |at, from| written = Some(writes(at, from)))
        });
        let ended = |why: Ended| ChangeEnd::File(FileEnd::Ended(why));
        turn.map_err(ended)?.map_err(ended)?;
        written.expect("whoever gives the bytes calls this once")
    }
    fn cut(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, Fake>,
        of: &Which,
        (to, times): (u64, &SaysTimes<'_>),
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
                it.len.store(to, Relaxed);
                Ok::<_, Refused>(())
            })?;
            self.names.with(at, |_, _| it.stamps(times()));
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
        let mut kept = self.kept();
        kept.attr.times = kept.attr.times.with(new)
    }
}
impl Entry {
    fn record(&self) -> &Record {
        its_record(&self.file)
    }
    fn stamps(&self, new: NewTimes) {
        self.record().stamps(new)
    }
}
impl Names {
    /// One name less. Whoever asks for that drops it after the hold.
    fn goes(&mut self, place: usize) -> Entry {
        let entry = self.entries.remove(place);
        entry.record().kept().attr.links -= 1;
        entry
    }
}
impl Shelf {
    fn removes<H: Level>(
        &self,
        at: &mut At<'_, H>,
        whose: Whose,
        what: What<'_>,
        stamps: Stamps,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let gone = self.names.with(at, |names, at| {
            let place = place_of(names, what).ok_or(ChangeEnd::Missing)?;
            let root = self.attr_of_the_root(whose);
            let entry = &names.entries[place];
            seen(at, (entry.record(), Some(entry)), whose, |at, node| {
                let (folder, node) = (Some(&root), Some(node));
                look(
                    at,
                    Seen {
                        folder,
                        node,
                        new: None,
                    },
                )
            })?;
            entry.stamps(stamps.node);
            Ok(names.goes(place))
        });
        // The entry ends after the hold.
        gone.map(drop)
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
            let notes = seen.node.expect("it's there").notes.expect("it takes some");
            *notes.of(Whose::Second) = note.take();
            Ok(())
        };
        root.ask(cx.at, by, Some(name(b"one")), Keeps::File, until, marks)
            .expect("it's there");
        let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            let notes = seen.node.expect("it's there").notes.expect("it takes some");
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
        root.ask(cx.at, by, Some(name(b"two")), Keeps::File, until, sees)
            .expect("it's there");
        assert!(before.is_some() && before == after, "it's the same entry");

        // Whoever has it open removes just that entry, at a drain point too. The file lives on for them.
        let at = &mut cx.at.lend::<Drain>();
        one.remove_now(at, Whose::First, Stamps::default(), &mut may)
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

/// A copy of a file with a page that nobody can read has what was before it. If that is nothing, whoever copies hears why.
#[test]
fn a_copy_hears_of_damage() {
    in_the_kernel("shelf::a_copy_hears_of_damage", |cx| {
        let text = vec![b'a'; 3 * PAGE];
        let image = root_of(&packed(|packer| {
            (packer.file(&path("/file"), ABOUT, here(&text))).expect("a new name")
        }));
        let old = cx.go(&image, "file");
        let root = new_shelf(cx.at, 9107);
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let Ok(Made::New(one)) = root.make(cx.at, by, file(b"one"), until, &mut may) else {
            panic!("the name was free")
        };
        let trees = super::memory::grows(cx, super::memory::NO_LIMIT);
        let other = cx.file(&trees.expect("there is memory"), "other");
        let by = &Asker::nobody(cx.me);
        let mut copies = |from: &Node<Fake>, to: &Node<Fake>| {
            let to_write = WriteTo {
                at: WriteAt::End,
                most: u64::MAX,
                times: &NewTimes::default,
            };
            let from = Part {
                file: from,
                at: 0,
                len: text.len(),
            };
            let end = to.copies(cx.at, by, to_write, from, until);
            end.map(|written| written.count)
        };
        assert_eq!(copies(&old, &one).expect("there is memory"), text.len());
        IS_DAMAGED_FROM.store(PAGE as u64, Relaxed);
        let done = copies(&one, &other).expect("the first page can be read");
        assert_eq!(done, PAGE, "what is before the damage");
        IS_DAMAGED_FROM.store(0, Relaxed);
        let end = copies(&one, &other);
        let is_noticed = matches!(end, Err(CopyEnd::Source(FileEnd::Damaged)));
        assert!(is_noticed, "nothing of it can be read: {end:?}");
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
        let image = packed(|p| p.folder(&path("/dir"), ABOUT).expect("new"));
        let never = &mut |_: &mut At<'_, TreeL>, _: Seen<'_>| panic!("nobody looks");
        let end = root_of(&image).make(cx.at, by, file(b"one"), until, never);
        assert!(matches!(end, Err(ChangeEnd::ReadOnly)));
    })
}

#[test]
fn a_number_never_comes_twice() {
    in_the_kernel("shelf::a_number_never_comes_twice", |cx| {
        let root = new_shelf(cx.at, 9105);
        let old = new_file(cx, &root, b"one");
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let named = (Some(name(b"one")), Stamps::default());
        root.remove(cx.at, by, named, until, &mut may)
            .expect("it's there");
        let new = new_file(cx, &root, b"one");
        assert!(old.same(&old.clone()), "it's itself");
        assert_ne!(old.id(), new.id(), "somebody still has the old one");
        assert!(!old.same(&new), "another file with the same name");
    })
}

/// Whoever has asked for a file keeps it, whatever becomes of its names.
#[test]
fn what_is_kept_stays() {
    in_the_kernel("shelf::what_is_kept_stays", |cx| {
        let root = new_shelf(cx.at, 9109);
        drop(new_file(cx, &root, b"one"));
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let one = Some(name(b"one"));
        let kept = root.ask(cx.at, by, one, Keeps::FileAndName, until, &mut may);
        let kept = kept.expect("it's there");
        // The other personality has bytes of its own, and the look at a drain point sees those of whoever is meant.
        let second = &Asker {
            whose: Whose::Second,
            ..Asker::nobody(cx.me)
        };
        let theirs = OwnerBytes::of(&[7_u64, 8, 9]);
        let change = &mut |_: &mut At<'_, TreeL>, _: Seen<'_>| {
            Ok(Change {
                owner: Some(theirs),
                ..Change::default()
            })
        };
        kept.change(cx.at, second, until, change).expect("it may");
        for (whose, owner) in [(Whose::First, OwnerBytes::ZERO), (Whose::Second, theirs)] {
            let sees = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                let node = seen.node.expect("it's there");
                assert_eq!(node.attr.owner, owner, "the bytes of {whose:?}");
                Err(Refused)
            };
            let at = &mut cx.at.lend::<Drain>();
            let end = kept.remove_now(at, whose, Stamps::default(), sees);
            assert!(matches!(end, Err(ChangeEnd::Refused(Refused))));
        }
        let at = &mut cx.at.lend::<Drain>();
        kept.remove_now(at, Whose::First, Stamps::default(), &mut may)
            .expect("it's there");
        // No name leads there any more. So nobody can take one away, and all else goes on.
        let end = kept.remove(cx.at, by, (None, Stamps::default()), until, &mut may);
        assert!(matches!(end, Err(ChangeEnd::Missing)));
        let mut seen = false;
        let looks = &mut |_: &mut At<'_, TreeL>, it: Seen<'_>| {
            let node = it.node.expect("somebody has it");
            assert!(node.entry.is_none() && node.attr.links == 0);
            seen = true;
            Ok(())
        };
        let again = kept.ask(cx.at, by, None, Keeps::File, until, looks);
        assert!(again.expect("somebody has it").same(&kept));
        assert!(seen, "a look at what has no name");
        let nothing = &mut |_: &mut At<'_, TreeL>, _: Seen<'_>| Ok(Change::default());
        kept.change(cx.at, by, until, nothing)
            .expect("somebody has it");
        // A file that has lost its last name gets none again.
        let end = kept.link(
            cx.at,
            by,
            to(&root, b"two", IfThere::Refuse),
            until,
            &mut may_move,
        );
        assert!(matches!(end, Err(ChangeEnd::Missing)), "{end:?}");
    })
}

#[test]
fn a_file_without_a_name_may_get_one() {
    in_the_kernel("shelf::a_file_without_a_name_may_get_one", |cx| {
        let root = new_shelf(cx.at, 9110);
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let new = |later| NewNameless {
            runnable: false,
            owner: OwnerBytes::ZERO,
            times: NewTimes::default(),
            later,
        };
        let named = (None, Stamps::default());
        for later in [MayGetAName::No, MayGetAName::Yes] {
            let file = root.make_nameless(cx.at, by, new(later), until, &mut may);
            let file = file.expect("there is room");
            assert_eq!(file.attr(cx.at, by, until).expect("it's open").links, 0);
            let end = file.remove(cx.at, by, named, until, &mut may);
            assert!(matches!(end, Err(ChangeEnd::Missing)), "{end:?}");
            let one = || to(&root, b"one", IfThere::Refuse);
            if later == MayGetAName::Yes {
                // A name that the look refuses isn't its first one. It may still get that.
                let refuses = &mut |_: &mut At<'_, TreeL>, _: SeenMove<'_>| Err(Refused);
                let end = file.link(cx.at, by, one(), until, refuses);
                assert!(matches!(end, Err(ChangeEnd::Refused(Refused))), "{end:?}");
            }
            let end = file.link(cx.at, by, one(), until, &mut may_move);
            match later {
                MayGetAName::No => assert!(matches!(end, Err(ChangeEnd::Missing)), "{end:?}"),
                MayGetAName::Yes => end.expect("it may get one"),
            }
            let found = root.lookup(cx.at, by, name(b"one"), until);
            let found = found.expect("a folder");
            assert_eq!(found.is_some(), later == MayGetAName::Yes);
            assert!(found.is_none_or(|found| found.same(&file)));
        }
        // From here on it's a file like any other.
        let named = (Some(name(b"one")), Stamps::default());
        root.remove(cx.at, by, named, until, &mut may)
            .expect("it's there");
        let refuses = &mut |_: &mut At<'_, TreeL>, _: Seen<'_>| Err(Refused);
        let end = root.make_nameless(cx.at, by, new(MayGetAName::Yes), until, refuses);
        assert!(matches!(end.map(drop), Err(ChangeEnd::Refused(Refused))));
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
    root.ask(cx.at, by, Some(name(called)), Keeps::File, until, look)
        .expect("it's there");
    entry
}
pub fn new_file(cx: &mut super::Cx<'_, '_, '_>, root: &Node<Fake>, called: &[u8]) -> Node<Fake> {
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
            let Some(SeenThere::ItIsTheSame(its)) = seen.there else {
                panic!("it's the same file")
            };
            theirs = Some(its.nr);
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
        // Another name is for the file, whatever entry it was opened by.
        let three = to(&root, b"three", IfThere::Refuse);
        other
            .link(cx.at, by, three, until, &mut may_move)
            .expect("the file has a name still");
        assert_eq!(links(cx.at), 2);
        one.remove(cx.at, by, named, until, &mut may)
            .expect("it's there");
        let found = root.lookup(cx.at, by, name(b"three"), until);
        let third = found.expect("a folder").expect("it's there");
        assert!(third.same(&one), "it's one file");
        third
            .remove(cx.at, by, named, until, &mut may)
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
        let end = one.change(cx.at, by, until, refuses);
        assert!(matches!(end, Err(ChangeEnd::Refused(Refused))));
        assert_eq!(one.attr(cx.at, by, until).expect("it's open"), before);
        one.change(cx.at, by, until, &mut |_, _| Ok(change))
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

/// Of two who change different parts of the same bytes at once, as `chmod` and `chown` do, neither loses what the other one has done. The second
/// change comes from inside of the first one's call, right before its hold.
#[test]
fn two_who_change_other_parts_lose_nothing() {
    fn sets(part: usize, seen: Seen<'_>) -> Result<Change, Refused> {
        let node = seen.node.expect("it's open");
        let mut parts = node.attr.owner.read::<[u64; 3]>();
        parts[part] = 7;
        Ok(Change {
            owner: Some(OwnerBytes::of(&parts)),
            ..Change::default()
        })
    }
    in_the_kernel("shelf::two_who_change_other_parts_lose_nothing", |cx| {
        let root = new_shelf(cx.at, 9111);
        let one = new_file(cx, &root, b"one");
        let (by, until) = (&Asker::nobody(cx.me), Until::default());
        let other: OtherChange = |shelf, at, by, of| {
            let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| sets(2, seen);
            let end = shelf.change(at, by, of, Until::default(), look);
            end.expect("it may")
        };
        *MEETS.lock().expect("nobody has failed") = Some(other);
        let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| sets(0, seen);
        one.change(cx.at, by, until, look).expect("it may");
        assert!(MEETS.lock().expect("nobody has failed").is_none());
        let now = one.attr(cx.at, by, until).expect("it's open").owner;
        assert_eq!(now, OwnerBytes::of(&[7_u64, 0, 7]), "both are there");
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
                times: &|| time,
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
        // A look gets the size as it is, like whoever asks for it.
        let looks = |at: &mut At<'_, Top>, size| {
            let refuses = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                assert_eq!(seen.node.expect("it's open").attr.size, size, "in a look");
                Err(Refused)
            };
            let end = one.change(at, by, until, refuses);
            assert!(matches!(end, Err(ChangeEnd::Refused(Refused))));
        };
        looks(cx.at, 240);
        let attr = one.attr(cx.at, by, until).expect("it's open");
        assert_eq!(attr.size, 240);
        assert_eq!(attr.times.written, WallTime(5));

        let none = NewTimes::default();
        let refuses = &mut |_: &mut At<'_, PagesL>, seen: SeenCut| {
            assert_eq!((seen.from, seen.to), (240, 3));
            Err(Refused)
        };
        let end = one.cut(cx.at, by, (3, &|| none), until, refuses);
        assert!(matches!(end, Err(ChangeEnd::Refused(Refused))));
        holds(cx.at, &should);
        let may = &mut |_: &mut At<'_, PagesL>, _: SeenCut| Ok(());
        for (to, should) in [(3, &text[..3]), (5, &[1, 2, 3, 0, 0])] {
            one.cut(cx.at, by, (to, &|| none), until, may)
                .expect("it may");
            holds(cx.at, should);
            looks(cx.at, to);
        }
        one.sync(cx.at, by, SyncLevel::Data, until)
            .expect("it's all here");
    })
}
