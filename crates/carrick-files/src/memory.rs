//! A tree of files in memory (`DESIGN.md` 4.11). Who has which name is in `names.rs`. What a file has in it isn't built yet, so each is empty.
use crate::{
    Asker, Asks, Attr, Can, Change, ChangeEnd, Custody, Data, Each, FileEnd, FileId, Held, Keeps,
    Kind, Lasts, Listed, ListedEnd, Look, LookAtCut, LookAtMove, Made, Makes, Mark, MayWrite, Move,
    Name, New, NewKind, NewTimes, Node, OwnerBytes, ReadEnd, Removes, Stamps, Takes, TakesNotes,
    Tree, TreeId, TreeSize, What, Which, Whose, WriteEnd, WriteTo, Written,
    names::{
        Aim, Begins, Called, Few, File, FileNr, Files, Full, Lists, Moves, NO_ENTRY, Names, Opened,
        Was,
    },
};
use carrick_kernel::{Secret, parts::Portions};
use carrick_mem::{
    Bytes, MemObject, Pool, Pooled, Purse, Ref, Share, Sys, TakeError, Tally, as_dyn,
};
use carrick_sync::{At, Current, Drain, Level, MayAllocate, PositionL, Top, Until};
use carrick_wire::{must, wrong};
use core::{any::Any, cmp::Ordering, hash::Hasher, ops::ControlFlow};

/// How many names, folders and records one hold or one part goes over. `no_change_of_a_name_is_a_long_hold` counts the steps of that.
const FEW: Few = Few {
    climbs: 64,
    lists: LISTS,
    ends: 32,
};
/// These lie on the stack between the hold and whoever gets them.
const LISTS: usize = 8;

/// A name that the maps keep. All of them have the same bytes, and a hold never copies any.
///
/// **They are ordered by a hash first.** So a look-up compares the bytes of one name, and not of twenty long ones that differ only at their end.
struct LongName<S: Sys> {
    /// Bare: it says nothing but the order.
    hash: u64,
    bytes: Ref<ItsBytes<S>>,
}
struct ItsBytes<S: Sys> {
    bytes: Bytes<S>,
    /// Each name counts from its first day to its last, so a longer one after a rename does too. How many there may be is for files to say.
    _share: Option<Share<S>>,
}
impl<S: Sys> Pooled for ItsBytes<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Clone for LongName<S> {
    fn clone(&self) -> Self {
        LongName {
            hash: self.hash,
            bytes: self.bytes.clone(),
        }
    }
}
/// A name that somebody looks for.
#[derive(Clone, Copy)]
struct Wanted<'a> {
    /// Bare: as in [`LongName`].
    hash: u64,
    name: Name<'a>,
}
impl<'a> Wanted<'a> {
    fn new(secret: &Secret, name: Name<'a>) -> Self {
        let mut hash = secret.hasher();
        hash.write(name.bytes());
        let hash = if wrong!(NamesAreOrderedByTheirBytes) {
            0
        } else {
            hash.finish()
        };
        Wanted { hash, name }
    }
}
/// As long as it takes to compare that much: a step for each eight bytes.
///
/// Bare: two names.
fn compare<S: Sys>(one: &[u8], other: &[u8]) -> Ordering {
    let both = one.len().min(other.len());
    (0..both.div_ceil(8)).for_each(|_| S::step());
    one.cmp(other)
}
impl<S: Sys> Called for LongName<S> {
    type Asked<'a> = Wanted<'a>;
    fn against(&self, asked: Wanted<'_>) -> Ordering {
        (asked.hash.cmp(&self.hash))
            .then_with(|| compare::<S>(asked.name.bytes(), &self.bytes.bytes))
    }
}
impl<S: Sys> Ord for LongName<S> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.hash.cmp(&other.hash).then_with(|| {
            if core::ptr::eq(&raw const *self.bytes, &raw const *other.bytes) {
                return Ordering::Equal;
            }
            compare::<S>(&self.bytes.bytes, &other.bytes.bytes)
        })
    }
}
impl<S: Sys> PartialOrd for LongName<S> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl<S: Sys> PartialEq for LongName<S> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl<S: Sys> Eq for LongName<S> {}

type ItsNames<S> = Names<LongName<S>, S>;
impl<S: Sys> Held for File<S> {}

/// How much may be in a tree. Whoever mounts it says so, and there is no way around that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Bare: so many files and folders, without the root. `None` if nothing but memory ends it.
    pub files: Option<u64>,
}
/// What a tree begins with.
pub struct NewTree<S: Sys> {
    /// No other tree of this machine has it.
    pub id: TreeId,
    pub limits: Limits,
    /// Whose memory it is.
    pub by: Ref<Tally<S>>,
    /// The machine's own, or somebody could choose names that make each look-up long.
    pub secret: Secret,
    /// The root's, with the personality that means them.
    pub owner: (Whose, OwnerBytes),
    pub times: NewTimes,
}
/// Where trees in memory and all that belongs to them come from. A kernel has one.
pub struct MemoryTrees<S: Sys> {
    trees: Pool<MemoryTree<S>>,
    names: Pool<Portions<ItsNames<S>, S>>,
    files: Files<S>,
    called: Pool<ItsBytes<S>>,
    purses: Pool<Purse<S>>,
}
impl<S: Sys> MemoryTrees<S> {
    #[expect(clippy::new_without_default, reason = "it's made once, in a `static`")]
    pub const fn new() -> Self {
        MemoryTrees {
            trees: Pool::new::<S>(),
            names: Pool::new::<S>(),
            files: Files::new(),
            called: Pool::new::<S>(),
            purses: Pool::new::<S>(),
        }
    }
    /// A new tree with an empty root. This is the root.
    pub fn grow<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        new: NewTree<S>,
    ) -> Result<Node<S>, TakeError> {
        let (whose, owner) = new.owner;
        let stamps = Stamps {
            folder: NewTimes::default(),
            node: new.times,
        };
        let root = Begins {
            kind: Kind::Folder,
            runnable: false,
            owner,
            stamps,
        };
        let purse = Ref::new(at, &self.purses, Purse::new(new.by))?;
        let (names, file) = Names::new(at, new.id, &self.files, FEW, (root, whose))?;
        let names = Ref::new(at, &self.names, Portions::new(names))?;
        let tree = MemoryTree {
            names,
            called: &self.called,
            purse,
            secret: new.secret,
            limits: new.limits,
        };
        let tree = Ref::new(at, &self.trees, tree)?;
        let root = Opened {
            entry: NO_ENTRY,
            file,
        };
        Ok(Node::of(as_dyn!(tree, dyn Tree<S>), which(root)))
    }
}

/// A tree of files in memory. It ends with its last mount and its last open file.
pub struct MemoryTree<S: Sys> {
    names: Ref<Portions<ItsNames<S>, S>>,
    called: &'static Pool<ItsBytes<S>>,
    /// What all its files take.
    purse: Ref<Purse<S>>,
    secret: Secret,
    limits: Limits,
}
impl<S: Sys> Pooled for MemoryTree<S> {
    /// However much is in it, that goes in parts.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        Portions::ends(self.names.clone(), at)
    }
}
fn which<S: Sys>(of: Opened<S>) -> Which {
    Which::Held(of.entry, as_dyn!(of.file, dyn Held))
}
fn file<S: Sys>(of: &Which) -> &File<S> {
    let held: &dyn Any = &**of.held().1;
    must(held.downcast_ref(), "a file of this tree")
}
fn folder<S: Sys>(of: &Which) -> Result<&File<S>, FileEnd> {
    let file = file::<S>(of);
    match file.kind {
        Kind::Folder => Ok(file),
        Kind::File | Kind::Link | Kind::Special => Err(FileEnd::OtherKind),
    }
}
/// The same for who wants to change something there.
fn folder_to_change<S: Sys>(of: &Which) -> Result<&File<S>, ChangeEnd> {
    folder(of).map_err(|_| ChangeEnd::NoFolder)
}
impl<S: Sys> MemoryTree<S> {
    fn aim<'a>(&self, what: What<'a>) -> Result<Aim<'a, LongName<S>>, ChangeEnd> {
        Ok(match what {
            What::Name(of, name) => Aim::Name(
                folder_to_change::<S>(of)?.nr,
                Wanted::new(&self.secret, name),
            ),
            What::Opened(of) => Aim::Entry(of.held().0),
        })
    }
    /// It comes before each hold.
    fn name(&self, at: &mut At<'_, PositionL>, name: Name<'_>) -> Result<LongName<S>, TakeError> {
        let hash = Wanted::new(&self.secret, name).hash;
        let bytes = Bytes::new(at, name.bytes())?;
        let all = size_of::<ItsBytes<S>>().saturating_add(name.bytes().len());
        let its = ItsBytes {
            bytes,
            _share: (!wrong!(ANameCountsNothing)).then(|| Purse::also(&self.purse, all)),
        };
        Ok(LongName {
            hash,
            bytes: Ref::new(at, self.called, its)?,
        })
    }
    /// For one more file.
    fn share(&self, kind: Kind) -> Result<Option<Share<S>>, Full> {
        let most = match self.limits.files {
            Some(most) if !wrong!(ATreeHasNoLimit) => usize::try_from(most).unwrap_or(usize::MAX),
            Some(_) | None => usize::MAX,
        };
        Purse::one_more(&self.purse, ItsNames::<S>::each(kind), most)
            .map(Some)
            .ok_or(Full)
    }
    fn removes<H: Level>(
        &self,
        at: &mut At<'_, H>,
        what: What<'_>,
        stamps: (Stamps, Whose),
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        self.names.remove(at, self.aim(what)?, stamps, look)
    }
}
/// One name between the hold that found it and whoever gets it.
struct One<S: Sys> {
    name: LongName<S>,
    attr: (u64, Kind, OwnerBytes),
    mark: Mark,
}
impl<S: Sys> Tree<S> for MemoryTree<S> {
    fn can(&self) -> Can {
        Can {
            data: Data::InPlace,
            nodes: Lasts::AsLongAsItsTree,
            notes: TakesNotes::Yes,
            makes: Makes {
                files: true,
                folders: true,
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
            tree: self.names.id,
            nr: file::<S>(of).nr.0,
        }
    }
    fn lasts(&self, _: &Which) -> Lasts {
        Lasts::AsLongAsItsTree
    }
    fn space(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: Until,
    ) -> Result<TreeSize, FileEnd> {
        let files = self.purse.many().saturating_add(1);
        // Nobody can write yet.
        Ok(TreeSize {
            bytes: 0,
            files,
            free: 0,
        })
    }
    fn attr(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Attr, FileEnd> {
        Ok(file::<S>(of).attr(at, self.names.id, by.whose))
    }
    fn alive(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: &Which,
        _: Asks,
    ) -> Result<(), FileEnd> {
        Ok(())
    }
    fn find(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        name: Name<'_>,
        _: Until,
    ) -> Result<Option<Which>, FileEnd> {
        let wanted = Wanted::new(&self.secret, name);
        let found = self.names.open(at, folder::<S>(of)?.nr, wanted);
        Ok(found.map(which))
    }
    fn parent(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Which, FileEnd> {
        let above = self.names.parent(at, folder::<S>(of)?);
        above.map(which).ok_or(FileEnd::Gone)
    }
    fn above(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Option<(Which, Bytes<S>)>, FileEnd> {
        let entry = of.held().0;
        if entry == NO_ENTRY {
            return Ok(None);
        }
        folder::<S>(of)?;
        let called = self.names.called(at, entry);
        let (above, name) = called.ok_or(FileEnd::Gone)?;
        Ok(Some((which(above), Bytes::new(at, &name.bytes.bytes)?)))
    }
    /// In the order in which they came.
    fn list(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        after: Mark,
        _: Until,
        each: &mut Each<'_>,
    ) -> Result<ListedEnd<()>, FileEnd> {
        let (nr, mut after) = (folder::<S>(of)?.nr, after);
        let mut some = [const { None }; LISTS];
        loop {
            let next = self.some(at, by.whose, (nr, after), &mut some)?;
            for one in &mut some {
                if let Some(one) = one.take()
                    && let ControlFlow::Break(()) = one.goes_to(at, each)
                {
                    return Ok(ListedEnd::Break(()));
                }
            }
            match next {
                Some(next) => after = next,
                None => return Ok(ListedEnd::Done),
            }
        }
    }
    fn target(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: &Which,
        _: Until,
    ) -> Result<Bytes<S>, FileEnd> {
        Err(FileEnd::OtherKind)
    }
    /// Nothing is in a file yet.
    fn read(
        &self,
        _: &mut At<'_, Top>,
        _: &Current<'_, S>,
        of: &Which,
        _: u64,
        _: &mut dyn Takes<S>,
        _: Until,
    ) -> Result<usize, ReadEnd> {
        match file::<S>(of).kind {
            Kind::File => Ok(0),
            Kind::Folder | Kind::Link | Kind::Special => Err(FileEnd::OtherKind.into()),
        }
    }
    fn object(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: &Which,
        _: MayWrite,
        _: Until,
    ) -> Result<Ref<MemObject<S>>, ChangeEnd> {
        Err(FileEnd::OtherKind.into())
    }

    fn make(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        new: New<'_>,
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<Made<Which>, ChangeEnd> {
        let kind = match new.kind {
            NewKind::File => Kind::File,
            NewKind::Folder => Kind::Folder,
            NewKind::Link(_) | NewKind::Special => return Err(ChangeEnd::NotThisKind),
        };
        let place = (folder_to_change::<S>(of)?.nr, self.name(at, new.name)?);
        let begins = Begins {
            kind,
            runnable: new.runnable,
            owner: new.owner,
            stamps: new.stamps,
        };
        let room = &|| self.share(kind);
        let (was, is) = (self.names).make(at, place, (begins, by.whose), room, look)?;
        Ok(match was {
            Was::Made => Made::New(which(is)),
            Was::There => Made::There(which(is)),
        })
    }
    fn ask(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (what, _): (What<'_>, Keeps),
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        let (What::Name(of, _) | What::Opened(of)) = what;
        let found = (self.names).ask(at, (self.aim(what)?, file(of)), by.whose, look)?;
        Ok(found.map_or_else(|| of.clone(), which))
    }
    fn remove(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        what: What<'_>,
        stamps: Stamps,
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        self.removes(at, what, (stamps, by.whose), look)
    }
    fn remove_now(
        &self,
        at: &mut At<'_, Drain>,
        whose: Whose,
        of: &Which,
        stamps: Stamps,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        let whose = match whose {
            Whose::Second if wrong!(ALateRemoveAsksTheOther) => Whose::First,
            Whose::First | Whose::Second => whose,
        };
        self.removes(at, What::Opened(of), (stamps, whose), look)
    }
    fn rename(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        what: Move<'_>,
        until: Until,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        let moves = Moves {
            from: self.aim(what.from)?,
            folder: folder_to_change::<S>(what.folder)?.nr,
            name: self.name(at, what.name)?,
            there: what.there,
            stamps: what.stamps,
            whose: by.whose,
        };
        self.names.rename(at, by.me, &moves, until, look)
    }
    /// A second name for a file isn't built yet.
    fn link(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: crate::Link<'_>,
        _: Until,
        _: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::NotThisKind)
    }
    fn change(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        change: Change,
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<(), ChangeEnd> {
        (self.names).change(at, (of.held().0, file(of)), (change, by.whose), look)
    }
    /// What a file has in it isn't built yet.
    fn write(
        &self,
        _: &mut At<'_, Top>,
        _: &Asker<'_, S>,
        _: &Which,
        _: WriteTo,
        _: &mut dyn crate::Gives<S>,
        _: Until,
    ) -> Result<Written, WriteEnd> {
        Err(ChangeEnd::NotThisKind.into())
    }
    fn cut(
        &self,
        _: &mut At<'_, Top>,
        _: &Asker<'_, S>,
        _: &Which,
        _: (u64, NewTimes),
        _: Until,
        _: &mut LookAtCut<'_>,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::NotThisKind)
    }
}
impl<S: Sys> One<S> {
    #[inline(never)]
    fn goes_to(self, at: &mut At<'_, PositionL>, each: &mut Each<'_>) -> ControlFlow<()> {
        let One { name, attr, mark } = self;
        let (nr, kind, owner) = attr;
        let name = Name::new(&name.bytes.bytes).ok();
        let one = Listed {
            name: must(name, "it was one as it came"),
            nr,
            kind,
            owner,
            mark,
        };
        each(at, one)
    }
}
impl<S: Sys> MemoryTree<S> {
    /// What one hold of a list finds, and where to go on.
    #[inline(never)]
    fn some(
        &self,
        at: &mut At<'_, PositionL>,
        whose: Whose,
        (of, after): (FileNr, Mark),
        to: &mut [Option<One<S>>; LISTS],
    ) -> Result<Option<Mark>, FileEnd> {
        let tree = self.names.id;
        let mut free = to.iter_mut();
        self.names
            .list(at, of, after, &mut |at, one: Lists<'_, _, S>| {
                let attr = one.file.attr(at, tree, whose);
                let place = must(free.next(), "a hold lists no more than it may");
                *place = Some(One {
                    name: one.name.clone(),
                    attr: (attr.id.nr, attr.kind, attr.owner),
                    mark: one.mark,
                })
            })
    }
}
