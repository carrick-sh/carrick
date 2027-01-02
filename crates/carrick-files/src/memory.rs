//! A tree of files in memory (`DESIGN.md` 4.11). Who has which name is in `names.rs`. What a file has in it is a
//! [`MemObject`] of its own, with its own locks, and the names know nothing of it but its length.
use crate::{
    Asker, Asks, Attr, AttributeName, AttributeNames, AttributeText, Can, ChangeEnd, Custody, Data,
    Each, EachAttribute, FileEnd, FileId, FileNr, Finds, HasAttributes, Held, Keeps, KeptRoom,
    Kind, Lasts, Listed, ListedEnd, Look, LookAtChange, LookAtCut, LookAtMove, Made, Makes, Mapped,
    Mark, MayWrite, Move, Name, New, NewAttribute, NewKind, NewNameless, NewTimes, Node,
    OwnerBytes, ReadEnd, Removes, SaysTimes, SeenCut, Sought, Source, Stamps, Takes, TakesNotes,
    Tree, TreeId, TreeSize, WasRead, What, Which, Whose, WriteAt, WriteEnd, WriteTo, Written,
    attributes::{self, Counts},
    names::{
        Aim, Another, Begins, Called, Few, File, Files, Full, Gets, Inside, Lists, Moves, NO_ENTRY,
        Names, Opened, Shares, Was, Way,
    },
};
use carrick_arch::{PAGE, Pages};
use carrick_kernel::{Secret, parts::Portions};
use carrick_mem::{
    Bytes, CutEnd, Maps, MemObject, Piece, Pool, Pooled, Purse, Ref, Share, Sys, TakeError, Tally,
    TreeRoom, as_dyn,
};
use carrick_sync::{
    At, Current, Drain, Ended, Level, MayAllocate, MayWaitForever, PagesL, PositionL, SizeL,
    StreamL, Top, Until,
};
use carrick_wire::{Racy, image::LONGEST_TARGET, must, stop, wrong};
use core::{any::Any, cmp::Ordering, hash::Hasher, ops::ControlFlow};

/// How many names, folders and records one hold or one part goes over. `no_change_of_a_name_is_a_long_hold` counts the steps of that.
pub(crate) const FEW: Few = Few {
    climbs: 64,
    lists: LISTS,
    ends: 32,
};
/// These lie on the stack between the hold and whoever gets them.
pub(crate) const LISTS: usize = 8;

/// What one file takes of a tree's limit of files. **The attributes of all files together take one for each 1,024 bytes of them,** as on a tmpfs of Linux
/// *(asked)*. So whoever limits the files of a tree has limited these too.
///
/// Bare: a count of bytes.
const A_FILE: usize = 1024;

/// Which names mean the same. Whoever makes a tree says so, and it holds for everybody who uses that.
#[derive(Clone, Copy)]
pub enum SameNames {
    /// Those with the same bytes.
    Bytes,
    /// Those with the same [`Letter`]s, however each of them is written. A name stays as it was made, and a list shows it like that.
    ///
    /// It gets what is left of a name, which is never empty, and says what comes first there. It's asked in a hold too, so it takes no memory and no lock,
    /// and as long for each letter.
    Letters(fn(&[u8]) -> Letter),
}
/// The first letter of what is left of a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Letter {
    /// Bare: a number that all letters share which count as one.
    pub is: u32,
    /// Bare: how many bytes of the name it takes. At least one is taken, whatever this says.
    pub long: usize,
}
/// A piece of a name has been compared.
fn counts<S: Sys>() {
    if !wrong!(ACompareCountsNoSteps) {
        S::step()
    }
}
/// One letter after the other.
struct Letters<'a> {
    rest: &'a [u8],
    of: fn(&[u8]) -> Letter,
}
impl Iterator for Letters<'_> {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        if self.rest.is_empty() {
            return None;
        }
        let Letter { is, long } = (self.of)(self.rest);
        self.rest = self.rest.get(long.max(1)..).unwrap_or_default();
        Some(is)
    }
}
impl SameNames {
    /// Bare: it says nothing but the order.
    fn hash(self, secret: &Secret, name: Name<'_>) -> u64 {
        let mut hash = secret.hasher();
        let rest = name.bytes();
        match self {
            SameNames::Letters(of) if !wrong!(AHashSeesHowANameIsWritten) => {
                Letters { rest, of }.for_each(|letter| hash.write_u32(letter))
            }
            SameNames::Bytes | SameNames::Letters(_) => hash.write(rest),
        }
        hash.finish()
    }
    /// It counts as long as it takes: a step for each letter, or for each eight bytes.
    ///
    /// Bare: two names.
    fn compare<S: Sys>(self, one: &[u8], other: &[u8]) -> Ordering {
        match self {
            SameNames::Letters(of) if !wrong!(ALookSeesHowANameIsWritten) => {
                let [one, other] = [one, other].map(|rest| Letters { rest, of });
                one.inspect(|_| counts::<S>()).cmp(other)
            }
            SameNames::Bytes | SameNames::Letters(_) => {
                let both = one.len().min(other.len());
                (0..both.div_ceil(8)).for_each(|_| counts::<S>());
                one.cmp(other)
            }
        }
    }
}

/// A name that the maps keep. All of them have the same bytes, and a hold never copies any.
///
/// **They are ordered by a hash first.** So a look-up compares the bytes of one name, and not of twenty long ones that differ only at their end.
pub(crate) struct LongName<S: Sys> {
    /// Bare: it says nothing but the order.
    hash: u64,
    bytes: Ref<ItsBytes<S>>,
}
pub(crate) struct ItsBytes<S: Sys> {
    bytes: Bytes<S>,
    /// Its tree's.
    same: SameNames,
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
pub(crate) struct Wanted<'a> {
    /// Bare: as in [`LongName`].
    hash: u64,
    name: Name<'a>,
}
impl<'a> Wanted<'a> {
    pub(crate) fn new((secret, same): (&Secret, SameNames), name: Name<'a>) -> Self {
        let hash = if wrong!(NamesAreOrderedByTheirBytes) {
            0
        } else {
            same.hash(secret, name)
        };
        Wanted { hash, name }
    }
}
impl<S: Sys> LongName<S> {
    /// It comes before each hold.
    pub(crate) fn new<H: MayAllocate>(
        at: &mut At<'_, H>,
        called: &'static Pool<ItsBytes<S>>,
        purse: &Ref<Purse<S>>,
        (wanted, same): (Wanted<'_>, SameNames),
    ) -> Result<Self, TakeError> {
        let Wanted { hash, name } = wanted;
        let bytes = Bytes::new(at, name.bytes())?;
        let all = size_of::<ItsBytes<S>>().saturating_add(name.bytes().len());
        let its = ItsBytes {
            bytes,
            same,
            _share: (!wrong!(ANameCountsNothing)).then(|| Purse::also(purse, all)),
        };
        Ok(LongName {
            hash,
            bytes: Ref::new(at, called, its)?,
        })
    }
    pub(crate) fn name(&self) -> Name<'_> {
        must(Name::new(&self.bytes.bytes).ok(), "it was one as it came")
    }
}
impl<S: Sys> Called for LongName<S> {
    type Asked<'a> = Wanted<'a>;
    fn asked(&self) -> Wanted<'_> {
        let name = self.name();
        Wanted {
            hash: self.hash,
            name,
        }
    }
    fn against(&self, asked: Wanted<'_>) -> Ordering {
        let ItsBytes { bytes, same, .. } = &*self.bytes;
        (asked.hash.cmp(&self.hash)).then_with(|| same.compare::<S>(asked.name.bytes(), bytes))
    }
    fn has_letters(&self) -> bool {
        match self.bytes.same {
            SameNames::Bytes => false,
            SameNames::Letters(_) => true,
        }
    }
    fn is_written_as(&self, other: &Self) -> bool {
        !self.has_letters() || *self.bytes.bytes == *other.bytes.bytes
    }
}
impl<S: Sys> Ord for LongName<S> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.hash.cmp(&other.hash).then_with(|| {
            if core::ptr::eq(&raw const *self.bytes, &raw const *other.bytes) {
                return Ordering::Equal;
            }
            (self.bytes.same).compare::<S>(&self.bytes.bytes, &other.bytes.bytes)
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
type AllNames<S> = Ref<Portions<ItsNames<S>, S>>;
impl<S: Sys> Held for File<S> {}

/// How much may be in a tree. Whoever mounts it says so, and there is no way around that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Bare: so many files and folders, without the root. `None` if nothing but memory ends it.
    pub files: Option<u64>,
    /// Bare: so many bytes of files, without their names. It counts in whole pages. `None` if nothing but memory ends it.
    pub bytes: Option<u64>,
}
/// So many pages have room for them.
///
/// Bare: a count of bytes.
fn pages_for(bytes: u64) -> Pages {
    let pages = if wrong!(ALimitIsRoundedDown) {
        bytes.checked_div(PAGE as u64).unwrap_or_default()
    } else {
        bytes.div_ceil(PAGE as u64)
    };
    Pages(usize::try_from(pages).unwrap_or(usize::MAX))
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
    pub same: SameNames,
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
    ways: Pool<Way<S>>,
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
            ways: Pool::new::<S>(),
            purses: Pool::new::<S>(),
        }
    }
    /// In a function of its own, so that the names are on no stack while the tree is made around them.
    #[inline(never)]
    fn names<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        new: &NewTree<S>,
    ) -> Result<(AllNames<S>, Ref<File<S>>), TakeError> {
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
        let (names, file) = Names::new(at, new.id, &self.files, FEW, (root, whose))?;
        Ok((Ref::new(at, &self.names, Portions::new(names))?, file))
    }
    /// A new tree with an empty root. This is the root.
    pub fn grow<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        new: NewTree<S>,
    ) -> Result<Node<S>, TakeError> {
        let purse = Ref::new(at, &self.purses, Purse::of_files(new.by.clone()))?;
        let (names, file) = self.names(at, &new)?;
        let tree = MemoryTree {
            names,
            room: TreeRoom::new(at, new.limits.bytes.map(pages_for))?,
            by: new.by.clone(),
            called: &self.called,
            ways: &self.ways,
            purse,
            names_by: (new.secret, new.same),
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
    names: AllNames<S>,
    called: &'static Pool<ItsBytes<S>>,
    ways: &'static Pool<Way<S>>,
    /// What all its files take.
    purse: Ref<Purse<S>>,
    /// The pages of all its files, as far as its own limit goes.
    room: Ref<TreeRoom<S>>,
    /// Whose memory those are.
    by: Ref<Tally<S>>,
    names_by: (Secret, SameNames),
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
/// The same for who keeps it.
fn kept<S: Sys>(of: &Which) -> Option<Ref<File<S>>> {
    Ref::back(of.held().1)
}
fn folder<S: Sys>(of: &Which) -> Result<&File<S>, FileEnd> {
    let file = file::<S>(of);
    match file.kind {
        Kind::Folder => Ok(file),
        Kind::File | Kind::Link | Kind::Special => Err(FileEnd::OtherKind),
    }
}
/// What is in a file. Nothing else has bytes.
fn data<S: Sys>(of: &Which) -> Result<&Ref<MemObject<S>>, FileEnd> {
    match &file::<S>(of).has {
        Inside::Bytes(data) => Ok(data),
        Inside::Way(_) | Inside::Nothing => Err(FileEnd::OtherKind),
    }
}
/// The same for who wants to change something there.
fn folder_to_change<S: Sys>(of: &Which) -> Result<&File<S>, ChangeEnd> {
    folder(of).map_err(|_| ChangeEnd::NoFolder)
}
impl<S: Sys> MemoryTree<S> {
    fn aim<'a>(&self, what: What<'a>) -> Result<Aim<'a, LongName<S>>, ChangeEnd> {
        Ok(match what {
            What::Name(of, name) => Aim::Name(folder_to_change::<S>(of)?.nr, self.wanted(name)),
            What::Opened(of) => Aim::Entry(of.held().0),
        })
    }
    fn wanted<'a>(&self, name: Name<'a>) -> Wanted<'a> {
        let (secret, same) = &self.names_by;
        Wanted::new((secret, *same), name)
    }
    fn name(&self, at: &mut At<'_, PositionL>, name: Name<'_>) -> Result<LongName<S>, TakeError> {
        let wanted = (self.wanted(name), self.names_by.1);
        LongName::new(at, self.called, &self.purse, wanted)
    }
    /// Where a link will lead. It comes before each hold too.
    ///
    /// Bare: only programs know what it means.
    #[inline(never)]
    fn way(&self, at: &mut At<'_, PositionL>, way: &[u8]) -> Result<Inside<S>, ChangeEnd> {
        let fits = (1..=LONGEST_TARGET).contains(&way.len()) && !way.contains(&0);
        if !fits && !wrong!(ALinkLeadsAnywhere) {
            return Err(ChangeEnd::NotThisKind);
        }
        let all = size_of::<Way<S>>().saturating_add(way.len());
        let its = Way {
            way: Bytes::new(at, way)?,
            _share: (!wrong!(AWayCountsNothing)).then(|| Purse::also(&self.purse, all)),
        };
        Ok(Inside::Way(Ref::new(at, self.ways, its)?))
    }
    /// What is in something new.
    #[inline(never)]
    fn inside(
        &self,
        at: &mut At<'_, PositionL>,
        kind: NewKind<'_>,
    ) -> Result<Inside<S>, ChangeEnd> {
        Ok(match kind {
            NewKind::File => {
                let by = Some(&self.by).filter(|_| !wrong!(ATreesBytesCountForNobody));
                Inside::Bytes(MemObject::of_bytes(at, self.room.clone(), by)?)
            }
            NewKind::Link(way) => self.way(at, way)?,
            NewKind::Folder | NewKind::Special => Inside::Nothing,
        })
    }
    /// For one more file, and its name.
    fn shares(&self, kind: Kind) -> Result<Shares<S>, Full> {
        let file = Some(Purse::also(&self.purse, ItsNames::<S>::each(kind)));
        // It asks for room, so it comes last.
        let name = Some(self.place()?);
        Ok(Shares { file, name })
    }
    /// For one more name. Each has a place among the tree's files, and room among all files in memory. What has come before this counts there too: the
    /// name's own bytes, and where a link leads.
    fn place(&self) -> Result<Share<S>, Full> {
        let each = ItsNames::<S>::each_name();
        let share = Purse::some_more(&self.purse, each, A_FILE, self.most()).ok_or(Full)?;
        self.has_room()?;
        Ok(share)
    }
    /// Among all files in memory, for what counts there already.
    fn has_room(&self) -> Result<(), Full> {
        if self.purse.is_over() && !wrong!(ANewNameNeedsNoRoom) {
            return Err(Full);
        }
        Ok(())
    }
    /// Its limit of files, as the purse counts it.
    ///
    /// Bare: a count of 1,024ths of a file.
    fn most(&self) -> usize {
        match self.limits.files {
            Some(most) if !wrong!(ATreeHasNoLimit) => {
                usize::try_from(most).map_or(usize::MAX, |most| most.saturating_mul(A_FILE))
            }
            Some(_) | None => usize::MAX,
        }
    }
    fn counts(&self) -> Counts<'_, S> {
        Counts {
            purse: &self.purse,
            most: self.most(),
        }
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
pub(crate) struct One<S: Sys> {
    pub(crate) name: LongName<S>,
    pub(crate) attr: (u64, Kind, OwnerBytes),
    pub(crate) mark: Mark,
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
                links: true,
                special: true,
                nameless: true,
            },
            removes_now: Removes::Yes,
            finds: match self.names_by.1 {
                SameNames::Letters(_) if !wrong!(ATreeHidesThatItKnowsLetters) => {
                    Finds::NamesInAnyLetters
                }
                SameNames::Letters(_) | SameNames::Bytes => Finds::TheExactName,
            },
            attributes: HasAttributes::Yes,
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
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: Until,
    ) -> Result<TreeSize, FileEnd> {
        let files = self.purse.many().div_ceil(A_FILE as u64).saturating_add(1);
        let taken = self.room.taken();
        let most = self.room.most();
        // What its own limit leaves, what all files may still have together, and what nobody has yet. The least of them counts.
        let own = most.map_or(usize::MAX, |most| most.0.saturating_sub(taken.0));
        let free = free::<S>(at, Pages(own));
        Ok(TreeSize {
            bytes: bytes_of(taken),
            files,
            free: match most {
                Some(most) if wrong!(ALimitIsAlwaysFree) => bytes_of(most),
                Some(_) | None => free,
            },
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
    fn pages(&self, at: &mut At<'_, PositionL>, of: &Which) -> Option<Pages> {
        match &file::<S>(of).has {
            Inside::Bytes(data) => Some(data.pages(at)),
            Inside::Way(_) | Inside::Nothing => None,
        }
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
        let wanted = self.wanted(name);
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
        let is_the_root = file::<S>(of).nr == FileNr::ROOT || wrong!(ANamelessFileIsTheRoot);
        if entry == NO_ENTRY && is_the_root {
            return Ok(None);
        }
        if wrong!(OnlyAFolderKnowsItsName) {
            folder::<S>(of)?;
        }
        let called = self.names.called(at, entry);
        let (above, name) = called.ok_or(FileEnd::Gone)?;
        Ok(Some((which(above), Bytes::new(at, &name.bytes.bytes)?)))
    }
    fn last_mark(
        &self,
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Mark, FileEnd> {
        self.names.last_mark(at, folder::<S>(of)?.nr)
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
        at: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Bytes<S>, FileEnd> {
        match &file::<S>(of).has {
            Inside::Way(way) => Ok(Bytes::new(at, &way.way)?),
            Inside::Bytes(_) | Inside::Nothing => Err(FileEnd::OtherKind),
        }
    }
    /// All of it is there.
    fn wanted_soon(&self, _: &mut At<'_, Top>, _: &Which, _: u64, _: usize) {}
    fn read(
        &self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        of: &Which,
        from: u64,
        to: &mut dyn Takes<S>,
        _: Until,
    ) -> Result<usize, ReadEnd> {
        reads(data::<S>(of)?, at, me, (from, to))
    }
    fn finds(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        from: u64,
        sought: Sought,
        _: Until,
    ) -> Result<Option<u64>, FileEnd> {
        Ok(data::<S>(of)?.finds(at, by.me, from, sought))
    }
    fn was_read(&self, at: &mut At<'_, PositionL>, of: &Which, by: &WasRead<'_>) {
        file::<S>(of).was_read(at, by)
    }
    fn object(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        of: &Which,
        _: MayWrite,
        _: Until,
    ) -> Result<Ref<MemObject<S>>, ChangeEnd> {
        Ok(data::<S>(of)?.clone())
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
            NewKind::Special => Kind::Special,
            NewKind::Link(_) => Kind::Link,
        };
        let place = (folder_to_change::<S>(of)?.nr, self.name(at, new.name)?);
        let begins = Begins {
            kind,
            runnable: new.runnable,
            owner: new.owner,
            stamps: new.stamps,
        };
        let room = &|| self.shares(kind);
        let has = self.inside(at, new.kind)?;
        let (was, is) = (self.names).make(at, place, (begins, by.whose, has), room, look)?;
        Ok(match was {
            Was::Made => Made::New(which(is)),
            Was::There => Made::There(which(is)),
        })
    }
    fn make_nameless(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        new: NewNameless,
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        let begins = Begins {
            kind: Kind::File,
            runnable: new.runnable,
            owner: new.owner,
            stamps: Stamps {
                folder: NewTimes::default(),
                node: new.times,
            },
        };
        let folder = folder_to_change::<S>(of)?;
        let has = self.inside(at, NewKind::File)?;
        let new = ((begins, new.later), by.whose, has);
        let room = &|| self.shares(Kind::File);
        let made = self.names.make_nameless(at, folder, new, room, look)?;
        Ok(which(made))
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
        // A shorter one always goes, so that a full machine can be tidied up.
        let room = &|old: &LongName<S>| {
            let longer = moves.name.bytes.bytes.len() > old.bytes.bytes.len();
            if longer && self.purse.is_over() && !wrong!(ALongerNameNeedsNoRoom) {
                return Err(Full);
            }
            Ok(())
        };
        self.names.rename(at, by.me, (&moves, room), until, look)
    }
    fn link(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        what: crate::Link<'_>,
        _: Until,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        let another = Another {
            file: must(kept(what.file), "a file of this tree"),
            folder: folder_to_change::<S>(what.folder)?.nr,
            name: self.name(at, what.name)?,
            stamps: what.stamps,
            whose: by.whose,
        };
        let room = &|gets| match gets {
            Gets::ItsFirst if !wrong!(AFirstNameTakesAPlaceToo) => self.has_room().map(|()| None),
            Gets::OneMore if wrong!(ASecondNameCountsNothing) => Ok(None),
            Gets::ItsFirst | Gets::OneMore => self.place().map(Some),
        };
        self.names.link(at, another, room, look)
    }
    fn change(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        _: Until,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        (self.names).change(at, (of.held().0, file(of)), by.whose, look)
    }
    fn attribute(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        name: AttributeName<'_>,
        _: Until,
        look: &mut Look<'_>,
    ) -> Result<Option<Ref<AttributeText<S>>>, ChangeEnd> {
        let file = (of.held().0, file(of));
        self.names.attribute(at, (file, by.whose), name, look)
    }
    fn attribute_names(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<AttributeNames, FileEnd> {
        Ok(file::<S>(of).attribute_names(at, by.whose))
    }
    fn attributes(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        _: Until,
        each: &mut EachAttribute<'_>,
    ) -> Result<ListedEnd<()>, FileEnd> {
        let mut last = None;
        loop {
            let mut some = [const { None }; attributes::LISTS];
            file::<S>(of).some_attributes(at, by.whose, last.as_ref(), &mut some);
            for one in some {
                let Some(one) = one else {
                    return Ok(ListedEnd::Done);
                };
                if let Some(name) = AttributeName::new(&one.bytes)
                    && let ControlFlow::Break(()) = each(at, name)
                {
                    return Ok(ListedEnd::Break(()));
                }
                last = Some(one)
            }
        }
    }
    fn put_attribute(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        new: NewAttribute<'_, S>,
        _: Until,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        let file = ((of.held().0, file(of)), by.whose);
        let new = (new.name, new.value, new.when);
        (self.names).puts_attribute(at, file, new, &self.counts(), look)
    }
    fn take_attribute(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        name: AttributeName<'_>,
        _: Until,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        let file = (of.held().0, file(of));
        self.names.takes_attribute(at, (file, by.whose), name, look)
    }
    /// Its bytes may change from the first day.
    fn for_writing(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: &Which,
        _: &SaysTimes<'_>,
        _: Until,
    ) -> Result<(), ChangeEnd> {
        Ok(())
    }
    fn write(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        to: WriteTo<'_>,
        from: &mut dyn Source<S>,
        until: Until,
    ) -> Result<Written, WriteEnd> {
        let data = data::<S>(of).map_err(ChangeEnd::File)?;
        let stamps = |at: &mut At<'_, StreamL>, times| file::<S>(of).stamps(at, times);
        writes(data, at, by.me, (to, from), until, &stamps)
    }
    fn keeps_room(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        (room, times): (KeptRoom, &SaysTimes<'_>),
        until: Until,
    ) -> Result<(), ChangeEnd> {
        let stamps = |at: &mut At<'_, SizeL>, times| file::<S>(of).stamps(at, times);
        keeps_room(data::<S>(of)?, at, by.me, (room, times), until, &stamps)
    }
    fn cut(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        (to, times): (u64, &SaysTimes<'_>),
        until: Until,
        look: &mut LookAtCut<'_>,
    ) -> Result<(), ChangeEnd> {
        let stamps = |at: &mut At<'_, SizeL>, times| file::<S>(of).stamps(at, times);
        cuts(data::<S>(of)?, at, by.me, (to, times), until, look, &stamps)
    }
}
/// Gives some of a file's own bytes to whoever reads.
///
/// Bare: a place in the file, and a count of bytes.
pub(crate) fn reads<S: Sys>(
    data: &MemObject<S>,
    at: &mut At<'_, StreamL>,
    me: &Current<'_, S>,
    (from, to): (u64, &mut dyn Takes<S>),
) -> Result<usize, ReadEnd> {
    let wanted = to.left();
    let read = data.read(at, me, from, wanted, &mut |at, me, piece| match piece {
        Piece::Bytes(bytes) => to.takes_racy(at, me, &bytes),
        Piece::Zeros(zeros) => to.takes(at, me, zeros),
    });
    read.map_err(ReadEnd::Memory)
}
/// Sets a file's times. It has its turn then.
type Stamp<'a, L> = dyn Fn(&mut At<'_, L>, NewTimes) + 'a;
/// [`Tree::write`] for a file's own bytes.
pub(crate) fn writes<S: Sys>(
    data: &MemObject<S>,
    at: &mut At<'_, PositionL>,
    me: &Current<'_, S>,
    (to, from): (WriteTo<'_>, &mut dyn Source<S>),
    until: Until,
    stamp: &Stamp<'_, StreamL>,
) -> Result<Written, WriteEnd> {
    let place = match to.at {
        WriteAt::Place(place) => carrick_mem::WriteAt::Place(place),
        WriteAt::End => carrick_mem::WriteAt::End,
    };
    let most = if wrong!(AWriteForgetsItsEnd) {
        u64::MAX
    } else {
        to.most
    };
    // Also if nothing gets in, for lack of room or of a program's memory: Linux sets them first.
    let (late, never) = (wrong!(TheTimesComeAtTheEnd), wrong!(AWriteLeavesTheTimes));
    let early = wrong!(TheTimeIsFromBeforeTheTurn).then(to.times);
    let stamps = |at: &mut At<'_, StreamL>| {
        stamp(at, early.unwrap_or_else(to.times));
    };
    let begins = &mut |at: &mut At<'_, StreamL>| {
        if !late && !never {
            stamps(at)
        }
    };
    let mut written = None;
    let turn = data.turn(at, me, until, |turn, at| {
        from.in_its_turn(at, me, &mut |at, from| {
            let to_write = (place, most, from.left());
            let gives = &mut |at: &mut At<'_, StreamL>, me: &Current<'_, S>, bytes: &Racy<'_>| {
                let before = from.left();
                let end = from.gives(at, me, bytes);
                if late && from.left() == 0 {
                    stamps(at)
                }
                (before.saturating_sub(from.left()), end)
            };
            written = Some(turn.writes(at, me, to_write, begins, gives))
        })
    });
    let ended = |why: Ended| ChangeEnd::File(FileEnd::Ended(why));
    turn.map_err(ended)?.map_err(ended)?;
    let written = must(written, "whoever gives the bytes calls this once");
    let carrick_mem::Written { end, count } = written.map_err(not_written)?;
    Ok(Written { end, count })
}
fn not_written(why: carrick_mem::WriteEnd) -> WriteEnd {
    match why {
        carrick_mem::WriteEnd::NoRoom => ChangeEnd::NoRoom.into(),
        carrick_mem::WriteEnd::TooLarge => ChangeEnd::TooLarge.into(),
        carrick_mem::WriteEnd::Ended(why) => ChangeEnd::File(FileEnd::Ended(why)).into(),
        carrick_mem::WriteEnd::Memory(why) => WriteEnd::Memory(why),
    }
}
/// [`Tree::keeps_room`] for them.
pub(crate) fn keeps_room<S: Sys>(
    data: &MemObject<S>,
    at: &mut At<'_, PositionL>,
    me: &Current<'_, S>,
    (room, times): (KeptRoom, &SaysTimes<'_>),
    until: Until,
    stamp: &Stamp<'_, SizeL>,
) -> Result<(), ChangeEnd> {
    let done = data.keeps_room(at, me, room, until, |at| stamp(at, times()));
    done.map_err(|why| match not_written(why) {
        WriteEnd::Change(why) => why,
        WriteEnd::Memory(_) => stop("nobody gives it bytes"),
    })
}
/// [`Tree::cut`] for them.
///
/// Bare: a file's length in bytes.
pub(crate) fn cuts<S: Sys, H: MayWaitForever>(
    data: &MemObject<S>,
    at: &mut At<'_, H>,
    me: &Current<'_, S>,
    (to, times): (u64, &SaysTimes<'_>),
    until: Until,
    look: &mut LookAtCut<'_>,
    stamp: &Stamp<'_, SizeL>,
) -> Result<(), ChangeEnd> {
    let looks = |at: &mut At<'_, PagesL>, carrick_mem::Cut { from, to, mapped }| {
        let mapped = match mapped {
            Maps::Somebody if !wrong!(ACutSeesNoMapping) => Mapped::Yes,
            Maps::Somebody | Maps::Nobody => Mapped::No,
        };
        look(at, SeenCut { from, to, mapped })
    };
    let early = wrong!(TheTimeIsFromBeforeTheTurn).then(times);
    let stamps = |at: &mut At<'_, SizeL>| stamp(at, early.unwrap_or_else(times));
    let cut = data.cut(at, me, to, until, looks, stamps);
    cut.map_err(|why| match why {
        CutEnd::Refused(why) => why.into(),
        CutEnd::TooLarge => ChangeEnd::TooLarge,
        CutEnd::Ended(why) => ChangeEnd::File(FileEnd::Ended(why)),
    })
}
/// So many bytes are free for whoever may still take `own`. The files of other trees and the programs have taken some.
///
/// Bare: a count of bytes.
pub(crate) fn free<S: Sys>(at: &mut At<'_, PositionL>, Pages(own): Pages) -> u64 {
    let files_may = TreeRoom::<S>::of_all().0;
    let all = files_may.saturating_sub(TreeRoom::<S>::taken_of_all().0);
    let machine = S::memory().frames.free(&mut at.lend()).0;
    let mut free = own;
    if !wrong!(OtherFilesTakeNothing) {
        free = free.min(all)
    }
    if !wrong!(OtherMemoryTakesNothing) {
        free = free.min(machine)
    }
    bytes_of(Pages(free))
}
/// Bare: a count of bytes.
pub(crate) fn bytes_of(Pages(n): Pages) -> u64 {
    (n as u64).saturating_mul(PAGE as u64)
}
impl<S: Sys> One<S> {
    #[inline(never)]
    pub(crate) fn goes_to(
        self,
        at: &mut At<'_, PositionL>,
        each: &mut Each<'_>,
    ) -> ControlFlow<()> {
        let One { name, attr, mark } = self;
        let (nr, kind, owner) = attr;
        let one = Listed {
            name: name.name(),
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
