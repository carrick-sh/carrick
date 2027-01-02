//! The library's own names of a layer, [`over`](super::over), over an image of names with one letter. A hold of a list goes over one name here, and a part of an
//! end over one record. So something can come between any two of them.
use super::{
    a_first_write::{Bytes, PAGES},
    machine::{Image, Made, No, OnEachCpu, Place as Name, Use, What},
    names::{Begins, Few, NO_ENTRY, Was},
    over::{self, Aim, Before, Below, Moves, Names, Over, Parts, Place, Wants},
};
use carrick_files::{
    Attr, Change, ChangeEnd, EntryNr, FileEnd, FileId, FileNr, Found, IfThere, Kind, Mark,
    NewTimes, Note, OwnerBytes, Refused, Seen, SeenMove, Stamps, Times, TreeId, WallTime, Whose,
};
use carrick_kernel::{
    model::{
        machine::{join_all, nothing_is_left, start},
        platform::{Loom, World, top},
    },
    parts::Portions,
};
use carrick_mem::{Pool, Pooled, Purse, Ref, Tally, as_dyn};
use carrick_sync::{At, Drain, TreeL, Until};
use std::{any::Any, sync::Arc};

const ONE: Few = Few {
    climbs: 1,
    lists: 1,
    ends: 1,
};
const STAMPS: Stamps = {
    const NONE: NewTimes = NewTimes {
        made: None,
        read: None,
        written: None,
        changed: None,
    };
    Stamps {
        folder: NONE,
        node: NONE,
    }
};
const WE: Whose = Whose::First;
const ITS_NUMBER: TreeId = TreeId::new(9000);

/// A name's place in the image's table is its entry's number.
pub struct Under<const SHIPS: bool>(Image);
impl<const SHIPS: bool> Under<SHIPS> {
    fn find(&self, (folder, name): Name) -> Option<Before> {
        let mut all = (1..).zip(self.0.0);
        let (nr, its) = all.find(|(_, it)| (it.0, it.1) == (folder, name))?;
        Some(Before {
            entry: EntryNr(nr),
            attr: self.attr(its.2, its.3),
        })
    }
    fn attr(&self, file: FileNr, kind: Kind) -> Attr {
        let all = self.0.0.iter();
        let folders = (all.clone())
            .filter(|it| it.0 == file && it.3 == Kind::Folder)
            .count();
        let names = all.filter(|it| it.2 == file).count();
        Attr {
            id: FileId {
                tree: ITS_NUMBER,
                nr: file.0,
            },
            kind,
            size: if kind == Kind::File { PAGES as u64 } else { 0 },
            links: match kind {
                Kind::Folder => 2 + folders as u32,
                Kind::File | Kind::Link | Kind::Special => names as u32,
            },
            times: Times::all(WallTime(0)),
            runnable: false,
            owner: OwnerBytes::ZERO,
        }
    }
    fn has(&self, file: FileNr) -> bool {
        file < self.free_numbers().file
    }
    /// What it says of a file that somebody has looked up.
    fn attr_of(&self, file: FileNr) -> Option<Attr> {
        let is = |it: &&(FileNr, char, FileNr, Kind)| it.2 == file;
        // Only the root has no name.
        let kind = (self.0.0.iter().find(is)).map_or(Kind::Folder, |it| it.3);
        self.has(file).then(|| self.attr(file, kind))
    }
}
impl<const SHIPS: bool> Below for Under<SHIPS> {
    type Bytes = Bytes<SHIPS>;
    fn free_numbers(&self) -> Found {
        Found {
            entry: EntryNr(100),
            file: FileNr(100),
        }
    }
    fn count(&self, folder: FileNr) -> Result<u64, FileEnd> {
        Ok(self.0.0.iter().filter(|it| it.0 == folder).count() as u64)
    }
    fn folder_above(&self, folder: FileNr) -> Result<FileNr, FileEnd> {
        let its = self.0.0.iter().find(|it| it.2 == folder);
        Ok(its.map_or(folder, |it| it.0))
    }
}
impl From<ChangeEnd> for No {
    fn from(why: ChangeEnd) -> No {
        match why {
            ChangeEnd::Missing => No::NotThere,
            ChangeEnd::FolderGone => No::FolderHasGone,
            ChangeEnd::NotEmpty => No::HasNames,
            ChangeEnd::IntoItself => No::IntoItself,
            ChangeEnd::Refused(Refused) => No::Refused,
            // A file that somebody has looked up.
            ChangeEnd::File(FileEnd::Gone) => No::NotThere,
            ChangeEnd::File(_)
            | ChangeEnd::ReadOnly
            | ChangeEnd::Taken
            | ChangeEnd::NoFolder
            | ChangeEnd::OtherTree
            | ChangeEnd::NotThisKind
            | ChangeEnd::TooLarge
            | ChangeEnd::NoRoom => panic!("nobody expects this: {why:?}"),
        }
    }
}
/// For who asks about a folder.
fn gone(why: FileEnd) -> No {
    assert!(matches!(why, FileEnd::Gone), "nobody expects this: {why:?}");
    No::FolderHasGone
}
/// That somebody does this with a file. The first one who keeps it leaves it there, and it goes with the record. So whoever finds the same one has found the
/// same record.
pub struct Does(pub Use);
impl Note for Does {}
impl Pooled for Does {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
type ToFind<const SHIPS: bool> = over::ToFind<char, Under<SHIPS>, Loom<SHIPS>>;
/// Somebody keeps a file, and that is the note they have found or left.
pub struct Has<const SHIPS: bool> {
    keeper: Ref<over::Keeper<char, Under<SHIPS>, Loom<SHIPS>>>,
    entry: EntryNr,
    pub note: Ref<dyn Note>,
}
impl<const SHIPS: bool> Has<SHIPS> {
    pub fn nr(&self) -> FileNr {
        self.keeper.file()
    }
    /// Somebody else has the same one.
    pub fn again(&self) -> Self {
        Has {
            keeper: self.keeper.clone(),
            entry: self.entry,
            note: self.note.clone(),
        }
    }
}
/// What this thread has let go ends, also what ends in parts.
pub fn finishes<const SHIPS: bool>() {
    carrick_kernel::finishes::<Loom<SHIPS>>(&mut top().lend())
}
fn may(_: &mut At<'_, TreeL>, _: Seen<'_>) -> Result<(), Refused> {
    Ok(())
}
fn a_pool<const SHIPS: bool, T: Pooled>() -> &'static Pool<T> {
    Box::leak(Box::new(Pool::new::<Loom<SHIPS>>()))
}

pub struct Real<const SHIPS: bool>(
    pub Names<char, Under<SHIPS>, Loom<SHIPS>>,
    Arc<World<SHIPS>>,
);
impl<const SHIPS: bool> OnEachCpu<SHIPS> for Real<SHIPS> {}
impl<const SHIPS: bool> Clone for Real<SHIPS> {
    fn clone(&self) -> Self {
        Real(self.0.clone(), self.1.clone())
    }
}
impl<const SHIPS: bool> Real<SHIPS> {
    /// When all CPUs have stopped and everybody has let go, it is as a layer should be. After its end nothing is left.
    pub fn with(image: Image, does: impl FnOnce(&Self)) {
        Self::in_a_world(image, |layer, _| does(layer))
    }
    pub fn in_a_world(image: Image, does: impl FnOnce(&Self, &Arc<World<SHIPS>>)) {
        // The CPUs are part of it.
        let world = World::<SHIPS>::new();
        start::<SHIPS>(|_, _| Ok(()));
        let at = &mut top();
        let by = Tally::new(at).expect("there is memory");
        let purse = Ref::new(at, a_pool::<SHIPS, _>(), Purse::new(by)).expect("there is memory");
        let parts = Box::leak(Box::new(Parts::new()));
        let names = Over::new(ITS_NUMBER, Under(image), parts, purse, ONE);
        let names = Ref::new(at, a_pool::<SHIPS, _>(), Portions::new(names));
        let layer = Real(names.expect("there is memory"), world.clone());
        does(&layer, &world);
        join_all::<SHIPS>();
        finishes::<SHIPS>();
        layer.is_right();
        Portions::ends(layer.0.clone(), &mut at.lend());
        finishes::<SHIPS>();
        drop(layer);
        finishes::<SHIPS>();
        nothing_is_left::<SHIPS>()
    }
    /// As far as anybody can say who sees all of it.
    pub fn is_right(&self) {
        assert_eq!(self.0.check(&mut top()), Ok(()))
    }
    /// What the tree below says of it.
    pub fn below(&self, file: FileNr) -> Attr {
        self.0.below().attr_of(file).expect("the image has it")
    }
    /// For somebody who keeps it, or as long as it has a name.
    pub fn attr(&self, file: FileNr, has: over::Has) -> Result<Attr, No> {
        let attr = (self.0).attr(&mut top(), (file, has), Some(&self.below(file)), WE);
        attr.map_err(gone)
    }
    /// Its rights, its owner or its times, by somebody who keeps it.
    pub fn changes(&self, file: FileNr, change: Change) -> Result<(), No> {
        let what = (file, Some(&self.below(file)));
        let (at, aim) = (&mut top(), Aim::Entry(NO_ENTRY, None));
        let done = (self.0).change(at, what, &aim, WE, &mut |_, _| Ok(change));
        finishes::<SHIPS>();
        Ok(done?)
    }
    fn with_place<R>(&self, (folder, name): Name, f: impl FnOnce(&Place<'_, char>) -> R) -> R {
        let below = self.0.below();
        let (its, found) = (below.attr_of(folder), below.find((folder, name)));
        f(&Place {
            folder,
            its: its.as_ref(),
            name,
            below: found.as_ref(),
        })
    }
    /// The note says what somebody does with the file. Nobody runs it while somebody writes to it, nor the other way round.
    pub fn keeps(&self, what: What, does: Use) -> Result<Has<SHIPS>, No> {
        let at = &mut top();
        let note = Ref::new(at, a_pool::<SHIPS, _>(), Does(does)).expect("there is memory");
        let mut ours = Some(as_dyn!(note, dyn Note));
        let mut is = None;
        let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            let notes = seen.node.and_then(|node| node.notes);
            let note = notes.expect("a layer has them").of(WE);
            if let Some(there) = note {
                let there: &dyn Any = &**there;
                let Does(before) = there.downcast_ref().expect("nobody leaves another one");
                let is_free = !matches!(
                    (before, does),
                    (_, Use::Refused) | (Use::Writes, Use::Runs) | (Use::Runs, Use::Writes)
                );
                if !is_free {
                    return Err(Refused);
                }
            } else if does == Use::Refused {
                return Err(Refused);
            } else {
                *note = ours.take()
            }
            is = note.clone();
            Ok(())
        };
        let kept = match what {
            What::Name(place) => self.with_place(place, |place| {
                Over::ask(&self.0, at, &Wants::Name(*place), WE, look)
            }),
            What::Looked(file) => {
                let below = self.0.below().attr_of(file);
                Over::ask(&self.0, at, &Wants::Looked(file, below.as_ref()), WE, look)
            }
        };
        let has = kept.map(|(entry, keeper)| Has {
            keeper,
            entry,
            note: is.take().expect("it's there by now"),
        });
        drop(ours);
        finishes::<SHIPS>();
        Ok(has?)
    }
    fn found_below(&self, place: Name) -> Option<Found> {
        let its = self.0.below().find(place);
        its.map(|it| Found {
            entry: it.entry,
            file: FileNr(it.attr.id.nr),
        })
    }
    pub fn finds(&self, (folder, name): Name) -> Result<FileNr, No> {
        let below = self.found_below((folder, name));
        let found = Over::find(&self.0, &mut top(), folder, name, below);
        let found = found.map(|found| found.map(|(_, keeper)| keeper.file()));
        finishes::<SHIPS>();
        found.map_err(gone)?.ok_or(No::NotThere)
    }
    /// For one look-up in this folder.
    pub fn rooms_to_find(&self, folder: FileNr) -> ToFind<SHIPS> {
        Over::rooms_to_find(&self.0, &mut top(), folder).expect("there is memory")
    }
    /// A look-up is one hold. All that it needs was there before, and goes with the rooms.
    pub fn finds_in_a_hold(
        &self,
        (folder, name): Name,
        rooms: &mut ToFind<SHIPS>,
    ) -> Result<FileNr, No> {
        let what = (folder, name, self.found_below((folder, name)));
        let found = self.0.looks_up(&mut top(), what, rooms).map_err(gone)?;
        found.map(|it| it.file).ok_or(No::NotThere)
    }
    /// As open(2) does it: they find the name, and then open what they have found. `None` if nothing has it.
    pub fn finds_and_opens(&self, (folder, name): Name) -> Result<Option<FileNr>, No> {
        let at = &mut top();
        let opened = self.with_place((folder, name), |place| {
            let below = place.below.map(|it| Found {
                entry: it.entry,
                file: FileNr(it.attr.id.nr),
            });
            let found = Over::find(&self.0, at, folder, name, below)?;
            let Some((entry, keeper)) = found else {
                return Ok::<_, ChangeEnd>(None);
            };
            let (file, aim) = (keeper.file(), Aim::Entry(entry, Some(*place)));
            let its = self.0.below().attr_of(file);
            (self.0).ask_open(at, (file, its.as_ref()), &aim, WE, &mut may)?;
            Ok(Some(file))
        });
        finishes::<SHIPS>();
        Ok(opened?)
    }
    /// Nobody keeps it afterwards.
    pub fn makes(&self, place: Name, kind: Kind) -> Result<Made, No> {
        let mut new = Begins {
            kind,
            runnable: false,
            owner: OwnerBytes::ZERO,
            stamps: STAMPS,
        };
        let made = self.with_place(place, |its| {
            Over::make(
                &self.0,
                &mut top(),
                its,
                (place.1, (&mut new, None), WE),
                &mut may,
            )
        });
        let made = made.map(|(was, _, keeper)| match was {
            Was::Made => Made::New(keeper.file()),
            Was::There => Made::There(keeper.file()),
        });
        finishes::<SHIPS>();
        Ok(made?)
    }
    /// One more name for a file that somebody keeps.
    pub fn links(&self, file: FileNr, place: Name) -> Result<(), No> {
        let its = self.0.below().attr_of(file);
        let done = self.with_place(place, |to| {
            let what = (place.1, STAMPS, WE);
            (self.0).link(&mut top(), to, (file, its.as_ref()), what, &mut |_, _| {
                Ok(())
            })
        });
        finishes::<SHIPS>();
        Ok(done?)
    }
    pub fn removes(&self, place: Name) -> Result<(), No> {
        let at = &mut top();
        let done = self.with_place(place, |its| {
            let needs = Over::removal(&self.0, at, its, place.1);
            let mut needs = needs.expect("there is memory");
            let rooms = needs.first_mut().map(|it| &mut it.rooms);
            (self.0).remove(at, &Aim::Name(*its), rooms, (STAMPS, WE), &mut may)
        });
        finishes::<SHIPS>();
        Ok(done?)
    }
    /// CPU number `who` gives something another name. What has that one goes.
    pub fn renames(&self, who: usize, from: Name, to: Name) -> Result<(), No> {
        let at = &mut top();
        let below = self.0.below();
        let its = [from, to].map(|place| (below.attr_of(place.0), below.find(place)));
        let [old, new] = [(from, &its[0]), (to, &its[1])].map(|((folder, name), its)| Place {
            folder,
            its: its.0.as_ref(),
            name,
            below: its.1.as_ref(),
        });
        let needs = Over::removal(&self.0, at, &old, from.1).expect("there is memory");
        let what = Moves {
            from: Aim::Name(old),
            to: new,
            there: IfThere::Replace,
            stamps: STAMPS,
            whose: WE,
        };
        let (me, until) = (self.1.me(who), Until::default());
        let look = &mut |_: &mut At<'_, TreeL>, _: SeenMove<'_>| Ok(());
        let done = Over::rename(&self.0, at, &me, &what, (needs, to.1), until, look);
        finishes::<SHIPS>();
        Ok(done?)
    }
    /// The entry by which somebody has opened something, wherever that is now. `place` is where the image has it.
    pub fn removes_what_is_open(&self, has: &Has<SHIPS>, place: Name) -> Result<(), No> {
        let at = &mut top();
        let done = self.with_place(place, |its| {
            let needs = Over::removal(&self.0, at, its, place.1);
            let mut needs = needs.expect("there is memory");
            let rooms = needs.first_mut().map(|it| &mut it.rooms);
            let what = Aim::Entry(has.entry, Some(*its));
            (self.0).remove(at, &what, rooms, (STAMPS, WE), &mut may)
        });
        finishes::<SHIPS>();
        Ok(done?)
    }
    pub fn above(&self, folder: FileNr) -> Result<FileNr, No> {
        let image = self.0.below();
        let below = image.has(folder).then(|| image.folder_above(folder));
        let what = (folder, over::Has::TheFile);
        let above = Over::above(&self.0, &mut top(), what, below);
        let above = above.map(|keeper| keeper.file()).map_err(gone)?;
        finishes::<SHIPS>();
        Ok(above)
    }
    /// Which folder it's in, in one hold. Nobody keeps that one.
    pub fn says_where(&self, folder: FileNr) -> Result<FileNr, No> {
        let called = self.0.called(&mut top(), folder).map_err(gone)?;
        let above = match called {
            Some((above, _)) => Ok(above),
            None => self.0.below().folder_above(folder),
        };
        above.map_err(gone)
    }
    pub fn last_mark(&self, folder: FileNr) -> Result<Mark, No> {
        self.0.last_mark(&mut top(), folder).map_err(gone)
    }
    /// The next name behind a mark: of those that the image has first, each in a hold of its own.
    pub fn next(&self, folder: FileNr, behind: Mark) -> Result<Option<(Mark, char, FileNr)>, No> {
        let below = self.0.below();
        if below.has(folder) {
            for (mark, it) in (1..).map(Mark::at).zip(below.0.0) {
                if mark <= behind || it.0 != folder {
                    continue;
                }
                let is = (self.0).lists_below(&mut top(), (folder, it.1), it.2, WE);
                if let Some(is) = is.map_err(gone)? {
                    return Ok(Some((mark, it.1, is.file)));
                }
            }
        }
        let mut next = None;
        let each = &mut |one: over::Lists<'_, char>| next = Some((one.mark, *one.name, one.file));
        let end = self.0.list(&mut top(), folder, behind, WE, each);
        end.map_err(gone)?;
        Ok(next)
    }
    /// It ends where the folder ended as it began.
    pub fn lists(&self, folder: FileNr) -> Vec<(char, FileNr)> {
        let mut all = Vec::new();
        self.lists_and(folder, |name, file| all.push((name, file)));
        all
    }
    /// The same, and with each name that comes they do this before they go on.
    pub fn lists_and(&self, folder: FileNr, mut does: impl FnMut(char, FileNr)) {
        let last = self.last_mark(folder).expect("the folder is there");
        let mut behind = Mark::FIRST;
        loop {
            match self.next(folder, behind).expect("the folder is there") {
                Some((mark, name, file)) if mark <= last => {
                    does(name, file);
                    behind = mark
                }
                Some(_) | None => return,
            }
        }
    }
}
