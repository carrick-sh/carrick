//! How a name moves in a container's root. `SLICE6.md` 6.6 has the steps.
//!
//! 1. The tree below has said what it has by both names, and all memory is there, before any hold.
//! 2. **One hold does all of it.** So nobody finds neither name, or a folder below itself. The look comes once, in that hold.
//! 3. **Whoever moves a folder has the turn "a folder moves",** and climbs from the target to the top before that hold. As long as somebody has the turn, no
//!    folder gets another one above it.
//!
//! The entry keeps its number and the file its record. No byte is copied, and nothing below a folder is touched: a folder of the image keeps its number, and the
//! image's names are found by that.
use super::{
    Aim, All, Attr, Below, Called, ChangeEnd, FileEnd, FileNr, ForAName, Found, Here, Kind, Left,
    LookAtMove, Named, Names, NewTimes, Notes, Out, Over, Place, Removals, Replaced, Rooms,
    SeenMove, Sees, Stamps, Whose, its_record, of_this, shown, wrong,
};
use crate::{HasNames, IfThere, Mark, SeenEntry, SeenThere};
use carrick_kernel::parts::Portions;
use carrick_mem::{Sys, TakeError, Vacant};
use carrick_sync::{At, Current, Level, MayWaitForever, TreeL, Until};
use carrick_wire::{must, stop};
use core::mem::take;

/// A rename, as a layer gets it.
pub struct Moves<'a, N: Called> {
    pub from: Aim<'a, N>,
    pub to: Place<'a, N>,
    pub there: IfThere,
    pub stamps: Stamps,
    pub whose: Whose,
}
/// Where the old name is, if the tree below has to say something of it.
fn place_of<'a, 'b, N: Called>(aim: &'b Aim<'a, N>) -> Option<&'b Place<'a, N>> {
    match aim {
        Aim::Name(place) | Aim::Entry(_, Some(place)) => Some(place),
        Aim::Entry(_, None) => None,
    }
}
/// All that it needs.
struct ToMove<N: Called, B: Below, S: Sys> {
    /// What the removal of the old name would. "Gone" for the file waits in its record from now on, and what a folder's end needs does too.
    old: Removals<N, B, S>,
    new: ForAName<N, B, S>,
    /// For what has the new name now.
    over: Removals<N, B, S>,
}
/// What has left the maps.
struct HasLeft<N: Called, B: Below, S: Sys> {
    /// Of what had the new name.
    over: Out<N, B, S>,
    _from: Out<N, B, S>,
    _old: Replaced<N, S>,
}
/// What there is to do.
enum Goes<N> {
    /// It has that name already.
    Nowhere,
    /// It's a folder, so whoever moves it needs the turn. Nobody has looked.
    NeedsTheTurn,
    /// And this has the new name now.
    From(Here<N>, Option<Here<N>>),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum WhoseTurn {
    Theirs,
    Nobodys,
}

impl<N: Called, B: Below, S: Sys> Over<N, B, S> {
    /// An entry gets another name, and what has that one goes. `old` is what the [removal](Over::removal) of the old one needs.
    pub fn rename<H: MayWaitForever>(
        this: &Names<N, B, S>,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        what: &Moves<'_, N>,
        (old, name): (Removals<N, B, S>, N),
        until: Until,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        if wrong!(AMoveCountsBeforeItHasRoom) {
            this.counts_a_folder(at, what.to.folder, |links| links.saturating_add(1))
        }
        let mut rooms = Self::room_to_move(this, at, what, (old, name))?;
        if wrong!(AMoveCountsBeforeItHasRoom) {
            this.counts_a_folder(at, what.to.folder, |links| links.saturating_sub(1))
        }
        // Most often it's a file, and needs nobody's turn.
        if this.moves_once(at, what, &mut rooms, WhoseTurn::Nobodys, look)? == Done::Yes {
            return Ok(());
        }
        let moved = this.moves.with(at, me, until, |(), at| {
            this.climbs_first(at, me, what)?;
            // If the name means something else by now, that's no folder that was there as we climbed: such a one would have needed the turn. A newer one isn't
            // above anything that is older.
            match this.moves_once(at, what, &mut rooms, WhoseTurn::Theirs, look)? {
                Done::Yes => Ok::<_, ChangeEnd>(()),
                Done::NeedsTheTurn => stop("the turn is theirs"),
            }
        });
        moved.map_err(FileEnd::Ended)?
    }
    /// Only for a planted mistake.
    fn counts_a_folder<H: Level>(
        &self,
        at: &mut At<'_, H>,
        folder: FileNr,
        links: impl FnOnce(u32) -> u32,
    ) {
        self.all.with(at, |all, _| {
            if let Some(own) = all.own.get_mut(&folder) {
                own.links = links(own.links)
            }
        })
    }
    #[inline(never)]
    fn room_to_move<H: MayWaitForever>(
        this: &Names<N, B, S>,
        at: &mut At<'_, H>,
        what: &Moves<'_, N>,
        (mut old, name): (Removals<N, B, S>, N),
    ) -> Result<ToMove<N, B, S>, TakeError> {
        if let Some(old) = old.first_mut()
            && old.below.attr.kind == Kind::Folder
        {
            old.rooms.folder = Some(Vacant::new(at)?)
        }
        Ok(ToMove {
            old,
            over: Self::removal(this, at, &what.to, name.clone())?,
            new: this.for_a_name(at, &what.to, name)?,
        })
    }
    /// Not if the folder stays in the one that it's in.
    #[inline(never)]
    fn climbs_first<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        what: &Moves<'_, N>,
    ) -> Result<(), ChangeEnd> {
        let here = self.all.with(at, |all, _| all.aimed(&what.from))?;
        if here.folder == what.to.folder {
            return Ok(());
        }
        self.climbs(at, me, what.to.folder, here.file)
    }
    /// From the target to the top: `what` isn't there. One that is removed meanwhile says so. A kill ends it between two holds.
    fn climbs<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        from: FileNr,
        what: FileNr,
    ) -> Result<(), ChangeEnd> {
        let mut here = from;
        loop {
            let left = self.all.with(at, |all, _| {
                for _ in 0..self.few.climbs {
                    if here == what {
                        return Err(ChangeEnd::IntoItself);
                    }
                    all.is_a_folder(here)?;
                    let above = all.is_in(&self.below, here)?;
                    if above == here {
                        return Ok(Left::Nothing);
                    }
                    here = above
                }
                Ok(Left::More)
            })?;
            if left == Left::Nothing {
                return Ok(());
            }
            S::pauses_in_a_wait(&mut at.lend());
            if !wrong!(AClimbInALayerIsDeaf) {
                (me.word().alive()).map_err(TakeError::Killed)?
            }
        }
    }
    /// The hold in which it happens.
    #[inline(never)]
    fn moves_once<H: Level>(
        &self,
        at: &mut At<'_, H>,
        what: &Moves<'_, N>,
        rooms: &mut ToMove<N, B, S>,
        turn: WhoseTurn,
        look: &mut LookAtMove<'_>,
    ) -> Result<Done, ChangeEnd> {
        // What it replaces ends after the hold.
        let mut left = HasLeft {
            over: Out::nothing(),
            _from: Out::nothing(),
            _old: Replaced::nothing(),
        };
        let mut half = None;
        let done = self.all.with(at, |all, at| {
            let (here, over) = match self.may_move(all, at, what, turn, look)? {
                Goes::Nowhere => return Ok(Done::Yes),
                Goes::NeedsTheTurn => return Ok(Done::NeedsTheTurn),
                Goes::From(here, over) => (here, over),
            };
            if let Some(over) = &over {
                all.is_replaced(at, over, what, rooms, &mut left.over)
            }
            all.goes_from(&here, rooms, &mut left._from);
            if wrong!(ARenameInALayerIsTwoHolds) {
                half = Some(here);
                return Ok(Done::Yes);
            }
            all.comes_to(&here, what, rooms, &mut left._old);
            Ok::<_, ChangeEnd>(Done::Yes)
        })?;
        if let Some(here) = half {
            self.all.with(at, |all, _| {
                all.comes_to(&here, what, rooms, &mut left._old)
            })
        }
        if let Some(rest) = left.over.rest.take() {
            Portions::ends_later(rest)
        }
        Ok(done)
    }
    /// Says what there is to do.
    #[inline(never)]
    fn may_move(
        &self,
        all: &mut All<N, B, S>,
        at: &mut At<'_, TreeL>,
        what: &Moves<'_, N>,
        turn: WhoseTurn,
        look: &mut LookAtMove<'_>,
    ) -> Result<Goes<N>, ChangeEnd> {
        let here = match &what.from {
            Aim::Name(place) if wrong!(ARenameDoesntAskTheSource) => all.at(place)?,
            aim @ (Aim::Name(_) | Aim::Entry(..)) => all.aimed(aim)?,
        };
        let is_theirs = turn == WhoseTurn::Theirs || wrong!(ImageFoldersMoveWithoutATurn);
        if all.kind(here.file, of_this(&here, place_of(&what.from))) == Kind::Folder && !is_theirs {
            return Ok(Goes::NeedsTheTurn);
        }
        if !wrong!(ARenameDoesntAskTheTarget) {
            all.is_a_folder(what.to.folder)?
        }
        let over = match all.at(&what.to) {
            Ok(over) => Some(over),
            Err(ChangeEnd::Missing) => None,
            Err(why) => return Err(why),
        };
        match what.there {
            IfThere::Replace => {}
            IfThere::Refuse if over.is_some() => return Err(ChangeEnd::Taken),
            IfThere::Refuse => {}
            IfThere::Swap => return Err(ChangeEnd::NotThisKind),
        }
        let names = self.shows_both(all, at, (&here, over.as_ref()), what, look)?;
        if over.as_ref().is_some_and(|over| over.entry == here.entry) {
            return Ok(Goes::Nowhere);
        }
        if names == HasNames::Yes && !wrong!(AFullFolderIsReplaced) {
            return Err(ChangeEnd::NotEmpty);
        }
        Ok(Goes::From(here, over))
    }
    /// The look, and whether what has the new name has names in it.
    #[inline(never)]
    fn shows_both(
        &self,
        all: &mut All<N, B, S>,
        at: &mut At<'_, TreeL>,
        (here, over): (&Here<N>, Option<&Here<N>>),
        what: &Moves<'_, N>,
        look: &mut LookAtMove<'_>,
    ) -> Result<HasNames, ChangeEnd> {
        let from = place_of(&what.from);
        let its = of_this(here, from);
        let sees = self.sees(
            all,
            (here.file, Some((here.entry, here.name.clone()))),
            its,
            None,
            what.whose,
        )?;
        let same = over.filter(|over| over.file == here.file);
        let same = same.filter(|_| !wrong!(TwoNamesOfOneFileAreTwoFiles));
        let same = same.map(|over| {
            SeenThere::ItIsTheSame(SeenEntry {
                nr: over.entry,
                name: shown(&self.below, over.entry, over.name.as_ref()),
            })
        });
        let another = match over {
            Some(over) if same.is_none() => {
                let its = of_this(over, Some(&what.to));
                let entry = (over.file, Some((over.entry, over.name.clone())));
                Some(self.sees(all, entry, its, None, what.whose)?)
            }
            Some(_) | None => None,
        };
        let names = match &another {
            Some(over) if wrong!(ARenameCountsOnlyTheLayersNames) => all.has_own(over.file()),
            Some(over) => over.names,
            None => HasNames::No,
        };
        let from = (here.folder, from.and_then(|from| from.its));
        self.shows_move(all, at, from, (&sees, same, another.as_ref()), what, look)?;
        Ok(names)
    }
    /// The notes of both files leave their records for the look, and come back whatever it says.
    #[inline(never)]
    fn shows_move(
        &self,
        all: &mut All<N, B, S>,
        at: &mut At<'_, TreeL>,
        (from, its): (FileNr, Option<&Attr>),
        (sees, same, another): (&Sees<N>, Option<SeenThere<'_>>, Option<&Sees<N>>),
        what: &Moves<'_, N>,
        look: &mut LookAtMove<'_>,
    ) -> Result<(), ChangeEnd> {
        let from = all.attr(self.id, from, its, what.whose);
        let to = all.attr(self.id, what.to.folder, what.to.its, what.whose);
        let mut notes = all.lends_notes(sees.file());
        let mut theirs = another.map(|over| all.lends_notes(over.file()));
        let there = another.zip(theirs.as_mut());
        let there = there.map(|(over, theirs)| SeenThere::Another(over.node(&self.below, theirs)));
        let there = there.or(same);
        let seen = SeenMove {
            from: Some(&from),
            to: &to,
            node: sees.node(&self.below, &mut notes),
            there,
        };
        let says = look(at, seen);
        all.gets_notes_back(sees.file(), notes);
        if let (Some(over), Some(theirs)) = (another, theirs) {
            all.gets_notes_back(over.file(), theirs)
        }
        Ok(says?)
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Done {
    Yes,
    NeedsTheTurn,
}

impl<N: Called, B: Below, S: Sys> All<N, B, S> {
    fn kind(&self, file: FileNr, below: Option<&Attr>) -> Kind {
        let own = self.own.get(&file).map(|own| own.kind);
        own.unwrap_or_else(|| must(below, super::BELOW).kind)
    }
    fn has_own(&self, folder: FileNr) -> HasNames {
        if self.folders.get(&folder).is_some_and(|its| its.own > 0) {
            HasNames::Yes
        } else {
            HasNames::No
        }
    }
    /// The folder above one that is there. The root's is the root. The tree below answers from memory, and only for a folder that is where it has it.
    pub(super) fn is_in(&self, below: &B, folder: FileNr) -> Result<FileNr, FileEnd> {
        let its = self.folders.get(&folder);
        if its.is_none() && wrong!(TheClimbStopsAtTheImage) {
            return Ok(folder);
        }
        match its.and_then(|its| its.above.as_ref()) {
            Some((above, _)) if !(self.is_below(folder) && wrong!(TheWayUpIsTheImages)) => {
                Ok(*above)
            }
            Some(_) | None => below.folder_above(folder),
        }
    }
    /// Those of a file that nobody keeps go after the look.
    fn lends_notes(&mut self, file: FileNr) -> Notes {
        let known = self.kept.get_mut(&its_record(file));
        known.map_or_else(Notes::new, |known| take(&mut known.notes))
    }
    fn gets_notes_back(&mut self, file: FileNr, notes: Notes) {
        if let Some(known) = self.kept.get_mut(&its_record(file)) {
            known.notes = notes
        }
    }
    /// What has the new name loses it. The name itself stays, for the one that gets it.
    #[inline(never)]
    fn is_replaced(
        &mut self,
        at: &mut At<'_, TreeL>,
        over: &Here<N>,
        what: &Moves<'_, N>,
        rooms: &mut ToMove<N, B, S>,
        out: &mut Out<N, B, S>,
    ) {
        out._place = self.places.take(&over.entry);
        let below = of_this(over, Some(&what.to));
        let mut rooms = rooms.over.first_mut().map(|it| &mut it.rooms);
        let kind = self.kind(over.file, below);
        if kind == Kind::File && wrong!(AReplacedFileStays) {
            return;
        }
        let its = (over.file, over.folder);
        self.loses_its_entry(at, its, below, &mut rooms, (what.stamps.node, out));
        if kind == Kind::Folder && !wrong!(AReplacedFolderLeavesItsLink) {
            let mut none = None;
            let room = rooms.map_or(&mut none, |rooms| &mut rooms.its_room.own);
            let links = |links: u32| links.saturating_sub(1);
            self.changes_in((over.folder, what.to.its), room, links, what.stamps.folder)
        }
    }
    /// The old name goes.
    #[inline(never)]
    fn goes_from(&mut self, here: &Here<N>, rooms: &mut ToMove<N, B, S>, out: &mut Out<N, B, S>) {
        let mut rooms = rooms.old.first_mut().map(|it| &mut it.rooms);
        self.leaves_its_place((here.folder, here.name.clone()), &mut rooms, out)
    }
    /// The new name leads to it, and both folders change by that.
    #[inline(never)]
    fn comes_to(
        &mut self,
        here: &Here<N>,
        what: &Moves<'_, N>,
        rooms: &mut ToMove<N, B, S>,
        old: &mut Replaced<N, S>,
    ) {
        let from = place_of(&what.from);
        let to = (what.to.folder, rooms.new.name.clone());
        let mut its = rooms.old.first_mut().map(|it| &mut it.rooms);
        let below = of_this(here, from);
        let stamps = what.stamps;
        let kind = self.has_moved((here.file, below), to, &mut its, (stamps.node, old));
        // A folder counts as a link of the one that it's in.
        let links = u32::from(kind == Kind::Folder && !wrong!(AMovedFolderLeavesItsLink));
        let mut none = None;
        let room = its.map_or(&mut none, |rooms| &mut rooms.its_room.own);
        let folder = (here.folder, from.and_then(|from| from.its));
        let less = |its: u32| its.saturating_sub(links);
        self.changes_in(folder, room, less, stamps.folder);
        let found = Found {
            entry: if wrong!(AMovedEntryGetsANewNumber) {
                self.next.entry
            } else {
                here.entry
            },
            file: here.file,
        };
        let more = (links, stamps.folder);
        self.gets_a_name(&what.to, &mut rooms.new, found, more, old);
        if wrong!(AnEntryGoesAsItsFileComesBack)
            && let Some(before) = what.to.below
            && before.entry == here.entry
        {
            let _ = self.places.remove(&here.entry);
            if let Some(its) = self.folders.get_mut(&what.to.folder) {
                let _ = its.names.remove(&rooms.new.name);
                let mark = Mark::at(its.next.get().saturating_sub(1));
                let _ = its.list.remove(&mark);
                its.own = its.own.saturating_sub(1);
                its.covered = its.covered.saturating_sub(1)
            }
        }
    }
    /// What the layer says of the file from now on. By its new name nobody brings room for its end, so that waits here. Who keeps it goes on with the same record.
    #[inline(never)]
    fn has_moved(
        &mut self,
        (file, below): (FileNr, Option<&Attr>),
        to: Named<N>,
        rooms: &mut Option<&mut Rooms<N, B, S>>,
        (stamp, old): (NewTimes, &mut Replaced<N, S>),
    ) -> Kind {
        if wrong!(AChangeMakesAnotherRecord) && self.kept.get(&its_record(file)).is_some() {
            self.known(file).notes = Notes::new()
        }
        let (is_below, its_kind) = (self.is_below(file), self.kind(file, below));
        if wrong!(ARenameIsNoChange) && its_kind == Kind::File && self.own.get(&file).is_none() {
            return its_kind;
        }
        let mut none = None;
        let room = rooms.as_mut().map_or(&mut none, |rooms| &mut rooms.own);
        let own = self.own(file, room, below);
        own.stamp(stamp);
        if is_below && own.gone.is_none() && !wrong!(ARenameBringsNoRoom) {
            own.gone = rooms.as_mut().and_then(|rooms| rooms.gone.take())
        }
        if its_kind == Kind::Folder {
            let mut none = None;
            let room = rooms.as_mut().map_or(&mut none, |rooms| &mut rooms.folder);
            let its = self.folder(file, room);
            old._above = its.above.replace(to);
            if its.rest.is_none() && !wrong!(AMovedFolderBringsNoRoom) {
                its.rest = rooms.as_mut().and_then(|rooms| rooms.rest.take())
            }
        }
        its_kind
    }
}
