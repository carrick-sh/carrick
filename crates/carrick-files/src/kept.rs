//! Who keeps which file of a [layer](crate::Layers), and what a personality has noted there (plan of 6.6 on #5819, section 2).
//!
//! **The layer has a record of a file only while somebody keeps it.** Whoever does has a small object of their own, a [`Keeper`]. All its memory comes
//! before the hold. Then one hold finds the record or puts a new one in, counts one more, and lets the personality look and note. The object's end, at a
//! drain point, counts one less, and the last one takes the record out in that same hold. So the last user and the next one are two holds of one lock,
//! and nothing is ever half gone.
//!
//! **Somebody who may not have the file goes the same way.** They have counted, and their object ends like any other. So there is no second rule for
//! them, and they can't take along what somebody else has.
//!
//! The model in `tests/model` runs this file.
use super::{FileNr, Key, Notes, wrong};
use carrick_mem::{Map, Pool, Pooled, Purse, Ref, Share, Sys, TakeError, Vacant};
use carrick_sync::{At, Drain, Law, Level, Locked, MayAllocate, TreeL};
use carrick_wire::{check, must};

/// What a layer knows of one file.
#[derive(Default)]
struct Known {
    /// Bare: how many keep it. Only a hold changes that.
    users: u32,
    notes: Notes,
}
struct All<S: Sys>(Map<FileNr, Known, S>);
impl<S: Sys> Law for All<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> All<S> {
    /// The record of a file that somebody keeps.
    fn known(&mut self, file: FileNr) -> &mut Known {
        must(
            self.0.get_mut(&file),
            "somebody keeps it, and nobody finds its record",
        )
    }
    fn one_more(&mut self, file: FileNr) {
        let known = self.known(file);
        known.users = must(known.users.checked_add(1), "a file has too many users");
    }
    fn one_less(&mut self, file: FileNr) -> Left {
        let known = self.known(file);
        known.users = must(known.users.checked_sub(1), "each user counts once");
        if known.users == 0 {
            Left::Nobody
        } else {
            Left::Somebody
        }
    }
}
/// Does somebody else keep it still?
#[derive(Clone, Copy, PartialEq, Eq)]
enum Left {
    Nobody,
    Somebody,
}

/// All files of one layer that somebody keeps.
pub struct Kept<S: Sys> {
    all: Locked<All<S>, TreeL, S>,
    keepers: &'static Pool<Keeper<S>>,
    /// Records and keepers count here.
    purse: Ref<Purse<S>>,
}
impl<S: Sys> Pooled for Kept<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        // Each keeper keeps this.
        let is_empty = self.all.with(at, |all, _| all.0.first().is_none());
        check(is_empty, "a layer ends, and has a record of a file")
    }
}
/// Somebody keeps a file, until this goes: an open one, a program that runs, a working folder.
pub struct Keeper<S: Sys> {
    of: Ref<Kept<S>>,
    pub file: FileNr,
    /// What the tree below calls it.
    pub key: Key,
    _share: Share<S>,
}
impl<S: Sys> Pooled for Keeper<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        self.of.loses(at, self.file)
    }
}
impl<S: Sys> Keeper<S> {
    /// Each of them counts for a record too, though those of one file share it. So nobody has to say who had it first.
    ///
    /// Bare: so many bytes of its own, and so many of the record.
    pub const SIZES: [usize; 2] = [size_of::<Keeper<S>>(), size_of::<(FileNr, Known)>()];
}
impl<S: Sys> Kept<S> {
    pub fn new(keepers: &'static Pool<Keeper<S>>, purse: Ref<Purse<S>>) -> Self {
        Kept {
            all: Locked::new(All(Map::new())),
            keepers,
            purse,
        }
    }
    /// From now on somebody keeps the file, and `look` has seen its notes in that very hold. If it has said no, whoever asked drops the keeper again.
    pub fn keeps<H: MayAllocate, R>(
        this: &Ref<Self>,
        at: &mut At<'_, H>,
        (file, key): (FileNr, Key),
        look: impl FnOnce(&mut At<'_, TreeL>, &mut Notes) -> R,
    ) -> Result<(Ref<Keeper<S>>, R), TakeError> {
        // What isn't used goes back after the hold.
        let mut room = Some(Vacant::new(at)?);
        let [keeper, record] = Keeper::<S>::SIZES;
        let bytes = if wrong!(ARecordCountsForNobody) {
            keeper
        } else {
            keeper.saturating_add(record)
        };
        let bytes = if wrong!(AnOpenFileCountsForNobody) {
            0
        } else {
            bytes
        };
        let keeper = Keeper {
            of: this.clone(),
            file,
            key,
            _share: Purse::also(&this.purse, bytes),
        };
        // Nothing comes to nothing from here on, so each keeper that there is has counted.
        let keeper = Ref::new(at, this.keepers, keeper)?;
        if wrong!(TheUserCountsInALaterHold) {
            let said = this.all.with(at, |all, at| {
                all.finds(file, &mut room);
                look(at, &mut all.known(file).notes)
            });
            this.all.with(at, |all, _| all.one_more(file));
            return Ok((keeper, said));
        }
        if wrong!(TheNoteComesInALaterHold) {
            let mut notes = this.all.with(at, |all, _| {
                all.finds(file, &mut room);
                all.one_more(file);
                core::mem::take(&mut all.known(file).notes)
            });
            let alone = Locked::<_, TreeL, S>::new(All::<S>(Map::new()));
            let said = alone.with(at, |_, at| look(at, &mut notes));
            let _before = this.all.with(at, |all, _| {
                core::mem::replace(&mut all.known(file).notes, notes)
            });
            return Ok((keeper, said));
        }
        let said = this.all.with(at, |all, at| {
            all.finds(file, &mut room);
            all.one_more(file);
            look(at, &mut all.known(file).notes)
        });
        Ok((keeper, said))
    }
    /// The same for a file that somebody keeps already.
    pub fn looks<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        file: FileNr,
        look: impl FnOnce(&mut At<'_, TreeL>, &mut Notes) -> R,
    ) -> R {
        self.all
            .with(at, |all, at| look(at, &mut all.known(file).notes))
    }
    fn loses<H: Level>(&self, at: &mut At<'_, H>, file: FileNr) {
        if wrong!(TheLastUserTakesTwoHolds) {
            if self.all.with(at, |all, _| all.one_less(file)) == Left::Nobody {
                let _gone = self.all.with(at, |all, _| all.0.take(&file));
            }
            return;
        }
        // The notes end after the hold.
        let _gone = self.all.with(at, |all, _| match all.one_less(file) {
            Left::Nobody => all.0.take(&file),
            Left::Somebody => None,
        });
    }
    /// What a look-up must never do.
    #[cfg(carrick_planted)]
    pub fn leaves_a_record<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        file: FileNr,
    ) -> Result<(), TakeError> {
        let mut room = Some(Vacant::new(at)?);
        self.all.with(at, |all, _| all.finds(file, &mut room));
        Ok(())
    }
}
impl<S: Sys> All<S> {
    /// From now on there is a record. A new one takes the room.
    fn finds(&mut self, file: FileNr, room: &mut Option<Vacant<FileNr, Known, S>>) {
        if self.0.get(&file).is_none() {
            let room = must(room.take(), "a file gets one record");
            self.0.insert(room, file, Known::default());
        }
    }
}
