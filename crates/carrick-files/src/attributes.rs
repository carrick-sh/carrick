//! Names with a value each that a personality keeps at a file beside its bytes: extended attributes, as Linux calls them (the plan of 6.7 on #5819).
//!
//! They belong to the file and not to a name of it. **The tree's hold decides,** as for every other change of a file: whether it's allowed, whether the name
//! is there, and whether there is room. A value never changes. Another one takes its place, and whoever has the old one reads that to its end, with no lock.
//!
//! The model in `tests/model` runs this file too.
use super::{
    AttributeName, AttributeNames, Change, ChangeEnd, EntryNr, Look, LookAtChange, PutIf, Whose,
    names::{Called, File, Names},
    wrong,
};
use carrick_kernel::parts::{Ends, Portions};
use carrick_mem::{Bytes, Map, Pool, Pooled, Purse, Ref, Share, Sys, TakeError, Vacant};
use carrick_sync::{At, Drain, Law, Level, Locked, MayAllocate, ObjectL};
use carrick_wire::must;
use core::cmp::Ordering;

/// A name or a value. It counts as long as somebody has it.
pub struct AttributeText<S: Sys> {
    /// Bare: what it means, only programs know.
    pub bytes: Bytes<S>,
    _share: Share<S>,
}
impl<S: Sys> Pooled for AttributeText<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// **The last one comes first:** they are in the order of their bytes, backwards, and a list shows them like that. So does a tmpfs of Linux *(asked)*.
struct Key<S: Sys>(Ref<AttributeText<S>>);
/// How `one` stands to `other` in that order. It counts as long as it takes: a step for each eight bytes.
///
/// Bare: two names.
fn stands<S: Sys>(one: &[u8], other: &[u8]) -> Ordering {
    (0..one.len().min(other.len()).div_ceil(8)).for_each(|_| S::step());
    if wrong!(AttributesAreListedForwards) {
        return one.cmp(other);
    }
    other.cmp(one)
}
impl<S: Sys> Ord for Key<S> {
    fn cmp(&self, other: &Self) -> Ordering {
        stands::<S>(&self.0.bytes, &other.0.bytes)
    }
}
impl<S: Sys> PartialOrd for Key<S> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl<S: Sys> PartialEq for Key<S> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl<S: Sys> Eq for Key<S> {}
struct Value<S: Sys> {
    text: Ref<AttributeText<S>>,
    /// What it takes of the tree's own limit, and the memory of its entry.
    counts: Share<S>,
}
/// Those of one personality.
struct Its<S: Sys> {
    all: Map<Key<S>, Value<S>, S>,
    names: AttributeNames,
}
struct Both<S: Sys>([Its<S>; 2]);
impl<S: Sys> Law for Both<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Both<S> {
    fn of(&mut self, whose: Whose) -> &mut Its<S> {
        let [first, second] = &mut self.0;
        match whose {
            Whose::First => first,
            Whose::Second if wrong!(BothSeeTheSameAttributes) => first,
            Whose::Second => second,
        }
    }
}
/// All of one file's. It's made with the first one, and goes with the file.
pub struct All<S: Sys> {
    both: Locked<Both<S>, ObjectL, S>,
    /// Bare: so many go in one part of its end.
    ends: usize,
    /// It counts like the file's other parts.
    _share: Share<S>,
}
pub type Record<S> = Portions<All<S>, S>;
impl<S: Sys> Ends<S> for All<S> {
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        (0..self.ends).all(|_| {
            // It's dropped after the hold.
            let gone = self.both.with(at, |Both(both), _| {
                both.iter_mut().find_map(|its| {
                    let first = its.all.first().map(|(key, _)| Key(key.0.clone()))?;
                    its.all.take(&first).map(|(_, value)| (first, value))
                })
            });
            gone.is_some()
        })
    }
}
/// Where they come from.
pub struct Attributes<S: Sys> {
    records: Pool<Record<S>>,
    texts: Pool<AttributeText<S>>,
}
impl<S: Sys> Attributes<S> {
    pub const fn new() -> Self {
        Attributes {
            records: Pool::new::<S>(),
            texts: Pool::new::<S>(),
        }
    }
    fn text<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        bytes: Bytes<S>,
        purse: &Ref<Purse<S>>,
    ) -> Result<Ref<AttributeText<S>>, TakeError> {
        let all = if wrong!(AttributesCountForNobody) {
            0
        } else {
            size_of::<AttributeText<S>>().saturating_add(bytes.len())
        };
        let _share = Purse::also(purse, all);
        Ref::new(at, &self.texts, AttributeText { bytes, _share })
    }
    fn record<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        ends: usize,
        purse: &Ref<Purse<S>>,
    ) -> Result<Ref<Record<S>>, TakeError> {
        let none = || Its {
            all: Map::new(),
            names: AttributeNames::default(),
        };
        let both = Locked::new(Both([none(), none()]));
        let all = if wrong!(TheRecordOfAttributesCountsDifferently) {
            0
        } else {
            size_of::<Record<S>>()
        };
        let _share = Purse::also(purse, all);
        let all = All { both, ends, _share };
        Ref::new(at, &self.records, Portions::new(all))
    }
}
/// Whose memory an attribute counts for, and how much of its limit the tree has.
pub struct Counts<'a, S: Sys> {
    pub purse: &'a Ref<Purse<S>>,
    /// Bare: a count of whatever the tree limits.
    pub most: usize,
}
/// How many names of a list one hold finds. Each of them is a way down, and with long names that's many steps.
pub const LISTS: usize = 3;
/// What the limit counts for one, beside its name and its value, as a tmpfs of Linux does *(asked with names of 10 to 255 bytes and values of up to 1,000;
/// record: `file_attributes`)*.
///
/// Bare: a count of bytes.
const EACH: usize = 40;
/// Bare: a count of bytes.
fn weighs(name: &[u8], value: &[u8]) -> usize {
    if wrong!(AttributesTakeNoFiles) {
        return 0;
    }
    EACH.saturating_add(name.len()).saturating_add(value.len())
}
/// All memory for a new one. What isn't used goes back after the hold.
struct Needs<S: Sys> {
    name: Key<S>,
    value: Ref<AttributeText<S>>,
    room: Vacant<Key<S>, Value<S>, S>,
}
impl<S: Sys> Its<S> {
    /// What was there before, or what wasn't needed, goes after the hold.
    fn puts(
        &mut self,
        needs: &mut Option<Needs<S>>,
        when: PutIf,
        counts: &Counts<'_, S>,
    ) -> Result<Option<Ref<AttributeText<S>>>, ChangeEnd> {
        let new = must(needs.take(), "nobody has used it");
        let weight = weighs(&new.name.0.bytes, &new.value.bytes);
        let there = self.all.get_mut(&new.name);
        let refused = match (&there, when) {
            (Some(_), PutIf::Free) => Some(ChangeEnd::Taken),
            (None, PutIf::There) => Some(ChangeEnd::Missing),
            (Some(_), PutIf::Always | PutIf::There) | (None, PutIf::Always | PutIf::Free) => None,
        };
        if let Some(why) = refused {
            *needs = Some(new);
            return Err(why);
        }
        if let Some(there) = there {
            // A shorter one always goes, as with names.
            let longer = new.value.bytes.len() > there.text.bytes.len();
            if longer && counts.purse.is_over() && !wrong!(ALongerValueNeedsNoRoom) {
                *needs = Some(new);
                return Err(ChangeEnd::NoRoom);
            }
            let most = if wrong!(ANewValueNeedsRoomBesideTheOld) {
                counts.most.saturating_sub(weight)
            } else {
                counts.most
            };
            if !there.counts.becomes(weight, most) {
                *needs = Some(new);
                return Err(ChangeEnd::NoRoom);
            }
            let old = core::mem::replace(&mut there.text, new.value.clone());
            *needs = Some(new);
            return Ok(Some(old));
        }
        let entry = Vacant::<Key<S>, Value<S>, S>::LEN;
        let share = Purse::some_more(counts.purse, entry, weight, counts.most);
        // Its name and its value count already, so this comes last.
        let full = counts.purse.is_over() && !wrong!(ANewAttributeNeedsNoRoom);
        let Some(counts) = share.filter(|_| !full) else {
            *needs = Some(new);
            return Err(ChangeEnd::NoRoom);
        };
        self.names.bytes = self.names.bytes.saturating_add(new.name.0.bytes.len());
        self.names.many = self.names.many.saturating_add(1);
        let text = new.value;
        self.all.insert(new.room, new.name, Value { text, counts });
        Ok(None)
    }
}
impl<N: Called, S: Sys> Names<N, S> {
    /// The file gets one. Who may says the look, before anything else is asked.
    pub fn puts_attribute<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        (of, whose): ((EntryNr, &File<S>), Whose),
        (name, value, when): (AttributeName<'_>, Bytes<S>, PutIf),
        counts: &Counts<'_, S>,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        let (from, file) = (self.attributes(), of.1);
        let name = Bytes::new(at, name.bytes())?;
        let mut needs = Some(Needs {
            name: Key(from.text(at, name, counts.purse)?),
            value: from.text(at, value, counts.purse)?,
            room: Vacant::new(at)?,
        });
        // A file that has one keeps its record until its end.
        let spare = match file.attributes(at) {
            Some(_) => None,
            None => Some(from.record(at, self.few().ends, counts.purse)?),
        };
        #[cfg(carrick_planted)]
        let when = if wrong!(WhetherItsThereIsAskedBefore) && when == PutIf::Free {
            let its = file.attributes(at);
            let there = its.is_some_and(|its| {
                let key = &must(needs.as_ref(), "nobody has used it").name;
                (its.both).with(at, |both, _| both.of(whose).all.get(key).is_some())
            });
            if there {
                return Err(ChangeEnd::Taken);
            }
            PutIf::Always
        } else {
            when
        };
        let _old = self.changes(at, of, whose, look, |at| {
            let its = file.attributes(at);
            #[cfg(carrick_planted)]
            let its = its.filter(|_| spare.is_none() || !wrong!(TheSecondRecordTakesThePlace));
            let Some(record) = its.as_ref().or(spare.as_ref()) else {
                return Ok(None);
            };
            let old = record
                .both
                .with(at, |both, _| both.of(whose).puts(&mut needs, when, counts))?;
            if its.is_none() {
                file.gets_attributes(at, record.clone())
            }
            Ok(old)
        })?;
        Ok(())
    }
    pub fn takes_attribute<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (of, whose): ((EntryNr, &File<S>), Whose),
        name: AttributeName<'_>,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), ChangeEnd> {
        let _gone = self.changes(at, of, whose, look, |at| {
            let its = of.1.attributes(at).ok_or(ChangeEnd::Missing)?;
            let gone = its.both.with(at, |both, _| {
                let its = both.of(whose);
                let (key, _) = (its.all).find(|key| stands::<S>(name.bytes(), &key.0.bytes))?;
                let key = Key(key.0.clone());
                let (_, value) = its.all.take(&key)?;
                if !wrong!(ANameThatGoesIsStillCounted) {
                    its.names.bytes = its.names.bytes.saturating_sub(name.bytes().len());
                    its.names.many = its.names.many.saturating_sub(1)
                }
                Some((key, value))
            });
            gone.ok_or(ChangeEnd::Missing)
        })?;
        Ok(())
    }
    /// One of them, if it's there. Who may says the look, also for one that isn't.
    pub fn attribute<H: Level>(
        &self,
        at: &mut At<'_, H>,
        (of, whose): ((EntryNr, &File<S>), Whose),
        name: AttributeName<'_>,
        look: &mut Look<'_>,
    ) -> Result<Option<Ref<AttributeText<S>>>, ChangeEnd> {
        let looks = &mut |at: &mut At<'_, _>, seen: super::Seen<'_>| {
            look(at, seen).map(|()| Change::default())
        };
        self.changes(at, of, whose, looks, |at| {
            Ok(of.1.attributes(at).and_then(|its| {
                its.both.with(at, |both, _| {
                    let all = &both.of(whose).all;
                    let found = all.find(|key| stands::<S>(name.bytes(), &key.0.bytes));
                    found.map(|(_, value)| value.text.clone())
                })
            }))
        })
    }
}
impl<S: Sys> File<S> {
    /// How long the names are of all that one personality has here.
    pub fn attribute_names<H: Level>(&self, at: &mut At<'_, H>, whose: Whose) -> AttributeNames {
        self.attributes(at)
            .map(|its| its.both.with(at, |both, _| both.of(whose).names))
            .unwrap_or_default()
    }
    /// The names behind `after`, as many as `some` has room for. One that stays comes exactly once, whatever comes and goes meanwhile.
    pub fn some_attributes<H: Level>(
        &self,
        at: &mut At<'_, H>,
        whose: Whose,
        after: Option<&Ref<AttributeText<S>>>,
        some: &mut [Option<Ref<AttributeText<S>>>],
    ) {
        let Some(its) = self.attributes(at) else {
            return;
        };
        let after = after.map(|after| Key(after.clone()));
        its.both.with(at, |both, _| {
            let all = &both.of(whose).all;
            let mut last = after.as_ref();
            for place in some {
                let next = match last {
                    Some(last) => all.behind(last),
                    None => all.first(),
                };
                let Some((key, _)) = next else {
                    return;
                };
                *place = Some(key.0.clone());
                last = Some(key)
            }
        })
    }
}
