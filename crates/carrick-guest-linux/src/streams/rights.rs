//! Open files on their way through a pair of Unix sockets: unix(7), `SCM_RIGHTS`. `docs/design/NETWORK.md`, section 13, has the page, and
//! `files_sketch.rs` in the models of `carrick-net` its rules.
//!
//! **Files belong to the bytes that they came with.** They stand in a list beside the direction that they go, each message at the place of its first byte. The
//! list keeps an open file as a table of descriptors would.
//!
//! **Its short lock has what comes to one end, and says itself whether that is over.** Whoever sends or reads has the turn of the bytes too. But an end that
//! goes has none, because it mustn't sleep.
//!
//! **No ring ever comes about.** An end that others are on their way to can't be sent, and one that is on its way itself gets no others. So nothing lies more
//! than one deep.
//!
//! **Files are taken out in a hold, and let go of after it.** Whoever takes them out takes back their marks, and nobody else does.
use super::{Socket, owner::TellsItsOwner};
use crate::{
    descriptors::{OpenFile, Rooms, What},
    linux::Early,
};
use carrick_kernel::parts::{Ends, Portions};
use carrick_linux_abi::{Errno, Limit};
use carrick_mem::{Array, Map, Pooled, Purse, Ref, Share, Sys, TakeError, Vacant};
use carrick_net::{Beside, Refused};
use carrick_sync::{At, Drain, Law, Level, Locked, ObjectL, StreamL, Top};
use carrick_wire::{must, wrong};
use core::num::NonZeroU32;

/// How many files are on their way in a container, through all of its pairs. They count until a program has them, or until they are closed.
pub(super) struct OnTheirWay<S: Sys>(Locked<Many, ObjectL, S>);
/// So many files.
#[derive(Default)]
struct Many(u64);
impl Law for Many {
    /// Each message adds its own, and takes the same away.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Default for OnTheirWay<S> {
    fn default() -> Self {
        OnTheirWay(Locked::new(Many::default()))
    }
}
impl<S: Sys> Pooled for OnTheirWay<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> OnTheirWay<S> {
    /// Linux says no once there are more than whoever sends may have open, and not as soon as there would be *(record: `unix_rights_many`)*.
    ///
    /// Bare: a count of files.
    fn more<H: Level>(&self, at: &mut At<'_, H>, files: usize, open: Limit) -> Result<(), Refused> {
        self.0.with(at, |many, _| {
            if many.0 > open.0 && !wrong!(AnyCountIsOnItsWay) {
                return Err(Refused);
            }
            many.0 = many.0.saturating_add(files as u64);
            Ok(())
        })
    }
    /// Bare: a count of files.
    fn fewer<H: Level>(&self, at: &mut At<'_, H>, files: usize) {
        (self.0).with(at, |many, _| many.0 = many.0.saturating_sub(files as u64))
    }
}
/// The files of one message, in its order. Whoever only looks has them as well as the list.
pub(crate) struct Files<S: Sys> {
    all: Array<Ref<OpenFile<S>>, S>,
    on_their_way: Ref<OnTheirWay<S>>,
    _share: Share<S>,
}
impl<S: Sys> Pooled for Files<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        if wrong!(FilesAreOnTheirWayForEver) {
            return;
        }
        self.on_their_way.fewer(at, self.all.len())
    }
}
impl<S: Sys> Files<S> {
    pub(crate) fn all(&self) -> &[Ref<OpenFile<S>>] {
        &self.all
    }
    /// What is on its way to each end of a pair that is in here.
    fn ends(&self) -> impl Iterator<Item = &Incoming<S>> {
        self.all.iter().filter_map(|file| match file.what() {
            What::Socket(socket) => socket.comes(),
            What::Device(..)
            | What::Input(_)
            | What::Output(_)
            | What::Reading(_)
            | What::Writing(_)
            | What::Named(_)
            | What::Counter(_)
            | What::Timer(_)
            | What::Set(_)
            | What::Somebody(_)
            | What::Signals(_)
            | What::File(..)
            | What::Folder(..)
            | What::Place(_) => None,
        })
    }
    fn has_ends(&self) -> bool {
        self.ends().next().is_some()
    }
    /// They come to this end, and no ring can come of it. If one of them says no, those before it take back what they have said.
    fn marks<H: Level>(&self, at: &mut At<'_, H>, to: &Incoming<S>) -> Result<(), Refused> {
        if !self.has_ends() {
            return Ok(());
        }
        to.0.with(at, |it, _| it.mark.one_more(Lies::ThereForOthers))?;
        for (nth, end) in self.ends().enumerate() {
            let marked = end.0.with(at, |it, _| it.mark.one_more(Lies::OnItsWay));
            if marked.is_err() {
                if !wrong!(ARefusedSendKeepsItsMarks) {
                    self.takes_back_first(at, to, nth)
                }
                return Err(Refused);
            }
        }
        Ok(())
    }
    fn takes_back<H: Level>(&self, at: &mut At<'_, H>, to: &Incoming<S>) {
        if self.has_ends() {
            self.takes_back_first(at, to, usize::MAX)
        }
    }
    /// Bare: of so many ends.
    fn takes_back_first<H: Level>(&self, at: &mut At<'_, H>, to: &Incoming<S>, many: usize) {
        for end in self.ends().take(many) {
            end.0.with(at, |it, _| it.mark.one_less())
        }
        to.0.with(at, |it, _| it.mark.one_less())
    }
}

/// How an end has to do with other ends that are on their way.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lies {
    /// So many messages with ends in them are on their way to it.
    ThereForOthers,
    /// It's in so many messages itself.
    OnItsWay,
}
/// It is never both at once.
#[derive(Clone, Copy, Default)]
struct Mark(Option<(Lies, NonZeroU32)>);
impl Mark {
    fn one_more(&mut self, lies: Lies) -> Result<(), Refused> {
        let many = match self.0 {
            Some((other, _)) if other != lies && !wrong!(ARingIsLetIn) => return Err(Refused),
            Some((_, many)) => many.checked_add(1).ok_or(Refused)?,
            None => NonZeroU32::MIN,
        };
        self.0 = Some((lies, many));
        Ok(())
    }
    fn one_less(&mut self) {
        let (lies, many) = must(self.0, "somebody has said it here before");
        self.0 = NonZeroU32::new(many.get().saturating_sub(1)).map(|many| (lies, many))
    }
}
/// A byte of a direction, counted from the first one that has ever gone there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Nth(u64);
impl Nth {
    /// Bare: a count of bytes.
    fn and(self, bytes: usize) -> Nth {
        Nth(self.0.saturating_add(bytes as u64))
    }
}
struct Message<S: Sys> {
    files: Ref<Files<S>>,
    /// Behind the last byte that has gone in with them.
    end: Nth,
}
/// What is on its way to one end.
struct Comes<S: Sys> {
    /// By the first byte of each.
    messages: Map<Nth, Message<S>, S>,
    /// So much has gone in, and so much has been read.
    sent: Nth,
    read: Nth,
    /// The end has gone. Nobody puts anything in any more.
    is_over: bool,
    mark: Mark,
}
impl<S: Sys> Law for Comes<S> {
    /// Each change is one hold, and the turn of the bytes has the order.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
type Place<S> = Vacant<Nth, Message<S>, S>;
/// The files of a message, with all the memory that they will need on their way.
pub(crate) struct Ready<S: Sys> {
    place: Place<S>,
    files: Ref<Files<S>>,
}
impl<S: Sys> Socket<S> {
    /// They count for the container in which the pair was made.
    pub(crate) fn files_to_send(
        &self,
        at: &mut At<'_, Top>,
        all: Array<Ref<OpenFile<S>>, S>,
        open: Limit,
    ) -> Result<Ready<S>, Early> {
        let len = (all.len())
            .saturating_mul(size_of::<Ref<OpenFile<S>>>())
            .saturating_add(Place::<S>::LEN)
            .saturating_add(size_of::<Files<S>>());
        let _share = Purse::also(&self.belongs.itself, len);
        let place = Place::new(at)?;
        let on_their_way = self.belongs.on_their_way.clone();
        let (counts, many) = (on_their_way.clone(), all.len());
        let more = counts.more(at, many, open);
        more.map_err(|Refused| Errno::ETOOMANYREFS)?;
        let files = Files {
            all,
            on_their_way,
            _share,
        };
        // Only files that are there count for themselves.
        let files = Ref::new(at, &self.belongs.from.pairs.files, files)
            .inspect_err(|_| counts.fewer(at, many))?;
        Ok(Ready { place, files })
    }
}
type Out<S> = (Place<S>, Message<S>);
impl<S: Sys> Comes<S> {
    fn first(&self) -> Option<(Nth, Nth)> {
        let (first, message) = self.messages.first()?;
        Some((*first, message.end))
    }
    fn takes_out(&mut self) -> Option<Out<S>> {
        let (first, _) = self.first()?;
        self.messages.take(&first)
    }
}
pub(crate) struct Incoming<S: Sys>(Locked<Comes<S>, ObjectL, S>);
pub(crate) type Its<S> = Ref<Portions<Incoming<S>, S>>;
impl<S: Sys> Default for Incoming<S> {
    fn default() -> Self {
        Incoming(Locked::new(Comes {
            messages: Map::new(),
            sent: Nth::default(),
            read: Nth::default(),
            is_over: false,
            mark: Mark::default(),
        }))
    }
}
impl<S: Sys> Ends<S> for Incoming<S> {
    /// One message at a time. The first time it says that no more may come, in the same hold.
    fn loses_a_few(&self, at: &mut At<'_, Drain>) -> bool {
        let out = self.0.with(at, |it, _| {
            it.is_over = !wrong!(AListForgetsThatItIsOver);
            it.takes_out()
        });
        let Some((_place, message)) = out else {
            return false;
        };
        if !wrong!(AnEndThatGoesForgetsTheMarks) {
            message.files.takes_back(at, self)
        }
        true
    }
}

/// A message on its way in. It may be one without files: whoever sends says each time how much has gone in.
pub(crate) struct Sending<'a, S: Sys> {
    pub(super) to: Option<&'a Incoming<S>>,
    /// Until they are in the list, or nobody is there any more who would read them.
    pub(super) files: Option<Ready<S>>,
}
impl<S: Sys> Beside<S> for Sending<'_, S> {
    fn goes_in(&mut self, at: &mut At<'_, StreamL>) -> Result<(), Refused> {
        match (self.to, &self.files) {
            (Some(to), Some(ready)) => ready.files.marks(at, to),
            (None, _) | (_, None) => Ok(()),
        }
    }
    fn has_gone_in(&mut self, at: &mut At<'_, StreamL>, bytes: usize) {
        let Some(to) = self.to else {
            return;
        };
        let comes = if bytes > 0 { self.files.take() } else { None };
        let left = to.0.with(at, |it, _| {
            let (first, end) = (it.sent, it.sent.and(bytes));
            it.sent = end;
            let Ready { place, files } = comes?;
            if it.is_over {
                return Some(files);
            }
            it.messages.insert(place, first, Message { files, end });
            None
        });
        // The reader's end has gone. Or there was no room, and it marks them again in its next turn.
        let ours = left.as_ref().or(self.files.as_ref().map(|it| &it.files));
        if let Some(files) = ours
            && !wrong!(NoRoomKeepsItsMarks)
        {
            files.takes_back(at, to)
        }
    }
}
/// The files that a call finds beside the bytes, with memory for their numbers in its process.
pub(crate) struct ItsFiles<S: Sys> {
    /// Its program has room for so many.
    ///
    /// Bare: a count of files.
    fit: usize,
    pub(crate) rooms: Rooms<S>,
    pub(crate) files: Option<Ref<Files<S>>>,
}
impl<S: Sys> ItsFiles<S> {
    /// Bare: the program has room for so many.
    pub(crate) fn new(fit: usize) -> ItsFiles<S> {
        ItsFiles {
            fit,
            rooms: Rooms::new(),
            files: None,
        }
    }
}
/// A read, and what it finds.
pub(crate) struct Reading<'a, S: Sys> {
    pub(super) from: Option<&'a Incoming<S>>,
    /// The bytes stay, and so do the files.
    pub(super) only_looks: bool,
    pub(super) finds: &'a mut ItsFiles<S>,
}
impl<S: Sys> Beside<S> for Reading<'_, S> {
    /// It ends behind the first message that has files. Their numbers need memory, and if there is none, the message stays where it is. Otherwise its files
    /// would be lost, and nobody could ask for them again.
    fn most(&mut self, at: &mut At<'_, StreamL>) -> Result<usize, TakeError> {
        let first = self.from.and_then(|from| {
            from.0.with(at, |it, _| {
                let (_, message) = it.messages.first()?;
                let rest = message.end.0.saturating_sub(it.read.0);
                Some((message.files.all.len(), rest))
            })
        });
        let Some((many, rest)) = first else {
            return Ok(usize::MAX);
        };
        if !wrong!(FilesComeBeforeTheirMemory) {
            self.finds.rooms.fill(at, many.min(self.finds.fit))?
        }
        if wrong!(AReadGoesPastItsFiles) {
            return Ok(usize::MAX);
        }
        Ok(usize::try_from(rest).unwrap_or(usize::MAX))
    }
    fn are_read(&mut self, at: &mut At<'_, StreamL>, bytes: usize) {
        let Some(from) = self.from else {
            return;
        };
        if self.only_looks {
            self.finds.files = from.0.with(at, |it, _| {
                let (first, message) = it.messages.first()?;
                (*first < it.read.and(bytes)).then(|| message.files.clone())
            });
            return;
        }
        let out = from.0.with(at, |it, _| {
            it.read = it.read.and(bytes);
            it.first().filter(|(first, _)| *first < it.read)?;
            it.takes_out()
        });
        if let Some((_place, message)) = out {
            message.files.takes_back(at, from);
            self.finds.files = Some(message.files)
        }
    }
}
/// Both directions of a pair, as one end has them.
pub(super) struct Rights<S: Sys> {
    pub(super) comes: Its<S>,
    pub(super) goes: Its<S>,
    /// Who hears by a signal what comes to this end.
    pub(super) tells: Ref<TellsItsOwner<S>>,
    pub(super) _share: Share<S>,
}
impl<S: Sys> Socket<S> {
    /// `None` if it's none of a pair.
    pub(super) fn comes(&self) -> Option<&Incoming<S>> {
        self.rights.as_ref().map(|its| &**its.comes)
    }
    pub(super) fn goes(&self) -> Option<&Incoming<S>> {
        self.rights.as_ref().map(|its| &**its.goes)
    }
}
