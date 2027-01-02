//! The first open for writing copies a file of the image up. A sketch of the steps, and what meets there: `SLICE6.md` 6.6 has them in words.
//!
//! 1. Whoever opens the file keeps it, and has nobody's turn then. Its name may go from here on.
//! 2. A short look under the tree's lock: whoever finds that the file has bytes of its own is done, and never takes the turn.
//! 3. Whoever has to copy brings a turn, and one hold puts it into the file's record, or finds the one that is there. In the turn they look once more.
//! 4. They take room, and copy page by page into an object that nobody else knows. They hold no short lock for that, and look for a kill between two pages.
//!    A cut (`O_TRUNC`, or `truncate` by a path) copies only what stays. Its look comes in a hold of that object, still in the turn. As long as the file has
//!    no bytes of its own, nobody changes its length without the turn. So what the look sees stays right.
//! 5. **One hold of the tree's lock puts the bytes and their length in,** and the turn leaves the record. It writes back nothing that was read before.
//! 6. The turn is over before anybody asks for the turn at the length, and that belongs to the bytes.
//!
//! If step 4 fails, or the look refuses, step 5 never comes: the half copy goes, the file is as in the image, and the next one tries for itself.
//!
//! **So whoever may write has the file's own bytes.** A write, a cut through a descriptor, and a mapping look once where those are, and never take the turn.
//!
//! **A reader beside the first cut gets all that was there, or what the cut left.** They go on with the image's bytes, and the cut doesn't touch those. A later
//! cut takes pages out of the file's own bytes, and a reader who goes from page to page may find some of them gone. Nobody has
//! asked Linux about that yet.
//!
//! **Somebody who stands still** does, at that very place, all that the others do meanwhile. If one of them had to wait for it, nobody could go on, and the model
//! says so.
//!
//! What this leaves out: a file has two pages, a cut ends with a page, a write goes into one that is there, and no times. That the copy is only for the container is
//! a count of pages here. Who finds which record is in `a_file_is_kept.rs`. What needs memory, which checks come before the copy, and that the number of a
//! descriptor does, is for the tests on memory that is made up.
use super::{
    machine::{Image, OnEachCpu, ROOT, Use, What, on_another_cpu},
    over::{self, Came, ItsBytes, Sets},
    real::{self, Real, finishes},
    wrong,
};
use carrick_files::{Attr, Change, FileNr, Kind, Mapped, NewTimes, WallTime};
use carrick_kernel::model::{
    machine::join_all,
    platform::{Loom, World, top, whole},
};
use carrick_mem::TakeError;
use carrick_sync::{At, Ended, Law, Level, Locked, Mutex, NameL, PagesL, SizeL, Until};
use carrick_wire::Ticks;
use loom::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use real::Has as Keeps;
use std::sync::Arc;

carrick_kernel::scenarios! {
    two_first_writers = two_first_writers::<SHIPS>, Some(2), Some(2);
    a_mapping_agrees_with_every_later_write = mappings::<SHIPS>, Some(3), Some(3);
    a_mapping_beside_a_first_open = a_mapping_beside_an_open::<SHIPS>, Some(2), Some(2);
    a_name_goes_in_the_middle_of_a_copy = a_name_goes::<SHIPS>, Some(3), Some(3);
    another_name_goes_in_the_middle_of_a_copy = another_name_goes::<SHIPS>, Some(3), Some(3);
    it_moves_in_the_middle_of_a_copy = it_moves::<SHIPS>, Some(3), Some(3);
    another_name_comes_in_the_middle_of_a_copy = another_name_comes::<SHIPS>, Some(3), Some(3);
    its_rights_change_in_the_middle_of_a_copy = its_rights_change::<SHIPS>, Some(3), Some(3);
    a_look_refuses_after_the_copy = a_look_refuses::<SHIPS>, Some(2), Some(2);
    somebody_found_the_turn_and_stands_still = somebody_found_the_turn::<SHIPS>, Some(3), Some(3);
    a_reader_beside_a_first_write = a_reader::<SHIPS>, Some(3), Some(3);
    nobody_waits_for_a_copy = nobody_waits_for_a_copy::<SHIPS>, Some(3), Some(3);
    nobody_waits_for_a_reader = nobody_waits_for_a_reader::<SHIPS>, Some(3), Some(3);
    a_cut_beside_a_first_write = a_cut::<SHIPS>, Some(2), Some(2);
    a_last_close_beside_a_turn = a_last_close::<SHIPS>, Some(2), Some(2);
    whoever_copies_is_killed = whoever_copies_is_killed::<SHIPS>, Some(2), Some(2);
    whoever_copies_fails = whoever_copies_fails::<SHIPS>, Some(2), Some(2);
    whoever_copies_finds_damage = whoever_copies_finds_damage::<SHIPS>, Some(2), Some(2);
    no_room_for_the_copy = no_room::<SHIPS>, Some(2), Some(2);
    two_cuts = two_cuts::<SHIPS>, Some(2), Some(2);
    two_cuts_after_a_write = two_cuts_after_a_write::<SHIPS>, Some(2), Some(2);
    a_cut_by_a_path = a_cut_by_a_path::<SHIPS>, Some(3), Some(3);
    a_reader_beside_a_cut = a_reader_beside_a_cut::<SHIPS>, Some(3), Some(3);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Has {
    /// Nobody has copied it yet.
    Nothing,
    FromTheImage,
    /// By this thread.
    Written(usize),
    /// A cut has made the file longer.
    Zeroes,
}
/// What a cut's look sees: how many pages the file had.
type Look<'a> = &'a mut dyn FnMut(usize) -> Result<(), No>;
pub const PAGES: usize = 2;

/// The bytes of a file: pages with a lock of their own, a turn for whoever writes or cuts, and the length, which a look at the file reads without a lock.
struct Object<const SHIPS: bool> {
    turn: Mutex<(), SizeL, Loom<SHIPS>>,
    pages: Locked<Pages, PagesL, Loom<SHIPS>>,
    len: AtomicUsize,
    /// `None` for the image's. Nobody pays for those here.
    room: Option<Room>,
}
struct Pages(Vec<Has>);
impl Law for Pages {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Room that is taken, and comes back once this goes.
struct Room {
    left: Arc<AtomicUsize>,
    takes: AtomicUsize,
}
impl Room {
    fn takes(left: &Arc<AtomicUsize>, pages: usize) -> Result<Room, No> {
        let less = |room: usize| room.checked_sub(pages);
        let took = left.fetch_update(SeqCst, SeqCst, less);
        took.map_err(|_| No::OutOfRoom)?;
        Ok(Room {
            left: left.clone(),
            takes: AtomicUsize::new(pages),
        })
    }
}
impl Drop for Room {
    fn drop(&mut self) {
        // After a panic loom can't be asked any more.
        if !std::thread::panicking() {
            self.left.fetch_add(self.takes.load(SeqCst), SeqCst);
        }
    }
}
impl<const SHIPS: bool> Object<SHIPS> {
    fn of(pages: Vec<Has>, len: usize, room: Option<Room>) -> Arc<Self> {
        Arc::new(Object {
            turn: Mutex::new(()),
            pages: Locked::new(Pages(pages)),
            len: AtomicUsize::new(len),
            room,
        })
    }
    fn page<H: Level>(&self, at: &mut At<'_, H>, n: usize) -> Option<Has> {
        self.pages.with(at, |pages, _| pages.0.get(n).copied())
    }
    fn fills<H: Level>(&self, at: &mut At<'_, H>, n: usize, what: Has) {
        self.pages.with(at, |pages, _| pages.0[n] = what)
    }
    /// The hold that changes the length, with its look.
    fn ends_at<H: Level>(&self, at: &mut At<'_, H>, to: usize, look: Option<Look<'_>>) -> Did {
        self.pages.with(at, |pages, _| {
            if let Some(look) = look {
                look(self.len.load(SeqCst))?
            }
            pages.0.resize(to, Has::Zeroes);
            self.len.store(to, SeqCst);
            Ok(())
        })
    }
}

/// What the layer has of them.
#[derive(Clone)]
pub struct Bytes<const SHIPS: bool>(Arc<Object<SHIPS>>);
impl<const SHIPS: bool> ItsBytes for Bytes<SHIPS> {
    /// In pages.
    fn length_at_a_glance(&self) -> u64 {
        self.0.len.load(SeqCst) as u64
    }
    fn mapped(&self) -> Mapped {
        Mapped::No
    }
    fn last_touch(&self) -> Ticks {
        Ticks(0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum No {
    Ended,
    OutOfRoom,
    /// The image can't be read there.
    Damaged,
    /// A look says so.
    Refused,
}
impl From<Ended> for No {
    fn from(_: Ended) -> No {
        No::Ended
    }
}
impl From<TakeError> for No {
    fn from(why: TakeError) -> No {
        match why {
            TakeError::NoMemory => panic!("there is memory"),
            TakeError::Killed(_) => No::Ended,
        }
    }
}
/// Where somebody may stand still.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// They know the turn, and haven't asked for it.
    BeforeTheTurn,
    /// The first page is copied.
    InTheCopy,
    /// The first page is read.
    InARead,
}
/// This thread stands still there, and the other one does this meanwhile, all of it.
struct Stands<const SHIPS: bool> {
    who: usize,
    place: Place,
    meanwhile: std::sync::Mutex<Option<Does<SHIPS>>>,
}
type Does<const SHIPS: bool> = Box<dyn FnOnce(&File<SHIPS>) + Send>;
/// What is different in a scenario.
struct Plan<const SHIPS: bool> {
    image: Image,
    /// Bare: so many pages there are.
    room: usize,
    /// For this thread the second page of the image can't be copied.
    fails: Option<(usize, No)>,
    stands: Option<Stands<SHIPS>>,
}
impl<const SHIPS: bool> Plan<SHIPS> {
    fn new(room: usize) -> Self {
        Plan {
            image: ONE_NAME,
            room,
            fails: None,
            stands: None,
        }
    }
}
const FILE: FileNr = FileNr(2);
const F: (FileNr, char) = (ROOT, 'f');
const G: (FileNr, char) = (ROOT, 'g');
const ONE_NAME: Image = Image(&[(F.0, F.1, FILE, Kind::File)]);
const TWO_NAMES: Image = Image(&[(F.0, F.1, FILE, Kind::File), (G.0, G.1, FILE, Kind::File)]);
/// When somebody opens the file for writing, and when somebody cuts it.
const OPENED: WallTime = WallTime(1);
const CUT: WallTime = WallTime(2);
/// When somebody changes its rights.
const RIGHTS: WallTime = WallTime(3);

struct File<const SHIPS: bool> {
    layer: Real<SHIPS>,
    /// Nobody ever writes there.
    image: Arc<Object<SHIPS>>,
    /// Bare: so many pages may still be taken.
    room: Arc<AtomicUsize>,
    plan: Plan<SHIPS>,
    world: Arc<World<SHIPS>>,
}
impl<const SHIPS: bool> OnEachCpu<SHIPS> for Arc<File<SHIPS>> {}
type Did = Result<(), No>;
type Its<const SHIPS: bool> = Arc<Object<SHIPS>>;
/// How many pages stay, and who looks at that.
type Cut<'a> = (usize, Look<'a>);
impl<const SHIPS: bool> File<SHIPS> {
    /// In the end the image is as it was, nobody keeps anything, and the room is right.
    fn with(room: usize, does: impl FnOnce(&Arc<Self>)) {
        Self::runs(Plan::new(room), does)
    }
    fn runs(plan: Plan<SHIPS>, does: impl FnOnce(&Arc<Self>)) {
        Real::in_a_world(plan.image, |layer, world| {
            let room = plan.room;
            let file = Arc::new(File {
                layer: layer.clone(),
                image: Object::of(vec![Has::FromTheImage; PAGES], PAGES, None),
                room: Arc::new(AtomicUsize::new(room)),
                plan,
                world: world.clone(),
            });
            does(&file);
            join_all::<SHIPS>();
            let image = [0, 1].map(|n| file.image.page(&mut top(), n));
            let as_before = [Some(Has::FromTheImage); PAGES];
            assert_eq!(image, as_before, "the image has changed");
            layer.is_right();
            let own = (file.own(&mut top())).map_or(0, |own| own.len.load(SeqCst));
            let left = file.room.load(SeqCst);
            assert_eq!(left + own, room, "how much room there is")
        })
    }
    fn stands_still(&self, who: usize, place: Place) {
        let here = (self.plan.stands.as_ref()).filter(|it| (it.who, it.place) == (who, place));
        let meanwhile = here.and_then(|it| it.meanwhile.lock().unwrap().take());
        if let Some(does) = meanwhile {
            does(self)
        }
    }

    fn opens(&self) -> Keeps<SHIPS> {
        let has = self.layer.keeps(What::Looked(FILE), Use::Reads);
        has.expect("it's there")
    }
    /// The last one takes along what nobody can find any more.
    fn closes(&self, has: Keeps<SHIPS>) {
        drop(has);
        finishes::<SHIPS>()
    }
    fn removes(&self, name: (FileNr, char)) {
        assert_eq!(self.layer.removes(name), Ok(()))
    }
    /// The file's own bytes, if it has some.
    fn own<H: Level>(&self, at: &mut At<'_, H>) -> Option<Its<SHIPS>> {
        self.layer.0.bytes(at, FILE).map(|bytes| bytes.0)
    }
    /// What [`Over::gets_its_own`](super::over::Over::gets_its_own) does, and somebody may stand still between its steps.
    fn comes_to_its_own(
        &self,
        who: usize,
        mut cut: Option<Cut<'_>>,
    ) -> Result<Came<Bytes<SHIPS>>, No> {
        if let Some((_, look)) = &mut cut
            && wrong!(ACutLooksBeforeItsTurn)
        {
            look(PAGES)?
        }
        let (at, names) = (&mut top(), &self.layer.0);
        if let Some(own) = names.bytes(at, FILE) {
            return Ok(Came::Before(own));
        }
        let (me, turn) = (self.world.me(who), names.turn(at, FILE)?);
        self.stands_still(who, Place::BeforeTheTurn);
        let times: (_, &dyn Fn() -> NewTimes) = match cut {
            Some(_) => (Sets::Always, &|| changed(CUT)),
            None => (Sets::IfNothingHasChanged, &|| changed(OPENED)),
        };
        let below = self.layer.below(FILE);
        let its = (FILE, Some(&below));
        let copies = &mut |at: &mut At<'_, NameL>| self.copies(at, who, cut.as_mut());
        let came = names.copies_in_turn(at, &me, &turn, its, times, Until::default(), copies);
        drop(turn);
        finishes::<SHIPS>();
        came
    }
    /// Step 4, in the turn.
    fn copies(
        &self,
        at: &mut At<'_, NameL>,
        who: usize,
        cut: Option<&mut Cut<'_>>,
    ) -> Result<Bytes<SHIPS>, No> {
        // A cut that makes it longer needs room for that too.
        let pages = cut.as_ref().map_or(PAGES, |(to, _)| *to);
        let counts = if wrong!(ACopyIsntCounted) { 0 } else { pages };
        let room = Room::takes(&self.room, counts)?;
        let stays = pages.min(PAGES);
        let copy = Object::of(vec![Has::Nothing; stays], PAGES, Some(room));
        for n in 0..stays {
            if n > 0 {
                self.stands_still(who, Place::InTheCopy)
            }
            let is_killed = self.world.me(who).word().alive().is_err();
            let fails = self.plan.fails.filter(|it| it.0 == who && n > 0);
            if let Some(why) = fails.map(|it| it.1).or(is_killed.then_some(No::Ended)) {
                if wrong!(AKilledCopyKeepsItsRoom) {
                    core::mem::forget(copy)
                }
                return Err(why);
            }
            let page = self.image.page(at, n).expect("the image has it");
            copy.fills(at, n, page)
        }
        if let Some((to, look)) = cut {
            let look: Option<Look<'_>> = (!wrong!(ACutLooksBeforeItsTurn)).then_some(&mut **look);
            let cut = copy.ends_at(at, *to, look);
            if cut.is_err() && wrong!(ARefusedCutKeepsItsRoom) {
                core::mem::forget(copy.clone())
            }
            cut?
        }
        Ok(Bytes(copy))
    }

    /// Opens it for writing, all of it: whoever can't have its own bytes doesn't keep it either.
    fn opens_to_write(&self, who: usize) -> Result<Keeps<SHIPS>, No> {
        self.opens_once_more(who, self.opens())
    }
    /// As of `/proc/self/fd/N`, for a file that may have no name.
    fn opens_once_more(&self, who: usize, has: Keeps<SHIPS>) -> Result<Keeps<SHIPS>, No> {
        if wrong!(AnOpenForWritingDoesntCopy) {
            return Ok(has);
        }
        match self.comes_to_its_own(who, None) {
            Ok(_) => Ok(has),
            Err(why) => {
                self.closes(has);
                Err(why)
            }
        }
    }
    /// Where whoever maps it, or writes, finds its bytes: one look.
    fn finds(&self) -> Arc<Object<SHIPS>> {
        let own = self.own(&mut top());
        own.unwrap_or_else(|| self.image.clone())
    }
    /// The pages of a mapping are those of one object from then on.
    fn maps(&self) -> Arc<Object<SHIPS>> {
        if wrong!(AMappingTakesTheImagesPages) {
            return self.image.clone();
        }
        self.finds()
    }
    /// By somebody who has it open for writing.
    fn writes(&self, who: usize, n: usize) -> Did {
        let bytes = if wrong!(AWriteGoesIntoTheImage) {
            self.image.clone()
        } else {
            self.finds()
        };
        let is_own = !Arc::ptr_eq(&bytes, &self.image);
        assert!(
            is_own || wrong!(AWriteGoesIntoTheImage),
            "whoever may write has no bytes to write to"
        );
        let me = self.world.me(who);
        Ok(
            (bytes.turn).with(&mut top(), &me, Until::default(), |(), at| {
                bytes.fills(at, n, Has::Written(who))
            })?,
        )
    }
    /// Opens it, writes one page, and closes it.
    fn is_written(&self, who: usize, n: usize) -> Did {
        let has = self.opens_to_write(who)?;
        let did = self.writes(who, n);
        self.closes(has);
        did
    }
    /// With `O_TRUNC`, or by a path.
    fn cuts(&self, who: usize, to: usize, look: Look<'_>) -> Did {
        let bytes = match self.comes_to_its_own(who, Some((to, &mut *look)))? {
            Came::Before(own) => own.0,
            Came::Now => return Ok(()),
        };
        if wrong!(ALaterCutLooksBeforeItsTurn) {
            look(bytes.len.load(SeqCst))?
        }
        let me = self.world.me(who);
        (bytes.turn).with(&mut top(), &me, Until::default(), |(), at| {
            let room = bytes.room.as_ref().expect("they are its own");
            // Only whoever has this turn changes the length, so it stays what it is.
            let before = bytes.len.load(SeqCst);
            let more = Room::takes(&self.room, to.saturating_sub(before))?;
            room.takes.fetch_add(more.takes.swap(0, SeqCst), SeqCst);
            let look = (!wrong!(ALaterCutLooksBeforeItsTurn)).then_some(look);
            bytes.ends_at(at, to, look)?;
            let fewer = before.saturating_sub(to);
            room.takes.fetch_sub(fewer, SeqCst);
            room.left.fetch_add(fewer, SeqCst);
            Ok(())
        })?
    }
    /// It looks once where the bytes are, and then goes from page to page.
    fn reads(&self, who: usize) -> Vec<Has> {
        let looks = || self.finds();
        let mut from = looks();
        let pages = (0..PAGES).map_while(|n| {
            if n > 0 {
                self.stands_still(who, Place::InARead)
            }
            if wrong!(AReaderLooksForEachPage) {
                from = looks()
            }
            from.page(&mut top(), n)
        });
        let all: Vec<_> = pages.collect();
        let whole = !all.contains(&Has::Nothing);
        assert!(whole, "somebody reads what nobody has copied yet: {all:?}");
        all
    }
    /// How long it is, in one hold of the tree's lock.
    fn stat(&self) -> usize {
        self.attr().size as usize
    }
    /// For whoever keeps it.
    fn attr(&self) -> Attr {
        let attr = self.layer.attr(FILE, over::Has::TheFile);
        attr.expect("they keep it")
    }
}
fn changed(when: WallTime) -> NewTimes {
    NewTimes {
        changed: Some(when),
        ..NewTimes::default()
    }
}
/// Somebody does this with the file open, and closes it.
fn with_it_open<const SHIPS: bool, T>(file: &File<SHIPS>, does: impl FnOnce() -> T) -> T {
    let has = file.opens();
    let did = does();
    file.closes(has);
    did
}
const MUCH: usize = 10;

/// Each of two threads writes into a page of its own. Both pages are there then.
fn two_first_writers<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let other = on_another_cpu(file, |file| file.is_written(1, 1));
        assert_eq!(file.is_written(0, 0), Ok(()));
        assert_eq!(other.hears(), Ok(()));
        let both = [Has::Written(0), Has::Written(1)];
        assert_eq!(file.reads(0), both, "one of the two is lost");
        let when = file.attr().times.changed;
        assert_eq!(when, OPENED, "the first open changes the file")
    })
}
/// Somebody knows the turn and stands still before they ask for it. Meanwhile somebody else copies the file, writes, and goes, and the turn leaves the record. Then
/// the first one goes on, and finds the bytes.
fn somebody_found_the_turn<const SHIPS: bool>() {
    while_it_stands(0, Place::BeforeTheTurn, |file: &File<SHIPS>| {
        assert_eq!(file.is_written(1, 1), Ok(()))
    });
}
/// This thread writes into the first page and stands still there, until another one has done all of this.
fn while_it_stands<const SHIPS: bool>(
    who: usize,
    place: Place,
    does: impl Fn(&File<SHIPS>) + Clone + Send + 'static,
) {
    let stands = Stands {
        who,
        place,
        meanwhile: std::sync::Mutex::new(Some(Box::new(does))),
    };
    let plan = Plan {
        stands: Some(stands),
        ..Plan::new(MUCH)
    };
    File::<SHIPS>::runs(plan, |file| {
        assert_eq!(file.is_written(0, 0), Ok(()));
        let first = file.reads(0)[0];
        assert_eq!(first, Has::Written(0), "what was written is lost")
    })
}
/// Somebody stands still in the middle of the copy. Whoever reads, looks, opens the file to read, or closes it, is done all the same. They find the file
/// as it was.
fn nobody_waits_for_a_copy<const SHIPS: bool>() {
    while_it_stands(0, Place::InTheCopy, |file: &File<SHIPS>| {
        with_it_open(file, || {
            assert_eq!(file.stat(), PAGES);
            assert_eq!(file.reads(1), [Has::FromTheImage; PAGES])
        })
    })
}
/// Somebody stands still in the middle of a read. Whoever writes for the first time, and whoever cuts, is done all the same, and the reader gets what was there.
fn nobody_waits_for_a_reader<const SHIPS: bool>() {
    let does: Does<SHIPS> = Box::new(|file| {
        with_it_open(file, || {
            assert_eq!(file.is_written(1, 1), Ok(()));
            assert_eq!(file.cuts(1, 1, &mut |_| Ok(())), Ok(()))
        })
    });
    let stands = Stands {
        who: 0,
        place: Place::InARead,
        meanwhile: std::sync::Mutex::new(Some(does)),
    };
    let plan = Plan {
        stands: Some(stands),
        ..Plan::new(MUCH)
    };
    File::<SHIPS>::runs(plan, |file| {
        let found = with_it_open(file, || file.reads(0));
        assert_eq!(
            found,
            [Has::FromTheImage; PAGES],
            "a reader gets half of a file"
        );
        assert_eq!((file.stat(), file.reads(0)), (1, vec![Has::FromTheImage]))
    })
}
/// Somebody reads and looks meanwhile. They find the image's bytes or the new ones. If the write was over before they began, they find the new ones.
fn a_reader<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let over = Arc::new(AtomicUsize::new(0));
        let is_over = over.clone();
        let other = on_another_cpu(file, move |file| (is_over.load(SeqCst) == 1, file.reads(1)));
        assert_eq!(file.is_written(0, 1), Ok(()));
        over.store(1, SeqCst);
        let (was_over, found) = other.hears();
        let is_late = was_over && found[1] == Has::FromTheImage;
        assert!(!is_late, "a reader doesn't find what was written before");
        let is_right = found[0] == Has::FromTheImage
            && [Has::FromTheImage, Has::Written(0)].contains(&found[1]);
        assert!(is_right && found.len() == PAGES, "what is in it: {found:?}");
        assert_eq!(file.reads(0), [Has::FromTheImage, Has::Written(0)])
    })
}
/// Somebody writes into the first page, and somebody else cuts the second one off.
fn a_cut<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let other = on_another_cpu(file, |file| {
            with_it_open(file, || file.cuts(1, 1, &mut |_| Ok(())))
        });
        assert_eq!(file.is_written(0, 0), Ok(()));
        assert_eq!(other.hears(), Ok(()));
        assert_eq!(file.reads(0), [Has::Written(0)], "one of the two is lost")
    })
}
/// The file has no name any more. Two have it open and write for the first time, and each closes it right after. As long as one of them has it, all that was
/// written is there. Then nothing is left.
fn a_last_close<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let (one, two) = (file.opens(), file.opens());
        file.removes(F);
        let writes = |file: &File<SHIPS>, who: usize, has: Keeps<SHIPS>| {
            let Ok(to_write) = file.opens_once_more(who, has.again()) else {
                panic!("nothing is in the way")
            };
            file.closes(to_write);
            assert_eq!(file.writes(who, who), Ok(()));
            let found = file.reads(who)[who];
            assert_eq!(found, Has::Written(who), "what was written is lost");
            file.closes(has)
        };
        let other = on_another_cpu(file, move |file| writes(file, 1, two));
        writes(file, 0, one);
        other.hears();
        assert!(file.own(&mut top()).is_none(), "nobody has the file")
    })
}
/// Two write, and the first one is killed. Whether it has been the one that copies or the one that waits, the other one writes all the same.
fn whoever_copies_is_killed<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let other = on_another_cpu(file, |file| {
            file.world.word[0].kill(&mut top());
            file.is_written(1, 1)
        });
        let first = file.is_written(0, 0);
        assert_eq!(other.hears(), Ok(()), "the other one goes on");
        let first = match first {
            Ok(()) => Has::Written(0),
            Err(No::Ended) => Has::FromTheImage,
            Err(why) => panic!("nothing else is in the way: {why:?}"),
        };
        assert_eq!(file.reads(0), [first, Has::Written(1)])
    })
}
/// For the first one there is no frame for the second page.
fn whoever_copies_fails<const SHIPS: bool>() {
    the_first_one_fails::<SHIPS>(No::OutOfRoom)
}
/// The host can't read it.
fn whoever_copies_finds_damage<const SHIPS: bool>() {
    the_first_one_fails::<SHIPS>(No::Damaged)
}
/// Two write, and the first one can't copy the second page. They hear it only if nobody else has copied the file before. The other one tries for itself.
fn the_first_one_fails<const SHIPS: bool>(why: No) {
    let plan = Plan {
        fails: Some((0, why)),
        ..Plan::new(MUCH)
    };
    File::<SHIPS>::runs(plan, |file| {
        let other = on_another_cpu(file, |file| file.is_written(1, 1));
        let first = file.is_written(0, 0);
        assert_eq!(other.hears(), Ok(()), "the other one goes on");
        let first = match first {
            Ok(()) => Has::Written(0),
            Err(no) if no == why => Has::FromTheImage,
            Err(no) => panic!("nothing else is in the way: {no:?}"),
        };
        assert_eq!(file.reads(0), [first, Has::Written(1)])
    })
}
/// There is room for one page. Nobody can write, and nothing has changed. Whoever cuts the file to one page can.
fn no_room<const SHIPS: bool>() {
    File::<SHIPS>::with(1, |file| {
        let other = on_another_cpu(file, |file| file.is_written(1, 1));
        let first = file.is_written(0, 0);
        assert_eq!(first, Err(No::OutOfRoom), "there is no room");
        assert_eq!(other.hears(), Err(No::OutOfRoom), "there is no room");
        assert_eq!(file.reads(0), [Has::FromTheImage; PAGES]);
        let cut = with_it_open(file, || file.cuts(0, 1, &mut |_| Ok(())));
        assert_eq!(cut, Ok(()));
        assert_eq!(file.reads(0), [Has::FromTheImage])
    })
}
/// One of two cuts is the first change of the file. So it copies, and its look comes before the hold that puts the copy in.
fn two_cuts<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| cuts_to_one_and_to_two(file, Has::FromTheImage))
}
/// The file has bytes of its own already. So both looks come in the turn at the length.
fn two_cuts_after_a_write<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        assert_eq!(file.is_written(0, 0), Ok(()));
        cuts_to_one_and_to_two(file, Has::Written(0))
    })
}
/// One cuts the file to a page, and the other one to both, so that it may grow again. Each look runs once, and sees what the other one has left.
fn cuts_to_one_and_to_two<const SHIPS: bool>(file: &Arc<File<SHIPS>>, first: Has) {
    /// How many pages each look has seen.
    fn cuts<const SHIPS: bool>(file: &File<SHIPS>, who: usize, len: usize) -> Vec<usize> {
        let mut saw = Vec::new();
        let cut = with_it_open(file, || {
            file.cuts(who, len, &mut |pages| {
                saw.push(pages);
                Ok(())
            })
        });
        assert_eq!(cut, Ok(()));
        saw
    }
    let other = on_another_cpu(file, |file| cuts(file, 1, 2));
    let to_one = cuts(file, 0, 1);
    let (to_two, now) = (other.hears(), file.reads(0));
    assert_eq!(
        [to_one.len(), to_two.len()],
        [1, 1],
        "how often a look runs: {to_one:?} and {to_two:?}"
    );
    let in_a_row = match (to_one[0], to_two[0]) {
        (2, 1) => now == [first, Has::Zeroes],
        (2, 2) => now == [first],
        _ => false,
    };
    assert!(
        in_a_row,
        "what the looks saw: {to_one:?} and {to_two:?}, and then {now:?}"
    );
}
/// Somebody cuts the file by its path, so they keep it only for that long. There is no room for even a page, and a cut to nothing needs none. Somebody else reads it
/// and looks how long it is, before and after. Once they have seen the new bytes, they see the new length too, and the other way round.
fn a_cut_by_a_path<const SHIPS: bool>() {
    File::<SHIPS>::with(0, |file| {
        let other = on_another_cpu(file, |file| [file.stat(), file.reads(1).len(), file.stat()]);
        let cut = with_it_open(file, || file.cuts(0, 0, &mut |_| Ok(())));
        assert_eq!(cut, Ok(()), "a cut to nothing needs no room");
        let found = other.hears();
        let is_right = found.is_sorted_by(|before, after| before >= after)
            && found.iter().all(|pages| [0, PAGES].contains(pages));
        assert!(is_right, "its length doesn't fit its bytes: {found:?}");
        let now = (file.stat(), file.reads(0).len());
        assert_eq!(now, (0, 0), "what was cut off is there again")
    })
}
/// Somebody cuts all of it off, and that is the first cut. A reader gets all that was there, or nothing.
fn a_reader_beside_a_cut<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let other = on_another_cpu(file, |file| file.reads(1));
        let cut = with_it_open(file, || file.cuts(0, 0, &mut |_| Ok(())));
        assert_eq!(cut, Ok(()));
        let found = other.hears();
        let is_right = found.is_empty() || found == [Has::FromTheImage; PAGES];
        assert!(is_right, "a reader gets half of a file: {found:?}")
    })
}

/// Somebody has the file open for writing, maps it, and writes then: the mapping has the new byte. Somebody else opens it for reading and maps it meanwhile, and so
/// have they. The same goes if nobody has it open for writing as they map it, and somebody writes later. Only whoever had mapped it before anybody opened it for
/// writing keeps the old one.
fn mappings<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let reads = file.opens();
        let before = file.maps();
        let has = file.opens_to_write(0).expect("nothing is in the way");
        let own = file.maps();
        let other = on_another_cpu(file, |file| with_it_open(file, || file.maps()));
        assert_eq!(file.writes(0, 0), Ok(()));
        file.closes(has);
        let others = other.hears();
        let later = file.maps();
        assert_eq!(file.is_written(0, 1), Ok(()));
        let old = [0, 1].map(|n| before.page(&mut top(), n));
        assert_eq!(
            old,
            [Some(Has::FromTheImage); PAGES],
            "a mapping of the image has changed"
        );
        let both = [0, 1].map(|_| Some(Has::Written(0)));
        for (whose, mapping) in [
            ("the writer's", own),
            ("a reader's", others),
            ("a later", later),
        ] {
            let has = [0, 1].map(|n| mapping.page(&mut top(), n));
            assert_eq!(has, both, "what is in {whose} mapping")
        }
        file.closes(reads)
    })
}
/// Somebody maps the file while it's opened for writing for the first time. If that was over before, the mapping has what is written.
fn a_mapping_beside_an_open<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let open = Arc::new(AtomicUsize::new(0));
        let is_open = open.clone();
        let other = on_another_cpu(file, move |file| {
            with_it_open(file, || (is_open.load(SeqCst) == 1, file.maps()))
        });
        let has = file.opens_to_write(0).expect("nothing is in the way");
        open.store(1, SeqCst);
        assert_eq!(file.writes(0, 0), Ok(()));
        file.closes(has);
        let (was_open, mapping) = other.hears();
        let has = mapping.page(&mut top(), 0);
        let allowed = [Some(Has::Written(0)), Some(Has::FromTheImage)];
        assert!(
            allowed.contains(&has),
            "what nobody has copied yet: {has:?}"
        );
        let is_right = !was_open || has == Some(Has::Written(0));
        assert!(is_right, "a mapping misses what is written")
    })
}
/// An open with `O_CREAT` finds the file. Its name goes in the middle of the copy, and the open has the file all the same. Once it's closed, nothing is left.
fn a_name_goes<const SHIPS: bool>() {
    while_somebody_copies(
        ONE_NAME,
        |file: &File<SHIPS>| file.removes(F),
        |file: &File<SHIPS>| assert_eq!(file.attr().links, 0, "a name is there again"),
        |file: &File<SHIPS>| assert!(file.own(&mut top()).is_none(), "nobody has the file"),
    )
}
/// The file has two names, and one of them goes in the middle of the copy. That changes the file, so the open brings no time any more. Both stay as they are.
fn another_name_goes<const SHIPS: bool>() {
    while_somebody_copies(
        TWO_NAMES,
        |file: &File<SHIPS>| file.removes(G),
        |file: &File<SHIPS>| {
            let attr = file.attr();
            assert_eq!(attr.links, 1, "a name is there again");
            let before = WallTime(0);
            assert_eq!(
                attr.times.changed, before,
                "an open changes a file that has changed"
            )
        },
        |file: &File<SHIPS>| assert!(file.own(&mut top()).is_some(), "it still has a name"),
    )
}
/// The file gets a second name in the middle of the copy. That changes the file too, and both names stay.
fn another_name_comes<const SHIPS: bool>() {
    let stays = |file: &File<SHIPS>| {
        let attr = file.attr();
        assert_eq!(attr.links, 2, "a second name is lost");
        let before = WallTime(0);
        assert_eq!(
            attr.times.changed, before,
            "an open changes a file that has changed"
        )
    };
    while_somebody_copies(
        ONE_NAME,
        |file: &File<SHIPS>| with_it_open(file, || assert_eq!(file.layer.links(FILE, G), Ok(()))),
        stays,
        stays,
    )
}
/// The file gets another name in the middle of the copy, and that changes it too. Its old name is gone, and the new one has the bytes.
fn it_moves<const SHIPS: bool>() {
    let stays = |file: &File<SHIPS>| {
        let attr = file.attr();
        assert_eq!(attr.links, 1, "how many names it has");
        let before = WallTime(0);
        assert_eq!(
            attr.times.changed, before,
            "an open changes a file that has changed"
        );
        let found = [F, G].map(|name| file.layer.finds(name).ok());
        assert_eq!(found, [None, Some(FILE)], "where it is")
    };
    while_somebody_copies(
        ONE_NAME,
        |file: &File<SHIPS>| assert_eq!(file.layer.renames(0, F, G), Ok(())),
        stays,
        stays,
    )
}
/// Somebody changes the file's rights in the middle of the copy. They stay, and so does the time that came with them.
fn its_rights_change<const SHIPS: bool>() {
    let stay = |file: &File<SHIPS>| {
        let attr = file.attr();
        assert!(attr.runnable, "the rights are what they were before");
        assert_eq!(attr.times.changed, RIGHTS, "when it has changed")
    };
    while_somebody_copies(
        ONE_NAME,
        |file: &File<SHIPS>| {
            let change = Change {
                runnable: Some(true),
                times: changed(RIGHTS),
                ..Change::default()
            };
            with_it_open(file, || {
                assert_eq!(file.layer.changes(FILE, change), Ok(()))
            })
        },
        stay,
        stay,
    )
}
/// Somebody opens the file for writing and stands still in the middle of the copy. `open` looks once they have it, and `closed` after.
fn while_somebody_copies<const SHIPS: bool>(
    image: Image,
    does: impl Fn(&File<SHIPS>) + Send + 'static,
    open: impl Fn(&File<SHIPS>),
    closed: impl Fn(&File<SHIPS>),
) {
    let stands = Stands {
        who: 0,
        place: Place::InTheCopy,
        meanwhile: std::sync::Mutex::new(Some(Box::new(does))),
    };
    let plan = Plan {
        image,
        stands: Some(stands),
        ..Plan::new(MUCH)
    };
    File::<SHIPS>::runs(plan, |file| {
        let has = file.opens_to_write(0).expect("nothing is in the way");
        open(file);
        assert_eq!(file.writes(0, 0), Ok(()));
        assert_eq!(file.reads(0), [Has::Written(0), Has::FromTheImage]);
        file.closes(has);
        closed(file)
    })
}
/// Somebody cuts the file, and the look at it refuses. Nothing of the copy stays, and somebody else who opens the file for writing gets their turn.
fn a_look_refuses<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let other = on_another_cpu(file, |file| file.is_written(1, 1));
        let no = with_it_open(file, || file.cuts(0, 1, &mut |_| Err(No::Refused)));
        assert_eq!(no, Err(No::Refused));
        assert_eq!(other.hears(), Ok(()), "the other one goes on");
        assert_eq!(file.reads(0), [Has::FromTheImage, Has::Written(1)])
    })
}
