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
use super::wrong;
use carrick_kernel::model::platform::{Loom, World, cpu, join, top, whole};
use carrick_sync::{At, Ended, Law, Level, Locked, Mutex, NameL, PagesL, SizeL, TreeL, Until};
use loom::{
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    thread::{JoinHandle, spawn},
};
use std::sync::Arc;

carrick_kernel::scenarios! {
    two_first_writers = two_first_writers::<SHIPS>, Some(3), Some(3);
    a_mapping_agrees_with_every_later_write = mappings::<SHIPS>, Some(3), Some(3);
    a_mapping_beside_a_first_open = a_mapping_beside_an_open::<SHIPS>, Some(3), Some(3);
    a_name_goes_in_the_middle_of_a_copy = a_name_goes::<SHIPS>, Some(3), Some(3);
    somebody_changes_the_rights_meanwhile = rights_change::<SHIPS>, Some(3), Some(3);
    a_look_refuses_after_the_copy = a_look_refuses::<SHIPS>, Some(3), Some(3);
    somebody_found_the_turn_and_stands_still = somebody_found_the_turn::<SHIPS>, Some(3), Some(3);
    a_reader_beside_a_first_write = a_reader::<SHIPS>, Some(3), Some(3);
    nobody_waits_for_a_copy = nobody_waits_for_a_copy::<SHIPS>, Some(3), Some(3);
    nobody_waits_for_a_reader = nobody_waits_for_a_reader::<SHIPS>, Some(3), Some(3);
    a_cut_beside_a_first_write = a_cut::<SHIPS>, Some(3), Some(3);
    a_last_close_beside_a_turn = a_last_close::<SHIPS>, Some(3), Some(3);
    whoever_copies_is_killed = whoever_copies_is_killed::<SHIPS>, Some(3), Some(3);
    whoever_copies_fails = whoever_copies_fails::<SHIPS>, Some(3), Some(3);
    no_room_for_the_copy = no_room::<SHIPS>, Some(3), Some(3);
    two_cuts = two_cuts::<SHIPS>, Some(3), Some(3);
    two_cuts_after_a_write = two_cuts_after_a_write::<SHIPS>, Some(3), Some(3);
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
const PAGES: usize = 2;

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

/// What the tree has of the file.
struct Record<const SHIPS: bool> {
    /// Bare: a count.
    users: usize,
    has_a_name: bool,
    /// Who may open it: a number that somebody changes.
    rights: usize,
    /// Whose turn it is to copy. It's there from the first one who has to until the copy is in, or nobody keeps the file any more.
    turn: Option<Arc<Turn<SHIPS>>>,
    own: Option<Own<SHIPS>>,
}
struct Own<const SHIPS: bool> {
    bytes: Arc<Object<SHIPS>>,
    /// Only for a mistake: otherwise it's always so.
    is_known: bool,
}
type Turn<const SHIPS: bool> = Mutex<Given, NameL, Loom<SHIPS>>;
/// Only for a mistake: otherwise whoever ends a turn gives it back.
#[derive(PartialEq, Eq)]
enum Given {
    Back,
    Never,
}
impl<const SHIPS: bool> Law for Record<SHIPS> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// What a hold has taken out. It goes after the hold.
struct Out<const SHIPS: bool> {
    _turn: Option<Arc<Turn<SHIPS>>>,
    _own: Option<Own<SHIPS>>,
}
impl<const SHIPS: bool> Out<SHIPS> {
    fn of(turn: Option<Arc<Turn<SHIPS>>>, own: Option<Own<SHIPS>>) -> Self {
        Out {
            _turn: turn,
            _own: own,
        }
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
struct File<const SHIPS: bool> {
    record: Locked<Record<SHIPS>, TreeL, Loom<SHIPS>>,
    /// Nobody ever writes there.
    image: Arc<Object<SHIPS>>,
    /// Bare: so many pages may still be taken.
    room: Arc<AtomicUsize>,
    /// For this thread the second page of the image can't be copied.
    fails: Option<(usize, No)>,
    stands: Option<Stands<SHIPS>>,
    world: Arc<World<SHIPS>>,
}
type Did = Result<(), No>;
/// What the copy is for.
enum For<'a> {
    Writing,
    /// To so many pages.
    ACut(usize, Look<'a>),
}
enum Came<const SHIPS: bool> {
    /// The file has these bytes of its own.
    To(Arc<Object<SHIPS>>),
    /// The cut came with the copy.
    CutAlready,
}
impl<const SHIPS: bool> File<SHIPS> {
    fn new(room: usize) -> Self {
        File {
            record: Locked::new(Record {
                users: 0,
                has_a_name: true,
                rights: 0,
                turn: None,
                own: None,
            }),
            image: Object::of(vec![Has::FromTheImage; PAGES], PAGES, None),
            room: Arc::new(AtomicUsize::new(room)),
            fails: None,
            stands: None,
            world: World::new(),
        }
    }
    /// In the end the image is as it was, nobody keeps anything, and the room is right.
    fn with(room: usize, does: impl FnOnce(&Arc<Self>)) {
        Self::runs(Self::new(room), does)
    }
    fn runs(file: Self, does: impl FnOnce(&Arc<Self>)) {
        let file = Arc::new(file);
        let room = file.room.load(SeqCst);
        does(&file);
        let image = [0, 1].map(|n| file.image.page(&mut top(), n));
        let as_before = [Some(Has::FromTheImage); PAGES];
        assert_eq!(image, as_before, "the image has changed");
        let (users, has_a_turn, own) = file.record.with(&mut top(), |record, _| {
            let own = record.own.as_ref().map(|own| own.bytes.clone());
            (record.users, record.turn.is_some(), own)
        });
        assert_eq!((users, has_a_turn), (0, false), "who still keeps it");
        let own = own.map_or(0, |own| own.len.load(SeqCst));
        let left = file.room.load(SeqCst);
        assert_eq!(left + own, room, "how much room there is")
    }
    fn stands_still(&self, who: usize, place: Place) {
        let here = (self.stands.as_ref()).filter(|it| (it.who, it.place) == (who, place));
        let meanwhile = here.and_then(|it| it.meanwhile.lock().unwrap().take());
        if let Some(does) = meanwhile {
            does(self)
        }
    }

    fn opens(&self) {
        self.record.with(&mut top(), |record, _| record.users += 1)
    }
    /// The last one takes along what nobody can find any more.
    fn closes(&self) {
        let _out = self.record.with(&mut top(), |record, _| {
            record.users -= 1;
            if record.users > 0 {
                return Out::of(None, None);
            }
            let goes = !record.has_a_name || wrong!(TheLastUserTakesTheBytesAlong);
            Out::of(
                record.turn.take(),
                if goes { record.own.take() } else { None },
            )
        });
    }
    fn removes(&self) {
        let _out = self.record.with(&mut top(), |record, _| {
            record.has_a_name = false;
            let is_last = record.users == 0;
            Out::of(None, if is_last { record.own.take() } else { None })
        });
    }
    /// The file's own bytes, if it has some.
    fn own<H: Level>(&self, at: &mut At<'_, H>) -> Option<Arc<Object<SHIPS>>> {
        (self.record).with(at, |record, _| {
            record.own.as_ref().map(|own| own.bytes.clone())
        })
    }
    /// The turn that all have who copy this file now.
    fn turn(&self) -> Arc<Turn<SHIPS>> {
        let new = Arc::new(Mutex::new(Given::Back));
        self.record.with(&mut top(), |record, _| {
            assert!(record.users > 0, "somebody copies what nobody keeps");
            record.turn.get_or_insert(new).clone()
        })
    }
    /// Steps 1 to 5.
    fn comes_to_its_own(&self, who: usize, mut what: For<'_>) -> Result<Came<SHIPS>, No> {
        if let For::ACut(_, look) = &mut what
            && wrong!(ACutLooksBeforeItsTurn)
        {
            look(PAGES)?
        }
        if let Some(own) = self.own(&mut top()) {
            return Ok(Came::To(own));
        }
        let (me, turn) = (self.world.me(who), self.turn());
        self.stands_still(who, Place::BeforeTheTurn);
        turn.with(&mut top(), &me, Until::default(), |given, at| {
            if *given == Given::Never {
                // As if they still waited for it.
                loom::thread::park()
            }
            if let Some(own) = self.own(at)
                && !wrong!(WhoeverHasWaitedCopiesAgain)
            {
                return Ok(Came::To(own));
            }
            let copied = self.copies(at, who, what);
            if copied.is_err() && wrong!(AFailedCopyKeepsTheTurn) {
                *given = Given::Never
            }
            copied
        })?
    }
    /// Steps 3 to 5, in the turn.
    fn copies(&self, at: &mut At<'_, NameL>, who: usize, what: For<'_>) -> Result<Came<SHIPS>, No> {
        let (stays, cut) = match what {
            For::Writing => (PAGES, None),
            For::ACut(to, look) => (to.min(PAGES), Some((to, look))),
        };
        // A cut that makes it longer needs room for that too.
        let pages = cut.as_ref().map_or(PAGES, |(to, _)| *to);
        let counts = if wrong!(ACopyIsntCounted) { 0 } else { pages };
        let room = Room::takes(&self.room, counts)?;
        let copy = Object::of(vec![Has::Nothing; stays], PAGES, Some(room));
        let before = (self.record).with(at, |record, _| (record.rights, record.has_a_name));
        if wrong!(ACopyIsPutInTooEarly) {
            self.puts_in(at, copy.clone(), before)
        }
        for n in 0..stays {
            if n > 0 {
                self.stands_still(who, Place::InTheCopy)
            }
            let is_killed = self.world.me(who).word().alive().is_err();
            let fails = self.fails.filter(|it| it.0 == who && n > 0);
            if let Some(why) = fails.map(|it| it.1).or(is_killed.then_some(No::Ended)) {
                if wrong!(AKilledCopyKeepsItsRoom) {
                    core::mem::forget(copy)
                }
                return Err(why);
            }
            let page = self.image.page(at, n).expect("the image has it");
            copy.fills(at, n, page)
        }
        let came = match cut {
            Some((to, look)) => {
                let look = (!wrong!(ACutLooksBeforeItsTurn)).then_some(look);
                let cut = copy.ends_at(at, to, look);
                if cut.is_err() && wrong!(ARefusedCutKeepsItsRoom) {
                    core::mem::forget(copy.clone())
                }
                cut?;
                Came::CutAlready
            }
            None => Came::To(copy.clone()),
        };
        if !wrong!(ACopyIsPutInTooEarly) {
            self.puts_in(at, copy, before)
        }
        Ok(came)
    }
    /// Step 5.
    fn puts_in(&self, at: &mut At<'_, NameL>, bytes: Arc<Object<SHIPS>>, before: (usize, bool)) {
        let in_two = wrong!(TheBytesComeBeforeTheLength);
        let new = Own {
            bytes,
            is_known: !in_two,
        };
        // Nobody needs the turn any more. Whoever still has it finds the bytes.
        let _out = (self.record).with(at, |record, _| {
            if wrong!(TheCopyBringsBackWhatWas) {
                (record.rights, record.has_a_name) = before
            }
            Out::of(record.turn.take(), record.own.replace(new))
        });
        if in_two {
            self.record.with(at, |record, _| {
                if let Some(own) = &mut record.own {
                    own.is_known = true
                }
            })
        }
    }

    /// Opens it for writing, all of it: whoever can't have its own bytes doesn't keep it either.
    fn opens_to_write(&self, who: usize) -> Did {
        self.opens();
        if wrong!(AnOpenForWritingDoesntCopy) {
            return Ok(());
        }
        let came = self.comes_to_its_own(who, For::Writing);
        if came.is_err() && !wrong!(ARefusedOpenKeepsTheFile) {
            self.closes()
        }
        came.map(drop)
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
        self.opens_to_write(who)?;
        let did = self.writes(who, n);
        self.closes();
        did
    }
    /// With `O_TRUNC`, or by a path.
    fn cuts(&self, who: usize, to: usize, look: Look<'_>) -> Did {
        let bytes = match self.comes_to_its_own(who, For::ACut(to, look))? {
            Came::To(own) => own,
            Came::CutAlready => return Ok(()),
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
        self.record.with(&mut top(), |record, _| {
            let own = record.own.as_ref().filter(|own| own.is_known);
            own.map_or(PAGES, |own| own.bytes.len.load(SeqCst))
        })
    }
}
fn on_another_cpu<const SHIPS: bool, T: 'static>(
    file: &Arc<File<SHIPS>>,
    does: impl FnOnce(&File<SHIPS>) -> T + 'static,
) -> JoinHandle<T> {
    let file = file.clone();
    spawn(move || cpu(|| does(&file)))
}
/// Somebody does this with the file open, and closes it.
fn with_it_open<const SHIPS: bool, T>(file: &File<SHIPS>, does: impl FnOnce() -> T) -> T {
    file.opens();
    let did = does();
    file.closes();
    did
}
const MUCH: usize = 10;

/// Each of two threads writes into a page of its own. Both pages are there then.
fn two_first_writers<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let other = on_another_cpu(file, |file| file.is_written(1, 1));
        assert_eq!(file.is_written(0, 0), Ok(()));
        assert_eq!(join(other), Ok(()));
        let both = [Has::Written(0), Has::Written(1)];
        assert_eq!(file.reads(0), both, "one of the two is lost")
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
    let file = File {
        stands: Some(stands),
        ..File::new(MUCH)
    };
    File::<SHIPS>::runs(file, |file| {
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
    let file = File {
        stands: Some(stands),
        ..File::new(MUCH)
    };
    File::<SHIPS>::runs(file, |file| {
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
        let (was_over, found) = join(other);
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
        assert_eq!(join(other), Ok(()));
        assert_eq!(file.reads(0), [Has::Written(0)], "one of the two is lost")
    })
}
/// The file has no name any more. Two have it open and write for the first time, and each closes it right after. As long as one of them has it, all that was
/// written is there. Then nothing is left.
fn a_last_close<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        file.opens();
        file.opens();
        file.removes();
        let writes = |file: &File<SHIPS>, who: usize| {
            // As of `/proc/self/fd/N`: it has no name.
            assert_eq!(file.opens_to_write(who), Ok(()));
            file.closes();
            assert_eq!(file.writes(who, who), Ok(()));
            let found = file.reads(who)[who];
            assert_eq!(found, Has::Written(who), "what was written is lost");
            file.closes()
        };
        let other = on_another_cpu(file, move |file| writes(file, 1));
        writes(file, 0);
        join(other);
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
        assert_eq!(join(other), Ok(()), "the other one goes on");
        let first = match first {
            Ok(()) => Has::Written(0),
            Err(No::Ended) => Has::FromTheImage,
            Err(why) => panic!("nothing else is in the way: {why:?}"),
        };
        assert_eq!(file.reads(0), [first, Has::Written(1)])
    })
}
/// Two write. For the first one the second page can't be copied: the host can't read it, or there is no frame. They hear it only if nobody else has copied the file
/// before. The other one tries for itself.
fn whoever_copies_fails<const SHIPS: bool>() {
    for why in [No::Damaged, No::OutOfRoom] {
        let file = File {
            fails: Some((0, why)),
            ..File::new(MUCH)
        };
        File::<SHIPS>::runs(file, |file| {
            let other = on_another_cpu(file, |file| file.is_written(1, 1));
            let first = file.is_written(0, 0);
            assert_eq!(join(other), Ok(()), "the other one goes on");
            let first = match first {
                Ok(()) => Has::Written(0),
                Err(no) if no == why => Has::FromTheImage,
                Err(no) => panic!("nothing else is in the way: {no:?}"),
            };
            assert_eq!(file.reads(0), [first, Has::Written(1)])
        })
    }
}
/// There is room for one page. Nobody can write, and nothing has changed. Whoever cuts the file to one page can.
fn no_room<const SHIPS: bool>() {
    File::<SHIPS>::with(1, |file| {
        let other = on_another_cpu(file, |file| file.is_written(1, 1));
        let first = file.is_written(0, 0);
        assert_eq!(first, Err(No::OutOfRoom), "there is no room");
        assert_eq!(join(other), Err(No::OutOfRoom), "there is no room");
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
    let (to_two, now) = (join(other), file.reads(0));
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
        let found = join(other);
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
        let found = join(other);
        let is_right = found.is_empty() || found == [Has::FromTheImage; PAGES];
        assert!(is_right, "a reader gets half of a file: {found:?}")
    })
}

/// 1. Somebody has the file open for writing, maps it, and writes then: the mapping has the new byte. 2. Somebody else opens it for reading and maps it meanwhile,
/// and so have they. 3. The same if nobody has it open for writing as they map it, and somebody writes later. 4. Only whoever had mapped it before
/// anybody opened it for writing keeps the old one.
fn mappings<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        file.opens();
        let before = file.maps();
        assert_eq!(file.opens_to_write(0), Ok(()));
        let own = file.maps();
        let reads = on_another_cpu(file, |file| with_it_open(file, || file.maps()));
        assert_eq!(file.writes(0, 0), Ok(()));
        file.closes();
        let others = join(reads);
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
        file.closes()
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
        assert_eq!(file.opens_to_write(0), Ok(()));
        open.store(1, SeqCst);
        assert_eq!(file.writes(0, 0), Ok(()));
        file.closes();
        let (was_open, mapping) = join(other);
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
        |file: &File<SHIPS>| file.removes(),
        |file: &File<SHIPS>| {
            let has_a_name = file.record.with(&mut top(), |record, _| record.has_a_name);
            assert!(!has_a_name, "a name is there again")
        },
        |file: &File<SHIPS>| assert!(file.own(&mut top()).is_none(), "nobody has the file"),
    )
}
/// Somebody changes who may open the file, in the middle of the copy. That stays.
fn rights_change<const SHIPS: bool>() {
    while_somebody_copies(
        |file: &File<SHIPS>| file.record.with(&mut top(), |record, _| record.rights = 7),
        |_: &File<SHIPS>| (),
        |file: &File<SHIPS>| {
            let rights = file.record.with(&mut top(), |record, _| record.rights);
            assert_eq!(rights, 7, "who may open it")
        },
    )
}
/// Somebody opens the file for writing and stands still in the middle of the copy. `open` looks once they have it, and `closed` after.
fn while_somebody_copies<const SHIPS: bool>(
    does: impl Fn(&File<SHIPS>) + Send + 'static,
    open: impl Fn(&File<SHIPS>),
    closed: impl Fn(&File<SHIPS>),
) {
    let stands = Stands {
        who: 0,
        place: Place::InTheCopy,
        meanwhile: std::sync::Mutex::new(Some(Box::new(does))),
    };
    let file = File {
        stands: Some(stands),
        ..File::new(MUCH)
    };
    File::<SHIPS>::runs(file, |file| {
        assert_eq!(file.opens_to_write(0), Ok(()));
        open(file);
        assert_eq!(file.writes(0, 0), Ok(()));
        assert_eq!(file.reads(0), [Has::Written(0), Has::FromTheImage]);
        file.closes();
        closed(file)
    })
}
/// Somebody cuts the file, and the look at it refuses. Nothing of the copy stays, and somebody else who opens the file for writing gets their turn.
fn a_look_refuses<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let other = on_another_cpu(file, |file| file.is_written(1, 1));
        let no = with_it_open(file, || file.cuts(0, 1, &mut |_| Err(No::Refused)));
        assert_eq!(no, Err(No::Refused));
        assert_eq!(join(other), Ok(()), "the other one goes on");
        assert_eq!(file.reads(0), [Has::FromTheImage, Has::Written(1)])
    })
}
