//! The first write to a file of the image copies it up. A sketch of the steps, and what meets there.
//!
//! 1. Whoever needs the copy takes the turn for it. In that they look first whether it's there already.
//! 2. They take room for all of it, and copy page by page into pages that nobody else knows. They hold no short lock for that, and look for a kill between
//!    two pages.
//! 3. One hold of the file's data puts all of it in. A cut copies only what stays, and its look comes in that hold. If somebody else has copied the file
//!    meanwhile, the look comes in the hold of the ordinary cut instead. So it runs once.
//! 4. The turn is over before anybody asks for the turn at the length.
//!
//! **A reader beside the first cut gets all that was there, or what the cut left.** They go on with the image's bytes, and the cut doesn't touch those. A later
//! cut takes pages out of the file's own bytes, and a reader who goes from page to page may find some of them gone. Nobody has
//! asked Linux about that yet.
//!
//! What this leaves out: a file has two pages, a write goes into one that is there, nobody has the file mapped, a cut's look refuses nobody, and frames
//! never run out. That the copy is only for the container is a count of pages here. Who keeps the file is in `a_file_is_kept.rs`.
use super::wrong;
use carrick_kernel::model::platform::{Loom, World, cpu, join, top, whole};
use carrick_sync::{At, Ended, Law, Level, Locked, Mutex, NameL, PagesL, SizeL, Until};
use loom::{
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    thread::spawn,
};
use std::sync::Arc;

carrick_kernel::scenarios! {
    two_first_writers = two_first_writers::<SHIPS>, Some(3), Some(3);
    a_reader_beside_a_first_write = a_reader::<SHIPS>, None, None;
    a_cut_beside_a_first_write = a_cut::<SHIPS>, Some(3), Some(3);
    whoever_copies_is_killed = whoever_copies_is_killed::<SHIPS>, Some(3), Some(3);
    no_room_for_the_copy = no_room::<SHIPS>, None, None;
    two_cuts = two_cuts::<SHIPS>, Some(3), Some(3);
    two_cuts_after_a_write = two_cuts_after_a_write::<SHIPS>, Some(3), Some(3);
    a_reader_beside_a_cut = a_reader_beside_a_cut::<SHIPS>, None, None;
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
type Look<'a> = &'a mut dyn FnMut(usize);
const PAGES: usize = 2;
struct Data<const SHIPS: bool> {
    /// `None` as long as the bytes are in the image.
    own: Option<Arc<Object<SHIPS>>>,
}
/// Pages with a lock of their own. Nobody takes it inside of the one of [`Data`].
struct Object<const SHIPS: bool>(Locked<Pages, PagesL, Loom<SHIPS>>);
/// The length is how many there are.
struct Pages(Vec<Has>);
impl<const SHIPS: bool> Law for Data<SHIPS> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Law for Pages {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<const SHIPS: bool> Object<SHIPS> {
    fn of(pages: &[Has]) -> Arc<Self> {
        Arc::new(Object(Locked::new(Pages(pages.to_vec()))))
    }
    fn page<H: Level>(&self, at: &mut At<'_, H>, n: usize) -> Option<Has> {
        self.0.with(at, |pages, _| pages.0.get(n).copied())
    }
    fn fills<H: Level>(&self, at: &mut At<'_, H>, n: usize, what: Has) {
        self.0.with(at, |pages, _| pages.0[n] = what)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum No {
    Ended,
    NoRoom,
}
impl From<Ended> for No {
    fn from(_: Ended) -> No {
        No::Ended
    }
}
struct File<const SHIPS: bool> {
    /// Whose turn it is to copy.
    copies: Mutex<(), NameL, Loom<SHIPS>>,
    /// Whose turn it is to write or cut.
    length: Mutex<(), SizeL, Loom<SHIPS>>,
    data: Locked<Data<SHIPS>, PagesL, Loom<SHIPS>>,
    /// Nobody ever writes there.
    image: Arc<Object<SHIPS>>,
    /// Bare: so many pages may still be taken.
    room: AtomicUsize,
    world: Arc<World<SHIPS>>,
}
type Did = Result<(), No>;
impl<const SHIPS: bool> File<SHIPS> {
    /// In the end the image is as it was, and the room is right.
    fn with(room: usize, does: impl FnOnce(&Arc<Self>)) {
        let file = Arc::new(File {
            copies: Mutex::new(()),
            length: Mutex::new(()),
            data: Locked::new(Data { own: None }),
            image: Object::of(&[Has::FromTheImage; PAGES]),
            room: AtomicUsize::new(room),
            world: World::new(),
        });
        does(&file);
        let image = [0, 1].map(|n| file.image.page(&mut top(), n));
        let as_before = [Some(Has::FromTheImage); PAGES];
        assert_eq!(image, as_before, "the image has changed");
        let own = match file.own(&mut top()) {
            Some(_) => file.reads().len(),
            None => 0,
        };
        let left = file.room.load(SeqCst);
        assert_eq!(left + own, room, "how much room there is")
    }
    fn own<H: Level>(&self, at: &mut At<'_, H>) -> Option<Arc<Object<SHIPS>>> {
        self.data.with(at, |data, _| data.own.clone())
    }
    fn takes_room(&self, pages: usize) -> Did {
        let less = |room: usize| room.checked_sub(pages);
        let took = self.room.fetch_update(SeqCst, SeqCst, less);
        took.map(drop).map_err(|_| No::NoRoom)
    }
    /// The first so many pages come up. `false` if somebody has done it before.
    fn copies_up(&self, who: usize, pages: usize, look: Look<'_>) -> Result<bool, No> {
        let me = self.world.me(who);
        let is_there = |at: &mut At<'_, _>| self.own(at).is_some();
        if wrong!(ACutLooksBeforeItsTurn) {
            look(PAGES)
        }
        if is_there(&mut top()) {
            return Ok(false);
        }
        self.copies
            .with(&mut top(), &me, Until::default(), |(), at| {
                if self.own(at).is_some() && !wrong!(WhoeverHasWaitedCopiesAgain) {
                    return Ok(false);
                }
                if !wrong!(ACopyIsntCounted) {
                    self.takes_room(pages)?
                }
                let copy = Object::of(&vec![Has::Nothing; pages]);
                let mut puts_in = |at: &mut At<'_, NameL>| {
                    let copy = copy.clone();
                    // What was there goes after the hold.
                    let _old = self.data.with(at, |data, _| {
                        look(PAGES);
                        data.own.replace(copy)
                    });
                };
                if wrong!(ACopyIsPutInTooEarly) {
                    puts_in(at)
                }
                for n in 0..pages {
                    if me.word().alive().is_err() {
                        if !wrong!(AKilledCopyKeepsItsRoom) {
                            self.room.fetch_add(pages, SeqCst);
                        }
                        return Err(No::Ended);
                    }
                    let page = self.image.page(at, n).expect("the image has it");
                    copy.fills(at, n, page)
                }
                if !wrong!(ACopyIsPutInTooEarly) {
                    puts_in(at)
                }
                Ok(true)
            })?
    }
    fn writes(&self, who: usize, n: usize) -> Did {
        if !wrong!(AWriteGoesIntoTheImage) {
            self.copies_up(who, PAGES, &mut |_| ())?;
        }
        let me = self.world.me(who);
        Ok(
            (self.length).with(&mut top(), &me, Until::default(), |(), at| {
                let own = self.own(at).unwrap_or_else(|| self.image.clone());
                own.fills(at, n, Has::Written(who))
            })?,
        )
    }
    fn cuts(&self, who: usize, len: usize, look: Look<'_>) -> Did {
        if self.copies_up(who, len, look)? {
            return Ok(());
        }
        if wrong!(ALaterCutLooksBeforeItsTurn) {
            look(self.reads().len())
        }
        let me = self.world.me(who);
        (self.length).with(&mut top(), &me, Until::default(), |(), at| {
            let own = self.own(at).expect("somebody has copied it");
            // Only whoever has this turn changes the length, so it stays what it is.
            let before = own.0.with(at, |pages, _| pages.0.len());
            self.takes_room(len.saturating_sub(before))?;
            own.0.with(at, |pages, _| {
                if !wrong!(ALaterCutLooksBeforeItsTurn) {
                    look(pages.0.len())
                }
                pages.0.resize(len, Has::Zeroes)
            });
            self.room.fetch_add(before.saturating_sub(len), SeqCst);
            Ok(())
        })?
    }
    /// It looks once where the bytes are, and then goes from page to page.
    fn reads(&self) -> Vec<Has> {
        let looks = || self.own(&mut top()).unwrap_or_else(|| self.image.clone());
        let mut from = looks();
        let pages = (0..PAGES).map_while(|n| {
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
}
fn on_another_cpu<const SHIPS: bool, T: 'static>(
    file: &Arc<File<SHIPS>>,
    does: impl FnOnce(&File<SHIPS>) -> T + 'static,
) -> loom::thread::JoinHandle<T> {
    let file = file.clone();
    spawn(move || cpu(|| does(&file)))
}
const MUCH: usize = 10;

/// Each of two threads writes into a page of its own. Both pages are there then.
fn two_first_writers<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let other = on_another_cpu(file, |file| file.writes(1, 1));
        assert_eq!(file.writes(0, 0), Ok(()));
        assert_eq!(join(other), Ok(()));
        let both = [Has::Written(0), Has::Written(1)];
        assert_eq!(file.reads(), both, "one of the two is lost")
    })
}
/// Somebody reads meanwhile. They find the image's bytes or the new ones. If the write was over before they began, they find the new ones.
fn a_reader<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let over = Arc::new(AtomicUsize::new(0));
        let is_over = over.clone();
        let other = on_another_cpu(file, move |file| (is_over.load(SeqCst) == 1, file.reads()));
        assert_eq!(file.writes(0, 1), Ok(()));
        over.store(1, SeqCst);
        let (was_over, found) = join(other);
        let is_late = was_over && found[1] == Has::FromTheImage;
        assert!(!is_late, "a reader doesn't find what was written before");
        let is_right = found[0] == Has::FromTheImage
            && [Has::FromTheImage, Has::Written(0)].contains(&found[1]);
        assert!(is_right && found.len() == PAGES, "what is in it: {found:?}");
        assert_eq!(file.reads(), [Has::FromTheImage, Has::Written(0)])
    })
}
/// Somebody writes into the first page, and somebody else cuts the second one off.
fn a_cut<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let other = on_another_cpu(file, |file| file.cuts(1, 1, &mut |_| ()));
        assert_eq!(file.writes(0, 0), Ok(()));
        assert_eq!(join(other), Ok(()));
        assert_eq!(file.reads(), [Has::Written(0)], "one of the two is lost")
    })
}
/// Two write, and the first one is killed. Whether it has been the one that copies or the one that waits, the other one writes all the same.
fn whoever_copies_is_killed<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let other = on_another_cpu(file, |file| {
            file.world.word[0].kill(&mut top());
            file.writes(1, 1)
        });
        let first = file.writes(0, 0);
        assert_eq!(join(other), Ok(()), "the other one goes on");
        let first = match first {
            Ok(()) => Has::Written(0),
            Err(No::Ended) => Has::FromTheImage,
            Err(No::NoRoom) => panic!("there is room"),
        };
        assert_eq!(file.reads(), [first, Has::Written(1)])
    })
}
/// There is room for one page. Nobody can write, and nothing has changed. Whoever cuts the file to one page can.
fn no_room<const SHIPS: bool>() {
    File::<SHIPS>::with(1, |file| {
        let other = on_another_cpu(file, |file| file.writes(1, 1));
        assert_eq!(file.writes(0, 0), Err(No::NoRoom), "there is no room");
        assert_eq!(join(other), Err(No::NoRoom), "there is no room");
        assert_eq!(file.reads(), [Has::FromTheImage; PAGES]);
        assert_eq!(file.cuts(0, 1, &mut |_| ()), Ok(()));
        assert_eq!(file.reads(), [Has::FromTheImage])
    })
}
/// One of two cuts is the first change of the file. So it copies, and its look comes in the hold that puts the copy in.
fn two_cuts<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| cuts_to_one_and_to_two(file, Has::FromTheImage))
}
/// The file has bytes of its own already. So both looks come in the turn at the length.
fn two_cuts_after_a_write<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        assert_eq!(file.writes(0, 0), Ok(()));
        cuts_to_one_and_to_two(file, Has::Written(0))
    })
}
/// One cuts the file to a page, and the other one to both, so that it may grow again. Each look runs once, and sees what the other one has left.
fn cuts_to_one_and_to_two<const SHIPS: bool>(file: &Arc<File<SHIPS>>, first: Has) {
    /// How many pages each look has seen.
    fn cuts<const SHIPS: bool>(file: &File<SHIPS>, who: usize, len: usize) -> Vec<usize> {
        let mut saw = Vec::new();
        assert_eq!(file.cuts(who, len, &mut |pages| saw.push(pages)), Ok(()));
        saw
    }
    let other = on_another_cpu(file, |file| cuts(file, 1, 2));
    let to_one = cuts(file, 0, 1);
    let (to_two, now) = (join(other), file.reads());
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
    )
}
/// Somebody cuts all of it off, and that is the first cut. A reader gets all that was there, or nothing.
fn a_reader_beside_a_cut<const SHIPS: bool>() {
    File::<SHIPS>::with(MUCH, |file| {
        let other = on_another_cpu(file, |file| file.reads());
        assert_eq!(file.cuts(0, 0, &mut |_| ()), Ok(()));
        let found = join(other);
        let is_right = found.is_empty() || found == [Has::FromTheImage; PAGES];
        assert!(is_right, "a reader gets half of a file: {found:?}")
    })
}
