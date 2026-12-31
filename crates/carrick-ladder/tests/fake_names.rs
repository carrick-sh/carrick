//! How long the lock of a tree in memory is held at most, counted in steps before its code is written (plan of slice 6 on #5439, section 2). It runs the
//! sketch that the models have (`tests/model/names.rs` in `carrick-files`), on the fake CPU.
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, Setup},
    one_each::own_errands,
};
use carrick_mem::{Pool, STEPS_IN_ONE_HOLD, Sys};
use carrick_sync::{At, Top};
use std::cmp::Ordering;

/// As in `main.rs` beside that sketch.
macro_rules! wrong {
    ($name:ident) => {
        carrick_wire::planted()
            == carrick_wire::mistake_number(concat!("carrick_files::", stringify!($name)))
    };
}
#[expect(dead_code, reason = "the models use the rest")]
#[path = "../../carrick-files/tests/model/names.rs"]
mod names;
use names::{Few, FileNr, Kind, Mark, More, Names};

/// So many folders are in each of the two folders.
const MANY: u32 = 50_000;
/// A map with this many levels has more than 2^32 entries: it's never higher than 1.44 times the logarithm.
const HIGHEST: u64 = 47;
/// And no map with [`MANY`] entries or more has fewer levels than this.
const AT_LEAST: u64 = 16;
/// As the plan has it, but for the names of a list: it has no number there.
const FEW: Few = Few {
    climbs: 64,
    lists: 16,
    ends: 32,
};

/// A name of 255 bytes that differs from the others only at its end. A look at eight bytes of two names counts as a step.
#[derive(Clone, Copy, Debug)]
struct Long {
    hash: u64,
    end: u32,
}
impl Long {
    const WORDS: u32 = 255_u32.div_ceil(8);
    fn new(end: u32) -> Long {
        // It mixes well enough to stand for a hash with a key.
        let mut hash = u64::from(end).wrapping_add(0x9e37_79b9_7f4a_7c15);
        hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        hash ^= hash >> 31;
        if wrong!(NamesAreOrderedByTheirBytes) {
            hash = 0
        }
        Long { hash, end }
    }
}
impl Ord for Long {
    fn cmp(&self, other: &Long) -> Ordering {
        self.hash.cmp(&other.hash).then_with(|| {
            (0..Self::WORDS).for_each(|_| Fake::step());
            self.end.cmp(&other.end)
        })
    }
}
impl PartialOrd for Long {
    fn partial_cmp(&self, other: &Long) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Long {
    fn eq(&self, other: &Long) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for Long {}

/// The longest hold of each, and what it would be with the highest maps that there can be.
fn short<R>(at: &mut At<'_, Top>, what: &str, mut does: impl FnMut(&mut At<'_, Top>, u32) -> R) {
    // Many of them, so that some go to the lowest level of each map.
    let steps = (0..OFTEN).map(|n| {
        let (_, steps) = Fake::longest_hold(|| {
            does(at, n);
            own_errands(&mut at.lend())
        });
        steps
    });
    let steps = steps.max().expect("it was done");
    let at_most = (steps * HIGHEST).div_ceil(AT_LEAST);
    println!("{what:45} {steps:5} steps, and never more than {at_most:5}");
    assert!(
        at_most <= STEPS_IN_ONE_HOLD.into(),
        "too many steps in one hold: {what}, {at_most}"
    )
}
const OFTEN: u32 = 500;

#[test]
fn no_change_of_a_name_is_a_long_hold() {
    alone("no_change_of_a_name_is_a_long_hold", || {
        let setup = Setup {
            cpus: 1,
            ram: 512 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |_, at, me| {
            let files = Box::leak(Box::new(Pool::new::<Fake>()));
            let (names, root) = Names::<Long, Fake>::new(at, files, FEW).expect("there is memory");
            let makes = |at: &mut At<'_, Top>, folder: FileNr, name: u32| {
                let made = names.make(at, (folder, Long::new(name)), Kind::Folder, |_, _| Ok(()));
                let nr = made.expect("there is memory").1.file.nr;
                own_errands(&mut at.lend());
                nr
            };
            let [from, to] = [0, 1].map(|name| makes(at, root, name));
            for n in 0..MANY {
                makes(at, from, n);
                makes(at, to, n);
            }
            // As deep as one hold climbs, and a little more.
            let deep = (0..70).fold(to, |above, n| makes(at, above, MANY + n));
            let renames = |at: &mut At<'_, Top>, from: (FileNr, u32), to: (FileNr, u32)| {
                let places = [from, to].map(|(folder, name)| (folder, Long::new(name)));
                let done = names.rename(at, me, places.into(), |_, _, _| Ok(()));
                assert_eq!(done, Ok(()))
            };
            let far = |n: u32| n * (MANY / OFTEN);
            short(at, "a folder replaces one in another folder", |at, n| {
                renames(at, (from, far(n)), (to, far(n) + 1))
            });
            short(at, "a folder gets a new name in another folder", |at, n| {
                renames(at, (from, far(n) + 2), (to, 2 * MANY + n))
            });
            short(at, "a folder gets a new name in its own", |at, n| {
                renames(at, (from, far(n) + 3), (from, 2 * MANY + n))
            });
            short(at, "a folder moves far down", |at, n| {
                renames(at, (from, far(n) + 4), (deep, n))
            });
            short(at, "a new folder", |at, n| makes(at, from, 3 * MANY + n));
            short(at, "a folder goes", |at, n| {
                let place = (from, Long::new(far(n) + 5));
                assert_eq!(names.remove(at, place, |_, _| Ok(())), Ok(()))
            });
            let mut behind = Mark::START;
            short(at, "16 names of a list", |at, _| {
                let next = names.list(at, to, behind, &mut |_, _| ());
                behind = next.expect("it's there").unwrap_or(Mark::START)
            });
            short(at, "a part of its end", |at, _| names.ends_a_little(at));
            while names.ends_a_little(at).0 == More::Yes {
                own_errands(&mut at.lend())
            }
        });
    })
}
