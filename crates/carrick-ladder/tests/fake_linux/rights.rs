//! A thread comes to a new page just as another one takes the rights to it away. In the old carrick the page and the rights were asked for
//! one after the other, so the thread could hear the wrong reason (#5204, #3170). Here the page comes in one hold of the list of
//! mappings, or it never comes.
use super::threads::{FOURTH, NUMBER, THIRD};
use super::*;

/// What the thread does with the page.
#[derive(Clone, Copy, Debug)]
enum Touches {
    /// Its program reads.
    Reads,
    /// Its program writes.
    Writes,
    /// The kernel writes for it: `read` from a pipe.
    Fills,
}
const NOTHING: u32 = 0;
const READ_ONLY: u32 = 1;
/// The two ends of the first pipe that a program makes.
const OUT_OF: u32 = 3;
const INTO: u32 = 4;
const LEN: u32 = 8;
/// Nobody handles it.
const NO_RIGHT: News = News::Ended(End {
    how: How::Faulted,
    code: 11,
});
impl Touches {
    /// Nobody has touched the page before, or only as [`works`](Touches::works) does. If the process goes on after this, all is as it has to be.
    fn does(self, all: &mut Family, at: u64, may: u32) {
        match self {
            Touches::Reads => all.finds_at(at, 0),
            Touches::Writes => all.0.push(Step::Store(at, 1)),
            Touches::Fills => {
                all.moves(READ, [OUT_OF, LEN], at, Errno::EFAULT.into());
                if may != NOTHING {
                    all.finds_at(at, 0)
                }
            }
        }
    }
    /// Everybody may do everything there still.
    fn works(self, all: &mut Family, at: u64) {
        match self {
            Touches::Reads => all.finds_at(at, 0),
            Touches::Writes => all.0.push(Step::Store(at, 1)),
            // What it reads is 0, as the new page is.
            Touches::Fills => all.moves(READ, [OUT_OF, LEN], at, bytes(LEN as usize)),
        }
    }
    /// How the process ends by [`does`](Touches::does).
    fn end(self, may: u32) -> News {
        match self {
            Touches::Reads if may == NOTHING => NO_RIGHT,
            Touches::Writes => NO_RIGHT,
            Touches::Reads | Touches::Fills => EXITED,
        }
    }
}
/// Each of them, and what is left of the rights.
const EACH: [(Touches, u32); 6] = [
    (Touches::Reads, NOTHING),
    (Touches::Reads, READ_ONLY),
    (Touches::Writes, NOTHING),
    (Touches::Writes, READ_ONLY),
    (Touches::Fills, NOTHING),
    (Touches::Fills, READ_ONLY),
];
/// The first thread leaves only `may` of the rights to `from`, and comes to [`THIRD`]. Beside it the second one comes to [`SECOND`], does its
/// part and goes.
fn family(
    comes: impl FnOnce(&mut Family),
    [from, may]: [[u32; 2]; 2],
    second: impl FnOnce(&mut Family),
    then: impl FnOnce(&mut Family),
) -> (Family, Begin) {
    let mut all = Family::new();
    let begins_second = all.here();
    all.comes_to(SECOND);
    second(&mut all);
    all.leaves();
    let begins = all.here();
    all.pipes(OWN, 0, [OUT_OF, INTO]);
    // Enough for both, and all 0.
    all.moves(WRITE, [INTO, 2 * LEN], OWN + 0x600, bytes(2 * LEN as usize));
    comes(&mut all);
    all.adds(begins_second, 2, NUMBER);
    all.comes_to(FOURTH);
    all.allows(from, may[0], true);
    all.comes_to(THIRD);
    then(&mut all);
    all.ends();
    (all, begins)
}
/// The thread is about to touch the page, and its CPU has nothing for it yet. Then the rights go. So the CPU asks the kernel only after that.
#[test]
fn a_touch_begins_before_the_rights_go() {
    /// Far behind what the file has.
    const NEW: u64 = FAR + 16 * PAGE as u64;
    alone("rights::a_touch_begins_before_the_rights_go", || {
        let mut one = OneByOne::new();
        for (touches, may) in EACH {
            let from = [NEW as u32, PAGE as u32];
            let does = |all: &mut Family| touches.does(all, NEW, may);
            // The first thread sleeps until the second one has gone, or the process has.
            let joins = |all: &mut Family| all.joins(2, NUMBER);
            let (all, begins) = family(|_| (), [from, [may, 0]], does, joins);
            let (end, _) = one.goes_through(&all, begins, &[SECOND, FOURTH, NEW]);
            assert_eq!(end, touches.end(may), "{touches:?} with only {may} left")
        }
        stop(one.host)
    })
}
/// There is one CPU, and `mprotect` for ten blocks takes so long that it gives way in the middle. Only then does the other thread come to a
/// page that nobody has touched. Where the change has been already, the old rights have gone. Where it hasn't, the page still comes by them, and
/// the change takes them away after that.
#[test]
fn a_touch_in_the_middle_of_a_change() {
    const LEN: u32 = 10 * BLOCK;
    const DONE: u64 = MANY_PAGES as u64 + PAGE as u64;
    const AHEAD: u64 = (MANY_PAGES + LEN) as u64 - PAGE as u64;
    const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
    alone("rights::a_touch_in_the_middle_of_a_change", || {
        let mut one = OneByOne::on(linux_then(1));
        for (touches, may) in EACH {
            let comes = |all: &mut Family| {
                Much::Pages.comes(all);
                alone_with_its_cpu(all)
            };
            let rights = [[MANY_PAGES, LEN], [may, 0]];
            let does = |at| move |all: &mut Family| touches.does(all, at, may);
            let end = touches.end(may);
            let (all, begins) = family(comes, rights, does(DONE), |_| ());
            let places = [
                (FIRST, Ticks(0)),
                (FOURTH, SLICE),
                (SECOND, Ticks(0)),
                (THIRD, Ticks(0)),
            ];
            let there = if end == EXITED {
                &places[..]
            } else {
                &places[..3]
            };
            let (here, _) = one.goes_through_in_time(&all, begins, there);
            one.host.let_go(THIRD);
            assert_eq!(
                here, end,
                "{touches:?} behind the change, with only {may} left"
            );
            let works = |all: &mut Family| touches.works(all, AHEAD);
            let (all, begins) = family(comes, rights, works, does(AHEAD));
            let (here, _) = one.goes_through_in_time(&all, begins, &places);
            assert_eq!(
                here, end,
                "{touches:?} ahead of the change, with only {may} left"
            )
        }
        stop(one.host)
    })
}
