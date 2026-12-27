//! Two threads of one process that meet at the worst moment. Each of these situations went wrong in the old carrick (#5204). Here a test
//! holds a thread at that moment, so it happens each time.
use super::threads::{FIFTH, FOURTH, NUMBER, THIRD};
use super::*;

impl OneByOne {
    /// Where somebody is held now, the lowest place first.
    fn held(&self) -> Vec<u64> {
        let mut held: Vec<_> = self.host.held().into_iter().map(|(_, at)| at).collect();
        held.sort();
        held
    }
    fn begins(&mut self, all: &Family, begins: Begin) {
        self.ran += 1;
        let program = program(&all.0, begins.0);
        launch_linux(&mut self.host, self.ran, [0; 3], &program);
        self.slow.serve(&mut self.host, |_, _| ())
    }
    /// Then all happens that can happen.
    fn lets_go(&mut self, at: u64) {
        self.host.let_go(at);
        self.slow.serve(&mut self.host, |_, _| ())
    }
    fn ends_well(&self, what: &str) {
        let last = self.slow.news.last();
        assert_eq!(last, Some(&(self.ran, EXITED)), "{what}")
    }
}

/// The two ends of the first pipe that a program makes.
const OUT_OF: u32 = 3;
const INTO: u32 = 4;
/// Which call has something for the program once it has waited.
#[derive(Clone, Copy, Debug)]
enum Gives {
    /// `read`: the bytes themselves.
    Bytes,
    /// `ppoll`: what it has found.
    WhatIsReady,
}
/// Private memory that the call writes to. Nobody else writes to that page meanwhile, or it would be open again before the call comes
/// there.
const BUFFER: u64 = FAR + 0x800;
const LEN: u32 = 16;
/// What the file has there, and so what goes through the pipe.
const SEVENS: u64 = 0x0707_0707_0707_0707;
impl Gives {
    /// Where the kernel begins to write, and a place that it has yet to come to then.
    fn places(self) -> [u64; 2] {
        match self {
            Gives::Bytes => [BUFFER, BUFFER + 8],
            // The last two bytes of the list's only word.
            Gives::WhatIsReady => [BUFFER + 6, BUFFER + 7],
        }
    }
    /// What is there while it waits, and so what the first child has.
    fn before(self) -> [u64; 2] {
        match self {
            Gives::Bytes => [0, 0],
            Gives::WhatIsReady => [u64::from(OUT_OF) | IN << 32, 0],
        }
    }
    /// It comes to `then` before it looks at what it has. The test holds nobody at the call's places any more by then.
    fn waits(self, all: &mut Family, then: u64) {
        match self {
            Gives::Bytes => {
                all.moves(READ, [OUT_OF, LEN], BUFFER, bytes(LEN as usize));
                all.comes_to(then);
                all.finds_at(BUFFER, SEVENS);
                all.finds_at(BUFFER + 8, SEVENS)
            }
            Gives::WhatIsReady => {
                let list = u32::try_from(BUFFER).expect("half a register");
                let [asked, _] = self.before();
                let call = [with_a_fifth(PPOLL, SET), with_a_third(list, 0), 1];
                all.asks(call, bytes(1));
                all.comes_to(then);
                all.finds_at(BUFFER, asked | IN << 48)
            }
        }
    }
}
/// A call has waited and is about to write to private memory, and then another thread forks. So the page is read-only at once, and the CPU
/// refuses the write. The kernel makes the page ready, and at that moment the other thread wants to fork again.
///
/// The bytes come in the same hold of the list of mappings as the repair. So the second fork has to wait for them, and nobody comes back to
/// the page: that is what the test looks at. The second child doesn't look at the bytes, because Linux may show it half of them. The first
/// child has the page as it was before: fork(2). It lives on in one case, so the page has two owners and is copied. In the other one it has
/// gone, and the page is only opened again.
#[test]
fn a_call_gives_its_answer_beside_forks() {
    const FORKS: u64 = SECOND;
    const FORKS_AGAIN: u64 = THIRD;
    const HAS_IT: u64 = FOURTH;
    const CHILD: u64 = FIFTH;
    let family = |gives: Gives, lives: bool| {
        let [first, second] = gives.before();
        let mut all = Family::new();
        let first_child = all.here();
        if lives {
            all.comes_to(CHILD);
            all.finds_at(BUFFER, first);
            all.finds_at(BUFFER + 8, second)
        }
        all.ends();
        let second_child = all.here();
        all.ends();
        let other = all.here();
        all.comes_to(FIRST);
        all.moves(WRITE, [INTO, LEN], FAR, bytes(LEN as usize));
        all.comes_to(FORKS);
        all.forks(first_child, 3);
        if !lives {
            all.waits_for_a_good_one(3)
        }
        all.comes_to(FORKS_AGAIN);
        all.forks(second_child, 4);
        all.waits_for_a_good_one(4);
        all.leaves();
        let begins = all.here();
        all.pipes(OWN, 0, [OUT_OF, INTO]);
        all.0.push(Step::Store(BUFFER, first));
        all.0.push(Step::Store(BUFFER + 8, second));
        all.adds(other, 2, NUMBER);
        gives.waits(&mut all, HAS_IT);
        if lives {
            all.waits_for_a_good_one(3)
        }
        all.ends();
        (all, begins)
    };
    alone("meetings::a_call_gives_its_answer_beside_forks", || {
        let mut one = OneByOne::new();
        for gives in [Gives::Bytes, Gives::WhatIsReady] {
            for lives in [true, false] {
                let what = format!("{gives:?}, and the child lives: {lives}");
                let (all, begins) = family(gives, lives);
                let [writes, later] = gives.places();
                for at in [FIRST, FORKS, FORKS_AGAIN, HAS_IT, CHILD] {
                    one.host.hold(at)
                }
                one.begins(&all, begins);
                assert_eq!(one.held(), [FIRST], "the call waits ({what})");
                // Only now, because `ppoll` reads its list before it waits.
                one.host.hold(writes);
                one.host.hold(later);
                one.lets_go(FIRST);
                let there = |more: &[u64]| {
                    let mut all = [&[writes], more].concat();
                    all.sort();
                    all
                };
                assert_eq!(one.held(), there(&[FORKS]), "it begins to write ({what})");
                one.lets_go(FORKS);
                let child: &[u64] = if lives { &[CHILD] } else { &[] };
                let then = there(&[&[FORKS_AGAIN], child].concat());
                assert_eq!(one.held(), then, "somebody has forked ({what})");
                one.lets_go(writes);
                let comes_back = one.held().contains(&later);
                one.lets_go(FORKS_AGAIN);
                one.lets_go(later);
                one.lets_go(HAS_IT);
                one.lets_go(CHILD);
                one.ends_well(&format!("what a call says beside forks ({what})"));
                assert!(!comes_back, "the bytes don't come with the repair ({what})")
            }
        }
        stop(one.host)
    })
}
