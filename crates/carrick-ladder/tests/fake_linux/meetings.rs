//! Two threads of one process that meet at the worst moment. Each of these situations went wrong in the old carrick (#5204). Here a test
//! holds a thread at that moment, so it happens each time.
use super::threads::{FIFTH, FOURTH, GETTID, NUMBER, TGKILL, THIRD};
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
/// What a signal does to a thread that sleeps in a `read`, and the read goes on in each case.
#[derive(Clone, Copy, Debug)]
enum GoesOn {
    /// A handler runs in that thread, and it has `SA_RESTART`. The signal is for the whole process, and its sender holds it back.
    BehindAHandler,
    /// The process ignores it.
    Ignored,
    /// The thread holds it back, and there is a handler.
    HeldBack,
}
/// A thread sleeps in a `read` of the host's input, and another one of its process sends a signal that doesn't end the read. Whatever comes
/// later is for this read. The old carrick never told a thread that slept there (#4350, #4359). `signals_beside_input` has real Linux's
/// answers. [`a_sibling_cuts_a_read_of_the_input_short`](threads) has the signal that ends the read.
#[test]
fn a_read_of_the_input_goes_on_beside_a_signal() {
    let usr1 = Signal::SIGUSR1;
    let number = u64::from(usr1.get());
    let family = |why: GoesOn| {
        let runs = u64::from(matches!(why, GoesOn::BehindAHandler));
        let mut all = Family::new();
        let handler = all.here();
        all.is_told(GETTID, 2);
        all.0.push(Step::Store(HANDLED, 1));
        all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
        let second = all.here();
        if let GoesOn::HeldBack = why {
            all.puts(&[1 << (number - 1)]);
            all.does(hold_back(TAKES, 0))
        }
        all.moves(READ, [0, 100], OWN, bytes(4));
        all.finds_at(HANDLED, runs);
        // It stays until the first thread sleeps, or that would find nobody to wait for.
        all.comes_to(THIRD);
        all.leaves();
        let begins = all.here();
        for word in [FAR, HANDLED] {
            all.0.push(Step::Store(word, 0))
        }
        match why {
            GoesOn::BehindAHandler => all.catches(usr1, handler, SA_RESTART, 0),
            GoesOn::HeldBack => all.catches(usr1, handler, 0, 0),
            GoesOn::Ignored => {
                all.puts(&[1, 0, 0, 0]);
                all.does(action(usr1, TAKES, 0))
            }
        }
        // A CPU that is held hears no answer, so the host's to the `Open` has to come before that.
        all.moves(READ, [0, 1], OWN, bytes(1));
        all.adds_on_stack(second, 2, NUMBER, (FAR as u32) + 0x800);
        all.comes_to(FIRST);
        if let GoesOn::BehindAHandler = why {
            all.puts(&[1 << (number - 1)]);
            all.does(hold_back(TAKES, 0));
            all.does([KILL, 1, number])
        } else {
            all.does([TGKILL, with_a_third(1, usr1.get().into()), 2])
        }
        all.comes_to(SECOND);
        // Nothing has come for the read yet, and the handler has run.
        all.finds_at(HANDLED, runs);
        all.comes_to(FOURTH);
        all.joins(2, NUMBER);
        all.ends();
        (all, begins)
    };
    alone(
        "meetings::a_read_of_the_input_goes_on_beside_a_signal",
        || {
            let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
            let each = [GoesOn::BehindAHandler, GoesOn::Ignored, GoesOn::HeldBack];
            for (job, why) in (1..).zip(each) {
                for at in [FIRST, SECOND, THIRD, FOURTH] {
                    host.hold(at)
                }
                let (all, begins) = family(why);
                launch_linux(&mut host, job, [1, 0, 0], &program(&all.0, begins.0));
                let first = slow.keep_the_recv(&mut host);
                host.brings(first, b"1");
                let recv = slow.keep_the_recv(&mut host);
                only_one_is_at(&host, FIRST);
                let are_at = |host: &Host| {
                    let mut at: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
                    at.sort();
                    at
                };
                // Whoever finds something wrong ends, and nobody may answer that `Close` before the read has its bytes.
                let is_close =
                    |_: &Slow, request: &Request| matches!(request, Request::Close { .. });
                host.let_go(FIRST);
                let mut closes = slow.keep(&mut host, is_close);
                // All is quiet, so the handler has run if it ever does. Now the first thread looks.
                host.let_go(SECOND);
                closes.extend(slow.keep(&mut host, is_close));
                // Either thread may have ended their process, and it's luck which of them comes first. So there is one sentence for both.
                assert!(
                    closes.is_empty(),
                    "the thread hears of it, and its read goes on ({why:?})"
                );
                // Nobody is at the third place, so the read hasn't answered.
                assert_eq!(are_at(&host), [FOURTH], "the read sleeps ({why:?})");
                host.brings(recv, b"late");
                slow.serve(&mut host, |_, _| ());
                let (at, all) = (are_at(&host), [THIRD, FOURTH]);
                assert_eq!(at, all, "the read has what came late ({why:?})");
                host.let_go(FOURTH);
                slow.serve(&mut host, |_, _| ());
                host.let_go(THIRD);
                slow.serve(&mut host, |_, _| ());
                assert_eq!(
                    slow.news.last(),
                    Some(&(job, EXITED)),
                    "how it ends ({why:?})"
                )
            }
            stop(host)
        },
    )
}
