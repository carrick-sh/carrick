//! Which program ends when memory runs out. A thief takes all that is left, and then somebody wants one page more, or several.
use super::*;

const MAP_SHARED: u32 = 1;
/// Where whoever asks wants its pages, and where somebody has some for a while.
const PLACE: u32 = 0x1000_0000;
const LEN: u32 = PAGE as u32;
/// A pipe takes as much as this without a reader.
const IN_A_PIPE: u32 = 16;
impl Family {
    /// So many new pages, and it has touched them.
    fn has_pages(&mut self, many: u32, shared: bool) {
        let kind = if shared { MAP_SHARED } else { PRIVATE };
        let there = UserVa::new(LARGEST.into()).expect("a user address");
        let len = with_a_fourth(many * LEN, kind | FIXED | ANONYMOUS);
        self.asks([MMAP, with_a_third(LARGEST, 3), len], there.into());
        self.touches(LARGEST, many)
    }
    fn touches(&mut self, at: u32, many: u32) {
        let steps = (0..many).map(|n| Step::Store(u64::from(at + n * LEN), 1));
        self.0.extend(steps)
    }
    /// It sleeps until somebody ends it: it reads from its own empty pipe.
    fn sleeps_for_good(&mut self, [out, into]: [u32; 2]) {
        self.pipes(OWN, 0, [out, into]);
        self.moves(READ, [out, 8], OWN, bytes(8))
    }
    /// It wants so many pages once the thief has been there.
    fn asks_for(&mut self, many: u32) {
        self.maps([PLACE, many * LEN], 3, 0, true);
        // Only what it wants there takes memory then.
        self.0.push(Step::Load(OWN));
        self.comes_to(FIRST);
        self.comes_to(SECOND);
        self.touches(PLACE, many)
    }
}
/// The one that asks has little, and is the first process. Its child has the most, and asks for nothing. So the child ends.
#[test]
fn a_small_one_asks_and_a_large_one_ends() {
    let mut all = Family::new();
    let sleeps = all.here();
    all.has_pages(ITS_PAGES, false);
    all.sleeps_for_good([3, 4]);
    let begins = all.here();
    all.forks(sleeps, 2);
    all.asks_for(1);
    all.waits_for_one_that(2, SIGKILL);
    all.ends();
    alone("ends::a_small_one_asks_and_a_large_one_ends", || {
        without_memory_from(SECOND, &program(&all.0, begins.0))
    })
}
/// Two children have the same pages, and nobody else has them any more. Each counts as large as if they were its own. The one that asks
/// wants more than one of them alone gives back. So both end, one after the other, and then the pages are there.
fn both_end_for_their_pages(name: &str, shared: bool) {
    let mut all = Family::new();
    let sleeps = all.here();
    // In shared memory only what it has touched itself counts for it. It doesn't write, or it would have pages of its own.
    let pages = (0..ITS_PAGES).map(|n| Step::Load(u64::from(LARGEST + n * LEN)));
    all.0.extend(pages);
    all.sleeps_for_good([3, 4]);
    let begins = all.here();
    all.has_pages(ITS_PAGES, shared);
    all.forks(sleeps, 2);
    all.forks(sleeps, 3);
    let place = [MUNMAP, LARGEST.into(), (ITS_PAGES * LEN).into()];
    all.asks(place, ().into());
    all.asks_for(ITS_PAGES / 2);
    all.waits_for_one_that(2, SIGKILL);
    all.waits_for_one_that(3, SIGKILL);
    all.ends();
    alone(name, || {
        without_memory_from(SECOND, &program(&all.0, begins.0))
    })
}
#[test]
fn both_that_share_their_pages_end() {
    both_end_for_their_pages("ends::both_that_share_their_pages_end", true)
}
/// The same with the pages that a fork has left with both.
#[test]
fn both_that_a_fork_left_with_pages_end() {
    both_end_for_their_pages("ends::both_that_a_fork_left_with_pages_end", false)
}

/// One container sleeps, and another one asks. Says how the first one ended, if it did, after the other one has had all that it wanted.
fn beside(sleeps: &LinuxLaunch, asks: &LinuxLaunch) -> Option<News> {
    const THE_SLEEPER: u32 = 1;
    const WHO_ASKS: u32 = 3;
    let (mut host, mut slow) = (with_a_thief(2), Slow::new(PAGE));
    host.stop_the_clock();
    [FIRST, SECOND, HERE, THERE]
        .into_iter()
        .for_each(|at| host.hold(at));
    launch_linux(&mut host, THE_SLEEPER, [0; 3], sleeps);
    slow.serve(&mut host, |_, _| ());
    are_held(&host, &[]);
    launch_linux(&mut host, WHO_ASKS, [0; 3], asks);
    slow.serve(&mut host, |_, _| ());
    only_one_is_at(&host, FIRST);
    a_thief_comes(&mut host, &mut slow, SECOND);
    host.let_go(SECOND);
    slow.serve(&mut host, |_, _| ());
    let ended = |slow: &Slow, job: u32| {
        let mut its = slow.news.iter().filter(|(of, _)| *of == job);
        its.rfind(|(_, news)| matches!(news, News::Ended(_)))
            .map(|(_, news)| *news)
    };
    assert_eq!(
        ended(&slow, WHO_ASKS),
        Some(EXITED),
        "whoever asks goes on: {:?}",
        slow.news
    );
    let sleeper = ended(&slow, THE_SLEEPER);
    host.let_go(THERE);
    slow.serve(&mut host, |_, _| ());
    stop(host);
    sleeper
}
/// It has more than whoever sleeps in one of these programs, and less than all of them together. It wants one page more.
fn asks_with(many: u32) -> LinuxLaunch {
    let mut all = Family::new();
    let begins = all.here();
    all.has_pages(many, false);
    all.asks_for(1);
    all.ends();
    program(&all.0, begins.0)
}
const OUT_OF_MEMORY: News = News::Ended(End {
    how: How::OutOfMemory,
    code: 0,
});
/// Three programs of one container have more together than the one that asks, and each of them has less. So one of the three ends, and of
/// three that are as large it's the newest.
#[test]
fn three_middle_ones_count_together() {
    const EACH: u32 = ITS_PAGES / 2;
    let mut all = Family::new();
    let sleeps = all.here();
    all.has_pages(EACH, false);
    all.sleeps_for_good([3, 4]);
    let begins = all.here();
    (2..5).for_each(|number| all.forks(sleeps, number));
    all.waits_for_one_that(4, SIGKILL);
    all.ends();
    let three = program(&all.0, begins.0);
    alone("ends::three_middle_ones_count_together", || {
        let ended = beside(&three, &asks_with(ITS_PAGES));
        assert_eq!(ended, Some(EXITED), "one of the three was killed")
    })
}
/// The first process of a container is the largest of all. It ends like any other, and its container with it.
#[test]
fn a_first_process_is_like_any_other() {
    let mut all = Family::new();
    let begins = all.here();
    all.has_pages(ITS_PAGES, false);
    all.sleeps_for_good([3, 4]);
    let large = program(&all.0, begins.0);
    alone("ends::a_first_process_is_like_any_other", || {
        let ended = beside(&large, &asks_with(1));
        assert_eq!(ended, Some(OUT_OF_MEMORY), "the largest one")
    })
}
/// A program has few pages of its own, and full pipes. All that is in them counts for its container.
#[test]
fn whoever_fills_pipes_uses_much() {
    const PIPES: u32 = 3;
    let mut all = Family::new();
    let begins = all.here();
    all.has_pages(1, false);
    for n in 0..PIPES {
        let [out, into] = [3 + 2 * n, 4 + 2 * n];
        all.pipes(OWN, 0, [out, into]);
        for _ in 0..IN_A_PIPE {
            all.moves(WRITE, [into, LEN], LARGEST.into(), bytes(PAGE))
        }
    }
    all.sleeps_for_good([3, 4].map(|n| n + 2 * PIPES));
    let few = program(&all.0, begins.0);
    alone("ends::whoever_fills_pipes_uses_much", || {
        let ended = beside(&few, &asks_with(ITS_PAGES / 2));
        assert_eq!(ended, Some(OUT_OF_MEMORY), "whoever filled the pipes")
    })
}
