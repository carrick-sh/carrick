//! Processes that sleep at a number in memory, and a handler that runs meanwhile: futex(2). What Linux says to that is in the record
//! `futex-signals`.
use super::*;
use carrick_linux_abi::FutexFound;
use core::cell::Cell;

const FUTEX: u64 = 202;
const WAIT: u32 = 0;
const WAKE: u32 = 1;
/// All processes here share this page. Its first number is 0, and nobody changes it.
const NUMBER: u32 = 0x3000_0000;
const THIRD: u64 = SECOND + 8;
const FOURTH: u64 = THIRD + 8;
const FIFTH: u64 = FOURTH + 8;
/// `kill` takes the number of a signal.
const SIGUSR1: u64 = 10;
/// A `struct timespec`.
const TIME: u32 = (OWN + 0x600) as u32;

impl Family {
    fn shares_a_number(&mut self) {
        let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
        let there = UserVa::new(NUMBER.into()).expect("a user address").into();
        self.asks([MMAP, with_a_third(NUMBER, 3), len], there)
    }
    fn sleeps(&mut self, time: u32, answer: Answer) {
        let how = with_a_fourth(WAIT, time);
        self.asks([FUTEX, with_a_third(NUMBER, 0), how], answer)
    }
    fn wakes_one(&mut self) {
        let how = with_a_fourth(WAKE, 0);
        self.asks([FUTEX, with_a_third(NUMBER, 1), how], FutexFound(1).into())
    }
}

/// A handler that asks for that lets a sleep go on, but only if it has no time. Linux has forgotten by then when it began, so it says EINTR.
#[test]
fn a_sleep_with_a_time_doesnt_begin_again() {
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let mut child = |time, answer| {
        let begins = all.here();
        all.0.push(Step::Store(HANDLED, 0));
        all.0.push(Step::Store(TIME.into(), 1_000_000));
        all.0.push(Step::Store(u64::from(TIME) + 8, 0));
        all.catches(Signal::SIGUSR1, handler, SA_RESTART, 0);
        all.sleeps(time, answer);
        all.finds_at(HANDLED, 1);
        all.ends();
        begins
    };
    let with_a_time = child(TIME, Errno::EINTR.into());
    let without = child(0, ().into());
    let begins = all.here();
    all.shares_a_number();
    all.forks(with_a_time, 2);
    all.comes_to(FIRST);
    all.asks([KILL, 2, SIGUSR1], ().into());
    all.waits_for_a_good_one(2);
    all.forks(without, 3);
    all.comes_to(SECOND);
    all.asks([KILL, 3, SIGUSR1], ().into());
    // It has run its handler by now, and sleeps again.
    all.comes_to(THIRD);
    all.wakes_one();
    all.waits_for_a_good_one(3);
    all.ends();

    alone("futexes::a_sleep_with_a_time_doesnt_begin_again", || {
        let mut one = OneByOne::new();
        // Otherwise the one with a time still has something to come, and nobody would let go of the first place before that.
        one.host.stop_the_clock();
        let (end, gaps) = one.goes_through(&all, begins, &[FIRST, SECOND, THIRD]);
        assert_eq!(end, EXITED, "how the parent ended");
        assert_eq!(gaps, Gaps::NONE);
        stop(one.host)
    })
}

/// Nobody interrupts it, so its call never comes back and never begins again. On real Linux somebody from outside may do that at any time.
/// So `futex_requeue` takes both for right, and this test asks here, where nobody does it. `futex_requeue-stopped` does it on purpose.
#[test]
fn a_moved_sleeper_sleeps_on() {
    const REQUEUE: u32 = 3;
    const THERE: u32 = NUMBER + 8;
    let mut all = Family::new();
    let child = all.here();
    all.sleeps(0, ().into());
    all.finds_at(THERE.into(), 1);
    all.ends();
    let begins = all.here();
    all.shares_a_number();
    all.forks(child, 2);
    all.comes_to(FIRST);
    let moves = |all: &mut Family, from, to, so_many| {
        let how = with_a_fourth(REQUEUE, i32::MAX as u32);
        let call = [with_a_fifth(FUTEX, to), with_a_third(from, 0), how];
        all.asks(call, FutexFound(so_many).into())
    };
    moves(&mut all, NUMBER, THERE, 1);
    // It has had the time to come back.
    all.comes_to(SECOND);
    moves(&mut all, NUMBER, NUMBER, 0);
    moves(&mut all, THERE, THERE, 1);
    all.0.push(Step::Store(THERE.into(), 1));
    let how = with_a_fourth(WAKE, 0);
    let wakes = [FUTEX, with_a_third(THERE, 1), how];
    all.asks(wakes, FutexFound(1).into());
    all.waits_for_a_good_one(2);
    all.ends();

    alone("futexes::a_moved_sleeper_sleeps_on", || {
        let mut one = OneByOne::new();
        one.host.stop_the_clock();
        let (end, gaps) = one.goes_through(&all, begins, &[FIRST, SECOND]);
        let why = "a moved sleeper sleeps on until somebody wakes it";
        assert_eq!((end, gaps), (EXITED, Gaps::NONE), "{why}");
        stop(one.host)
    })
}

/// Row 14 of `SLICE4.md` section 5: a futex word lives on a private page of its own that `fork`
/// marked copy-on-write (separate from the thread-id word so `clone` does not copy it first).
/// Thread 2 loads the page into its CPU's TLB, thread 1 stores a new value (COW copy plus TLB
/// flush) and wakes, and only then does thread 2 enter `futex(WAIT, 0)`. It must read the new page
/// (`EAGAIN`) rather than sleep on the stale read-only translation.
#[test]
fn a_futex_in_a_page_that_a_fork_copies() {
    use super::threads::PRIVATELY;
    const WORD: u32 = 0x3120_0000;
    let mut all = Family::new();

    let keeper = all.here();
    all.moves(READ, [3, 1], FAR, bytes(1));
    all.ends();

    let waiter = all.here();
    all.0.push(Step::Load(WORD.into()));
    all.comes_to(SECOND);
    all.asks(
        [
            FUTEX,
            with_a_third(WORD, 0),
            with_a_fourth(WAIT | PRIVATELY, 0),
        ],
        Errno::EAGAIN.into(),
    );
    all.leaves();

    let begins = all.here();
    all.maps([WORD, PAGE as u32], 3, 0, true);
    all.0.push(Step::Store(WORD.into(), 0));
    all.pipes(OWN, 0, [3, 4]);
    all.forks(keeper, 2);
    all.adds(waiter, 3, super::threads::NUMBER);
    all.comes_to(FIRST);
    all.0.push(Step::Store(WORD.into(), 1));
    all.asks(
        [
            FUTEX,
            with_a_third(WORD, 1),
            with_a_fourth(WAKE | PRIVATELY, 0),
        ],
        FutexFound(0).into(),
    );
    all.joins(3, super::threads::NUMBER);
    all.moves(WRITE, [4, 1], WORD.into(), bytes(1));
    all.waits_for_a_good_one(2);
    all.ends();

    alone("futexes::a_futex_in_a_page_that_a_fork_copies", || {
        let mut one = OneByOne::on(linux_with(2));
        one.host.stop_the_clock();
        let (end, gaps) = one.goes_through(&all, begins, &[FIRST, SECOND]);
        assert_eq!((end, gaps), (EXITED, Gaps::NONE));
        stop(one.host)
    })
}

/// Row 14 of `SLICE4.md` section 5 (the other order): thread 2 already sleeps in `futex(WAIT, 0)`
/// on a private page of its own marked copy-on-write by `fork`. Thread 1 stores `1` (copy plus TLB
/// flush) and calls `futex(WAKE, 1)`, which must wake thread 2 and return 1.
#[test]
fn a_futex_copy_wakes_a_sleeper() {
    use super::threads::PRIVATELY;
    const WORD: u32 = 0x3130_0000;
    let mut all = Family::new();

    let keeper = all.here();
    all.moves(READ, [3, 1], FAR, bytes(1));
    all.ends();

    let waiter = all.here();
    all.asks(
        [
            FUTEX,
            with_a_third(WORD, 0),
            with_a_fourth(WAIT | PRIVATELY, 0),
        ],
        ().into(),
    );
    all.finds_at(WORD.into(), 1);
    all.leaves();

    let begins = all.here();
    all.maps([WORD, PAGE as u32], 3, 0, true);
    all.0.push(Step::Store(WORD.into(), 0));
    all.pipes(OWN, 0, [3, 4]);
    all.forks(keeper, 2);
    all.adds(waiter, 3, super::threads::NUMBER);
    all.comes_to(FIRST);
    all.0.push(Step::Store(WORD.into(), 1));
    all.asks(
        [
            FUTEX,
            with_a_third(WORD, 1),
            with_a_fourth(WAKE | PRIVATELY, 0),
        ],
        FutexFound(1).into(),
    );
    all.0.push(Step::Call([
        FUTEX,
        with_a_third(super::threads::NUMBER, 3),
        with_a_fourth(WAIT, 0),
    ]));
    all.finds_at(super::threads::NUMBER.into(), 0);
    all.moves(WRITE, [4, 1], WORD.into(), bytes(1));
    all.waits_for_a_good_one(2);
    all.ends();

    alone("futexes::a_futex_copy_wakes_a_sleeper", || {
        let mut one = OneByOne::on(linux_with(2));
        one.host.stop_the_clock();
        let (end, gaps) = one.goes_through(&all, begins, &[FIRST]);
        assert_eq!((end, gaps), (EXITED, Gaps::NONE));
        stop(one.host)
    })
}

/// Row 17 of `SLICE4.md` section 5: a waiter sleeps on a shared anonymous futex while its own
/// sibling and the parent both unmap the mapping, so the old `MemObject` is freed and its pool slot
/// is reused by a new shared anonymous mapping. Waking the new object must wake 0 waiters, and the
/// parent asserts the child was killed by signal 9 (still sleeping in `futex(WAIT, 0)`).
#[test]
fn a_shared_futex_keeps_its_object() {
    const MUNMAP: u64 = 11;
    const STATUS: u64 = OWN + 0x300;
    let mut all = Family::new();

    let unmapper = all.here();
    all.comes_to(SECOND);
    all.asks([MUNMAP, NUMBER.into(), PAGE as u64], ().into());
    all.leaves();

    let child = all.here();
    all.adds(unmapper, 3, super::threads::NUMBER);
    all.sleeps(0, ().into());
    all.leaves();

    let begins = all.here();
    all.0.push(Step::Store(STATUS, 0));
    all.shares_a_number();
    all.0.push(Step::Store(NUMBER.into(), 0));
    all.forks(child, 2);
    all.comes_to(FIRST);
    all.asks([MUNMAP, NUMBER.into(), PAGE as u64], ().into());
    // With a LIFO 128-byte slab, unmapping A pushes A's Mapping node on top of A's MemObject slot,
    // so the first remap gives A's slot to the new Mapping rather than to MemObject. Unmapping that
    // pair and mapping B swaps the order so B's MemObject gets A's exact slot (asserted below before
    // the wake).
    all.shares_a_number();
    all.asks([MUNMAP, NUMBER.into(), PAGE as u64], ().into());
    all.shares_a_number();
    all.0.push(Step::Store(NUMBER.into(), 1));
    all.comes_to(THIRD);
    all.asks(
        [FUTEX, with_a_third(NUMBER, 1), with_a_fourth(WAKE, 0)],
        FutexFound(0).into(),
    );
    all.asks([MUNMAP, NUMBER.into(), PAGE as u64], ().into());
    all.asks([KILL, 2, 9], ().into());
    all.0.push(Step::Call([WAIT4, 2, STATUS]));
    all.finds_at(STATUS, 9);
    all.ends();

    alone("futexes::a_shared_futex_keeps_its_object", || {
        let mut one = OneByOne::on(linux_with(2));
        one.host.stop_the_clock();
        [FIRST, SECOND, THIRD]
            .into_iter()
            .for_each(|at| one.host.hold(at));
        one.ran += 1;
        let program = program(&all.0, begins.0);
        launch_linux(&mut one.host, one.ran, [0; 3], &program);
        one.slow.serve(&mut one.host, |_, _| ());
        // Let child's unmapper drop child's mapping while child's main thread sleeps on A.
        one.host.let_go(SECOND);
        one.slow.serve(&mut one.host, |_, _| ());
        // Let parent unmap A (last owner), cycle once to swap the slab order, map B, and stop at
        // THIRD right before futex(WAKE).
        one.host.let_go(FIRST);
        one.slow.serve(&mut one.host, |_, _| ());
        let objects = one.host.zero_objects();
        assert_eq!(objects.len(), 3, "expected A, swap, and B: {objects:x?}");
        assert_eq!(
            objects[2], objects[0],
            "B did not reuse A's MemObject address before the wake: {objects:x?}"
        );
        one.host.let_go(THIRD);
        one.slow.serve(&mut one.host, |_, _| ());
        let &(whose, news) = one.slow.news.last().expect("the launch");
        assert_eq!(
            (whose, news),
            (one.ran, EXITED),
            "a new shared futex woke a waiter on a freed object"
        );
        stop(one.host)
    })
}

/// A key of a file's page also has its container.
#[test]
fn a_file_key_has_its_container() {
    use carrick_ladder::{hosted::launch_in, run::packed};
    use carrick_linux::Packer;
    const OPEN: u64 = 2;
    const PATH: u32 = (OWN + 0x500) as u32;

    let map_data = |all: &mut Family| {
        let word = Cursor::new(b"/data\0\0\0").take::<u64>().expect("8 bytes");
        all.0.push(Step::Store(PATH.into(), word));
        all.asks([OPEN, PATH.into(), 0], ByteCount::capped(3).into());
        let len = with_a_fourth(PAGE as u32, SHARED | FIXED);
        let there = UserVa::new(NUMBER.into()).expect("a user address").into();
        all.asks([with_a_fifth(MMAP, 3), with_a_third(NUMBER, 1), len], there);
    };

    let mut sleeper = Family::new();
    let child = sleeper.here();
    sleeper.sleeps(0, ().into());
    sleeper.ends();
    let sleeper_begins = sleeper.here();
    map_data(&mut sleeper);
    sleeper.forks(child, 2);
    // Waits for the test to send one byte on stdin after container 2 has tried to wake the child.
    sleeper.asks([READ, with_a_third(0, 1), OWN], ByteCount::capped(1).into());
    sleeper.wakes_one();
    sleeper.waits_for_a_good_one(2);
    sleeper.ends();

    let mut waker = Family::new();
    let waker_begins = waker.here();
    map_data(&mut waker);
    let how = with_a_fourth(WAKE, 0);
    waker.asks([FUTEX, with_a_third(NUMBER, 1), how], FutexFound(0).into());
    waker.ends();

    let sleeper_elf = file(&[0; PAGE], &sleeper.0, sleeper_begins.0);
    let waker_elf = file(&[0; PAGE], &waker.0, waker_begins.0);
    let data = [0u8; PAGE];
    let files = [
        File {
            path: c"/sleeper",
            ..File::unnamed(&sleeper_elf)
        },
        File {
            path: c"/waker",
            ..File::unnamed(&waker_elf)
        },
        File {
            path: c"/data",
            ..File::unnamed(&data)
        },
    ];
    let launch_sleeper = linux_files(Features::default(), &files);
    let launch_waker = linux_files(Features::default(), &[files[1], files[0], files[2]]);

    alone("futexes::a_file_key_has_its_container", || {
        let mut host = linux_with(1);
        let mut slow = Slow::new(PAGE);
        let image = packed(Packer::new(), launch_sleeper.files.clone());
        let there = host.map_image(image.file());
        launch_in(
            &mut host,
            LINUX,
            Some(&there),
            1,
            [1, 0, 0],
            &launch_sleeper.payload,
        );
        // Wait until container 1's parent blocks reading stdin and its child sleeps in FUTEX_WAIT.
        let recv = slow.keep_the_recv(&mut host);
        launch_in(
            &mut host,
            LINUX,
            Some(&there),
            2,
            [0; 3],
            &launch_waker.payload,
        );
        slow.serve(&mut host, |_, _| ());
        assert!(
            slow.news.contains(&(2, EXITED)),
            "container 2 woke nobody in container 1: {:?}",
            slow.news
        );
        host.brings(recv, b"x");
        slow.serve(&mut host, |_, _| ());
        assert!(
            slow.news.contains(&(1, EXITED)),
            "container 1 woke its own sleeper: {:?}",
            slow.news
        );
        stop(host)
    })
}

/// A private page of a file that was written and then made read-only answers EFAULT to non-private futex(2), as on Linux, while one that
/// was never written stays the file's page.
#[test]
fn a_copied_file_page_answers_efault_when_read_only() {
    let written = FAR as u32;
    let untouched = (FAR + PAGE as u64) as u32;
    let mut all = Family::new();
    let begins = all.here();
    all.0.push(Step::Store(FAR, 1));
    all.asks([MPROTECT, with_a_third(written, 1), PAGE as u64], ().into());
    all.asks(
        [MPROTECT, with_a_third(untouched, 1), PAGE as u64],
        ().into(),
    );
    all.asks(
        [FUTEX, with_a_third(written, 1), with_a_fourth(WAIT, 0)],
        Errno::EFAULT.into(),
    );
    all.asks(
        [FUTEX, with_a_third(written, 1), with_a_fourth(WAKE, 0)],
        Errno::EFAULT.into(),
    );
    all.asks(
        [FUTEX, with_a_third(untouched, 1), with_a_fourth(WAKE, 0)],
        FutexFound(0).into(),
    );
    all.ends();
    let prog = program_with(&[0; 2 * PAGE], &all.0, begins.0);
    alone(
        "futexes::a_copied_file_page_answers_efault_when_read_only",
        || {
            let mut host = linux_with(1);
            let mut slow = Slow::new(PAGE);
            launch_linux(&mut host, 1, [0; 3], &prog);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(1, EXITED)),
                "written private file page made read-only answers EFAULT"
            );
            stop(host)
        },
    )
}

/// 150 threads sleep at one number, and most of them say that only the first bit wakes them. Whoever wakes one with another bit has to pass
/// all of those. So does a move, once some have come back to the same number. Every CPU that comes to this gate waits meanwhile, so one hold
/// may look at 64 of them, and no more.
#[test]
fn a_hold_looks_at_a_few_sleepers() {
    use super::threads::{A_THREAD, GETTID, PRIVATELY, WORD, thread};
    use carrick_ladder::hosted::with_a_sixth;
    const WAIT_BITSET: u32 = 9;
    const WAKE_BITSET: u32 = 10;
    const REQUEUE: u32 = 3;
    const CROWD: u32 = 150;
    let bits = |operation: u32, value: u32, bits: u32| {
        let how = with_a_fourth(operation | PRIVATELY, 0);
        [with_a_sixth(FUTEX, bits), with_a_third(WORD, value), how]
    };
    let mut all = Family::new();
    let of_the_crowd = all.here();
    all.does(bits(WAIT_BITSET, 0, 1));
    all.leaves();
    let behind_them = all.here();
    all.asks(bits(WAIT_BITSET, 0, 2), ().into());
    all.leaves();

    let begins = all.here();
    all.0.push(Step::Store(WORD.into(), 0));
    let one_more = all.here();
    all.0.push(Step::Call(thread(A_THREAD, 0, 0)));
    all.0.push(Step::Call([GETTID, 0, 0]));
    all.0.push(Step::Until {
        back: all.here().0 - of_the_crowd.0,
        n: 1,
    });
    all.0.push(Step::Repeat {
        back: all.here().0 - one_more.0,
        times: (CROWD - 1).into(),
    });
    all.comes_to(FIRST);
    all.adds(behind_them, CROWD + 2, NUMBER + 8);
    all.comes_to(SECOND);
    all.asks(bits(WAKE_BITSET, 1, 4), FutexFound(0).into());
    all.comes_to(THIRD);
    all.asks(bits(WAKE_BITSET, 1, 2), FutexFound(1).into());
    all.comes_to(FOURTH);
    // Whoever has moved stands behind the others, at the same number.
    let how = with_a_fourth(REQUEUE | PRIVATELY, i32::MAX as u32);
    let moves = [with_a_fifth(FUTEX, WORD), with_a_third(WORD, 0), how];
    all.asks(moves, FutexFound(CROWD).into());
    all.comes_to(FIFTH);
    all.ends();

    alone("futexes::a_hold_looks_at_a_few_sleepers", || {
        let mut one = OneByOne::on(linux_with(2));
        one.host.stop_the_clock();
        let places = [FIRST, SECOND, THIRD, FOURTH, FIFTH].map(|at| (at, Ticks(0)));
        let looks = Cell::new([0; 5]);
        let (end, gaps) = one.goes_through_and_looks(&all, begins, &places, |host, at, _| {
            let mut so_far = looks.get();
            let nr = places.iter().position(|(place, _)| *place == at);
            so_far[nr.expect("one of them")] = host.take_most_looks();
            looks.set(so_far)
        });
        assert_eq!((end, gaps), (EXITED, Gaps::NONE));
        let [.., for_nobody, for_the_last, moved] = looks.get();
        let most = [for_nobody, for_the_last, moved];
        assert!(
            most.iter().all(|&most| 0 < most && most <= 64),
            "one hold looks at {most:?} sleepers"
        );
        stop(one.host)
    })
}
