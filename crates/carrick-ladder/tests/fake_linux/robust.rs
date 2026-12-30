//! Per-thread robust lists (L10) and walking them at exit and `execve` (`SLICE4.md` 4.6).
use super::execs::By;
use super::threads::TGKILL;
use super::*;

const FUTEX: u64 = 202;
const WAIT: u32 = 0;
const WAKE: u32 = 1;
const PRIVATELY: u32 = 128;

const FUTEX_WAITERS: u64 = 1 << 31;
const FUTEX_OWNER_DIED: u64 = 1 << 30;
const FUTEX_ROBUST_LIST_ENTRY_PI: u64 = 1;
const HEAD_LEN: u64 = 24;
const WORD_OFFSET: u64 = 8;

const THIRD: u64 = SECOND + 8;
const FOURTH: u64 = THIRD + 8;
const FIFTH: u64 = FOURTH + 8;
const SIXTH: u64 = FIFTH + 8;

/// Shared scratch pages for robust list heads and locks.
const AREA: u32 = 0x3000_0000;
const RO_PAGE: u32 = 0x3001_0000;
const NUMBER: u32 = GIVES;
const OUT: u32 = GIVES + 0x80;

fn futex(number: u32, operation: u32, value: u32) -> [u64; 3] {
    [
        FUTEX,
        with_a_third(number, value),
        with_a_fourth(operation, 0),
    ]
}
fn so_many(woken: u32) -> Answer {
    ByteCount::capped(woken as usize).into()
}
fn get_list_at(who: u32, out: u32) -> [u64; 3] {
    [GET_ROBUST_LIST, with_a_third(who, out + 8), out.into()]
}
fn get_list(who: u32) -> [u64; 3] {
    get_list_at(who, OUT)
}

/// Each thread in a process has its own robust list head (L10): setting one in thread 2 does not
/// overwrite thread 1's, a new thread starts with 0, and `get_robust_list` returns the named
/// thread's list (still subject to dumpability across processes).
#[test]
fn each_thread_has_its_own_robust_list() {
    const LIST_A: u64 = 0x1000;
    const LIST_B: u64 = 0x2000;
    const PR_SET_DUMPABLE: u64 = 4;
    let num3 = NUMBER + 0x20;
    let (out1, out2, out3) = (OUT, OUT + 0x20, OUT + 0x40);
    let mut all = Family::new();

    // Third thread (`tid = 4` of child process `pid = 2`): never sets a list, must see 0.
    let third = all.here();
    all.does(get_list_at(0, out3));
    all.finds_at(out3.into(), 0);
    all.finds_at((out3 + 8).into(), HEAD_LEN);
    all.comes_to(FOURTH);
    all.leaves();

    // Second thread (`tid = 3` of child process `pid = 2`): sets LIST_B.
    let second = all.here();
    all.does(get_list_at(0, out2));
    all.finds_at(out2.into(), 0);
    all.does([SET_ROBUST_LIST, LIST_B, HEAD_LEN]);
    all.comes_to(FIRST);
    all.does(get_list_at(0, out2));
    all.finds_at(out2.into(), LIST_B);
    all.does(get_list_at(2, out2));
    all.finds_at(out2.into(), LIST_A);
    all.does(get_list_at(3, out2));
    all.finds_at(out2.into(), LIST_B);
    all.comes_to(THIRD);
    all.leaves();

    // Child's first thread (`pid = 2`, `tid = 2`): sets LIST_A.
    let child = all.here();
    all.does([SET_ROBUST_LIST, LIST_A, HEAD_LEN]);
    all.adds(second, 3, NUMBER);
    all.comes_to(SECOND);
    // Verify thread 1 still has LIST_A and sees thread 2's LIST_B.
    all.does(get_list_at(0, out1));
    all.finds_at(out1.into(), LIST_A);
    all.does(get_list_at(3, out1));
    all.finds_at(out1.into(), LIST_B);
    // Spawn a third thread while both LIST_A and LIST_B are set: it must start with 0.
    all.adds(third, 4, num3);
    all.joins(4, num3);
    all.finds_at(num3.into(), 0);
    // Make process non-dumpable; own threads can still read each other.
    all.does([PRCTL, PR_SET_DUMPABLE, 0]);
    all.does(get_list_at(3, out1));
    all.finds_at(out1.into(), LIST_B);
    all.joins(3, NUMBER);
    all.finds_at(NUMBER.into(), 0);
    // `clear_tid` wakes `joins` before `member.thread_goes` removes thread 3 from `known.people`.
    // Wait until the machine is idle again after releasing `THIRD` so thread 3's number is gone.
    all.comes_to(SIXTH);
    // After thread 3 leaves, its number is ESRCH and thread 2 still has LIST_A.
    all.asks(get_list_at(3, out1), Errno::ESRCH.into());
    all.does(get_list_at(0, out1));
    all.finds_at(out1.into(), LIST_A);
    all.ends();

    // Parent (`pid = 1`).
    let begins = all.here();
    all.forks(child, 2);
    all.comes_to(FIFTH);
    all.does(get_list(2));
    all.finds_at(OUT.into(), LIST_A);
    all.does(get_list(3));
    all.finds_at(OUT.into(), LIST_B);
    all.waits_for_a_good_one(2);
    all.ends();

    alone("robust::each_thread_has_its_own_robust_list", || {
        let mut one = OneByOne::on(linux_with(3));
        let (end, gaps) =
            one.goes_through(&all, begins, &[FIRST, FIFTH, SECOND, FOURTH, THIRD, SIXTH]);
        assert_eq!(end, EXITED, "each thread keeps its own robust list");
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}

/// When a thread leaves, its robust list marks owned locks `FUTEX_OWNER_DIED` (preserving
/// `FUTEX_WAITERS`), wakes one non-private sleeper, handles the `pending` entry (including the
/// unlocked-before-wake case), leaves strangers' locks untouched, marks PI entries without
/// waking, and does not wake `FUTEX_PRIVATE_FLAG` sleepers.
#[test]
fn a_robust_list_marks_locks_and_wakes_a_sleeper() {
    let head = u64::from(AREA);
    let lock = |i: u64| head + 0x40 + i * 0x10;
    let word = |i: u64| lock(i) + WORD_OFFSET;

    let mut all = Family::new();
    // Second thread (`tid = 2`): owns lock 0 (with FUTEX_WAITERS), lock 1 (no waiters),
    // lock 2 (pending, with FUTEX_WAITERS), lock 3 (owned by tid 99), lock 4 (PI bit + waiters).
    let owner = all.here();
    all.0.push(Step::Store(head, lock(0)));
    all.0.push(Step::Store(head + 8, WORD_OFFSET));
    all.0.push(Step::Store(head + 16, lock(2)));
    all.0.push(Step::Store(lock(0), lock(1)));
    all.0.push(Step::Store(word(0), 2 | FUTEX_WAITERS));
    all.0.push(Step::Store(lock(1), lock(3)));
    all.0.push(Step::Store(word(1), 2));
    all.0.push(Step::Store(lock(2), head));
    all.0.push(Step::Store(word(2), 2 | FUTEX_WAITERS));
    all.0
        .push(Step::Store(lock(3), lock(4) | FUTEX_ROBUST_LIST_ENTRY_PI));
    all.0.push(Step::Store(word(3), 99));
    all.0.push(Step::Store(lock(4), head));
    all.0.push(Step::Store(word(4), 2 | FUTEX_WAITERS));
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.comes_to(FIRST);
    all.leaves();

    // Third thread (`tid = 3`): sleeps with FUTEX_PRIVATE_FLAG on lock 0; must NOT be woken by farewell.
    let private_sleeper = all.here();
    all.does(futex(
        word(0) as u32,
        WAIT | PRIVATELY,
        (2 | FUTEX_WAITERS) as u32,
    ));
    all.comes_to(THIRD);
    all.leaves();

    // Fourth thread (`tid = 4`): unlocked pending lock 5 (word == 0) and died before waking sleeper.
    let given_back_owner = all.here();
    all.0.push(Step::Store(head, head));
    all.0.push(Step::Store(head + 8, WORD_OFFSET));
    all.0.push(Step::Store(head + 16, lock(5)));
    all.0.push(Step::Store(word(5), 0));
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.comes_to(FOURTH);
    all.leaves();

    // First thread (`tid = 1`): maps AREA, spawns owner and private sleeper, sleeps non-private on lock 0.
    let begins = all.here();
    let there = UserVa::new(head).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(AREA, 3), len], there.into());
    all.adds(owner, 2, NUMBER);
    all.comes_to(SECOND);
    let num3 = NUMBER + 0x20;
    all.adds(private_sleeper, 3, num3);
    all.does(futex(word(0) as u32, WAIT, (2 | FUTEX_WAITERS) as u32));
    // Woken by owner's robust list walk! Wait for owner to finish walking the rest of its list
    // and clear `NUMBER` (may return 0 if still 2, or EAGAIN if already 0).
    all.0.push(Step::Call(futex(NUMBER, WAIT, 2)));
    all.finds_at(NUMBER.into(), 0);
    all.finds_at(word(0), FUTEX_OWNER_DIED | FUTEX_WAITERS);
    all.finds_at(word(1), FUTEX_OWNER_DIED);
    all.finds_at(word(2), FUTEX_OWNER_DIED | FUTEX_WAITERS);
    all.finds_at(word(3), 99);
    all.finds_at(word(4), FUTEX_OWNER_DIED | FUTEX_WAITERS);
    // Private sleeper must still be asleep until we wake it privately.
    all.asks(futex(word(0) as u32, WAKE | PRIVATELY, 1), so_many(1));
    all.joins(3, num3);
    all.finds_at(num3.into(), 0);
    // Test unlocked pending lock wake (`given_back`): wait for tid 4 to set up word(5) == 0, then sleep.
    let num4 = NUMBER + 0x40;
    all.adds(given_back_owner, 4, num4);
    all.comes_to(FIFTH);
    all.does(futex(word(5) as u32, WAIT, 0));
    all.finds_at(word(5), 0);
    all.ends();

    alone(
        "robust::a_robust_list_marks_locks_and_wakes_a_sleeper",
        || {
            let mut one = OneByOne::on(linux_with(3));
            let (end, gaps) =
                one.goes_through(&all, begins, &[SECOND, FIRST, THIRD, FIFTH, FOURTH]);
            assert_eq!(end, EXITED, "robust list marks locks and wakes sleeper");
            assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
            stop(one.host)
        },
    )
}

/// Walking the robust list happens BEFORE `CLONE_CHILD_CLEARTID` zeroes the thread's number.
/// Holding the exiting thread at `NUMBER` (its clear-tid write) lets thread 1 inspect the lock
/// word at that exact moment and verify `FUTEX_OWNER_DIED` is already set.
#[test]
fn a_robust_list_runs_before_clear_tid() {
    let head = u64::from(AREA);
    let lock0 = head + 0x40;
    let word0 = lock0 + WORD_OFFSET;
    let mut all = Family::new();

    let owner = all.here();
    all.0.push(Step::Store(head, lock0));
    all.0.push(Step::Store(head + 8, WORD_OFFSET));
    all.0.push(Step::Store(head + 16, 0));
    all.0.push(Step::Store(lock0, head));
    all.0.push(Step::Store(word0, 2));
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.leaves();

    let begins = all.here();
    let there = UserVa::new(head).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(AREA, 3), len], there.into());
    all.adds(owner, 2, NUMBER);
    // Held at FIRST until owner is paused at its clear-tid write (`NUMBER`).
    all.comes_to(FIRST);
    all.finds_at(word0, FUTEX_OWNER_DIED);
    all.ends();

    alone("robust::a_robust_list_runs_before_clear_tid", || {
        let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
        let word = u64::from(NUMBER);
        host.hold(FIRST);
        // First hold of `NUMBER` catches `clone`'s initial store of 2.
        host.hold(word);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, word);
        // Only that store goes on. The hold stays, and catches `clear_tid` during `owner`'s exit.
        host.let_one_pass(word);
        slow.serve(&mut host, |_, _| ());
        let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        held.sort();
        assert_eq!(held, [word, FIRST], "owner reached clear_tid");
        // Release thread 1 while owner is still held at `clear_tid`: lock0 must ALREADY be marked!
        // It has looked before `owner` goes on, or `owner` could still mark it in time.
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        host.let_go(word);
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(
            last,
            Some(&(1, EXITED)),
            "robust list was marked before clear-tid"
        );
        stop(host)
    })
}

/// `execve` walks the robust list in the old memory before switching spaces and clears the
/// robust list head for the new program.
#[test]
fn a_robust_list_walks_on_execve() {
    let head = u64::from(AREA);
    let lock0 = head + 0x40;
    let word0 = lock0 + WORD_OFFSET;

    let mut next = Family::new();
    let starts = next.here();
    next.does(get_list(0));
    next.finds_at(OUT.into(), 0);
    next.ends();

    let mut old = Family::new();
    let child = old.here();
    old.0.push(Step::Store(head, lock0));
    old.0.push(Step::Store(head + 8, WORD_OFFSET));
    old.0.push(Step::Store(head + 16, 0));
    old.0.push(Step::Store(lock0, head));
    old.0.push(Step::Store(word0, 2 | FUTEX_WAITERS));
    old.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    old.comes_to(FIRST);
    old.does([EXECVE, FAR, 0]);

    let begins = old.here();
    let there = UserVa::new(head).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    old.asks([MMAP, with_a_third(AREA, 3), len], there.into());
    old.forks(child, 2);
    old.comes_to(SECOND);
    old.does(futex(word0 as u32, WAIT, (2 | FUTEX_WAITERS) as u32));
    old.finds_at(word0, FUTEX_OWNER_DIED | FUTEX_WAITERS);
    old.waits_for_a_good_one(2);
    old.ends();

    let first = file(b"/other\0", &old.0, begins.0);
    let other = file(b"", &next.0, starts.0);
    let other = File {
        path: c"/other",
        ..File::unnamed(&other)
    };
    let image = linux_files(Features::default(), &[File::unnamed(&first), other]);
    alone("robust::a_robust_list_walks_on_execve", || {
        let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(SECOND);
        launch_linux(&mut host, 1, [0; 3], &image);
        slow.serve(&mut host, |_, _| ());
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "execve walks robust list");
        stop(host)
    })
}

/// Broken, read-only, unaligned, negative-offset, duplicate-pending, and circular robust lists all
/// terminate cleanly and match Linux's `robust_ends-lists` behavior.
#[test]
fn a_broken_or_looping_robust_list_ends() {
    let head = u64::from(AREA);
    let lock = |i: u64| head + 0x40 + i * 0x10;
    let word = |i: u64| lock(i) + WORD_OFFSET;
    let ro = u64::from(RO_PAGE);

    let mut all = Family::new();
    // 1. Bad head addresses (0, unmapped, kernel) exit cleanly.
    let bad_heads = [0u64, 0x2000_0000, 0xffff_8000_0000_0000];
    let mut bad_starts = Vec::new();
    for bad in bad_heads {
        let s = all.here();
        all.does([SET_ROBUST_LIST, bad, HEAD_LEN]);
        all.ends();
        bad_starts.push(s);
    }

    // 2. Circular list of 3 locks: all 3 marked, terminates at 2,048 entries.
    let circle = all.here();
    all.0.push(Step::Store(head, lock(0)));
    all.0.push(Step::Store(head + 8, WORD_OFFSET));
    all.0.push(Step::Store(head + 16, 0));
    all.0.push(Step::Store(lock(0), lock(1)));
    all.0.push(Step::Store(word(0), 5));
    all.0.push(Step::Store(lock(1), lock(2)));
    all.0.push(Step::Store(word(1), 5));
    all.0.push(Step::Store(lock(2), lock(0)));
    all.0.push(Step::Store(word(2), 5));
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.ends();

    // 3. Bad `next` pointer after lock 0: marks lock 0, stops, does NOT mark pending lock 2.
    let bad_next = all.here();
    all.0.push(Step::Store(head, lock(0)));
    all.0.push(Step::Store(head + 8, WORD_OFFSET));
    all.0.push(Step::Store(head + 16, lock(2)));
    all.0.push(Step::Store(lock(0), 0x2000_0000));
    all.0.push(Step::Store(word(0), 6));
    all.0.push(Step::Store(word(2), 6));
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.ends();

    // 4. Read-only lock page mid-list: marks lock 0, faults on ro lock, skips lock 1 and pending lock 2.
    let ro_child = all.here();
    all.0.push(Step::Store(head, lock(0)));
    all.0.push(Step::Store(head + 8, WORD_OFFSET));
    all.0.push(Step::Store(head + 16, lock(2)));
    all.0.push(Step::Store(lock(0), ro));
    all.0.push(Step::Store(word(0), 7));
    all.0.push(Step::Store(ro, lock(1)));
    all.0.push(Step::Store(ro + WORD_OFFSET, 7));
    all.0.push(Step::Store(lock(1), head));
    all.0.push(Step::Store(word(1), 7));
    all.0.push(Step::Store(word(2), 7));
    all.asks([MPROTECT, with_a_third(RO_PAGE, 1), PAGE as u64], ().into());
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.ends();

    // 5. Negative offset + lock in both list and pending.
    let neg_child = all.here();
    all.0.push(Step::Store(head, lock(1)));
    all.0.push(Step::Store(head + 8, (-8i64) as u64));
    all.0.push(Step::Store(head + 16, lock(1)));
    all.0.push(Step::Store(lock(1), head));
    all.0.push(Step::Store(lock(1) - 8, 8));
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.ends();

    // 6. Unaligned offset: leaves lock untouched.
    let odd_child = all.here();
    all.0.push(Step::Store(head, lock(0)));
    all.0.push(Step::Store(head + 8, WORD_OFFSET + 1));
    all.0.push(Step::Store(head + 16, 0));
    all.0.push(Step::Store(lock(0), head));
    all.0.push(Step::Store(word(0), 9));
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.ends();

    let begins = all.here();
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks(
        [MMAP, with_a_third(AREA, 3), len],
        UserVa::new(head).unwrap().into(),
    );
    all.asks(
        [MMAP, with_a_third(RO_PAGE, 3), len],
        UserVa::new(ro).unwrap().into(),
    );
    for (idx, start) in bad_starts.into_iter().enumerate() {
        let pid = 2 + idx as u32;
        all.forks(start, pid);
        all.waits_for_a_good_one(pid);
    }
    all.forks(circle, 5);
    all.waits_for_a_good_one(5);
    all.finds_at(word(0), FUTEX_OWNER_DIED);
    all.finds_at(word(1), FUTEX_OWNER_DIED);
    all.finds_at(word(2), FUTEX_OWNER_DIED);

    all.forks(bad_next, 6);
    all.waits_for_a_good_one(6);
    all.finds_at(word(0), FUTEX_OWNER_DIED);
    all.finds_at(word(2), 6);

    all.forks(ro_child, 7);
    all.waits_for_a_good_one(7);
    all.finds_at(word(0), FUTEX_OWNER_DIED);
    all.finds_at(ro + WORD_OFFSET, 7);
    all.finds_at(word(1), 7);
    all.finds_at(word(2), 7);

    all.forks(neg_child, 8);
    all.waits_for_a_good_one(8);
    all.finds_at(lock(1) - 8, FUTEX_OWNER_DIED);

    all.forks(odd_child, 9);
    all.waits_for_a_good_one(9);
    all.finds_at(word(0), 9);

    all.ends();

    alone("robust::a_broken_or_looping_robust_list_ends", || {
        let mut one = OneByOne::on(linux_with(1));
        let copies_before = one.host.counts()[Count::Copy as usize];
        let (end, gaps) = one.goes_through(&all, begins, &[]);
        let copies = one.host.counts()[Count::Copy as usize] - copies_before;
        assert_eq!(end, EXITED, "broken or looping robust list ends");
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        // Exact copies across the run: 1 head + 2,048 entries for the 3-lock circle, plus the
        // other valid/broken lists, launch, and wait4 status writes (total 2,078). Walking past
        // ROBUST_LIST_LIMIT (or copying records twice) increases this exact count.
        assert_eq!(
            copies, 2078,
            "circular robust list stops at 2048 entries (one copy per record)"
        );
        stop(one.host)
    })
}

/// Real Linux (`robust_next`, both CPUs): when a dying thread's robust list entry has an
/// unreadable `next` pointer (`PROT_NONE`, unmapped, or straddling into an unmapped page) while
/// the entry's futex word (`entry + offset`) is still writable, the entry's own word IS marked
/// `FUTEX_OWNER_DIED` and the walk then stops without marking `pending`.
#[test]
fn an_entry_with_unreadable_next_marks_its_lock_and_stops() {
    const EXIT: u64 = 60;
    let base = u64::from(AREA);
    let page2 = AREA + PAGE as u32;
    let head = base + 0x40;
    let pending_word = base + 0x140;
    let writable_entry = base + 0x200;

    let mut all = Family::new();
    let bad_entry = all.here().0;
    all.0.push(Step::Call([EXIT, 10, 0]));
    let bad_pending = all.here().0;
    all.0.push(Step::Call([EXIT, 20, 0]));
    let expect_at = |all: &mut Family, at: u64, want: u64, wrong: u64| {
        all.0.push(Step::Load(at));
        let back = all.here().0 - wrong;
        all.0.push(Step::Until { back, n: want });
    };

    #[derive(Clone, Copy)]
    enum Second {
        Writable,
        ProtNone,
        Unmapped,
    }
    let cases = [
        (2u32, Second::Writable, writable_entry, -8i64),
        (3u32, Second::ProtNone, u64::from(page2), -8i64),
        (4u32, Second::Unmapped, u64::from(page2), -8i64),
        (5u32, Second::Unmapped, u64::from(page2) - 4, -12i64),
    ];
    let mut children = Vec::new();
    for (pid, kind, entry, offset) in cases {
        let word = (entry as i64 + offset) as u64;
        let pending_entry = (pending_word as i64 - offset) as u64;
        let start = all.here();
        if matches!(kind, Second::Writable) {
            all.0.push(Step::Store(entry, head));
        }
        all.0.push(Step::Store(word, u64::from(pid)));
        all.0.push(Step::Store(pending_word, u64::from(pid)));
        all.0.push(Step::Store(head, entry));
        all.0.push(Step::Store(head + 8, offset as u64));
        all.0.push(Step::Store(head + 16, pending_entry));
        all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
        match kind {
            Second::Writable => {}
            Second::ProtNone => {
                all.asks([MPROTECT, with_a_third(page2, 0), PAGE as u64], ().into());
            }
            Second::Unmapped => {
                all.asks([MUNMAP, u64::from(page2), PAGE as u64], ().into());
            }
        }
        all.ends();
        children.push((pid, kind, word, start));
    }

    let begins = all.here();
    let len = with_a_fourth(2 * PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks(
        [MMAP, with_a_third(AREA, 3), len],
        UserVa::new(base).expect("a user address").into(),
    );
    for (pid, kind, word, start) in children {
        all.forks(start, pid);
        all.waits_for_a_good_one(pid);
        expect_at(&mut all, word, FUTEX_OWNER_DIED, bad_entry);
        let want_pending = match kind {
            Second::Writable => FUTEX_OWNER_DIED,
            Second::ProtNone | Second::Unmapped => u64::from(pid),
        };
        expect_at(&mut all, pending_word, want_pending, bad_pending);
    }
    all.ends();

    alone(
        "robust::an_entry_with_unreadable_next_marks_its_lock_and_stops",
        || {
            let mut one = OneByOne::on(linux_with(1));
            let (end, gaps) = one.goes_through(&all, begins, &[]);
            assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
            assert_ne!(
                end,
                News::Ended(End {
                    how: How::Exited,
                    code: 10,
                }),
                "entry lock with unreadable next is marked FUTEX_OWNER_DIED"
            );
            assert_ne!(
                end,
                News::Ended(End {
                    how: How::Exited,
                    code: 20,
                }),
                "pending lock after unreadable next stays unmarked"
            );
            assert_eq!(end, EXITED, "all robust_next cases match Linux");
            stop(one.host)
        },
    )
}

/// Whoever leaves owns lock A and lock B. Who is woken for A takes it over and puts it into a list of its own, as every robust
/// `pthread_mutex_t` does. Lock B must still be marked.
///
/// The owner is held as it's about to read where its list goes on behind A. If it had marked A before that, the next owner puts A into its own
/// list now. The entries are in another page than the locks, and the memory has lost its first page before the fork.
#[test]
fn the_next_owner_relinks_the_entry() {
    let lost = u64::from(AREA);
    let head = lost + PAGE as u64;
    let page2 = head + PAGE as u64;
    let offset = (0u64).wrapping_sub(PAGE as u64);
    let (a, b) = (page2 + 0x40, page2 + 0x80);
    let (word_a, word_b) = (head + 0x40, head + 0x80);
    let its_head = head + 0x200;
    let mut all = Family::new();
    let owner = all.here();
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.comes_to(FIRST);
    all.0.push(Step::Call([EXIT_GROUP, 5, 0]));
    let begins = all.here();
    let there = UserVa::new(lost).expect("a user address");
    let len = with_a_fourth(3 * PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(AREA, 3), len], there.into());
    for (at, what) in [
        (head, a),
        (head + 8, offset),
        (head + 16, 0),
        (a, b),
        (b, head),
        (word_a, 2 | FUTEX_WAITERS),
        (word_b, 2 | FUTEX_WAITERS),
        (its_head, its_head),
    ] {
        all.0.push(Step::Store(at, what))
    }
    all.asks([MUNMAP, lost, PAGE as u64], ().into());
    all.forks(owner, 2);
    all.does(futex(word_a as u32, WAIT, (2 | FUTEX_WAITERS) as u32));
    all.finds_at(word_a, FUTEX_OWNER_DIED | FUTEX_WAITERS);
    all.comes_to(SECOND);
    // It has lock A now, and puts it into its own list.
    all.0.push(Step::Store(word_a, 1));
    all.0.push(Step::Store(a, its_head));
    all.0.push(Step::Call(futex(
        word_b as u32,
        WAIT,
        (2 | FUTEX_WAITERS) as u32,
    )));
    all.finds_at(word_b, FUTEX_OWNER_DIED | FUTEX_WAITERS);
    all.waits_for_one_that(2, 5 << 8);
    all.ends();
    alone("robust::the_next_owner_relinks_the_entry", || {
        let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(SECOND);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.hold(a);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        assert!(
            held.iter().any(|(_, at)| *at == a),
            "the owner is about to read where its list goes on: {held:?}"
        );
        // If the next owner is awake already, it goes first.
        host.hold_nobody_else(a);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        host.let_go(a);
        slow.serve(&mut host, |_, _| ());
        let &(_, news) = slow.news.last().expect("the launch");
        assert_eq!(
            news, EXITED,
            "lock B was never marked: its waiter sleeps for ever ({:?})",
            slow.news
        );
        stop(host)
    })
}

/// The mark comes before the wake. Whoever is woken looks at the word again, and sleeps again if it isn't marked. The word is in a page
/// that a first fork has left to be copied, and a test holds a second one. So the owner reads the word at once, but its mark has to wait for that fork.
#[test]
fn the_mark_comes_before_the_wake() {
    let head = FAR;
    let a = head + 0x40;
    let word = a + WORD_OFFSET;
    let num_sleeper = NUMBER + 0x20;
    let mut all = Family::new();
    let copy = all.here();
    all.ends();
    let sleeper = all.here();
    let waits = futex(word as u32, WAIT, (3 | FUTEX_WAITERS) as u32);
    all.does(waits);
    all.0.push(Step::Call(waits));
    all.finds_at(word, FUTEX_OWNER_DIED | FUTEX_WAITERS);
    all.leaves();
    let owner = all.here();
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.comes_to(FIRST);
    all.leaves();
    let begins = all.here();
    for (at, what) in [
        (head, a),
        (head + 8, WORD_OFFSET),
        (head + 16, 0),
        (a, head),
        (word, 3 | FUTEX_WAITERS),
    ] {
        all.0.push(Step::Store(at, what))
    }
    super::very_many_mappings(&mut all, 100);
    all.adds(sleeper, 2, num_sleeper);
    all.adds(owner, 3, NUMBER);
    all.forks(copy, 4);
    all.comes_to(SECOND);
    all.forks(copy, 5);
    all.0.push(Step::Call(futex(num_sleeper, WAIT, 2)));
    all.finds_at(num_sleeper.into(), 0);
    all.waits_for_a_good_one(4);
    all.waits_for_a_good_one(5);
    all.ends();
    alone("robust::the_mark_comes_before_the_wake", || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        let sorted = |h: &Host| {
            let mut v: Vec<_> = h.held().into_iter().map(|(_, at)| at).collect();
            v.sort();
            v
        };
        host.hold(FIRST);
        host.hold(SECOND);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(sorted(&host), vec![FIRST, SECOND], "before the fork");
        host.hold(Host::IN_FORK);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(sorted(&host), vec![FIRST, Host::IN_FORK], "in the fork");
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(sorted(&host), vec![Host::IN_FORK], "the mark waits");
        host.let_go(Host::IN_FORK);
        slow.serve(&mut host, |_, _| ());
        let &(_, news) = slow.news.last().expect("the launch");
        assert_eq!(
            news, EXITED,
            "woken before the mark, it sleeps for ever: {:?}",
            slow.news
        );
        stop(host)
    })
}

/// If a lock in the robust list requires a page copy when memory is exhausted, the process is
/// killed (`OutOfMemory`) AND the walk still continues to later locks whose pages are already
/// mapped (such as a shared-memory lock).
#[test]
fn a_robust_list_goes_on_without_memory() {
    let head = u64::from(AREA);
    let lock1 = head + 0x40;
    let word1 = lock1 + WORD_OFFSET;
    // `FAR` is on a private page written by parent before fork, so child sees it as read-only COW.
    let lock0 = FAR;
    let word0 = lock0 + WORD_OFFSET;

    let mut all = Family::new();
    // Second thread (`tid = 3` of child `pid = 2`): holds lock0 (COW) and lock1 (shared), leaves on OOM.
    let second = all.here();
    all.0.push(Step::Store(head, lock0));
    all.0.push(Step::Store(head + 8, WORD_OFFSET));
    all.0.push(Step::Store(head + 16, 0));
    all.0.push(Step::Store(lock1, head));
    all.0.push(Step::Store(word1, 3));
    all.finds_at(word0, 3);
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.comes_to(SECOND);
    all.leaves();

    let child = all.here();
    all.has_the_most();
    all.comes_to(FIRST);
    all.adds(second, 3, NUMBER);
    all.joins(3, NUMBER);
    all.ends();

    let begins = all.here();
    let there = UserVa::new(head).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(AREA, 3), len], there.into());
    // Prepare lock0 on parent's private COW page so tid 3 can read lock0.next without allocating,
    // but CAS-ing lock0.word requires a COW frame.
    all.0.push(Step::Store(lock0, lock1));
    all.0.push(Step::Store(word0, 3));
    all.forks(child, 2);
    all.waits_for_one_that(2, SIGKILL);
    all.finds_at(word1, FUTEX_OWNER_DIED);
    all.ends();

    alone("robust::a_robust_list_goes_on_without_memory", || {
        without_memory_from(SECOND, &program(&all.0, begins.0))
    })
}

/// A child leaves that hasn't touched its list since the fork, and not the lock that it shares with its parent either. Their pages are there,
/// and only the child has no page tables for them. There is no memory for those, and it takes none: the lock is marked, and the child ends as
/// it wanted to.
///
/// The list is far from all else, so it needs tables of its own. The lock's memory has lost its first page before the fork.
fn leaves_what_is_there(name: &str, head: u32) {
    let first_page = head & !(PAGE as u32 - 1);
    let head = u64::from(head);
    let lock = u64::from(AREA) + PAGE as u64;
    let word = lock + WORD_OFFSET;
    let mut all = Family::new();
    let child = all.here();
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.comes_to(FIRST);
    all.comes_to(SECOND);
    all.ends();

    let begins = all.here();
    all.maps([first_page, 2 * PAGE as u32], 3, 0, true);
    let there = UserVa::new(AREA.into()).expect("a user address");
    let len = with_a_fourth(2 * PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(AREA, 3), len], there.into());
    // Whoever takes this page for the lock's finds that it's nobody's.
    all.0.push(Step::Store(AREA.into(), head));
    all.0.push(Step::Store(u64::from(AREA) + WORD_OFFSET, 0));
    all.0.push(Step::Store(head, lock));
    all.0.push(Step::Store(head + 8, WORD_OFFSET));
    all.0.push(Step::Store(head + 16, 0));
    all.0.push(Step::Store(lock, head));
    all.0.push(Step::Store(word, 2));
    all.asks([MUNMAP, AREA.into(), PAGE as u64], ().into());
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    all.finds_at(word, FUTEX_OWNER_DIED);
    all.ends();

    alone(name, || {
        without_memory_from(SECOND, &program(&all.0, begins.0))
    })
}
#[test]
fn a_mark_takes_no_memory_if_the_page_is_there() {
    leaves_what_is_there(
        "robust::a_mark_takes_no_memory_if_the_page_is_there",
        0x5000_0000,
    )
}
/// The list's record begins 8 bytes before the end of a page.
#[test]
fn a_list_across_two_pages_takes_no_memory() {
    leaves_what_is_there(
        "robust::a_list_across_two_pages_takes_no_memory",
        0x5000_0000 + PAGE as u32 - 8,
    )
}

/// A child wants a page, there is none, and its memory ends. It has a lock that it shares with its parent, and hasn't touched it since the fork. That page is
/// there, so the lock is marked all the same.
#[test]
fn a_refused_program_marks_what_is_there() {
    const OTHER: u32 = 0x6000_0000;
    let head = u64::from(AREA);
    let lock = head + 0x40;
    let word = lock + WORD_OFFSET;
    let mut all = Family::new();
    let child = all.here();
    all.has_the_most();
    all.maps([OTHER, PAGE as u32], 3, 0, true);
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.comes_to(FIRST);
    all.comes_to(SECOND);
    all.0.push(Step::Store(OTHER.into(), 1));
    all.ends();
    let begins = all.here();
    let there = UserVa::new(head).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(AREA, 3), len], there.into());
    for (at, what) in [
        (head, lock),
        (head + 8, WORD_OFFSET),
        (head + 16, 0),
        (lock, head),
        (word, 2),
    ] {
        all.0.push(Step::Store(at, what))
    }
    all.forks(child, 2);
    all.waits_for_one_that(2, SIGKILL);
    all.finds_at(word, FUTEX_OWNER_DIED);
    all.ends();
    alone("robust::a_refused_program_marks_what_is_there", || {
        without_memory_from(SECOND, &program(&all.0, begins.0))
    })
}

/// A program that was refused memory reads its list without asking for more.
#[test]
fn a_refused_program_reads_its_list_without_asking_for_memory() {
    const LIST: u32 = 0x5000_0000;
    const OTHER: u32 = 0x6000_0000;
    let mut all = Family::new();
    let child = all.here();
    all.has_the_most();
    for at in [LIST, OTHER] {
        all.maps([at, PAGE as u32], 3, 0, true)
    }
    all.does([SET_ROBUST_LIST, LIST.into(), HEAD_LEN]);
    all.comes_to(FIRST);
    all.comes_to(SECOND);
    all.0.push(Step::Store(OTHER.into(), 1));
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.waits_for_one_that(2, SIGKILL);
    all.ends();
    alone(
        "robust::a_refused_program_reads_its_list_without_asking_for_memory",
        || without_memory_from(SECOND, &program(&all.0, begins.0)),
    )
}

/// An owner killed by a signal (`SIGKILL`) still walks its robust list, marks its lock
/// `FUTEX_OWNER_DIED | FUTEX_WAITERS`, and wakes a sleeper in another process.
#[test]
fn a_killed_owner_marks_its_lock() {
    let head = u64::from(AREA);
    let lock0 = head + 0x40;
    let word0 = lock0 + WORD_OFFSET;
    let mut all = Family::new();

    // Child (`pid = 2`): sets up lock0, registers robust list, waits at FIRST to be killed.
    let child = all.here();
    all.0.push(Step::Store(head, lock0));
    all.0.push(Step::Store(head + 8, WORD_OFFSET));
    all.0.push(Step::Store(head + 16, 0));
    all.0.push(Step::Store(lock0, head));
    all.0.push(Step::Store(word0, 2 | FUTEX_WAITERS));
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.comes_to(FIRST);
    all.does(futex(word0 as u32, WAIT, (2 | FUTEX_WAITERS) as u32));
    all.ends();

    // Sibling thread in parent (`tid = 3`): waits at THIRD, then kills child 2 with SIGKILL.
    let killer = all.here();
    all.comes_to(THIRD);
    all.does([KILL, 2, SIGKILL]);
    all.leaves();

    // Parent (`pid = 1`): maps shared AREA, forks child, spawns killer, sleeps on lock0.
    let begins = all.here();
    let there = UserVa::new(head).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(AREA, 3), len], there.into());
    all.forks(child, 2);
    all.comes_to(SECOND);
    all.adds(killer, 3, NUMBER);
    all.does(futex(word0 as u32, WAIT, (2 | FUTEX_WAITERS) as u32));
    all.finds_at(word0, FUTEX_OWNER_DIED | FUTEX_WAITERS);
    all.waits_for_one_that(2, SIGKILL);
    all.0.push(Step::Call(futex(NUMBER, WAIT, 3)));
    all.finds_at(NUMBER.into(), 0);
    all.ends();

    alone("robust::a_killed_owner_marks_its_lock", || {
        let mut one = OneByOne::on(linux_with(3));
        let (end, gaps) = one.goes_through(&all, begins, &[SECOND, FIRST, THIRD]);
        assert_eq!(end, EXITED, "killed owner marks lock and wakes sleeper");
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}

/// An owner killed by a memory fault (`SIGSEGV`) still walks its robust list, marks its lock
/// `FUTEX_OWNER_DIED | FUTEX_WAITERS`, and wakes a sleeper in another process.
#[test]
fn a_faulting_owner_marks_its_lock() {
    const SIGSEGV: u64 = 11;
    let head = u64::from(AREA);
    let lock0 = head + 0x40;
    let word0 = lock0 + WORD_OFFSET;
    let mut all = Family::new();

    // Child (`pid = 2`): sets up lock0, registers robust list, waits at FIRST, then faults.
    let child = all.here();
    all.0.push(Step::Store(head, lock0));
    all.0.push(Step::Store(head + 8, WORD_OFFSET));
    all.0.push(Step::Store(head + 16, 0));
    all.0.push(Step::Store(lock0, head));
    all.0.push(Step::Store(word0, 2 | FUTEX_WAITERS));
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.comes_to(FIRST);
    all.0.push(Step::Store(0x2000_0000, 1));
    all.ends();

    // Parent (`pid = 1`): maps shared AREA, forks child, sleeps on lock0.
    let begins = all.here();
    let there = UserVa::new(head).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(AREA, 3), len], there.into());
    all.forks(child, 2);
    all.comes_to(SECOND);
    all.does(futex(word0 as u32, WAIT, (2 | FUTEX_WAITERS) as u32));
    all.finds_at(word0, FUTEX_OWNER_DIED | FUTEX_WAITERS);
    all.waits_for_one_that(2, SIGSEGV);
    all.ends();

    alone("robust::a_faulting_owner_marks_its_lock", || {
        let mut one = OneByOne::on(linux_with(2));
        let (end, gaps) = one.goes_through(&all, begins, &[SECOND, FIRST]);
        assert_eq!(end, EXITED, "faulting owner marks lock and wakes sleeper");
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}

/// If a program was refused memory and reading an entry's `next` pointer hits `NoMemory`, the
/// `pending` lock on an already-mapped shared page still gets its try and is marked
/// `FUTEX_OWNER_DIED`.
#[test]
fn a_pending_lock_is_marked_when_an_entry_has_no_memory() {
    const UNTOUCHED: u32 = 0x5000_0000;
    const OTHER: u32 = 0x6000_0000;
    let head = u64::from(AREA);
    let lock_pending = head + 0x40;
    let word_pending = lock_pending + WORD_OFFSET;
    let mut all = Family::new();

    // Child (`pid = 2`): maps untouched pages for `first` and `OTHER`, puts `lock_pending` in
    // `pending`, triggers OOM on `OTHER`, then walks its list without asking for more memory.
    let child = all.here();
    all.has_the_most();
    for at in [UNTOUCHED, OTHER] {
        all.maps([at, PAGE as u32], 3, 0, true);
    }
    all.0.push(Step::Store(head, UNTOUCHED.into()));
    all.0.push(Step::Store(head + 8, WORD_OFFSET));
    all.0.push(Step::Store(head + 16, lock_pending));
    all.0.push(Step::Store(lock_pending, head));
    all.0.push(Step::Store(word_pending, 2));
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.comes_to(FIRST);
    all.comes_to(SECOND);
    all.0.push(Step::Store(OTHER.into(), 1));
    all.ends();

    let begins = all.here();
    let there = UserVa::new(head).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(AREA, 3), len], there.into());
    all.forks(child, 2);
    all.waits_for_one_that(2, SIGKILL);
    all.finds_at(word_pending, FUTEX_OWNER_DIED);
    all.ends();

    alone(
        "robust::a_pending_lock_is_marked_when_an_entry_has_no_memory",
        || without_memory_from(SECOND, &program(&all.0, begins.0)),
    )
}

/// Locks on a private page that a fork has left with two programs. A mark there needs a copy of the page, so it waits for whoever changes or
/// forks the space. One in shared memory doesn't. The page is near the program's code, so a fork has no more tables to copy for it.
const OWN_LOCKS: u32 = 0x50_0000;
/// Whoever forks after this has a list of these locks, one for each owner, and `next` behind them.
fn has_locks_of_their_own(all: &mut Family, next: u64, owners: impl IntoIterator<Item = u64>) {
    all.maps([OWN_LOCKS, PAGE as u32], 3, 0, true);
    let mut lock = u64::from(OWN_LOCKS);
    for owner in owners {
        all.0.push(Step::Store(lock, lock + 0x10));
        all.0.push(Step::Store(lock + WORD_OFFSET, owner));
        lock += 0x10
    }
    all.0.push(Step::Store(lock - 0x10, next))
}
/// What the owner's process has done with the pages of its robust list before ending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Before {
    /// Its page table has no entry for the list's page yet, which is in shared memory.
    NothingTouched,
    /// The list starts with a private COW lock that needs a copy before the shared lock.
    PrivateLockFirst,
}

/// A thread owns a robust lock that another process waits for and ends its whole process while a
/// sibling is in the middle of a long fork holding `Space::change`.
fn an_owner_ends_beside_a_fork(before: Before) {
    let head = u64::from(AREA);
    let shared = head + 0x40;
    let word = shared + WORD_OFFSET;
    let private = FAR;
    let first = if before == Before::PrivateLockFirst {
        private
    } else {
        shared
    };
    let mut all = Family::new();
    let copy = all.here();
    all.ends();
    let owner = all.here();
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.comes_to(FIRST);
    all.0.push(Step::Call([EXIT_GROUP, 5, 0]));
    let child = all.here();
    if before != Before::NothingTouched {
        all.0.push(Step::Store(head + 16, 0));
        all.finds_at(private + WORD_OFFSET, 3);
    }
    super::very_many_mappings(&mut all, 100);
    all.adds(owner, 3, NUMBER);
    all.comes_to(SECOND);
    all.forks(copy, 4);
    all.ends();
    let begins = all.here();
    let there = UserVa::new(head).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(AREA, 3), len], there.into());
    for (at, what) in [
        (head, first),
        (head + 8, WORD_OFFSET),
        (head + 16, 0),
        (private, shared),
        (private + WORD_OFFSET, 3),
        (shared, head),
        (word, 3 | FUTEX_WAITERS),
    ] {
        all.0.push(Step::Store(at, what))
    }
    all.forks(child, 2);
    all.does(futex(word as u32, WAIT, (3 | FUTEX_WAITERS) as u32));
    all.finds_at(word, FUTEX_OWNER_DIED | FUTEX_WAITERS);
    all.comes_to(THIRD);
    all.waits_for_one_that(2, 5 << 8);
    all.ends();
    let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
    let sorted = |h: &Host| {
        let mut v: Vec<_> = h.held().into_iter().map(|(_, at)| at).collect();
        v.sort();
        v
    };
    host.hold(FIRST);
    host.hold(SECOND);
    launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    // Wait until both `owner` (FIRST) and `child` (SECOND) are held; on 2 CPUs that also means
    // `parent` is already parked in `futex(word, WAIT, 3 | FUTEX_WAITERS)`.
    assert_eq!(
        sorted(&host),
        vec![FIRST, SECOND],
        "owner at FIRST, child at SECOND: {before:?}"
    );
    host.hold(Host::IN_FORK);
    host.let_go(SECOND);
    slow.serve(&mut host, |_, _| ());
    assert_eq!(
        sorted(&host),
        vec![FIRST, Host::IN_FORK],
        "child paused mid-fork at IN_FORK: {before:?}"
    );
    // Release `owner`: it calls `exit_group(5)`, and walks its robust list while `layout.is_forking = true`. If all of the list is in shared
    // memory, nothing there waits for the fork, and whoever waits for the lock hears of it now.
    host.hold(THIRD);
    host.let_go(FIRST);
    slow.serve(&mut host, |_, _| ());
    let mut want = vec![Host::IN_FORK];
    if before == Before::NothingTouched {
        want.push(THIRD)
    }
    want.sort();
    assert_eq!(
        sorted(&host),
        want,
        "who has gone on while child is mid-fork: {before:?}"
    );
    host.let_go(THIRD);
    host.let_go(Host::IN_FORK);
    slow.serve(&mut host, |_, _| ());
    let &(_, news) = slow.news.last().expect("the launch");
    assert_eq!(
        news, EXITED,
        "the other process still waits for the lock: {before:?}"
    );
    stop(host)
}

#[test]
fn a_killed_owner_marks_its_lock_beside_a_fork() {
    alone(
        "robust::a_killed_owner_marks_its_lock_beside_a_fork",
        || {
            an_owner_ends_beside_a_fork(Before::NothingTouched);
        },
    )
}

#[test]
fn a_killed_owner_with_private_lock_first_beside_a_fork() {
    alone(
        "robust::a_killed_owner_with_private_lock_first_beside_a_fork",
        || {
            an_owner_ends_beside_a_fork(Before::PrivateLockFirst);
        },
    )
}

/// `execve` with a `Sole` in hand walks its robust list while another thread sharing the same
/// space (via `vfork`) is in the middle of a long fork, and a `SIGKILL` arrives during the walk.
/// The lock must still be marked `FUTEX_OWNER_DIED | FUTEX_WAITERS` and the sleeper woken.
#[test]
fn an_execve_marks_its_lock_beside_a_vfork_child() {
    is_killed_in_its_farewell(
        By::TheFirst,
        "robust::an_execve_marks_its_lock_beside_a_vfork_child",
    )
}
/// The same for a thread that isn't its process's first. By then it has the process's number and the first one has gone, so the kill comes
/// between the new name and the new memory. The lock says that the process's number has it, and no thread has the old number any more.
#[test]
fn a_kill_between_the_new_name_and_the_new_memory() {
    is_killed_in_its_farewell(
        By::Another,
        "robust::a_kill_between_the_new_name_and_the_new_memory",
    )
}
fn is_killed_in_its_farewell(by: By, name: &str) {
    const VFORK: u64 = 0x4111; // CLONE_VM | CLONE_VFORK | SIGCHLD
    let head = u64::from(AREA);
    let shared = head + 0x40;
    let word = shared + WORD_OFFSET;
    let wake_b = RO_PAGE;
    let wake_w = RO_PAGE + 16;

    let mut next = Family::new();
    let starts = next.here();
    next.ends();

    let mut all = Family::new();
    let grandchild = all.here();
    all.ends();

    // `vfork` child (`pid = 5`, sole thread of its process): touches `FAR`, registers robust list
    // (on untouched `AREA`), waits on `wake_b`, stops at `SECOND`, then calls `execve` (gets `Sole`
    // immediately and hits `Space::change` while `main`'s fork is paused at `Host::IN_FORK`).
    // Or another thread of it does all that (`tid = 6`), and the first one sleeps.
    let execs = all.here();
    all.0.push(Step::Load(FAR));
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.does(futex(wake_b, WAIT, 0));
    all.comes_to(SECOND);
    all.does([EXECVE, FAR, 0]);
    all.ends();
    let (borrower, next_number) = match by {
        By::TheFirst => (execs, 6),
        By::Another => {
            let borrower = all.here();
            all.adds(execs, 6, NUMBER + 0x60);
            all.does(futex(NUMBER + 0x68, WAIT, 0));
            all.ends();
            (borrower, 7)
        }
    };

    // Thread of `main` (`tid = 4`): `vfork`s `borrower` (`pid = 5`) sharing `main`'s space, then
    // reaps it once killed (using its own status slot so it does not share `OWN` with `main`).
    let status_slot = NUMBER + 0x40;
    let vforker = all.here();
    all.0.push(Step::Call([CLONE, VFORK, 0]));
    all.back(borrower, 5);
    all.0.push(Step::Store(status_slot.into(), u64::MAX << 32));
    all.0.push(Step::Call([WAIT4, 5, status_slot.into()]));
    all.back(WRONG, 5);
    all.0.push(Step::Load(status_slot.into()));
    let back = all.here().0 - WRONG.0;
    all.0.push(Step::Until {
        back,
        n: u64::MAX << 32 | SIGKILL,
    });
    for thread in [5, 6] {
        let whom = [TGKILL, with_a_third(5, 0), thread];
        all.asks(whom, Errno::ESRCH.into())
    }
    all.leaves();

    // Killer thread in `waiter` (`tid = 3`): stops at `THIRD`, then kills `borrower` (`pid = 5`).
    let killer = all.here();
    all.comes_to(THIRD);
    all.does([KILL, 5, SIGKILL]);
    all.leaves();

    // `waiter` (`pid = 2`): spawns `killer`, writes `AREA` (so `main`/`borrower`'s page table has
    // no entry for `AREA` yet), wakes `main`, sleeps on `word`, verifies it was marked died.
    let waiter = all.here();
    let num_killer = NUMBER + 0x20;
    all.adds(killer, 3, num_killer);
    for (at, what) in [
        (head, OWN_LOCKS.into()),
        (head + 8, WORD_OFFSET),
        (head + 16, 0),
        (shared, head),
        (word, 5 | FUTEX_WAITERS),
    ] {
        all.0.push(Step::Store(at, what))
    }
    // `main` sleeps by then, or its own call would say EAGAIN.
    all.comes_to(FOURTH);
    all.0.push(Step::Store(u64::from(wake_w), 1));
    all.asks(futex(wake_w, WAKE, 1), so_many(1));
    all.does(futex(word as u32, WAIT, (5 | FUTEX_WAITERS) as u32));
    all.finds_at(word, FUTEX_OWNER_DIED | FUTEX_WAITERS);
    all.0.push(Step::Call(futex(num_killer, WAIT, 3)));
    all.finds_at(num_killer.into(), 0);
    all.ends();

    // `main` (`pid = 1`): maps shared `AREA` (never touches it) and `RO_PAGE`, adds many mappings
    // so its fork hits `Host::IN_FORK` with `layout.is_forking = true`, waits at `FIRST`, wakes
    // `borrower`, forks `grandchild`, and waits for `grandchild`, `vforker`, and `waiter`.
    let begins = all.here();
    let there = UserVa::new(head).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(AREA, 3), len], there.into());
    all.asks(
        [MMAP, with_a_third(RO_PAGE, 3), len],
        UserVa::new(u64::from(RO_PAGE))
            .expect("a user address")
            .into(),
    );
    for at in [wake_b, wake_w] {
        all.0.push(Step::Store(u64::from(at), 0))
    }
    has_locks_of_their_own(&mut all, shared, [5]);
    all.forks(waiter, 2);
    all.does(futex(wake_w, WAIT, 0));
    super::very_many_mappings(&mut all, 100);
    all.adds(vforker, 4, NUMBER);
    all.comes_to(FIRST);
    all.asks(futex(wake_b, WAKE, 1), so_many(1));
    all.forks(grandchild, next_number);
    all.waits_for_a_good_one(next_number);
    all.0.push(Step::Call(futex(NUMBER, WAIT, 4)));
    all.finds_at(NUMBER.into(), 0);
    all.waits_for_a_good_one(2);
    all.ends();

    let first = file(b"/other\0", &all.0, begins.0);
    let other = file(b"", &next.0, starts.0);
    let other = File {
        path: c"/other",
        ..File::unnamed(&other)
    };
    let image = linux_files(Features::default(), &[File::unnamed(&first), other]);
    alone(name, || {
        let (mut host, mut slow) = (linux_then(3), Slow::new(PAGE));
        for place in [FIRST, SECOND, THIRD, FOURTH] {
            host.hold(place);
        }
        let sorted = |h: &Host| {
            let mut v: Vec<_> = h.held().into_iter().map(|(_, at)| at).collect();
            v.sort();
            v
        };
        launch_linux(&mut host, 1, [0; 3], &image);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(sorted(&host), [THIRD, FOURTH], "main sleeps");
        host.let_go(FOURTH);
        slow.serve(&mut host, |_, _| ());
        let mut want = vec![FIRST, THIRD];
        want.sort();
        assert_eq!(sorted(&host), want, "main at FIRST, killer at THIRD");
        // Let `main` wake `borrower` and stop mid-fork with `layout.is_forking = true`.
        host.hold(Host::IN_FORK);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let mut want = vec![SECOND, THIRD, Host::IN_FORK];
        want.sort();
        assert_eq!(
            sorted(&host),
            want,
            "main mid-fork at IN_FORK, borrower at SECOND, killer at THIRD"
        );
        // Let `borrower` call `execve` (must wait on `Space::change` while `is_forking` is true).
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        let mut want = vec![THIRD, Host::IN_FORK];
        want.sort();
        assert_eq!(
            sorted(&host),
            want,
            "borrower waits on Space::change while killer waits at THIRD"
        );
        // Let `killer` send `SIGKILL` to `borrower` while `main` is still mid-fork.
        host.let_go(THIRD);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            sorted(&host),
            vec![Host::IN_FORK],
            "killer sent SIGKILL while main is mid-fork"
        );
        // Let `main`'s fork finish so `borrower` completes its robust-list walk.
        host.let_go(Host::IN_FORK);
        slow.serve(&mut host, |_, _| ());
        let &(_, news) = slow.news.last().expect("the launch");
        assert_eq!(
            news, EXITED,
            "execve beside vfork child marked the lock, by {by:?}"
        );
        stop(host)
    })
}

/// Another thread than the first has two locks in its list, and becomes another program. By the time that the list is read, it has the
/// process's number. So the lock with that number is marked, and nobody owns the one with its old number. So does Linux *(record:
/// `execve_shared`)*.
#[test]
fn another_ones_exec_reads_its_list_under_the_new_name() {
    const PROCESS: u64 = 2;
    const OLD: u64 = 3;
    let head = u64::from(AREA);
    let locks = [(head + 0x40, PROCESS), (head + 0x80, OLD)];
    let word = |lock: u64| lock + WORD_OFFSET;

    let mut next = Family::new();
    let starts = next.here();
    next.does(get_list(0));
    next.finds_at(OUT.into(), 0);
    next.ends();

    let mut all = Family::new();
    let execs = all.here();
    let mut before = head;
    for (lock, owner) in locks {
        all.0.push(Step::Store(before, lock));
        all.0.push(Step::Store(word(lock), owner | FUTEX_WAITERS));
        before = lock
    }
    all.0.push(Step::Store(before, head));
    all.0.push(Step::Store(head + 8, WORD_OFFSET));
    all.0.push(Step::Store(head + 16, 0));
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.does([EXECVE, FAR, 0]);
    let process = all.here();
    all.adds(execs, OLD as u32, NUMBER);
    all.does(futex(NUMBER + 8, WAIT, 0));
    let begins = all.here();
    let there = UserVa::new(head).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(AREA, 3), len], there.into());
    all.forks(process, PROCESS as u32);
    all.waits_for_a_good_one(PROCESS as u32);
    let [(marked, _), (left, _)] = locks;
    all.finds_at(word(marked), FUTEX_OWNER_DIED | FUTEX_WAITERS);
    all.finds_at(word(left), OLD | FUTEX_WAITERS);
    all.ends();

    let first = file(b"/other\0", &all.0, begins.0);
    let other = file(b"", &next.0, starts.0);
    let other = File {
        path: c"/other",
        ..File::unnamed(&other)
    };
    let image = linux_files(Features::default(), &[File::unnamed(&first), other]);
    alone(
        "robust::another_ones_exec_reads_its_list_under_the_new_name",
        || {
            let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
            launch_linux(&mut host, 1, [0; 3], &image);
            slow.serve(&mut host, |_, _| ());
            let last = slow.news.last();
            assert_eq!(last, Some(&(1, EXITED)), "whose locks are marked");
            stop(host)
        },
    )
}

/// A program that was refused memory ends cleanly with `SIGKILL` when its robust list head is on
/// an untouched page while a sibling attempts a fork. Does not hold the sibling at `Host::IN_FORK`,
/// because black-box `fake_linux` cannot both set `note.is_here` on the owner and keep a sibling
/// inside `Space::copy` (`failed.is_none()`).
#[test]
fn a_refused_owner_does_not_wait_for_a_change() {
    const LIST: u32 = 0x5000_0000;
    const OTHER: u32 = 0x6000_0000;
    let wake = NUMBER + 0x40;
    let mut all = Family::new();
    let copy = all.here();
    all.ends();
    let owner = all.here();
    all.does([SET_ROBUST_LIST, LIST.into(), HEAD_LEN]);
    all.comes_to(FIRST);
    all.comes_to(SECOND);
    all.asks(futex(wake, WAKE, 1), so_many(1));
    all.0.push(Step::Store(OTHER.into(), 1));
    all.leaves();
    let child = all.here();
    all.has_the_most();
    for at in [LIST, OTHER] {
        all.maps([at, PAGE as u32], 3, 0, true);
    }
    super::very_many_mappings(&mut all, 100);
    all.0.push(Step::Store(wake.into(), 0));
    all.adds(owner, 3, NUMBER);
    all.does(futex(wake, WAIT, 0));
    all.forks(copy, 4);
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.waits_for_one_that(2, SIGKILL);
    all.ends();
    alone("robust::a_refused_owner_does_not_wait_for_a_change", || {
        without_memory_from(SECOND, &program(&all.0, begins.0))
    })
}

/// Drives a single-CPU stopped-clock scenario where two computing processes stand on CPU 0 beside
/// a `Space::change` holder while killed owner `pid = 2` waits to repair its robust list page.
///
/// The test advances the clock by one `SLICE` and rings due alarms whenever a spinner holds the
/// CPU, asserting that `Count::SliceEnd` actually increased and that `parent` observes
/// `FUTEX_OWNER_DIED | FUTEX_WAITERS` and exits cleanly.
fn run_behind_computing_programs(test_name: &str, siblings: usize) {
    const VFORK: u64 = 0x4111; // CLONE_VM | CLONE_VFORK | SIGCHLD
    const SLICE: u64 = 3 * FakeCpu::HZ / 1000;
    let head = u64::from(AREA);
    let shared = head + 0x40;
    let word = shared + WORD_OFFSET;
    let wake_k = RO_PAGE;
    let wake_o = RO_PAGE + 8;
    let spin = u64::from(RO_PAGE + 0x10);
    let sib_slots = RO_PAGE + 0x100;
    let num_killer = RO_PAGE + 0x40;
    let num_forker = RO_PAGE + 0x48;

    let mut all = Family::new();

    // Computing process: loops loading `spin` until parent writes `1` after the lock is marked.
    let spinner = all.here();
    let loop_here = all.here();
    all.0.push(Step::Load(spin));
    all.back(loop_here, 1);
    all.ends();

    let grandchild = all.here();
    all.ends();

    let sleeping_sib = all.here();
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    all.does(futex(wake_o, WAIT, 0));
    all.leaves();

    let holder = all.here();
    all.comes_to(FIRST);
    all.asks(futex(wake_k, WAKE, 1), so_many(1));
    if siblings == 0 {
        // `vfork` child: separate process sharing `owner`'s space, starts with no robust list.
        all.asks(get_list(0), ().into());
        all.finds_at(OUT.into(), 0);
        all.forks(grandchild, 8);
        all.waits_for_a_good_one(8);
    } else {
        // 17th sibling (18th thread total, past `AT_ONCE = 16`).
        let g = (6 + siblings + 1) as u32;
        all.forks(grandchild, g);
        all.waits_for_a_good_one(g);
    }
    all.leaves();

    let vforker = all.here();
    all.0.push(Step::Call([CLONE, VFORK, 0]));
    all.back(holder, 7);
    all.waits_for_a_good_one(7);
    all.leaves();

    // `owner` (`pid = 2`): creates many mappings, registers robust list on untouched `AREA`,
    // spawns either a `vfork` holder or 17 siblings (holder last), then sleeps until killed.
    let owner = all.here();
    super::very_many_mappings(&mut all, 100);
    all.does([SET_ROBUST_LIST, head, HEAD_LEN]);
    if siblings == 0 {
        all.adds(vforker, 6, num_forker);
    } else {
        for i in 0..siblings {
            let tid = (6 + i) as u32;
            let slot = sib_slots + (i as u32) * 8;
            all.adds(sleeping_sib, tid, slot);
        }
        all.adds(holder, (6 + siblings) as u32, num_forker);
    }
    all.does(futex(wake_o, WAIT, 0));
    all.leaves();

    let killer = all.here();
    all.does(futex(wake_k, WAIT, 0));
    all.does([KILL, 2, SIGKILL]);
    all.leaves();

    let begins = all.here();
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks(
        [MMAP, with_a_third(AREA, 3), len],
        UserVa::new(head).expect("a user address").into(),
    );
    all.asks(
        [MMAP, with_a_third(RO_PAGE, 3), len],
        UserVa::new(u64::from(RO_PAGE))
            .expect("a user address")
            .into(),
    );
    for (at, what) in [
        (head, OWN_LOCKS.into()),
        (head + 8, WORD_OFFSET),
        (head + 16, 0),
        (shared, head),
        (word, 2 | FUTEX_WAITERS),
        (u64::from(wake_k), 0),
        (u64::from(wake_o), 0),
        (spin, 0),
    ] {
        all.0.push(Step::Store(at, what))
    }
    // Its siblings have one each, too. Otherwise they would go at once, and tell the one that forks.
    let siblings = (0..siblings as u64).map(|n| 6 + n);
    has_locks_of_their_own(&mut all, shared, [2].into_iter().chain(siblings));
    all.forks(owner, 2);
    all.forks(spinner, 3);
    all.forks(spinner, 4);
    all.adds(killer, 5, num_killer);
    all.does(futex(word as u32, WAIT, (2 | FUTEX_WAITERS) as u32));
    all.finds_at(word, FUTEX_OWNER_DIED | FUTEX_WAITERS);
    all.0.push(Step::Store(spin, 1));
    all.waits_for_a_good_one(3);
    all.waits_for_a_good_one(4);
    all.waits_for_one_that(2, SIGKILL);
    all.0.push(Step::Call(futex(num_killer, WAIT, 5)));
    all.finds_at(num_killer.into(), 0);
    all.ends();

    alone(test_name, || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(Host::IN_FORK);
        host.hold(spin);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let before = host.counts();
        let mut saw_first = false;
        let mut in_fork = 0u64;
        let mut slices = 0u64;
        for _ in 0..200 {
            if slow.news.last() == Some(&(1, EXITED)) {
                break;
            }
            let held = host.held();
            if held.iter().any(|(_, at)| *at == FIRST) {
                saw_first = true;
                host.time_passes(Ticks(SLICE));
                host.ring_due();
                slices += 1;
                host.let_go(FIRST);
            } else if held.iter().any(|(_, at)| *at == Host::IN_FORK) {
                in_fork += 1;
                host.time_passes(Ticks(SLICE));
                host.ring_due();
                slices += 1;
                host.let_one_pass(Host::IN_FORK);
            } else if held.iter().any(|(_, at)| *at == spin) {
                host.time_passes(Ticks(SLICE));
                host.ring_due();
                slices += 1;
                host.let_one_pass(spin);
            } else {
                panic!(
                    "unexpected hold state: held={held:x?}, in_fork={in_fork}, news={:?}",
                    slow.news
                );
            }
            slow.serve(&mut host, |_, _| ());
        }
        assert!(saw_first, "holder never reached FIRST");
        assert!(slices > 0, "no slice was driven");
        let after = host.counts();
        assert!(
            after[Count::SliceEnd as usize] > before[Count::SliceEnd as usize],
            "expected time slices to expire: before={}, after={}",
            before[Count::SliceEnd as usize],
            after[Count::SliceEnd as usize],
        );
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "killed owner did not finish behind computing programs: {:?}",
            slow.news
        );
        assert_eq!(
            in_fork, 5,
            "the forks had to finish through all five stops while the killed owner waited"
        );
        stop(host)
    })
}

/// On one CPU with a stopped clock, two computing programs stand beside a `vfork` child in a long
/// fork while the killed owner waits to repair its robust list page. Time slices rotate the CPU
/// to the `Space::change` holder so the owner marks its lock and exits.
#[test]
fn a_killed_owner_ends_behind_computing_programs() {
    run_behind_computing_programs("robust::a_killed_owner_ends_behind_computing_programs", 0);
}

/// Same as [`a_killed_owner_ends_behind_computing_programs`], with 17 siblings (18 threads total)
/// so the `Space::change` holder is past the initial batch of 16 kill notifications.
#[test]
fn a_killed_owner_ends_with_many_siblings() {
    run_behind_computing_programs("robust::a_killed_owner_ends_with_many_siblings", 17);
}
