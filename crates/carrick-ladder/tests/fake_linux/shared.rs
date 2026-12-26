//! Two or more threads sharing one descriptor table and one address space.
use super::*;

const EXIT: u64 = 60;
const FUTEX: u64 = 202;
/// What pthread_create(3) shares: memory, folders, descriptors, signal actions, and process.
const A_THREAD: u32 = 0x1_0f00;
const WAIT: u32 = 0;
/// Where sibling threads' TID words live.
const NUMBER: u32 = GIVES;

fn spawn_thread(number: u32) -> [u64; 3] {
    let flags = A_THREAD | TELLS_PARENT | CLEARS;
    [
        with_a_fifth(CLONE, 0),
        with_a_third(flags, number),
        with_a_fourth(0, number),
    ]
}

fn futex_wait(number: u32, value: u32) -> [u64; 3] {
    [FUTEX, with_a_third(number, value), with_a_fourth(WAIT, 0)]
}

/// Ten sibling threads (more than `MOST_COPIES` = 8) fork concurrently on a 70-descriptor table
/// while thread 1 mutates the table with `dup3` and `close`. Every fork completes cleanly and
/// every child exits 0.
#[test]
fn many_concurrent_forks_stay_within_hold_limit() {
    const WORKERS: u32 = 10;
    let mut all = Family::new();
    let done = all.here();
    all.0.push(Step::Call([EXIT, 0, 0]));
    let worker = all.here();
    all.comes_to(FIRST);
    all.0.push(Step::Call([CLONE, SIGCHLD, 0]));
    // Parent gets the child PID (non-zero) and leaves; child gets 0 and exits its process.
    all.back(done, 0);
    all.0.push(Step::Call([EXIT_GROUP, 0, 0]));

    let begins = all.here();
    // Open 70 descriptors (exceeding AT_ONCE = 64 so every fork takes multiple holds).
    all.0.push(Step::Call([DUP, 0, 0]));
    all.0.push(Step::Repeat { back: 1, times: 69 });
    // Spawn 10 sibling threads; each pauses at FIRST until all 10 are ready to fork together.
    for id in 2..(2 + WORKERS) {
        let word = NUMBER + 8 * id;
        all.0.push(Step::Call(spawn_thread(word)));
        all.back(worker, id);
    }
    all.comes_to(SECOND);
    // Mutate the shared descriptor table while the sibling forks contend for copy slots.
    all.0.push(Step::Call([DUP3, with_a_third(0, 0), 80]));
    all.0.push(Step::Call([CLOSE, 80, 0]));
    all.0.push(Step::Repeat { back: 2, times: 19 });
    // Wait for every sibling thread to finish and clear its TID word.
    for id in 2..(2 + WORKERS) {
        let word = NUMBER + 8 * id;
        all.0.push(Step::Call(futex_wait(word, id)));
        all.finds_at(word.into(), 0);
    }
    // Reap all 10 forked children and check that each exited 0.
    all.0.push(Step::Store(OWN, u64::MAX << 32 | 1));
    all.0.push(Step::Call([WAIT4, ANY.into(), OWN]));
    all.0.push(Step::Load(OWN));
    let back = all.here().0 - WRONG.0;
    all.0.push(Step::Until {
        back,
        n: u64::MAX << 32,
    });
    all.0.push(Step::Repeat {
        back: 4,
        times: u64::from(WORKERS - 1),
    });
    all.asks([WAIT4, ANY.into(), 0], Errno::ECHILD.into());
    all.ends();

    alone(
        "shared::many_concurrent_forks_stay_within_hold_limit",
        || {
            let (mut host, mut slow) = (linux_with(4), Slow::new(PAGE));
            host.hold(FIRST);
            host.hold(SECOND);
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            // Wait until thread 1 reaches SECOND (meaning all 10 workers have been spawned).
            // Release FIRST and SECOND together so all 10 workers fork beside thread 1's dup3/close.
            slow.serve(&mut host, |_, _| ());
            assert!(
                host.held().iter().any(|(_, at)| *at == SECOND),
                "thread 1 did not reach SECOND: {:x?}",
                host.held()
            );
            host.let_go(FIRST);
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            let last = slow.news.last();
            assert_eq!(
                last,
                Some(&(1, EXITED)),
                "concurrent sibling forks failed: {:?}",
                slow.news
            );
            stop(host)
        },
    )
}
