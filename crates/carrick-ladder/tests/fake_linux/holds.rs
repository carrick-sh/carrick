//! How often a call takes the kernel's one lock, for which every other CPU may have to wait. An object's own lock isn't in this.
//!
//! The program stops once in each round, and the test looks at the count there. No clock runs meanwhile. So each number is exact, and
//! whoever makes something here cheaper changes its number.
use super::threads::NUMBER;
use super::*;

const OPENAT: u64 = 257;
const POLL: u64 = 7;
/// `AT_FDCWD`, as half a register.
const FROM_HERE: u32 = -100_i32 as u32;
/// The first number that is free: a program begins with three.
const NEW: u32 = 3;

fn is(fd: u32) -> Answer {
    Fd::new(fd.into()).expect("a small one").into()
}
/// How often each round of this program takes the kernel's lock, once the first few are over. It makes so many calls in each.
///
/// Every third time that the fake CPU goes on with a program, it comes back for nothing (`enter_user`), and then the kernel looks at its clock
/// in a hold. So each call brings one such hold in two rounds, and they aren't the call's.
fn in_each_round(host: &mut Host, slow: &mut Slow, job: u32, round: &Round) -> u64 {
    in_each_round_with(host, slow, job, round, Host::kernels_locks)
}
fn in_each_round_with(
    host: &mut Host,
    slow: &mut Slow,
    job: u32,
    (program, calls): &Round,
    count: impl Fn(&Host) -> u64,
) -> u64 {
    // They touch pages and make what the later ones find.
    const FIRST_FEW: usize = 2;
    launch_linux(host, job, [0; 3], program);
    slow.serve(host, |_, _| ());
    let mut two_rounds = || {
        let before = count(host);
        for _ in 0..2 {
            only_one_is_at(host, FIRST);
            host.let_one_pass(FIRST);
            slow.serve(host, |_, _| ());
        }
        count(host) - before
    };
    let rounds = [(); 4 * FIRST_FEW].map(|()| two_rounds());
    let later = &rounds[FIRST_FEW..];
    assert!(
        later.iter().all(|took| *took == later[0]),
        "two rounds always take as many: {rounds:?}"
    );
    kill(host, job);
    host.let_one_pass(FIRST);
    slow.serve(host, |_, _| ());
    assert_eq!(
        slow.news.last(),
        Some(&(job, KILLED)),
        "it goes on for ever"
    );
    let both = later[0] - calls;
    assert_eq!(both % 2, 0, "one round is as the other: {rounds:?}");
    both / 2
}
/// A program, and how many calls it makes in each round.
type Round = (LinuxLaunch, u64);
/// Whoever goes by the limit on open files takes no kernel's lock to know it: getrlimit(2), and #5436.
#[test]
fn whoever_goes_by_the_limit_on_open_files_takes_no_lock_for_it() {
    let open = [OPENAT, with_a_third(FROM_HERE, 0), FAR];
    // What each round does, which new number it closes then, and how often it takes the kernel's lock.
    let each = [
        // The new file is three pieces of the kernel's heap. They come from the CPU's pocket and go back there. And a CPU with a pocket
        // needn't say that all is back that was on its way.
        ("open", open, is(NEW), Some(NEW), 0),
        ("dup", [DUP, 0, 0], is(NEW), Some(NEW), 0),
        ("dup3", [DUP3, 0, 7], is(7), Some(7), 0),
        ("F_DUPFD", [FCNTL, 0, 0], is(NEW), Some(NEW), 0),
        ("poll", [POLL, LIST, 0], bytes(0), None, 0),
    ];
    let programs = each.map(|(_, call, answer, closes, _)| {
        let mut all = Family::new();
        let begins = all.here();
        let round = all.here();
        all.comes_to(FIRST);
        all.asks(call, answer);
        if let Some(fd) = closes {
            all.does([CLOSE, fd.into(), 0])
        }
        all.is_told(GETPID, 1);
        all.back(round, 2);
        let calls = if closes.is_some() { 3 } else { 2 };
        (program_with(b"/tmp/it\0", &all.0, begins.0), calls)
    });
    alone(
        "holds::whoever_goes_by_the_limit_on_open_files_takes_no_lock_for_it",
        || {
            let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
            host.hold(FIRST);
            for ((what, .., want), (job, program)) in each.iter().zip((1..).zip(&programs)) {
                let took = in_each_round(&mut host, &mut slow, job, program);
                assert_eq!(took, *want, "how often `{what}` takes the kernel's lock");
            }
            stop(host)
        },
    )
}
/// A byte goes into an empty pipe and out of it. The page that it lies in stays with the CPU, and is there for the next one (#5401).
#[test]
fn a_byte_through_a_pipe_takes_no_lock_for_its_page() {
    const BYTE: u64 = OWN + 0x300;
    let mut all = Family::new();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    let round = all.here();
    all.comes_to(FIRST);
    all.moves(WRITE, [4, 1], BYTE, bytes(1));
    all.moves(READ, [3, 1], BYTE, bytes(1));
    all.is_told(GETPID, 1);
    all.back(round, 2);
    let program = (program(&all.0, begins.0), 3);
    alone(
        "holds::a_byte_through_a_pipe_takes_no_lock_for_its_page",
        || {
            let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
            host.hold(FIRST);
            let took = in_each_round(&mut host, &mut slow, 1, &program);
            assert_eq!(took, 0, "how often a byte takes the kernel's lock");
            stop(host)
        },
    )
}
/// A program holds a signal back and lets it through again, as a shell does around each `fork`. Nothing waits meanwhile, so nobody else has to hear
/// of anything, and each of the two calls needs only the hold in which it changes the mask (#5436).
#[test]
fn a_changed_mask_takes_one_hold() {
    const THESE: u32 = OWN as u32 + 0x300;
    let mut all = Family::new();
    let begins = all.here();
    all.0
        .push(Step::Store(THESE.into(), 1 << (Signal::SIGUSR1.get() - 1)));
    let round = all.here();
    all.comes_to(FIRST);
    all.does(hold_back(THESE, 0));
    all.does(let_through(THESE));
    all.back(round, 2);
    let program = (program(&all.0, begins.0), 2);
    alone("holds::a_changed_mask_takes_one_hold", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(FIRST);
        let took = in_each_round(&mut host, &mut slow, 1, &program);
        assert_eq!(took, 2, "how often two new masks take the kernel's lock");
        stop(host)
    })
}
/// One thread lowers the limit on open files, and the other one goes by that at its next call: getrlimit(2) says that all threads of a
/// process have the same limits.
#[test]
fn a_thread_goes_by_the_limit_that_another_one_has_set() {
    let mut all = Family::new();
    let sets = all.here();
    all.comes_to(SECOND);
    // As many as it has already.
    all.puts(&[u64::from(NEW), u64::from(NEW)]);
    all.does(limit(NOFILE, TAKES, 0));
    all.leaves();
    let begins = all.here();
    all.asks([DUP, 0, 0], is(NEW));
    all.does([CLOSE, NEW.into(), 0]);
    all.adds(sets, 2, NUMBER);
    all.comes_to(FIRST);
    all.asks([DUP, 0, 0], Errno::EMFILE.into());
    all.ends();
    let news = goes_through(all, begins, &[SECOND, FIRST]);
    assert!(
        news.contains(&(1, EXITED)),
        "a thread goes by the limit that another one has set: {news:?}"
    )
}
/// Two threads set the same limit at the same time. The hard one is 100, and one thread is about to make that 50. The other one makes it 10
/// before. So the first one is refused, and 10 it stays: getrlimit(2) says that whoever has no privilege can only lower a hard limit.
#[test]
fn a_hard_limit_never_goes_up_again() {
    const FIFTY: u32 = TAKES + 0x40;
    let mut all = Family::new();
    let lowers = all.here();
    all.comes_to(SECOND);
    all.puts(&[10, 10]);
    all.does(limit(NOFILE, TAKES, 0));
    all.leaves();
    let begins = all.here();
    all.puts(&[100, 100]);
    all.does(limit(NOFILE, TAKES, 0));
    let fifty = [FIFTY, FIFTY + 8].map(|at| Step::Store(at.into(), 50));
    all.0.extend(fifty);
    all.adds(lowers, 2, NUMBER);
    all.comes_to(FIRST);
    all.asks(limit(NOFILE, FIFTY, 0), Errno::EPERM.into());
    all.does(limit(NOFILE, 0, GIVES));
    all.finds(&[10, 10]);
    all.ends();
    let program = program(&all.0, begins.0);
    alone("holds::a_hard_limit_never_goes_up_again", || {
        let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
        [FIRST, SECOND].into_iter().for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0; 3], &program);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let is_there = held.iter().find(|(_, at)| *at == FIRST);
        let (late, _) = *is_there.expect("one is about to call");
        host.hold_limits(late);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert!(host.is_about_to_change_a_limit(late), "it's in its call");
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        assert_eq!(held.len(), 1, "the other one is done: {held:x?}");
        host.let_go_limits(late);
        slow.serve(&mut host, |_, _| ());
        let news = &slow.news;
        assert_eq!(
            news.last(),
            Some(&(1, EXITED)),
            "a hard limit has gone up again"
        );
        stop(host)
    })
}
/// Reading or setting a limit takes exactly one spinlock hold (`Host::locks`), never two. A split behind the stop would take two.
/// Each `setrlimit` round alternates soft 99 and soft 100 so every call actually changes the limit.
#[test]
fn a_limit_is_read_or_set_in_one_hold() {
    const OTHER: u32 = TAKES + 0x40;
    let each = [
        (
            "getrlimit",
            [limit(NOFILE, 0, GIVES), limit(NOFILE, 0, GIVES)],
            2,
        ),
        (
            "setrlimit",
            [limit(NOFILE, OTHER, 0), limit(NOFILE, TAKES, 0)],
            2,
        ),
    ];
    let programs = each.map(|(_, calls, _)| {
        let mut all = Family::new();
        let begins = all.here();
        all.puts(&[100, 100]);
        all.0.push(Step::Store(OTHER.into(), 99));
        all.0.push(Step::Store((OTHER + 8).into(), 100));
        let round = all.here();
        all.comes_to(FIRST);
        for call in calls {
            all.does(call);
        }
        all.is_told(GETPID, 1);
        all.back(round, 3);
        (program(&all.0, begins.0), 3)
    });
    alone("holds::a_limit_is_read_or_set_in_one_hold", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(FIRST);
        for ((what, _, want), (job, program)) in each.iter().zip((1..).zip(&programs)) {
            let took = in_each_round_with(&mut host, &mut slow, job, program, Host::locks);
            assert_eq!(took, *want, "how many spinlocks `{what}` takes");
        }
        stop(host)
    })
}
