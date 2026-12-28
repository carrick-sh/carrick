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
fn in_each_round(host: &mut Host, slow: &mut Slow, job: u32, (program, calls): &Round) -> u64 {
    // They touch pages and make what the later ones find.
    const FIRST_FEW: usize = 2;
    launch_linux(host, job, [0; 3], program);
    slow.serve(host, |_, _| ());
    let mut two_rounds = || {
        let before = host.kernels_locks();
        for _ in 0..2 {
            only_one_is_at(host, FIRST);
            host.let_one_pass(FIRST);
            slow.serve(host, |_, _| ());
        }
        host.kernels_locks() - before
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
        // The new file is three pieces of the kernel's heap. They come from the CPU's pocket and go back there, so they take none. The ends of
        // `open` and of `close` each say in one that all is back that was on its way.
        ("open", open, is(NEW), Some(NEW), 2),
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
