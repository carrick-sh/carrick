//! What a long call does for others. The kernel is whole, with Linux, and on the fake CPU, whose host can hold a call in the
//! middle.
use carrick_guest_linux::Linux;
use carrick_kernel::run;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, Step},
    hosted::{
        EXITED, MEMORY, PAGE, Slow, boot_linux, boot_with, kill, launch_as, linux_payload,
        only_one_is_at, stop, with_a_third,
    },
};
use carrick_linux_abi::{Features, LINUX, PollFd, x86_64};
use carrick_wire::{End, How, News};

/// A program wants 64 KiB of random bytes, and is killed before it has them. There is one CPU, so nobody even hears of
/// the kill unless the call gives way.
#[test]
fn a_kill_ends_a_long_getrandom() {
    const LEN: usize = 16 * PAGE;
    const LAST: u64 = MEMORY + LEN as u64 - 1;
    alone("a_kill_ends_a_long_getrandom", || {
        let mut host = boot_linux(1);
        let steps = [
            Step::Call([x86_64::SYS_GETRANDOM.into(), MEMORY, LEN as u64]),
            Step::Call([x86_64::SYS_EXIT_GROUP.into(), 0, 0]),
        ];
        let within = MEMORY + PAGE as u64;
        host.hold(within);
        host.hold(LAST);
        let program = linux_payload(Features::default(), &steps, LEN);
        launch_as(&mut host, LINUX, 1, [0; 3], &program);
        let mut slow = Slow::new(PAGE);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, within);
        kill(&mut host, 1);
        host.let_go(within);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held(), [], "it went on to the end");
        let killed = News::Ended(End {
            how: How::Killed,
            code: 0,
        });
        assert_eq!(slow.news, [(1, News::Loaded), (1, killed)]);
        stop(host)
    })
}

/// `poll` goes over its list three times: it copies the list, looks at each descriptor, and tells what it has found. A kill ends
/// each of them.
#[test]
fn a_kill_ends_a_long_poll_while_it_copies() {
    alone("a_kill_ends_a_long_poll_while_it_copies", || {
        is_killed_in_a_long_poll(&[LIST], LAST)
    })
}
#[test]
fn a_kill_ends_a_long_poll_while_it_looks() {
    alone("a_kill_ends_a_long_poll_while_it_looks", || {
        is_killed_in_a_long_poll(&[LAST], TOLD_FIRST)
    })
}
#[test]
fn a_kill_ends_a_long_poll_while_it_tells() {
    alone("a_kill_ends_a_long_poll_while_it_tells", || {
        is_killed_in_a_long_poll(&[LAST, TOLD_FIRST], TOLD_LAST)
    })
}
/// A program asks for more kernel memory than there is, and hears ENOMEM. Once it has ended, that memory is free again, and the
/// next program starts. This machine has 14 MiB, and most of that is the kernel's from the start.
#[test]
fn a_program_starts_after_a_long_list_without_memory() {
    // Every entry's descriptor is 0, and none of them has to be there: memory is taken before the first look.
    leaves_room_for_the_next(
        "a_program_starts_after_a_long_list_without_memory",
        Step::Call([
            x86_64::SYS_POLL.into(),
            with_a_third(0x1000_0000, 0),
            MOST_FILES,
        ]),
    )
}
#[test]
fn a_program_starts_after_many_files_without_memory() {
    leaves_room_for_the_next(
        "a_program_starts_after_many_files_without_memory",
        Step::Call([x86_64::SYS_DUP.into(), 0, 0]),
    )
}
/// As many as a program may have, and as many entries as `poll` takes.
const MOST_FILES: u64 = 524_288;
/// The program does this until it hears ENOMEM.
fn leaves_room_for_the_next(test: &str, until_enomem: Step) {
    const NOFILE: u64 = 7;
    const ENOMEM: u64 = -12_i64 as u64;
    alone(test, || {
        let mut host = boot_with(1, 14 << 20, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| kinds.add(at, Linux::default()))
        });
        let greedy = [
            Step::Store(MEMORY, MOST_FILES),
            Step::Store(MEMORY + 8, MOST_FILES),
            Step::Call([
                x86_64::SYS_PRLIMIT64.into(),
                with_a_third(0, MEMORY as u32),
                NOFILE,
            ]),
            until_enomem,
            Step::Until { back: 1, n: ENOMEM },
            Step::Call([x86_64::SYS_EXIT_GROUP.into(), 0, 0]),
        ];
        let modest = &greedy[5..];
        let mut slow = Slow::new(PAGE);
        for (job, steps) in [(1, &greedy[..]), (2, modest), (3, &greedy[..]), (4, modest)] {
            let program = linux_payload(Features::default(), steps, PAGE);
            launch_as(&mut host, LINUX, job, [0; 3], &program);
            slow.serve(&mut host, |_, _| ());
            let news = [(job, News::Loaded), (job, EXITED)];
            assert_eq!(slow.news, news, "program {job}");
            slow.news.clear()
        }
        stop(host)
    })
}
/// Two pages of descriptors, which are all zeros. A program may ask for no more at first. The time comes before them, and is
/// zeros too.
const LIST: u64 = MEMORY + PAGE as u64;
const LIST_LEN: usize = 2 * PAGE;
const LAST: u64 = LIST + (LIST_LEN - size_of::<PollFd>()) as u64;
/// Where the call tells what it has found of the first one and of the last.
const TOLD_FIRST: u64 = LIST + 6;
const TOLD_LAST: u64 = LAST + 6;
/// The call comes past these places, one after the other, and is killed at the last of them. Then it mustn't come to `never`.
/// There is one CPU, so nobody even hears of the kill unless the call gives way.
fn is_killed_in_a_long_poll(places: &[u64], never: u64) {
    let half = |at: u64| u32::try_from(at).expect("half a register");
    let list_and_time = with_a_third(half(LIST), half(MEMORY));
    let entries = LIST_LEN / size_of::<PollFd>();
    let steps = [
        Step::Call([x86_64::SYS_PPOLL.into(), list_and_time, entries as u64]),
        Step::Call([x86_64::SYS_EXIT_GROUP.into(), 0, 0]),
    ];
    let program = linux_payload(Features::default(), &steps, PAGE + LIST_LEN);
    let (mut host, mut slow) = (boot_linux(1), Slow::new(PAGE));
    let (&last, before) = places.split_last().expect("one at least");
    host.hold(places[0]);
    launch_as(&mut host, LINUX, 1, [0; 3], &program);
    slow.serve(&mut host, |_, _| ());
    for (&here, &next) in before.iter().zip(&places[1..]) {
        only_one_is_at(&host, here);
        host.hold(next);
        host.let_go(here);
        slow.serve(&mut host, |_, _| ());
    }
    only_one_is_at(&host, last);
    host.hold(never);
    kill(&mut host, 1);
    host.let_go(last);
    slow.serve(&mut host, |_, _| ());
    assert_eq!(host.held(), [], "it went on after the kill");
    let killed = News::Ended(End {
        how: How::Killed,
        code: 0,
    });
    assert_eq!(slow.news, [(1, News::Loaded), (1, killed)]);
    stop(host)
}
