//! What a long call does for others. The kernel is whole, with Linux, and on the fake CPU, whose host can hold a call in the
//! middle.
use carrick_ladder::{
    alone::alone,
    fake_cpu::Step,
    hosted::{
        MEMORY, PAGE, Slow, boot_linux, kill, launch_as, linux_payload, only_one_is_at, stop,
        with_a_third,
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
