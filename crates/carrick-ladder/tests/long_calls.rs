//! What a long call does for others. The kernel is whole, with Linux, and on the fake CPU, whose host can hold a call in the
//! middle.
use carrick_ladder::{
    alone::alone,
    fake_cpu::Step,
    hosted::{
        MEMORY, PAGE, Slow, boot_linux, kill, launch_as, linux_payload, only_one_is_at, stop,
    },
};
use carrick_linux_abi::{Features, LINUX, x86_64};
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
