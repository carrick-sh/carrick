//! What the calls of a timerfd take: `timerfd_create` in `programs` asked real Linux.
use carrick_linux_abi::*;

#[test]
fn what_a_timerfd_takes() {
    let flags = [0x800, 0x8_0000];
    for flag in flags {
        let all = TimerFdFlags::from_arg(flag | 1 << 32).expect("a flag");
        let has = [all.never_waits(), all.closes() == CloseOnExec(true)];
        assert_eq!(has, flags.map(|one| one == flag), "{flag:#x}")
    }
    let sets = |flags| TimerFdTime::from_arg(flags).map(|TimerFdTime(means)| means);
    assert_eq!(sets(1 << 32), Some(SleepTime::HowLong));
    assert_eq!(sets(1), Some(SleepTime::UntilWhen));
    assert_eq!(
        sets(2),
        Some(SleepTime::HowLong),
        "only the wall clock is set"
    );
    assert_eq!(sets(3), Some(SleepTime::UntilWhen));
    for bit in (0..32).map(|bit| 1 << bit) {
        let is_known = flags.contains(&bit);
        assert_eq!(TimerFdFlags::from_arg(bit).is_some(), is_known, "{bit:#x}");
        assert_eq!(sets(bit).is_some(), bit < 4, "{bit:#x} for settime")
    }
}
