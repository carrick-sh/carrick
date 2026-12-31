//! What `signalfd4` takes, and what somebody reads there. `signalfd4` and `signalfd_says` in `programs` asked real Linux.
use carrick_linux_abi::*;
use carrick_wire::{Cursor, bytes_of};

#[test]
fn what_signalfd4_takes() {
    let flags = [0x800, 0x8_0000];
    for (n, flag) in flags.into_iter().enumerate() {
        let all = SignalFdFlags::from_arg(flag | 1 << 32).expect("a flag");
        let has = [all.never_waits(), all.closes() == CloseOnExec(true)];
        assert_eq!(has, [n == 0, n == 1], "{flag:#x}")
    }
    for bit in (0..32).map(|bit| 1 << bit) {
        let is_known = flags.contains(&bit);
        assert_eq!(SignalFdFlags::from_arg(bit).is_some(), is_known, "{bit:#x}")
    }
}
#[test]
fn which_signalfd() {
    let minus = |n: i64| n.cast_unsigned();
    for new in [minus(-1), 0xffff_ffff, 1 << 63 | 0xffff_ffff] {
        assert_eq!(SignalFdOf::from_arg(new), Some(SignalFdOf::New), "{new:#x}")
    }
    let three = Fd::new(3).map(SignalFdOf::Open);
    assert_eq!(SignalFdOf::from_arg(1 << 32 | 3), three);
    for none in [minus(-2), 0x8000_0000] {
        assert_eq!(SignalFdOf::from_arg(none), None, "{none:#x}")
    }
}
/// The program fills the 32 bytes behind the code with 0x10, 0x11 and so on. The words are those of `struct signalfd_siginfo`, and all that
/// aren't named here are 0.
#[test]
fn what_a_signalfd_says() {
    const FIRST: u32 = 0x1312_1110;
    const SECOND: u32 = 0x1716_1514;
    const THIRD: u32 = 0x1b1a_1918;
    const FOURTH: u32 = 0x1f1e_1d1c;
    /// Where in the 32 words, and what.
    type Words = &'static [(usize, u32)];
    const SENDER: Words = &[(3, FIRST), (4, SECOND)];
    const VALUE: Words = &[
        (3, FIRST),
        (4, SECOND),
        (11, THIRD),
        (12, THIRD),
        (13, FOURTH),
    ];
    const TIMER: Words = &[
        (6, FIRST),
        (8, SECOND),
        (11, THIRD),
        (12, THIRD),
        (13, FOURTH),
    ];
    const READY: Words = &[(5, THIRD), (7, FIRST)];
    const CHILD: Words = &[
        (3, FIRST),
        (4, SECOND),
        (10, THIRD),
        (14, 0x2322_2120),
        (15, 0x2726_2524),
        (16, 0x2b2a_2928),
        (17, 0x2f2e_2d2c),
    ];
    const FAULT: Words = &[(18, FIRST), (19, SECOND)];
    const BROKEN: Words = &[(18, FIRST), (19, SECOND), (20, 0x1918)];
    const CALL: Words = &[(21, THIRD), (22, FIRST), (23, SECOND), (24, FOURTH)];
    let usual = [
        (-60, VALUE),
        (-7, VALUE),
        (-6, VALUE),
        (-5, READY),
        (-2, TIMER),
        (-1, VALUE),
        (0, SENDER),
        (128, SENDER),
    ];
    let its_own: [(Signal, &[(i32, Words)]); 8] = [
        (Signal::SIGUSR1, &[(1, READY), (6, READY), (7, SENDER)]),
        (Signal::SIGCHLD, &[(1, CHILD), (6, CHILD), (7, SENDER)]),
        (Signal::SIGILL, &[(1, FAULT), (11, FAULT), (12, SENDER)]),
        (Signal::SIGFPE, &[(1, FAULT), (15, FAULT), (16, SENDER)]),
        (Signal::SIGSEGV, &[(1, FAULT), (10, FAULT), (11, SENDER)]),
        (Signal::SIGTRAP, &[(1, FAULT), (6, FAULT), (7, SENDER)]),
        (
            Signal::SIGBUS,
            &[
                (1, FAULT),
                (3, FAULT),
                (4, BROKEN),
                (5, BROKEN),
                (6, READY),
                (7, SENDER),
            ],
        ),
        (
            Signal::SIGSYS,
            &[(1, CALL), (2, CALL), (3, READY), (6, READY), (7, SENDER)],
        ),
    ];
    for (signal, its) in its_own {
        for &(code, words) in usual.iter().chain(its) {
            let name = if signal == Signal::SIGUSR1 {
                "SIGUSR1".into()
            } else {
                format!("signal {}", signal.get())
            };
            let head = [signal.get().into(), 77, code.cast_unsigned()];
            let mut told = [0u32; 32];
            told[..3].copy_from_slice(&head);
            for (n, word) in told[4..12].iter_mut().enumerate() {
                *word = (0..4)
                    .rev()
                    .fold(0, |all, byte| all << 8 | (0x10 + 4 * n as u32 + byte))
            }
            let told: SigInfo = Cursor::new(bytes_of(&told)).take().expect("128 bytes");
            let mut all = [0u32; 32];
            all[..3].copy_from_slice(&head);
            for &(at, word) in words {
                all[at] = word
            }
            let says = SignalFdInfo::of(&told);
            let says: [u32; 32] = Cursor::new(bytes_of(&says)).take().expect("128 bytes");
            assert_eq!(says, all, "{name}, {code}")
        }
    }
}
