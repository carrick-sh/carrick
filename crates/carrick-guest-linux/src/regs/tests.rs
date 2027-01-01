//! What Linux makes of each mistake. The numbers are those in the records of `faults` and `faults-instructions`, and where neither asks, a
//! line says so.
use super::*;
use carrick_arch::Access;
use carrick_wire::x86::XSave;

const AT: u64 = 0x40_1234;
const TOUCHED: u64 = 0x7000_0128;
/// Of the mistake before this one. Each CPU's test gives it an address.
const BEFORE: LastFault = LastFault {
    cause: Cause(14 << 32 | 4),
    address: Word::ZERO,
};
fn touched() -> UserVa {
    UserVa::new(TOUCHED).unwrap()
}
fn memory(why: NoAccess, cause: Cause) -> Trouble {
    Trouble::Memory {
        va: touched(),
        access: Access::Read,
        why,
        cause,
    }
}
/// The signal, its code, its address, and what the frame shows.
type Says = (u8, i32, Word, u64, Word);
fn says(got: Mistake) -> Says {
    let LastFault { cause, address } = got.shows;
    let signal = got.signal.get();
    (signal, got.code.get(), got.address, cause.0, address)
}
/// The same, with plain numbers for the two addresses.
fn wants(signal: u8, code: i32, its: u64, cause: u64, shown: u64) -> Says {
    (signal, code, its.into(), cause, shown.into())
}

#[test]
fn each_mistake_has_its_signal_on_x86() {
    let before = LastFault {
        address: Word::from(TOUCHED),
        ..BEFORE
    };
    let mistake = |trouble| {
        let mut vectors = XSave::default();
        // Nothing is masked, and somebody has divided by 0.
        (vectors.fcw, vectors.fsw, vectors.mxcsr) = (0x0340, 4, 4);
        says(x86_impl::mistake(AT.into(), trouble, &vectors, before))
    };
    let page = |error: u64| Cause(14 << 32 | error);
    let kernels = 0xffff_8000_0000_0128;
    let cpu = |fault, number: u64, error: u64| Trouble::Cpu(fault, Cause(number << 32 | error));
    for (name, trouble, signal, code, address) in [
        (
            "nothing there",
            memory(NoAccess::NothingThere, page(4)),
            11,
            1,
            TOUCHED,
        ),
        (
            "not allowed",
            memory(NoAccess::NotAllowed, page(4)),
            11,
            2,
            TOUCHED,
        ),
        (
            "only data, and there",
            memory(NoAccess::OnlyData, page(21)),
            11,
            2,
            TOUCHED,
        ),
        ("an instruction", cpu(UserFault::Undefined, 6, 0), 4, 2, AT),
        ("a breakpoint", cpu(UserFault::Breakpoint, 3, 0), 5, 128, 0),
        // Asked by hand: Linux 6.12.
        ("one step", cpu(UserFault::Step, 1, 0), 5, 2, AT),
        ("a division", cpu(UserFault::Divide, 0, 0), 8, 1, AT),
        ("a vector", cpu(UserFault::Float, 19, 0), 8, 3, AT),
        ("the x87", cpu(UserFault::Float, 16, 0), 8, 3, AT),
        (
            "no gate",
            cpu(UserFault::GeneralProtection, 13, 1034),
            11,
            128,
            0,
        ),
        ("the stack", cpu(UserFault::Stack, 12, 0), 7, 128, 0),
        (
            "alignment",
            cpu(UserFault::Unaligned { va: None }, 17, 0),
            7,
            1,
            0,
        ),
    ] {
        let (Trouble::Memory { cause, .. }
        | Trouble::PastTheEnd { cause, .. }
        | Trouble::NoRoom { cause, .. }
        | Trouble::Cpu(_, cause)) = trouble;
        let want = wants(signal, code, address, cause.0, TOUCHED);
        assert_eq!(mistake(trouble), want, "{name}");
    }
    let past = Trouble::PastTheEnd {
        va: touched(),
        access: Access::Write,
        cause: page(6),
    };
    assert_eq!(mistake(past), wants(7, 2, TOUCHED, 14 << 32 | 6, TOUCHED));
    // The error code says that a page is there, whatever our own tables have.
    let want = wants(11, 2, TOUCHED, 14 << 32 | 21, TOUCHED);
    let data = memory(NoAccess::OnlyData, page(20));
    assert_eq!(mistake(data), want, "only data");
    let want = wants(11, 2, TOUCHED, 14 << 32 | 7, TOUCHED);
    let used = memory(NoAccess::PageNotAllowed, page(6));
    assert_eq!(mistake(used), want, "a page that our tables don't have yet");
    let out = UserFault::OutOfReach {
        va: kernels,
        access: Access::Read,
    };
    let want = wants(11, 1, kernels, 14 << 32 | 5, kernels);
    assert_eq!(
        mistake(Trouble::Cpu(out, page(4))),
        want,
        "the kernel's half"
    );
}
/// Which mistake it was: 0 by 0, a division, too large, too small, not exact. The first comes first.
#[test]
fn an_older_mistake_that_is_masked_doesnt_count() {
    // Noted, masked, and the code.
    for (noted, masked, code) in [
        (0b00_0001, 0, 7),
        (0b00_0100, 0, 3),
        (0b10_1000, 0, 4),
        (0b11_0000, 0, 5),
        (0b10_0000, 0, 6),
        // These were asked by hand: Linux 6.12.
        (0b00_0010, 0, 5),
        (0b10_0001, 0b01_1111, 6),
        (0b10_0100, 0b01_1111, 6),
    ] {
        for number in [16, 19] {
            let mut vectors = XSave::default();
            if number == 19 {
                vectors.mxcsr = u32::from(noted) | u32::from(masked) << 7
            } else {
                (vectors.fsw, vectors.fcw) = (noted, masked)
            }
            let trouble = Trouble::Cpu(UserFault::Float, Cause(number << 32));
            let got = x86_impl::mistake(AT.into(), trouble, &vectors, LastFault::NONE);
            let (signal, got, ..) = says(got);
            assert_eq!(
                (signal, got),
                (8, code),
                "which mistake: {noted:#b} {number}"
            )
        }
    }
}

#[test]
fn each_mistake_has_its_signal_on_arm64() {
    const TOUCHED_BEFORE: u64 = 0x7000_0568;
    let before = LastFault {
        address: Word::from(TOUCHED_BEFORE),
        ..BEFORE
    };
    let mistake = |trouble| says(arm64_impl::mistake(AT.into(), trouble, before));
    let class = |class: u64, rest: u64| class << 26 | 1 << 25 | rest;
    let cpu = |fault, cause| Trouble::Cpu(fault, Cause(cause));
    let data = class(0x24, 7);
    for (why, code) in [
        (NoAccess::NothingThere, 1),
        (NoAccess::NotAllowed, 2),
        (NoAccess::OnlyData, 2),
    ] {
        let want = wants(11, code, TOUCHED, data, TOUCHED);
        assert_eq!(mistake(memory(why, Cause(data))), want, "{why:?}");
    }
    // The CPU has found nothing at the lowest level of our tables, and Linux's have the page.
    let used = memory(NoAccess::PageNotAllowed, Cause(data));
    let want = wants(11, 2, TOUCHED, class(0x24, 0b1111), TOUCHED);
    assert_eq!(mistake(used), want, "a page that our tables don't have yet");
    let past = Trouble::PastTheEnd {
        va: touched(),
        access: Access::Read,
        cause: Cause(data),
    };
    assert_eq!(mistake(past), wants(7, 2, TOUCHED, data, TOUCHED));
    // One fixed level, whatever the CPU says.
    let out = UserFault::OutOfReach {
        va: !0xff,
        access: Access::Read,
    };
    for kind in [0b00_1111, 0b00_0101] {
        assert_eq!(
            mistake(cpu(out, class(0x24, kind))),
            wants(11, 1, !0xff, class(0x24, 0b00_0100), !0xff),
            "one fixed level: {kind:#b}"
        )
    }
    let unaligned = UserFault::Unaligned { va: Some(TOUCHED) };
    for (class, shown) in [
        (class(0x24, 0b10_0001), TOUCHED),
        (class(0x26, 0), 0),
        (class(0x22, 0), 0),
    ] {
        assert_eq!(
            mistake(cpu(unaligned, class)),
            wants(7, 1, TOUCHED, class, shown)
        );
    }
    for (fault, cause, signal, code) in [
        (UserFault::Undefined, class(0, 0), 4, 1),
        // Nobody has asked these two.
        (UserFault::Step, class(0x32, 0), 5, 2),
        (UserFault::Float, class(0x2c, 1 << 23 | 1 << 1), 8, 3),
    ] {
        let want = wants(signal, code, AT, 0, 0);
        assert_eq!(
            mistake(cpu(fault, cause)),
            want,
            "what the frame shows: {fault:?}"
        );
    }
    let breakpoint = cpu(UserFault::Breakpoint, class(0x3c, 1000));
    let want = wants(5, 1, AT, before.cause.0, TOUCHED_BEFORE);
    assert_eq!(mistake(breakpoint), want, "a breakpoint");
}
/// The two CPUs differ only for one that has stopped in a call.
///
/// No mistake: nothing decides here. The records of `proc_syscall-stopped` say which CPU shows what.
#[test]
fn who_has_stopped_in_a_call_shows_it_on_x86_only() {
    let word = |nr: u64| carrick_kernel::RegWord::new(nr);
    let (sp, pc) = (word(1), word(2));
    let call = WaitingIn::Call {
        nr: word(3),
        args: [word(4); 6],
        sp,
        pc,
    };
    let other = WaitingIn::Other { sp, pc };
    assert_eq!(StoppedInACall::ShowsTheCall.shows(call), call);
    assert_eq!(StoppedInACall::ShowsNoCall.shows(call), other);
    for each in [StoppedInACall::ShowsTheCall, StoppedInACall::ShowsNoCall] {
        assert_eq!(each.shows(other), other)
    }
}
