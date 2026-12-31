//! What signalfd4(2) takes, and what somebody reads there of a signal.
use crate::{CloseOnExec, Fd, FromArg, SigInfo, SigWhat, Signal, Uid, call::only_here::OnlyHere};
use carrick_wire::{laid_out, low_half, record, wrong};
use core::mem::offset_of;

/// `SFD_NONBLOCK` and `SFD_CLOEXEC`, which have the same numbers on both CPUs. Anything else is EINVAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalFdFlags(u32);
impl SignalFdFlags {
    pub const NONE: SignalFdFlags = SignalFdFlags(0);
    const NONBLOCK: u32 = 0x800;
    const CLOEXEC: u32 = 0x8_0000;
    pub fn never_waits(self) -> bool {
        self.0 & Self::NONBLOCK != 0
    }
    pub fn closes(self) -> CloseOnExec {
        CloseOnExec(self.0 & Self::CLOEXEC != 0)
    }
}
impl OnlyHere for SignalFdFlags {}
impl FromArg for SignalFdFlags {
    fn from_arg(raw: u64) -> Option<SignalFdFlags> {
        let flags = low_half(raw);
        let known = Self::NONBLOCK | Self::CLOEXEC;
        (flags & !known == 0 || wrong!(SignalfdTakesAnyFlag)).then_some(SignalFdFlags(flags))
    }
}
/// Its first argument. Only -1 asks for a new one. Any other number below 0 is EBADF *(record: `signalfd4`)*.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalFdOf {
    New,
    /// This one gets another set.
    Open(Fd),
}
impl OnlyHere for SignalFdOf {}
impl FromArg for SignalFdOf {
    fn from_arg(raw: u64) -> Option<SignalFdOf> {
        if low_half(raw) == u32::MAX {
            return Some(SignalFdOf::New);
        }
        Fd::new(raw).map(SignalFdOf::Open)
    }
}

record! {
    /// `struct signalfd_siginfo` of signalfd(2), 128 bytes. What doesn't mean anything for a signal is 0.
    ///
    /// Bare: `pid`, `fd`, `timer`, `band`, `overrun`, `trap`, `status`, `int`, `pointer`, `user_time` and `system_time` are as C has them. Only
    /// [one place](SignalFdInfo::of) fills them in, each by its name.
    pub struct SignalFdInfo {
        what: SigWhat,
        pid: u32,
        user: Uid,
        fd: u32,
        timer: u32,
        band: u32,
        overrun: u32,
        trap: u32,
        status: u32,
        int: u32,
        pointer: u64,
        user_time: u64,
        system_time: u64,
        place: SignalFdPlace,
    }
}
record! {
    /// The end of it: where in the program a fault or a refused call was.
    ///
    /// Bare: `address`, `lowest_bit`, `gap`, `call`, `call_address` and `arch` are as C has them, and filled in there too. `rest` is 0.
    pub struct SignalFdPlace {
        address: u64,
        lowest_bit: u16,
        gap: u16,
        call: u32,
        call_address: u64,
        arch: u32,
        rest: [u32; 7],
    }
}
const _: () = {
    laid_out(size_of::<SignalFdInfo>() == 128);
    laid_out(offset_of!(SignalFdInfo, status) == 40);
    laid_out(offset_of!(SignalFdInfo, pointer) == 48);
    laid_out(offset_of!(SignalFdInfo, place) == 72);
    laid_out(offset_of!(SignalFdInfo, place.call) == 84);
    laid_out(offset_of!(SignalFdInfo, place.call_address) == 88);
    laid_out(offset_of!(SignalFdInfo, place.arch) == 96);
};
/// What the bytes behind the code are, for this signal and this code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Says {
    Sender,
    SenderAndValue,
    Timer,
    /// A descriptor is ready.
    Ready,
    Child,
    Fault,
    /// And how much of the memory is broken.
    BrokenMemory,
    Call,
}
impl Says {
    /// *(Asked of real Linux with `rt_sigqueueinfo`: `tests/signalfd.rs` has its answers.)*
    ///
    /// Bare: `code` is `si_code`, as C has it.
    fn of(signal: Option<Signal>, code: i32) -> Says {
        let (its_own, highest) = match signal {
            Some(Signal::SIGILL) => (Says::Fault, 11),
            Some(Signal::SIGFPE) => (Says::Fault, 15),
            Some(Signal::SIGSEGV) => (Says::Fault, 10),
            Some(Signal::SIGBUS) if matches!(code, 4 | 5) => (Says::BrokenMemory, 5),
            Some(Signal::SIGBUS) => (Says::Fault, 5),
            Some(Signal::SIGTRAP) => (Says::Fault, 6),
            Some(Signal::SIGCHLD) => (Says::Child, 6),
            Some(Signal::SIGSYS) => (Says::Call, 2),
            _ => (Says::Ready, 6),
        };
        match code {
            -2 => Says::Timer,
            -5 => Says::Ready,
            ..0 => Says::SenderAndValue,
            0 => Says::Sender,
            _ if code <= highest => its_own,
            1..=6 => Says::Ready,
            _ => Says::Sender,
        }
    }
}
impl SignalFdPlace {
    const EMPTY: SignalFdPlace = SignalFdPlace {
        address: 0,
        lowest_bit: 0,
        gap: 0,
        call: 0,
        call_address: 0,
        arch: 0,
        rest: [0; 7],
    };
}
impl SignalFdInfo {
    const EMPTY: SignalFdInfo = SignalFdInfo {
        what: SigWhat {
            signal: 0,
            errno: 0,
            code: 0,
        },
        pid: 0,
        user: Uid(0),
        fd: 0,
        timer: 0,
        band: 0,
        overrun: 0,
        trap: 0,
        status: 0,
        int: 0,
        pointer: 0,
        user_time: 0,
        system_time: 0,
        place: SignalFdPlace::EMPTY,
    };
    /// The same as a handler hears in its [`SigInfo`], where one place has many meanings. Here each has a name of its own.
    pub fn of(info: &SigInfo) -> SignalFdInfo {
        let SigInfo {
            what, child, value, ..
        } = info;
        let both = |low: u32, high: u32| u64::from(low) | u64::from(high) << 32;
        let [behind, a, b, c, d] = value.0;
        let (first, second, third) = (child.pid, child.user, child.status);
        let its = SignalFdInfo {
            what: *what,
            ..Self::EMPTY
        };
        let of_a_sender = SignalFdInfo {
            pid: first,
            user: second,
            ..its
        };
        let address = both(first, second.0);
        let nowhere = SignalFdPlace::EMPTY;
        let at_a_place = |place| SignalFdInfo { place, ..its };
        let says = Says::of(Signal::new(what.signal), what.code.cast_signed());
        match says {
            Says::Sender => of_a_sender,
            Says::SenderAndValue if wrong!(ASignalfdForgetsTheValue) => of_a_sender,
            Says::SenderAndValue => SignalFdInfo {
                int: third,
                pointer: both(third, behind),
                ..of_a_sender
            },
            Says::Timer => SignalFdInfo {
                timer: first,
                overrun: second.0,
                int: third,
                pointer: both(third, behind),
                ..its
            },
            Says::Ready => SignalFdInfo {
                band: first,
                fd: third,
                ..its
            },
            Says::Child => SignalFdInfo {
                status: third,
                user_time: both(a, b),
                system_time: both(c, d),
                ..of_a_sender
            },
            Says::Fault => at_a_place(SignalFdPlace { address, ..nowhere }),
            Says::BrokenMemory => at_a_place(SignalFdPlace {
                address,
                lowest_bit: (third & 0xffff) as u16,
                ..nowhere
            }),
            Says::Call => at_a_place(SignalFdPlace {
                call_address: address,
                call: third,
                arch: behind,
                ..nowhere
            }),
        }
    }
}
