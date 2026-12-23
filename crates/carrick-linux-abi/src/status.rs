//! Linux exit codes, signals, and conversion between [`Status`] and the neutral [`End`].

use carrick_wire::{End, How};

/// A Linux exit code (`0..=255`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExitCode(u8);

impl ExitCode {
    /// Takes the low 8 bits of a syscall argument, matching Linux `exit_group`.
    pub const fn from_arg(raw: u64) -> ExitCode {
        ExitCode((raw & 0xff) as u8)
    }

    /// Accepts only `0..=255`.
    pub const fn new(code: u32) -> Option<ExitCode> {
        if code <= u8::MAX as u32 {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "bounded to 0..=u8::MAX above"
            )]
            Some(ExitCode(code as u8))
        } else {
            None
        }
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

/// A Linux signal number (`1..=64`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Signal(u8);

impl Signal {
    pub const SIGILL: Signal = Signal(4);
    pub const SIGTRAP: Signal = Signal(5);
    pub const SIGBUS: Signal = Signal(7);
    pub const SIGFPE: Signal = Signal(8);
    pub const SIGKILL: Signal = Signal(9);
    pub const SIGSEGV: Signal = Signal(11);

    pub const fn new(number: u32) -> Option<Signal> {
        if number >= 1 && number <= 64 {
            #[expect(clippy::cast_possible_truncation, reason = "bounded to 1..=64 above")]
            Some(Signal(number as u8))
        } else {
            None
        }
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

/// A Linux process's final status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Exited(ExitCode),
    Signalled(Signal),
}

/// Why an [`End`] could not become a Linux [`Status`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadEnd {
    ExitCodeOutOfRange(u32),
    SignalOutOfRange(u32),
    /// `How::Killed` or `How::OutOfMemory` carried a non-zero code (neutral `End` requires 0).
    UnexpectedCode {
        how: How,
        code: u32,
    },
}

impl TryFrom<End> for Status {
    type Error = BadEnd;

    fn try_from(end: End) -> Result<Status, BadEnd> {
        match end.how {
            How::Exited => ExitCode::new(end.code)
                .map(Status::Exited)
                .ok_or(BadEnd::ExitCodeOutOfRange(end.code)),
            How::Faulted => {
                if end.code == 0 {
                    Ok(Status::Signalled(Signal::SIGSEGV))
                } else {
                    Signal::new(end.code)
                        .map(Status::Signalled)
                        .ok_or(BadEnd::SignalOutOfRange(end.code))
                }
            }
            How::Killed | How::OutOfMemory => {
                if end.code == 0 {
                    Ok(Status::Signalled(Signal::SIGKILL))
                } else {
                    Err(BadEnd::UnexpectedCode {
                        how: end.how,
                        code: end.code,
                    })
                }
            }
        }
    }
}

impl From<Status> for End {
    fn from(status: Status) -> End {
        match status {
            Status::Exited(code) => End {
                how: How::Exited,
                code: u32::from(code.get()),
            },
            Status::Signalled(sig) => {
                if sig == Signal::SIGKILL {
                    End {
                        how: How::Killed,
                        code: 0,
                    }
                } else {
                    End {
                        how: How::Faulted,
                        code: u32::from(sig.get()),
                    }
                }
            }
        }
    }
}
