//! Linux exit codes, how a process ended, and conversion between [`Status`] and the neutral [`End`].

use crate::{FromAnyArg, Signal, call::only_here::OnlyHere};
use carrick_wire::{End, How, record, wrong};

/// A Linux exit code (`0..=255`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExitCode(u8);

impl ExitCode {
    /// Takes the low 8 bits of a syscall argument, matching Linux `exit_group`.
    ///
    /// Bare: a register, and this makes the type of it.
    pub const fn from_arg(raw: u64) -> ExitCode {
        ExitCode((raw & 0xff) as u8)
    }

    /// Accepts only `0..=255`.
    ///
    /// Bare: what the type is made of.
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

    /// Bare: the code itself.
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl OnlyHere for ExitCode {}
impl FromAnyArg for ExitCode {
    fn from_any_arg(raw: u64) -> ExitCode {
        ExitCode::from_arg(raw)
    }
}

/// A Linux process's final status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Exited(ExitCode),
    Signalled(Signal),
}

record! {
    /// How a child ended, as `wait4` writes it. The macros in wait(2) take it apart: a code is in the second byte,
    /// and a signal in the first, which is 0 after a code.
    ///
    /// Linux adds 128 to the signal if there is a core file. We never write one.
    pub struct WaitStatus(u32);
}
impl From<Status> for WaitStatus {
    fn from(status: Status) -> WaitStatus {
        WaitStatus(match status {
            Status::Exited(code) if wrong!(ACodeLooksLikeASignal) => u32::from(code.get()),
            Status::Exited(code) => u32::from(code.get()) << 8,
            Status::Signalled(signal) => u32::from(signal.get()),
        })
    }
}

/// Why an [`End`] could not become a Linux [`Status`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadEnd {
    ExitCodeOutOfRange(
        /// Bare: what is no [`ExitCode`].
        u32,
    ),
    SignalOutOfRange(
        /// Bare: what is no [`Signal`].
        u32,
    ),
    /// `How::Killed` or `How::OutOfMemory` carried a non-zero code (neutral `End` requires 0).
    UnexpectedCode {
        how: How,
        /// Bare: a number that should be 0.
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
