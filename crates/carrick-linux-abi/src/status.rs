//! Linux exit codes, signals, and conversion from the neutral [`End`].

use carrick_wire::{End, How};

/// A Linux exit code (`0..=255`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExitCode(u8);

impl ExitCode {
    /// Takes the low 8 bits of a syscall argument, matching Linux `exit_group`.
    pub const fn from_arg(raw: u64) -> ExitCode {
        let [low, ..] = raw.to_le_bytes();
        ExitCode(low)
    }

    /// Accepts only `0..=255`.
    pub const fn new(code: u32) -> Option<ExitCode> {
        if code <= u8::MAX as u32 {
            let [low, ..] = code.to_le_bytes();
            Some(ExitCode(low))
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
    pub const SIGKILL: Signal = Signal(9);
    pub const SIGSEGV: Signal = Signal(11);

    pub const fn new(number: u32) -> Option<Signal> {
        if number >= 1 && number <= 64 {
            let [low, ..] = number.to_le_bytes();
            Some(Signal(low))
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
    UnexpectedCode { how: How, code: u32 },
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
            How::Killed => {
                if end.code == 0 {
                    Ok(Status::Signalled(Signal::SIGKILL))
                } else {
                    Signal::new(end.code)
                        .map(Status::Signalled)
                        .ok_or(BadEnd::UnexpectedCode {
                            how: end.how,
                            code: end.code,
                        })
                }
            }
            How::OutOfMemory => {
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
