//! splice(2) and tee(2) argument rules, decided once for every venue
//! (#1790). The order is the one the native oracle's LTP `splice03` and
//! `splice07` matrices fixed for the host-side implementation this moved
//! out of (`carrick-kernel`'s `dispatch/fs/transfer.rs`): a venue supplies
//! plain facts about the two descriptors and applies the verdict. Nothing
//! here reads a descriptor table or moves a byte.

use carrick_abi::LinuxSpliceFlags;
use carrick_syscall_abi::{LINUX_EBADF, LINUX_EINVAL, LINUX_ESPIPE, LinuxErrno};

/// Largest byte count one transfer call moves (`MAX_RW_COUNT`).
pub const MAX_RW_COUNT: u64 = 0x7fff_f000;

/// What a venue knows about one end of a splice before any effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpliceEnd {
    /// The descriptor names an open description.
    pub open: bool,
    /// The description is open for this end's direction: reading for the
    /// source, writing for the destination. `O_PATH` is neither.
    pub permitted: bool,
    /// The description is a genuine pipe end (a character device is not).
    pub pipe: bool,
    /// The description has splice operations at all. False for the ones
    /// Linux refuses on either side of a pipe (an io_uring ring, a
    /// `memfd_secret`).
    pub spliceable: bool,
}

impl SpliceEnd {
    /// A descriptor that names nothing.
    pub const CLOSED: Self = Self {
        open: false,
        permitted: false,
        pipe: false,
        spliceable: false,
    };
}

/// The verdict on a splice or tee before any byte moves.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpliceCheck {
    /// The call fails with this errno and has no effect.
    Errno(LinuxErrno),
    /// A zero-length call: it returns 0 and has no effect.
    Zero,
    /// The call may transfer at most `count` bytes. `nonblock` is
    /// `SPLICE_F_NONBLOCK`; a venue adds its descriptions' `O_NONBLOCK`.
    Transfer { count: u64, nonblock: bool },
}

/// splice(2)'s rules that need no fact about what an end is: unknown flag
/// bits are EINVAL; then a source that is closed or not open for reading is
/// EBADF, and so is a destination that is closed or not open for writing.
/// A venue that cannot tell whether an open end is a pipe (a host-backed
/// FIFO or inherited pipe) may answer only these, and must leave every
/// later rule to the venue that can.
pub fn check_splice_descriptors(
    flags: u64,
    source: SpliceEnd,
    destination: SpliceEnd,
) -> Result<LinuxSpliceFlags, LinuxErrno> {
    let flags = LinuxSpliceFlags::from_bits(flags).ok_or(LINUX_EINVAL)?;
    if !source.open || !source.permitted {
        return Err(LINUX_EBADF);
    }
    if !destination.open || !destination.permitted {
        return Err(LINUX_EBADF);
    }
    Ok(flags)
}

/// splice(2), through its descriptor rules: unknown flag bits are EINVAL;
/// then a source that is closed or not open for reading is EBADF, and so is
/// a destination that is closed or not open for writing; then a call with
/// no pipe end, or with an end that has no splice operations, is EINVAL;
/// then a zero length returns 0. `len` is capped at [`MAX_RW_COUNT`].
pub fn check_splice_ends(
    flags: u64,
    source: SpliceEnd,
    destination: SpliceEnd,
    len: u64,
) -> SpliceCheck {
    let flags = match check_splice_descriptors(flags, source, destination) {
        Ok(flags) => flags,
        Err(errno) => return SpliceCheck::Errno(errno),
    };
    if !source.pipe && !destination.pipe {
        return SpliceCheck::Errno(LINUX_EINVAL);
    }
    if !source.spliceable || !destination.spliceable {
        return SpliceCheck::Errno(LINUX_EINVAL);
    }
    if len == 0 {
        return SpliceCheck::Zero;
    }
    SpliceCheck::Transfer {
        count: len.min(MAX_RW_COUNT),
        nonblock: flags.contains(LinuxSpliceFlags::NONBLOCK),
    }
}

/// splice(2)'s rules for a call [`check_splice_ends`] let through: an
/// offset pointer for a pipe end is ESPIPE (the source's first), and a pipe
/// spliced into itself is EINVAL.
pub fn check_splice_offsets(
    source: SpliceEnd,
    source_offset: bool,
    destination: SpliceEnd,
    destination_offset: bool,
    same_pipe: bool,
) -> Result<(), LinuxErrno> {
    if source.pipe && source_offset {
        return Err(LINUX_ESPIPE);
    }
    if destination.pipe && destination_offset {
        return Err(LINUX_ESPIPE);
    }
    if same_pipe {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

/// tee(2): unknown flag bits are EINVAL; so is a call whose ends are not a
/// pipe's read end and a pipe's write end (`paired`), or name one pipe;
/// then a zero length returns 0.
pub fn check_tee(flags: u64, paired: bool, same_pipe: bool, len: u64) -> SpliceCheck {
    let Some(flags) = LinuxSpliceFlags::from_bits(flags) else {
        return SpliceCheck::Errno(LINUX_EINVAL);
    };
    if !paired || same_pipe {
        return SpliceCheck::Errno(LINUX_EINVAL);
    }
    if len == 0 {
        return SpliceCheck::Zero;
    }
    SpliceCheck::Transfer {
        count: len.min(MAX_RW_COUNT),
        nonblock: flags.contains(LinuxSpliceFlags::NONBLOCK),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READ_END: SpliceEnd = SpliceEnd {
        open: true,
        permitted: true,
        pipe: true,
        spliceable: true,
    };
    const FILE: SpliceEnd = SpliceEnd {
        pipe: false,
        ..READ_END
    };
    const WRONG_MODE: SpliceEnd = SpliceEnd {
        permitted: false,
        ..READ_END
    };
    const NO_SPLICE_OPS: SpliceEnd = SpliceEnd {
        spliceable: false,
        ..FILE
    };

    fn errno(e: LinuxErrno) -> SpliceCheck {
        SpliceCheck::Errno(e)
    }

    /// The descriptor rules decide only flags and EBADF, whatever the ends
    /// are, and agree with `check_splice_ends` on every input they decide:
    /// a venue that cannot see what an end is answers these and nothing
    /// else.
    #[test]
    fn splice_descriptor_rules_are_the_prefix_of_the_end_rules() {
        let ends = [SpliceEnd::CLOSED, WRONG_MODE, READ_END, FILE, NO_SPLICE_OPS];
        for flags in [0, 0x10, 2] {
            for source in ends {
                for destination in ends {
                    match check_splice_descriptors(flags, source, destination) {
                        Err(e) => {
                            assert_eq!(check_splice_ends(flags, source, destination, 4), errno(e));
                        }
                        Ok(_) => assert!(source.permitted && destination.permitted),
                    }
                }
            }
        }
        // Two non-pipe ends pass the prefix: their verdict is not its own.
        assert!(check_splice_descriptors(0, FILE, FILE).is_ok());
        assert_eq!(
            check_splice_descriptors(0x10, SpliceEnd::CLOSED, FILE),
            Err(LINUX_EINVAL)
        );
        assert_eq!(
            check_splice_descriptors(0, FILE, WRONG_MODE),
            Err(LINUX_EBADF)
        );
    }

    /// Each rule outranks every rule after it: the input of row N breaks
    /// rule N and every later rule it can.
    #[test]
    fn splice_end_rules_are_ordered_flags_badf_pipe_ops_zero() {
        // Bad flags outrank a closed source and a zero length.
        assert_eq!(
            check_splice_ends(0x10, SpliceEnd::CLOSED, SpliceEnd::CLOSED, 0),
            errno(LINUX_EINVAL)
        );
        // A closed or wrong-mode source outranks the no-pipe rule (FILE
        // destination) and a zero length.
        for source in [SpliceEnd::CLOSED, WRONG_MODE] {
            assert_eq!(check_splice_ends(0, source, FILE, 0), errno(LINUX_EBADF));
        }
        for destination in [SpliceEnd::CLOSED, WRONG_MODE] {
            assert_eq!(
                check_splice_ends(0, FILE, destination, 0),
                errno(LINUX_EBADF)
            );
        }
        // No pipe end: EINVAL before a zero length returns 0.
        assert_eq!(check_splice_ends(0, FILE, FILE, 0), errno(LINUX_EINVAL));
        // An end without splice operations: EINVAL beside a real pipe.
        assert_eq!(
            check_splice_ends(0, NO_SPLICE_OPS, READ_END, 0),
            errno(LINUX_EINVAL)
        );
        assert_eq!(
            check_splice_ends(0, READ_END, NO_SPLICE_OPS, 0),
            errno(LINUX_EINVAL)
        );
        assert_eq!(check_splice_ends(0, READ_END, FILE, 0), SpliceCheck::Zero);
    }

    #[test]
    fn splice_transfer_caps_the_count_and_carries_nonblock() {
        assert_eq!(
            check_splice_ends(0, READ_END, FILE, u64::MAX),
            SpliceCheck::Transfer {
                count: MAX_RW_COUNT,
                nonblock: false
            }
        );
        assert_eq!(
            check_splice_ends(0x2 | 0x1, FILE, READ_END, 7),
            SpliceCheck::Transfer {
                count: 7,
                nonblock: true
            }
        );
    }

    #[test]
    fn splice_offset_on_a_pipe_end_is_espipe_before_same_pipe_einval() {
        assert_eq!(
            check_splice_offsets(READ_END, true, READ_END, false, true),
            Err(LINUX_ESPIPE)
        );
        assert_eq!(
            check_splice_offsets(READ_END, false, READ_END, true, true),
            Err(LINUX_ESPIPE)
        );
        assert_eq!(
            check_splice_offsets(READ_END, false, READ_END, false, true),
            Err(LINUX_EINVAL)
        );
        // A file end takes an offset.
        assert_eq!(
            check_splice_offsets(FILE, true, READ_END, false, false),
            Ok(())
        );
        assert_eq!(
            check_splice_offsets(READ_END, false, FILE, true, false),
            Ok(())
        );
    }

    #[test]
    fn tee_rules_are_ordered_flags_pair_same_zero() {
        assert_eq!(check_tee(0x10, false, true, 0), errno(LINUX_EINVAL));
        assert_eq!(check_tee(0, false, false, 0), errno(LINUX_EINVAL));
        assert_eq!(check_tee(0, true, true, 0), errno(LINUX_EINVAL));
        assert_eq!(check_tee(0, true, false, 0), SpliceCheck::Zero);
        assert_eq!(
            check_tee(0x2, true, false, u64::MAX),
            SpliceCheck::Transfer {
                count: MAX_RW_COUNT,
                nonblock: true
            }
        );
    }
}
