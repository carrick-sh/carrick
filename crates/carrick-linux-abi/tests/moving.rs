//! What a program asks for with copy_file_range(2), sendfile(2) and splice(2).
use carrick_linux_abi::{
    ByteCount, CopyFlags, Errno, FromAnyArg, FromArg, Offset, Position, SpliceFlags, ToMove,
};

/// `SPLICE_F_NONBLOCK` is 2. What is above the lower half says nothing.
#[test]
fn a_splice_takes_four_flags() {
    for (raw, never_waits) in [
        (0, Some(false)),
        (2, Some(true)),
        (1 | 4 | 8, Some(false)),
        (15, Some(true)),
        (1 << 32, Some(false)),
        (1 << 32 | 15, Some(true)),
        (16, None),
        (1 << 31, None),
        (u64::MAX, None),
    ] {
        let flags = SpliceFlags::from_arg(raw);
        assert_eq!(
            flags.map(SpliceFlags::never_waits),
            never_waits,
            "flags {raw:#x}"
        );
    }
}
#[cfg(target_os = "linux")]
#[test]
fn the_c_library_has_the_same_flags() {
    use libc::{SPLICE_F_GIFT, SPLICE_F_MORE, SPLICE_F_MOVE, SPLICE_F_NONBLOCK};
    for (flag, never_waits) in [
        (SPLICE_F_MOVE, false),
        (SPLICE_F_NONBLOCK, true),
        (SPLICE_F_MORE, false),
        (SPLICE_F_GIFT, false),
    ] {
        let flags = SpliceFlags::from_arg(flag.into()).expect("splice(2) has it");
        assert_eq!(flags.never_waits(), never_waits, "flag {flag}");
    }
}
#[test]
fn a_copy_takes_no_flag() {
    for (raw, is_one) in [(0, true), (1 << 32, true), (1, false), (1 << 31, false)] {
        let flags = CopyFlags::from_arg(raw);
        assert_eq!(flags.is_some(), is_one, "flags {raw:#x}");
    }
}
/// In the order of `moving_arguments`, and with its answers. What it says of a file's end is left out: a place there is one all the same.
#[test]
fn a_place_and_a_length() {
    const MANY: u64 = u64::MAX;
    const INVALID: Option<Errno> = Some(Errno::EINVAL);
    const TOO_FAR: Option<Errno> = Some(Errno::EOVERFLOW);
    for (place, len, copies, others) in [
        (0, MANY, None, INVALID),
        (1, MANY, TOO_FAR, INVALID),
        (0, 1 << 63, None, INVALID),
        (0, MANY >> 1, None, None),
        (1, MANY >> 1, None, INVALID),
        // `splice` has looked at the length before, and is done.
        (-5, 0, INVALID, INVALID),
        (-5, 1, INVALID, INVALID),
        (-5, 4, INVALID, INVALID),
        (-5, 5, TOO_FAR, INVALID),
        (-5, 6, TOO_FAR, INVALID),
        (i64::MIN, 10, INVALID, INVALID),
        (i64::MAX, 1, None, INVALID),
    ] {
        let bytes = ToMove::from_any_arg(len);
        let at = Offset::from_any_arg(place.cast_unsigned());
        let is = Position::new(place.cast_unsigned());
        for (call, answer, error) in [
            ("copy_file_range", bytes.copies_from(at), copies),
            ("sendfile and splice", bytes.begins_at(at), others),
        ] {
            let expected = match error {
                Some(error) => Err(error),
                None => Ok(is.expect("a place")),
            };
            assert_eq!(answer, expected, "{call}, {place} and {len:#x}");
        }
    }
}
#[test]
fn a_call_moves_so_many_at_most() {
    for (raw, most) in [
        (0, 0),
        (1, 1),
        (1 << 32, ByteCount::MAX),
        (u64::MAX, ByteCount::MAX),
    ] {
        let bytes = ToMove::from_any_arg(raw);
        assert_eq!(bytes.in_one_call().get(), most, "{raw:#x} bytes");
        assert_eq!(bytes.is_nothing(), raw == 0, "{raw:#x} bytes");
    }
}
