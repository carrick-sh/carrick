//! Where a path, a read and a seek begin. What `open` makes of its flags is compared with Linux in `carrick-guest-linux`.
use carrick_linux_abi::*;

const LAST: u64 = i64::MAX as u64;

/// lseek(2) and pread(2). Linux 7.0.14 (x86-64) took the last place that a file can have, and none behind it.
#[test]
fn a_place_is_never_below_0_or_too_far() {
    let place = |at| Position::new(at).unwrap();
    assert_eq!(Position::START.get(), 0);
    assert_eq!([0, 5, LAST].map(|at| place(at).get()), [0, 5, LAST]);
    assert_eq!([LAST + 1, u64::MAX].map(Position::new), [None, None]);
    for (from, by, to) in [
        (5, 3, Some(8)),
        (5, -5, Some(0)),
        (5, -6, None),
        (5, i64::MIN, None),
        (LAST, 0, Some(LAST)),
        (LAST, 1, None),
        (LAST, i64::MAX, None),
        (LAST, -i64::MAX, Some(0)),
        (LAST, i64::MIN, None),
        (0, i64::MAX, Some(LAST)),
    ] {
        let by = Offset::from_any_arg(by as u64);
        let got = place(from).moved(by).map(Position::get);
        assert_eq!(got, to, "{by:?} from {from}");
        if from == 0 {
            assert_eq!(by.as_a_place().map(Position::get), to);
        }
    }
    for (from, bytes, to) in [
        (5, 3, Some(8)),
        (LAST - 1, 1, Some(LAST)),
        (LAST, 0, Some(LAST)),
        (LAST, 1, None),
        (1, LAST, None),
        (1, u64::MAX, None),
    ] {
        let got = place(from).behind(bytes).map(Position::get);
        assert_eq!(got, to, "{bytes} bytes from {from}");
    }
}

/// Only its low half counts, as with every descriptor. `AT_FDCWD` is -100: openat(2).
#[test]
fn a_path_begins_somewhere() {
    let high = 7 << 32;
    let here = (-100i64) as u64;
    for (raw, want) in [
        (here, RelativeTo::WorkingFolder),
        (here & 0xffff_ffff, RelativeTo::WorkingFolder),
        (here & 0xffff_ffff | high, RelativeTo::WorkingFolder),
        (0, RelativeTo::Descriptor(Fd::STDIN)),
        (1 | high, RelativeTo::Descriptor(Fd::STDOUT)),
        (u64::MAX, RelativeTo::Nothing),
        (here - 1, RelativeTo::Nothing),
        (1 << 31, RelativeTo::Nothing),
    ] {
        assert_eq!(RelativeTo::from_any_arg(raw), want, "{raw:#x}");
    }
}

#[test]
fn a_seek_counts_from_somewhere() {
    use Whence::*;
    let want = [
        Some(Start),
        Some(Here),
        Some(End),
        Some(Data),
        Some(Hole),
        None,
    ];
    assert_eq!([0, 1, 2, 3, 4, 5].map(Whence::from_arg), want);
    assert_eq!(
        [1 << 32, 1 << 31, u64::MAX].map(Whence::from_arg),
        [Some(Start), None, None]
    );
}

/// `O_TMPFILE` has the bit of `O_DIRECTORY` in it. All other sets are in `open_says_what_linux_said`.
#[test]
fn a_file_without_a_name_wants_a_folder_and_to_be_written() {
    fn on<C: Cpu>() {
        let how = |access, all: &[OpenFlag<C>]| {
            How::of(
                all.iter()
                    .copied()
                    .fold(OpenFlags::new(access), OpenFlags::with),
            )
        };
        let (nameless, folder) = (OpenFlag::NAMELESS, OpenFlag::DIRECTORY);
        let without_a_name = |access, never_named| {
            Some(How::Nameless {
                access,
                follow: true,
                never_named,
            })
        };
        for access in [Access::Write, Access::Both] {
            assert_eq!(
                how(access, &[nameless, folder]),
                without_a_name(access, false)
            );
            let all = [nameless, folder, OpenFlag::EXCL];
            assert_eq!(how(access, &all), without_a_name(access, true));
        }
        assert_eq!(how(Access::Read, &[nameless, folder]), None);
        assert_eq!(how(Access::Write, &[nameless]), None);
    }
    on::<X86_64>();
    on::<Aarch64>();
}
