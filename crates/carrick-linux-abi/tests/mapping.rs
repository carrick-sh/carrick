//! What mmap(2), munmap(2), mprotect(2), mremap(2) and madvise(2) take. `maps`, `mappings`, `moves`, `remaps` and `advice` ask
//! Linux, and `carrick-ladder` compares.
use carrick_arch::{PAGE, Pages, Rights, UserVa, VaRange};
use carrick_linux_abi::*;

const READ: Option<Rights> = rights(false, false);
const fn rights(write: bool, execute: bool) -> Option<Rights> {
    Some(Rights { write, execute })
}

#[test]
fn rights_as_mmap_and_mprotect_take_them() {
    for (raw, want) in [
        (0, None),
        (1, READ),
        (2, rights(true, false)),
        (3, rights(true, false)),
        (4, rights(false, true)),
        (5, rights(false, true)),
        (7, rights(true, true)),
        // Semaphores.
        (8, None),
        (9, READ),
    ] {
        assert_eq!(MapRights::from_any_arg(raw).0, want, "mmap takes {raw:#x}");
        let new = NewRights::from_any_arg(raw);
        assert_eq!(new, NewRights::These(want), "mprotect takes {raw:#x}");
    }
    use NewRights::{BothWays, GrowsDown, GrowsUp, Unknown};
    for (more, want) in [
        (0x10, Unknown),
        (0x100, Unknown),
        (1 << 32, Unknown),
        (1 << 63, Unknown),
        (0x100_0000, GrowsDown(READ)),
        (0x200_0000, GrowsUp),
        (0x100_0010, Unknown),
        (0x300_0000, BothWays),
        (0x300_0010, BothWays),
    ] {
        assert_eq!(
            MapRights::from_any_arg(1 | more).0,
            READ,
            "mmap takes {more:#x}"
        );
        assert_eq!(
            NewRights::from_any_arg(1 | more),
            want,
            "mprotect takes {more:#x}"
        );
    }
}
#[test]
fn a_length_is_in_whole_pages() {
    let page = PAGE as u64;
    let most = UserVa::END / page;
    for (raw, want) in [
        (0, Some(0)),
        (1, Some(1)),
        (page, Some(1)),
        (page + 1, Some(2)),
        (UserVa::END, Some(most as usize)),
        (UserVa::END + 1, None),
        (1 << 62, None),
        // Rounded up in bytes it would be 0.
        (u64::MAX, None),
    ] {
        let len = Length::from_any_arg(raw);
        assert_eq!(len.pages(), want.map(Pages), "{raw} bytes");
        assert_eq!(len.is_none(), raw == 0, "whether {raw} bytes are none");
    }
}
/// The program `orders` asks real Linux.
#[test]
fn a_length_in_large_pages() {
    const LARGE: u64 = 2 << 20;
    let its_pages = Pages(512);
    for (raw, want) in [
        (0, Some(0)),
        (1, Some(512)),
        (LARGE, Some(512)),
        (LARGE + 1, Some(1024)),
        // Too long, and still a length.
        (0_u64.wrapping_sub(LARGE), None),
        // No large page holds the next byte.
        (0_u64.wrapping_sub(LARGE - 1), Some(0)),
        (0_u64.wrapping_sub(PAGE as u64), Some(0)),
        (u64::MAX, Some(0)),
    ] {
        let len = Length::from_any_arg(raw).in_large(its_pages);
        assert_eq!(len.pages(), want.map(Pages), "{raw:#x} bytes");
    }
    // As mremap(2) has it, in pages of the usual size.
    let len = |raw| Length::from_any_arg(raw).or_none();
    assert!(len(u64::MAX).is_none() && !len(0_u64.wrapping_sub(PAGE as u64)).is_none());
    assert_eq!(len(PAGE as u64 + 1).pages(), Some(Pages(2)));
}
/// A program may name an end that no address space has. How much of that is inside, and whether it has an end at all, are two
/// questions.
/// mlock(2): "All pages that contain a part of the specified address range". The program `filetofile` asks real Linux.
#[test]
fn a_length_in_bytes_has_all_its_pages() {
    const P: u64 = PAGE as u64;
    for (at, len, start, pages, what) in [
        (P, P, P, 1, "one page"),
        (P, P + 1, P, 2, "a byte more"),
        (2 * P - 5, 10, P, 2, "ten bytes over the end of a page"),
        (P + 1, 10, P, 1, "ten bytes inside of one"),
        (P + 1, 0, P, 1, "nothing, and not from a page's beginning"),
        (P, 0, P, 0, "nothing"),
        (P, u64::MAX, P, 0, "a length that wraps to 0"),
    ] {
        let (first, its) =
            MarkedVa::<X86_64>::from_any_arg(at).around(LengthInBytes::from_any_arg(len));
        assert_eq!(first.start(), UserVa::new(start), "where it begins: {what}");
        assert_eq!(its.pages(), Some(Pages(pages)), "its pages: {what}")
    }
}

#[test]
fn where_a_stretch_ends() {
    let page = PAGE as u64;
    let last = UserVa::END - page;
    let range = |start, pages| VaRange {
        start: UserVa::new(start).expect("inside"),
        pages: Pages(pages),
    };
    for (at, len, want) in [
        (0x5000, 2 * page, Stretch::Whole(range(0x5000, 2))),
        (0x5000, 0, Stretch::Whole(range(0x5000, 0))),
        (last, page, Stretch::Whole(range(last, 1))),
        (last, 2 * page, Stretch::CutOff(range(last, 1))),
        (last - page, 1 << 63, Stretch::CutOff(range(last - page, 2))),
        (UserVa::END, page, Stretch::Outside),
        (1 << 63, page, Stretch::Outside),
        (
            0x5000,
            0_u64.wrapping_sub(0x6000),
            Stretch::CutOff(range(0x5000, (last / page) as usize - 4)),
        ),
        (0x5000, 0_u64.wrapping_sub(0x5000), Stretch::Wraps),
        (0x5000, u64::MAX, Stretch::Wraps),
        (1 << 63, 1 << 63, Stretch::Wraps),
    ] {
        let got = MarkedVa::<X86_64>::from_any_arg(at).stretch(Length::from_any_arg(len));
        assert_eq!(got, want, "{len:#x} bytes from {at:#x} on");
    }
}
#[test]
fn an_offset_is_a_whole_page() {
    let page = PAGE as u64;
    for (raw, want) in [(0, Some(0)), (page, Some(1)), (5 * page, Some(5))] {
        let offset = MapOffset::from_arg(raw).map(|offset| offset.0.0);
        assert_eq!(offset, want, "offset {raw:#x}");
    }
    for raw in [1, page - 1, page + 1, u64::MAX] {
        assert_eq!(MapOffset::from_arg(raw), None, "offset {raw:#x}");
    }
}
/// Asked on Linux 6.12, with a file, and with a folder, a pipe and the null device for the others.
#[test]
fn a_file_ends_before_its_last_place() {
    /// The page that begins at 2^63, and the one at 2^64.
    const LAST: usize = 1 << 51;
    const ALL: usize = 1 << 52;
    for (from, pages, file, other) in [
        (0, 1, true, true),
        (LAST - 3, 2, true, true),
        (LAST - 2, 1, true, true),
        (LAST - 2, 2, false, true),
        (LAST - 1, 1, false, true),
        (LAST, 1, false, true),
        (ALL - 2, 1, false, true),
        (ALL - 1, 1, false, false),
        (ALL - 1, 2, false, false),
    ] {
        let pages = Pages(pages);
        let from = MapOffset(Pages(from));
        let room = [from.has_room_in_a_file(pages), from.has_room(pages)];
        assert_eq!(room, [file, other], "{pages:?} from {from:?}")
    }
}
/// Asked one by one, on both CPUs *(records of `mapflags-file`)*. The other kinds take any flag. Bits 6 and 7 are flags on x86-64 alone.
/// For `MAP_SYNC`, bit 19, that depends on the file system, and none of ours can do it. The kinds are bits 0 to 3, and bit 5 says that
/// there is no file.
#[test]
fn validate_knows_some_flags() {
    knows_all_but::<X86_64>("x86-64", &[9, 10, 19, 20, 21, 22, 23, 24, 25, 31]);
    knows_all_but::<Aarch64>("arm64", &[6, 7, 9, 10, 19, 20, 21, 22, 23, 24, 25, 31]);
}
fn knows_all_but<C: Cpu>(cpu: &str, unknown: &[u64]) {
    // A file, and large pages without one.
    for of in [0, 0x4_0020_u64] {
        for bit in (4..32).filter(|bit| *bit != 5) {
            let kind = |kind: u64| MapFlags::<C>::from_any_arg(kind | of | 1u64 << bit).kind();
            let validates = match unknown.contains(&bit) {
                true => Err(Errno::EOPNOTSUPP),
                false => Ok(MapKind::Shared),
            };
            assert_eq!(kind(1), Ok(MapKind::Shared), "kind 1 with bit {bit}");
            assert_eq!(kind(2), Ok(MapKind::Private), "kind 2 with bit {bit}");
            assert_eq!(
                kind(3),
                validates,
                "kind 3 with bit {bit} and {of:#x} on {cpu}"
            );
        }
    }
}
#[test]
fn only_arm64_has_marks() {
    for (raw, x86, arm) in [
        (0x1000, Some(0x1000), Some(0x1000)),
        (0xff00_0000_0000_1000, None, Some(0x1000)),
        (0x4000_7fff_0000_1000, None, Some(0x7fff_0000_1000)),
        // An address of the kernel's, and one outside.
        (0xffff_8000_0000_1000, None, None),
        (1 << 48, None, None),
    ] {
        let page = Length::from_any_arg(PAGE as u64);
        let start = |stretch| match stretch {
            Stretch::Whole(range) | Stretch::CutOff(range) => Some(range.start.get()),
            Stretch::Outside | Stretch::Wraps => None,
        };
        let at = start(MarkedVa::<X86_64>::from_any_arg(raw).stretch(page));
        assert_eq!(at, x86, "{raw:#x} on x86-64");
        let at = start(MarkedVa::<Aarch64>::from_any_arg(raw).stretch(page));
        assert_eq!(at, arm, "{raw:#x} on arm64");
    }
}
/// What mremap(2) refuses, and the records of `moves` and `remaps`.
#[test]
fn what_the_flags_of_mremap_say() {
    for (raw, says) in [
        (0, Some(MoveFlags::Stays)),
        (1, Some(MoveFlags::May)),
        (2, None),
        (3, Some(MoveFlags::To)),
        (4, None),
        (5, Some(MoveFlags::LeavesZeros { is_fixed: false })),
        (6, None),
        (7, Some(MoveFlags::LeavesZeros { is_fixed: true })),
        (8, None),
        (9, None),
        (1 << 32 | 1, None),
    ] {
        assert_eq!(MoveFlags::from_arg(raw), says, "{raw:#x}")
    }
}
/// madvise(2) has the names, and the `libc` crate the numbers. They stand here by themselves, because that crate has them only on
/// Linux, and `libc_has_the_same_advice` compares them there. The record of `advice` says which are EINVAL.
const ADVICE: [(&str, u64, Advice); 23] = {
    use Advice::{
        DoFork, DontFork, DontNeed, DontNeedLocked, Free, Hint, KeepOnFork, PopulateRead,
        PopulateWrite, Unwritten, WipeOnFork,
    };
    [
        ("NORMAL", 0, Hint),
        ("RANDOM", 1, Hint),
        ("SEQUENTIAL", 2, Hint),
        ("WILLNEED", 3, Hint),
        ("DONTNEED", 4, DontNeed),
        ("FREE", 8, Free),
        ("REMOVE", 9, Unwritten),
        ("DONTFORK", 10, DontFork),
        ("DOFORK", 11, DoFork),
        ("MERGEABLE", 12, Hint),
        ("UNMERGEABLE", 13, Hint),
        ("HUGEPAGE", 14, Hint),
        ("NOHUGEPAGE", 15, Hint),
        ("DONTDUMP", 16, Hint),
        ("DODUMP", 17, Hint),
        ("WIPEONFORK", 18, WipeOnFork),
        ("KEEPONFORK", 19, KeepOnFork),
        ("COLD", 20, Hint),
        ("PAGEOUT", 21, Hint),
        ("POPULATE_READ", 22, PopulateRead),
        ("POPULATE_WRITE", 23, PopulateWrite),
        ("DONTNEED_LOCKED", 24, DontNeedLocked),
        ("COLLAPSE", 25, Unwritten),
    ]
};
#[test]
fn what_the_advice_of_madvise_says() {
    for raw in 0..200 {
        let known = ADVICE.iter().find(|(_, number, _)| *number == raw);
        let says = known.map(|(_, _, says)| *says);
        assert_eq!(Advice::from_arg(raw), says, "advice {raw:#x}");
        let raw = raw | 1 << 32;
        assert_eq!(Advice::from_arg(raw), says, "advice {raw:#x}")
    }
}
#[cfg(target_os = "linux")]
#[test]
fn libc_has_the_same_advice() {
    let theirs = [
        ("NORMAL", libc::MADV_NORMAL),
        ("RANDOM", libc::MADV_RANDOM),
        ("SEQUENTIAL", libc::MADV_SEQUENTIAL),
        ("WILLNEED", libc::MADV_WILLNEED),
        ("DONTNEED", libc::MADV_DONTNEED),
        ("FREE", libc::MADV_FREE),
        ("REMOVE", libc::MADV_REMOVE),
        ("DONTFORK", libc::MADV_DONTFORK),
        ("DOFORK", libc::MADV_DOFORK),
        ("MERGEABLE", libc::MADV_MERGEABLE),
        ("UNMERGEABLE", libc::MADV_UNMERGEABLE),
        ("HUGEPAGE", libc::MADV_HUGEPAGE),
        ("NOHUGEPAGE", libc::MADV_NOHUGEPAGE),
        ("DONTDUMP", libc::MADV_DONTDUMP),
        ("DODUMP", libc::MADV_DODUMP),
        ("WIPEONFORK", libc::MADV_WIPEONFORK),
        ("KEEPONFORK", libc::MADV_KEEPONFORK),
        ("COLD", libc::MADV_COLD),
        ("PAGEOUT", libc::MADV_PAGEOUT),
        ("POPULATE_READ", libc::MADV_POPULATE_READ),
        ("POPULATE_WRITE", libc::MADV_POPULATE_WRITE),
        ("DONTNEED_LOCKED", libc::MADV_DONTNEED_LOCKED),
        ("COLLAPSE", libc::MADV_COLLAPSE),
    ];
    let theirs = theirs.map(|(name, raw)| (name, u64::try_from(raw).expect("a small number")));
    assert_eq!(ADVICE.map(|(name, number, _)| (name, number)), theirs)
}
#[test]
fn what_the_flags_of_mmap_say() {
    fn on<C: Cpu>() {
        let flags = MapFlags::<C>::from_any_arg;
        for (raw, kind) in [
            (0, Err(Errno::EINVAL)),
            (1, Ok(MapKind::Shared)),
            (2, Ok(MapKind::Private)),
            (3, Ok(MapKind::Shared)),
            (4, Err(Errno::EINVAL)),
            (8, Err(Errno::EINVAL)),
            (10, Err(Errno::EINVAL)),
            (15, Err(Errno::EINVAL)),
        ] {
            assert_eq!(flags(raw).kind(), kind, "what {raw:#x} is");
            let more = raw | 0xffff_ffff_0000_4110;
            assert_eq!(flags(more).kind(), kind, "{raw:#x} and more");
            let large = flags(raw | 0x4_0020);
            assert_eq!(large.kind(), kind, "{raw:#x} of large pages");
            // Small pages without a file are another matter.
            let zeros = match raw {
                3 => Err(Errno::EINVAL),
                8 => Ok(MapKind::Droppable),
                _ => kind,
            };
            assert_eq!(flags(raw | 0x20).kind(), zeros, "{raw:#x} of zeros");
        }
        for (raw, place) in [
            (0x22, MapPlace::Hint),
            (0x32, MapPlace::Fixed),
            (0x10_0022, MapPlace::FixedIfFree),
            (0x10_0032, MapPlace::FixedIfFree),
        ] {
            assert_eq!(flags(raw).place(), place, "where {raw:#x} goes");
        }
        for (raw, wants) in [(0x22, true), (0x4022, false)] {
            assert_eq!(
                !flags(raw).is_unreserved(),
                wants,
                "whether {raw:#x} wants a promise"
            );
        }
        for (raw, zeros) in [(0x02, false), (0x22, true)] {
            assert_eq!(
                flags(raw).is_anonymous(),
                zeros,
                "whether {raw:#x} is of zeros"
            );
        }
        for (raw, locked) in [(0x22, false), (0x2022, true)] {
            assert_eq!(flags(raw).is_locked(), locked, "whether {raw:#x} is locked");
        }
        for (raw, brings) in [
            (0x22, false),
            (0x8022, true),
            (0x1_0022, false),
            (0x1_8022, false),
            (0x2022, true),
            (0x1_2022, true),
        ] {
            let does = flags(raw).brings_pages();
            assert_eq!(does, brings, "whether {raw:#x} brings its pages");
        }
        // Without a size it's the usual one, on both CPUs. The size counts only for a large page.
        let large = |pages| PageSize::Large(Pages(pages));
        for (raw, size) in [
            (0x22, PageSize::Ordinary),
            (0x5400_0022, PageSize::Ordinary),
            (0x4_0022, large(512)),
            (0x5404_0022, large(512)),
            (0x7804_0022, large(1 << 18)),
            (0x3404_0022, PageSize::Unknown),
        ] {
            assert_eq!(
                flags(raw).page_size(),
                size,
                "how large a page of {raw:#x} is"
            );
        }
        // And what changes nothing: a page that stays, and one for a stack.
        assert!(flags(0x122).grows_down() && !flags(0x2_a022).grows_down());
        assert!(!flags(0x2_a022).has_to_be_low());
    }
    on::<X86_64>();
    on::<Aarch64>();
    assert!(MapFlags::<X86_64>::from_any_arg(0x62).has_to_be_low());
    // Low, but at a place that the program says itself.
    assert!(!MapFlags::<X86_64>::from_any_arg(0x72).has_to_be_low());
    assert!(!MapFlags::<Aarch64>::from_any_arg(0x62).has_to_be_low());
    // 64 KB and 32 MB.
    for (raw, pages) in [(0x4004_0022, 16), (0x6404_0022, 8192)] {
        let x86 = MapFlags::<X86_64>::from_any_arg(raw).page_size();
        assert_eq!(x86, PageSize::Unknown, "{raw:#x} on x86-64");
        let arm = MapFlags::<Aarch64>::from_any_arg(raw).page_size();
        assert_eq!(arm, PageSize::Large(Pages(pages)), "{raw:#x} on arm64");
    }
}
#[test]
fn the_lowest_address_is_the_cpus_own() {
    assert_eq!(X86_64::LOWEST.get(), 65_536);
    assert_eq!(Aarch64::LOWEST.get(), 32_768);
}
