//! What mmap(2), munmap(2) and mprotect(2) take. `maps` and `mappings` ask Linux, and `carrick-ladder` compares.
use carrick_arch::{PAGE, Pages, Rights, UserVa};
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
        let new = NewRights::from_arg(raw).map(|new| new.0);
        assert_eq!(new, Some(want), "mprotect takes {raw:#x}");
    }
    // Growing down and up, and bits that nobody knows.
    for more in [0x10, 0x100, 0x100_0000, 0x200_0000, 1 << 32, 1 << 63] {
        assert_eq!(
            MapRights::from_any_arg(1 | more).0,
            READ,
            "mmap takes {more:#x}"
        );
        assert_eq!(
            NewRights::from_arg(1 | more),
            None,
            "mprotect takes {more:#x}"
        );
    }
}
#[test]
fn a_length_is_in_whole_pages() {
    let page = PAGE as u64;
    let most = UserVa::END / page;
    for (raw, want) in [
        (0, Length::None),
        (1, Length::Pages(Pages(1))),
        (page, Length::Pages(Pages(1))),
        (page + 1, Length::Pages(Pages(2))),
        (UserVa::END, Length::Pages(Pages(most as usize))),
        (UserVa::END + 1, Length::TooLong),
        (1 << 62, Length::TooLong),
        // Rounded up it would be 0.
        (u64::MAX, Length::TooLong),
    ] {
        assert_eq!(Length::from_any_arg(raw), want, "{raw} bytes");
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
        let at = MarkedVa::<X86_64>::from_any_arg(raw).address();
        assert_eq!(at.map(UserVa::get), x86, "{raw:#x} on x86-64");
        let at = MarkedVa::<Aarch64>::from_any_arg(raw).address();
        assert_eq!(at.map(UserVa::get), arm, "{raw:#x} on arm64");
    }
}
#[test]
fn what_the_flags_of_mmap_say() {
    fn on<C: Cpu>() {
        let flags = MapFlags::<C>::from_any_arg;
        for (raw, kind) in [
            (0, None),
            (1, Some(MapKind::Shared)),
            (2, Some(MapKind::Private)),
            (3, Some(MapKind::Shared)),
            (4, None),
            (8, Some(MapKind::Droppable)),
            (10, None),
            (15, None),
        ] {
            assert_eq!(flags(raw).kind(), kind, "what {raw:#x} is");
            assert_eq!(
                flags(raw | 0xffff_ffff_0010_4130).kind(),
                kind,
                "{raw:#x} and more"
            );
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
        assert!(flags(0x4_0022).is_from_the_pool() && !flags(0x22).is_from_the_pool());
        // Growing down. And what changes nothing: a page that stays, one that comes at once, and one for a stack.
        assert!(flags(0x122).is_special() && !flags(0x2_a022).is_special());
    }
    on::<X86_64>();
    on::<Aarch64>();
    assert!(MapFlags::<X86_64>::from_any_arg(0x62).is_special());
    assert!(!MapFlags::<Aarch64>::from_any_arg(0x62).is_special());
}
#[test]
fn the_lowest_address_is_the_cpus_own() {
    assert_eq!(X86_64::LOWEST.get(), 65_536);
    assert_eq!(Aarch64::LOWEST.get(), 32_768);
}
