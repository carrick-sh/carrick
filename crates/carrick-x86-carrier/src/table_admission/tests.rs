//! Host witnesses for the per-page table word admission (#3644).

use super::{AdmittedPage, TableWordAdmission};
use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;
use core::sync::atomic::Ordering;

const DIRECT: u64 = carrick_el1_abi::X86_CPL0_DIRECT_VA;
// A grant window that starts and ends inside a page.
const START: u64 = 0x120_0800;
const END: u64 = 0x120_3800;

fn words() -> TableWordAdmission {
    TableWordAdmission::new(START..END, None)
}

fn admissions(words: &TableWordAdmission) -> u64 {
    words.span_admissions.load(Ordering::Relaxed)
}

fn remembered(words: &TableWordAdmission) -> u64 {
    words.admitted.load(Ordering::Relaxed)
}

/// The cost contract (#3644): a fork prepare loads all 512 words of a
/// table, then verifies and stores them again. The page is admitted from
/// the spans once; with no remembered page every word is (1,536 here).
#[test]
fn a_whole_table_is_admitted_from_the_spans_once() {
    let words = words();
    let table = 0x120_1000;
    for pass in 0..3 {
        for index in 0..512 {
            let pa = table + index * 8;
            assert_eq!(words.word_address(pa), Ok(DIRECT + pa), "pass {pass}");
        }
    }
    assert_eq!(admissions(&words), 1);
    // A second table costs one more, and returning to the first one more.
    assert_eq!(words.word_address(0x120_2ff8), Ok(DIRECT + 0x120_2ff8));
    assert_eq!(words.word_address(0x120_1008), Ok(DIRECT + 0x120_1008));
    assert_eq!(admissions(&words), 3);
}

/// A remembered page admits only its own aligned words. A word of a page
/// outside every span, an unaligned word of the remembered page, and a
/// page whose low bits match under a high bit are refused, and the
/// remembered page is unchanged.
#[test]
fn a_remembered_page_admits_nothing_outside_itself() {
    let words = words();
    assert_eq!(words.word_address(0x120_1000), Ok(DIRECT + 0x120_1000));
    let before = remembered(&words);
    assert_eq!(before, 0x120_1000 | AdmittedPage::VALID);
    for refused in [
        0x120_4000u64,
        0x11f_f000,
        0x120_1004,
        0x120_1001,
        0x120_1002,
        0xffff_ffff_ffff_f000,
        0x8000_0000_0120_1000,
        0x0000_0001_0120_1000,
    ] {
        assert_eq!(
            words.word_address(refused),
            Err(DescriptorRefusal::TableOutsidePrimary),
            "{refused:#x}"
        );
        assert_eq!(remembered(&words), before, "{refused:#x}");
    }
}

/// With no page remembered, nothing is admitted without the spans: page
/// zero's words (the empty slot's own bits) are refused, and counted.
#[test]
fn an_empty_slot_admits_no_word_of_page_zero() {
    let words = words();
    for refused in [0u64, 8, 0xff8, 1, 2, 3] {
        assert_eq!(
            words.word_address(refused),
            Err(DescriptorRefusal::TableOutsidePrimary),
            "{refused:#x}"
        );
        assert_eq!(AdmittedPage::NONE.word(refused), None, "{refused:#x}");
    }
    assert_eq!(remembered(&words), AdmittedPage::NONE.0);
    assert_eq!(admissions(&words), 6);
}

/// A page the window only partly covers is never remembered: each of its
/// admitted words is decided from the spans, and its words outside the
/// window stay refused.
#[test]
fn a_partly_admitted_page_is_decided_word_by_word() {
    let words = words();
    // The first page: 0x120_0000..0x120_0800 is outside the window.
    assert_eq!(words.word_address(0x120_0800), Ok(DIRECT + 0x120_0800));
    assert_eq!(remembered(&words), AdmittedPage::NONE.0);
    assert_eq!(
        words.word_address(0x120_07f8),
        Err(DescriptorRefusal::TableOutsidePrimary)
    );
    // The last page: 0x120_3800..0x120_4000 is outside the window.
    assert_eq!(words.word_address(0x120_37f8), Ok(DIRECT + 0x120_37f8));
    assert_eq!(remembered(&words), AdmittedPage::NONE.0);
    assert_eq!(
        words.word_address(0x120_3800),
        Err(DescriptorRefusal::TableOutsidePrimary)
    );
    assert_eq!(admissions(&words), 4);
}

/// Even a single excluded boundary word (first or last word of a page)
/// prevents remembering that page, leaves an already-remembered whole page
/// untouched, and refuses the excluded word — for both grant and extent spans.
#[test]
fn a_page_missing_one_boundary_word_is_never_remembered() {
    let gpa = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA;
    let va = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA;
    let words = TableWordAdmission::new(
        0x120_0008..0x120_2ff8,
        Some([gpa + 0x1008..gpa + 0x2000, gpa + 0x3000..gpa + 0x3ff8]),
    );
    // Arm the whole middle grant page first.
    assert_eq!(words.word_address(0x120_1000), Ok(DIRECT + 0x120_1000));
    let before = remembered(&words);
    assert_eq!(before, 0x120_1000 | AdmittedPage::VALID);

    // Grant page missing only its first word (0x120_0000).
    assert_eq!(words.word_address(0x120_0008), Ok(DIRECT + 0x120_0008));
    assert_eq!(remembered(&words), before);
    assert_eq!(
        words.word_address(0x120_0000),
        Err(DescriptorRefusal::TableOutsidePrimary)
    );
    assert_eq!(remembered(&words), before);

    // Grant page missing only its last word (0x120_2ff8).
    assert_eq!(words.word_address(0x120_2ff0), Ok(DIRECT + 0x120_2ff0));
    assert_eq!(remembered(&words), before);
    assert_eq!(
        words.word_address(0x120_2ff8),
        Err(DescriptorRefusal::TableOutsidePrimary)
    );
    assert_eq!(remembered(&words), before);

    // Extent page missing only its first word (gpa + 0x1000).
    assert_eq!(words.word_address(gpa + 0x1008), Ok(va + 0x1008));
    assert_eq!(remembered(&words), before);
    assert_eq!(
        words.word_address(gpa + 0x1000),
        Err(DescriptorRefusal::TableOutsidePrimary)
    );
    assert_eq!(remembered(&words), before);

    // Extent page missing only its last word (gpa + 0x3ff8).
    assert_eq!(words.word_address(gpa + 0x3ff0), Ok(va + 0x3ff0));
    assert_eq!(remembered(&words), before);
    assert_eq!(
        words.word_address(gpa + 0x3ff8),
        Err(DescriptorRefusal::TableOutsidePrimary)
    );
    assert_eq!(remembered(&words), before);
}

/// A licensed extent page is reached through the extent alias, the same
/// when remembered as when decided from the spans, and an extent page
/// outside the license is refused beside a remembered one.
#[test]
fn an_extent_page_keeps_its_extent_alias_when_remembered() {
    let gpa = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA;
    let va = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA;
    let words = TableWordAdmission::new(
        0x120_0000..0x120_1000,
        Some([gpa + 0x3000..gpa + 0x5000, gpa + 0x1000..gpa + 0x3000]),
    );
    let pa = gpa + 0x4ff8;
    assert_eq!(words.word_address(pa), Ok(va + 0x4ff8));
    assert_eq!(
        remembered(&words),
        (gpa + 0x4000) | AdmittedPage::VALID | AdmittedPage::EXTENT
    );
    assert_eq!(words.word_address(pa - 8), Ok(va + 0x4ff0));
    assert_eq!(admissions(&words), 1);
    assert_eq!(
        words.word_address(gpa + 0x5000),
        Err(DescriptorRefusal::TableOutsidePrimary)
    );
    assert_eq!(
        words.word_address(gpa),
        Err(DescriptorRefusal::TableOutsidePrimary)
    );
    // An address that is neither alias of the page, and an unaligned
    // page, are never remembered.
    assert_eq!(AdmittedPage::new(gpa + 0x4000, va + 0x5000), None);
    assert_eq!(AdmittedPage::new(gpa + 0x4008, va + 0x4008), None);
}

/// The boot root is readable through a production window (grants at
/// 0xd0_0000) across its whole arena, and through a live window (grants
/// at or above 64 MiB) for its first page only.
#[test]
fn the_boot_root_window_follows_the_grant_base() {
    let boot = carrick_core_abi::X86_CPL0_BOOT_PML4_BASE;
    let production = TableWordAdmission::new(0xd0_0000..0xd0_1000, None);
    assert_eq!(
        production.word_address(boot + 0x1b_fff8),
        Ok(DIRECT + boot + 0x1b_fff8)
    );
    assert_eq!(
        production.word_address(boot + 0x1c_0000),
        Err(DescriptorRefusal::TableOutsidePrimary)
    );
    let live = TableWordAdmission::new(0x400_0000..0x400_1000, None);
    assert_eq!(live.word_address(boot + 0xff8), Ok(DIRECT + boot + 0xff8));
    assert_eq!(
        live.word_address(boot + 0x1000),
        Err(DescriptorRefusal::TableOutsidePrimary)
    );
    let other = TableWordAdmission::new(0x120_0000..0x120_1000, None);
    assert_eq!(
        other.word_address(boot),
        Err(DescriptorRefusal::TableOutsidePrimary)
    );
}

/// #3894: a whole table page is resident only when one span holds all of
/// it, at exactly the alias `word_address` gives each of its words.
#[test]
fn a_wholly_admitted_page_is_resident_at_its_word_alias() {
    let words = words();
    for page in [0x120_1000u64, 0x120_2000] {
        assert_eq!(words.page_address(page), Some(DIRECT + page));
        for index in [0u64, 1, 511] {
            assert_eq!(
                words.word_address(page + index * 8),
                Ok(DIRECT + page + index * 8)
            );
        }
    }
    // Resolving a page leaves it remembered for the per-word path.
    assert_eq!(remembered(&words), 0x120_2000 | AdmittedPage::VALID);

    // A wholly licensed initial-extent page is resident at its extent
    // alias, never the direct one.
    let gpa = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA;
    let va = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA;
    let extent = TableWordAdmission::new(
        START..END,
        Some([gpa + 0x1000..gpa + 0x3000, gpa + 0x5000..gpa + 0x6000]),
    );
    for (page, alias) in [(gpa + 0x2000, va + 0x2000), (gpa + 0x5000, va + 0x5000)] {
        assert_eq!(extent.page_address(page), Some(alias), "{page:#x}");
        assert_ne!(alias, DIRECT + page);
        for index in [0u64, 1, 511] {
            assert_eq!(extent.word_address(page + index * 8), Ok(alias + index * 8));
        }
        assert_eq!(
            remembered(&extent),
            page | AdmittedPage::VALID | AdmittedPage::EXTENT
        );
    }
}

/// #3894 negative: a page the window admits only in part (the grant starts
/// and ends inside a page), a page outside every span, and an unaligned or
/// wrapping base are never resident, and the remembered page is unchanged.
/// The part-admitted page's admitted words stay reachable word by word.
#[test]
fn a_partly_admitted_or_foreign_page_is_not_resident() {
    let words = words();
    assert_eq!(words.word_address(0x120_1000), Ok(DIRECT + 0x120_1000));
    let before = remembered(&words);
    for refused in [
        0x120_0000u64,
        0x120_3000,
        0x120_4000,
        0x11f_f000,
        0x120_1008,
        0xffff_ffff_ffff_f000,
        0,
    ] {
        assert_eq!(words.page_address(refused), None, "{refused:#x}");
        assert_eq!(remembered(&words), before, "{refused:#x}");
    }
    assert_eq!(words.word_address(0x120_0800), Ok(DIRECT + 0x120_0800));
    assert_eq!(words.word_address(0x120_37f8), Ok(DIRECT + 0x120_37f8));

    // An initial-extent page licensed one word short at either end is not
    // resident either, and its licensed words stay reachable one by one.
    let gpa = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA;
    let va = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA;
    let extent = TableWordAdmission::new(
        START..END,
        Some([gpa + 0x1008..gpa + 0x2000, gpa + 0x3000..gpa + 0x3ff8]),
    );
    assert_eq!(extent.word_address(0x120_1000), Ok(DIRECT + 0x120_1000));
    let before = remembered(&extent);
    for refused in [gpa + 0x1000, gpa + 0x3000, gpa + 0x2000] {
        assert_eq!(extent.page_address(refused), None, "{refused:#x}");
        assert_eq!(remembered(&extent), before, "{refused:#x}");
    }
    assert_eq!(extent.word_address(gpa + 0x1008), Ok(va + 0x1008));
    assert_eq!(extent.word_address(gpa + 0x3ff0), Ok(va + 0x3ff0));
}
