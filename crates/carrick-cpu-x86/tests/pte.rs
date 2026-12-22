//! What each page-table entry means to the CPU, bit by bit.
use carrick_arch::{Entry, Frame, PteFormat, Rights};
use carrick_cpu_x86::Pte;

const FRAME: Frame = Frame(0x4_5678);
fn bit(raw: u64, n: u32) -> bool {
    raw >> n & 1 == 1
}

#[test]
fn every_entry_comes_back() {
    for frame in [Frame(0), FRAME, Frame((1 << 36) - 1)] {
        let mut all = vec![Entry::Absent, Entry::Table(frame)];
        for write in [false, true] {
            for execute in [false, true] {
                all.push(Entry::Page(frame, Rights { write, execute }));
            }
        }
        for entry in all {
            assert_eq!(Pte::decode(Pte::encode(entry)), entry);
        }
    }
    assert_eq!(Pte::encode(Entry::Absent), 0, "a zeroed table is empty");
}

#[test]
fn a_page_gives_a_program_what_it_says() {
    for write in [false, true] {
        for execute in [false, true] {
            let raw = Pte::encode(Entry::Page(FRAME, Rights { write, execute }));
            assert!(bit(raw, 0), "present");
            assert_eq!(bit(raw, 1), write);
            assert!(bit(raw, 2), "programs may use it");
            assert_eq!(raw >> 3 & 3, 0, "cached as RAM is");
            assert!(
                bit(raw, 5) && bit(raw, 6),
                "the CPU has nothing to write back"
            );
            assert!(!bit(raw, 7), "the same kind of memory");
            assert!(!bit(raw, 8), "gone when the space changes");
            assert_eq!(raw >> 12 & 0xff_ffff_ffff, FRAME.0);
            assert_eq!(raw >> 52 & 0x7ff, 0);
            assert_eq!(bit(raw, 63), !execute);
        }
    }
}

#[test]
fn a_table_leaves_the_rights_to_its_pages() {
    let raw = Pte::encode(Entry::Table(FRAME));
    assert_eq!(raw & 7, 7, "present, for writes and for programs");
    assert!(!bit(raw, 7), "a table, not one large page");
    assert!(!bit(raw, 63));
    assert_eq!(raw >> 12 & 0xff_ffff_ffff, FRAME.0);
}
