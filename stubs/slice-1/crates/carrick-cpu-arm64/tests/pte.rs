//! What each page-table entry means to the CPU, bit by bit.
use carrick_arch::{Entry, Frame, PteFormat, Rights};
use carrick_cpu_arm64::Pte;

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
fn a_page_gives_a_program_what_it_says_and_the_kernel_no_code() {
    for write in [false, true] {
        for execute in [false, true] {
            let raw = Pte::encode(Entry::Page(FRAME, Rights { write, execute }));
            assert_eq!(raw & 3, 3, "valid, a page");
            assert_eq!(raw >> 2 & 7, 0, "the first kind of memory");
            assert!(bit(raw, 6), "programs may use it");
            assert_eq!(bit(raw, 7), !write, "read-only");
            assert_eq!(raw >> 8 & 3, 3, "coherent between CPUs");
            assert!(bit(raw, 10), "no fault on first use");
            assert!(bit(raw, 11), "only this space's");
            assert_eq!(raw >> 12 & 0xf_ffff_ffff, FRAME.0);
            assert!(bit(raw, 53), "never code for the kernel");
            assert_eq!(bit(raw, 54), !execute, "never code for programs");
        }
    }
}
