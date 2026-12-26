//! Known answers for the AArch64 stage-1 walk. Hand-built descriptors use
//! the Arm ARM D5.3 encodings directly (independent expected values, not
//! this crate's constants).

use std::cell::Cell;
use std::collections::BTreeMap;
use std::vec::Vec;

use super::*;
use carrick_soft::DescriptorRefusal;
/// Descriptor words keyed by physical address; anything absent reads 0
/// unless it lies outside every admitted table, which refuses.
struct Words {
    words: BTreeMap<u64, u64>,
    tables: Vec<u64>,
    loads: Cell<u32>,
}

impl Words {
    fn new() -> Self {
        Self {
            words: BTreeMap::new(),
            tables: Vec::new(),
            loads: Cell::new(0),
        }
    }
    fn table(&mut self, pa: u64) -> u64 {
        self.tables.push(pa);
        pa
    }
    fn set(&mut self, table: u64, index: u64, descriptor: u64) {
        assert!(self.tables.contains(&table));
        self.words.insert(table + index * 8, descriptor);
    }
}

impl LiveDescriptorWords for Words {
    fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
        self.loads.set(self.loads.get() + 1);
        if !self.tables.contains(&(pa & !0xfff)) {
            return Err(DescriptorRefusal::MissingTable);
        }
        Ok(self.words.get(&pa).copied().unwrap_or(0))
    }
    fn compare_exchange(&self, _: u64, _: u64, _: u64) -> Result<bool, DescriptorRefusal> {
        panic!("the AArch64 walk with HA=HD=0 never updates a descriptor")
    }
}

// D5.3 encodings, written out independently of the module's constants.
const TABLE: u64 = 0b11;
const BLOCK: u64 = 0b01;
const PAGE: u64 = 0b11;
const AF: u64 = 1 << 10;
const NG: u64 = 1 << 11;
const AP_EL1_RW: u64 = 0b00 << 6;
const AP_ALL_RW: u64 = 0b01 << 6;
const AP_EL1_RO: u64 = 0b10 << 6;
const AP_ALL_RO: u64 = 0b11 << 6;
const D_PXN: u64 = 1 << 53;
const D_UXN: u64 = 1 << 54;

/// TCR with T0SZ=T1SZ=16, TG1=4K, IPS=40 bits, TBI0/TBI1: the fields the
/// production bootstrap value programs, rebuilt by hand.
const TCR_48: u64 = 16 | (16 << 16) | (0b10 << 30) | (0b010 << 32) | (1 << 37) | (1 << 38);

const ROOT0: u64 = 0x10_0000;
const ROOT1: u64 = 0x20_0000;

fn regime(tcr: u64, sctlr: u64) -> Aarch64Regime {
    Aarch64Regime::new(tcr, ROOT0, ROOT1, sctlr).unwrap()
}

fn ctx(el: Aarch64El, class: Aarch64AccessClass, pan: bool, uao: bool) -> Aarch64WalkContext {
    Aarch64WalkContext {
        regime: regime(TCR_48, 0),
        el,
        pan,
        uao,
        class,
    }
}

fn el0() -> Aarch64WalkContext {
    ctx(Aarch64El::El0, Aarch64AccessClass::Ordinary, false, false)
}
fn el1() -> Aarch64WalkContext {
    ctx(Aarch64El::El1, Aarch64AccessClass::Ordinary, false, false)
}

/// A four-level path from ROOT0 for `va` ending at an L3 page `leaf`.
fn page_tables(va: u64, leaf: u64) -> Words {
    let mut w = Words::new();
    let l0 = w.table(ROOT0);
    let l1 = w.table(0x11_0000);
    let l2 = w.table(0x12_0000);
    let l3 = w.table(0x13_0000);
    w.set(l0, (va >> 39) & 511, l1 | TABLE);
    w.set(l1, (va >> 30) & 511, l2 | TABLE);
    w.set(l2, (va >> 21) & 511, l3 | TABLE);
    w.set(l3, (va >> 12) & 511, leaf);
    w
}

fn walk(
    words: &impl LiveDescriptorWords,
    context: &Aarch64WalkContext,
    va: u64,
    access: LeafAccess,
) -> Result<Aarch64Leaf, WalkError<Aarch64Fault>> {
    Aarch64Walker.walk(words, context, GuestVa::new(va), access)
}

fn fault_of(
    result: Result<Aarch64Leaf, WalkError<Aarch64Fault>>,
) -> Option<(Aarch64FaultKind, Aarch64Level)> {
    match result {
        Ok(_) => None,
        Err(WalkError::Fault(f)) => Some((f.kind, f.level)),
        Err(WalkError::Refusal(r)) => panic!("unexpected refusal {r:?}"),
    }
}

const VA: u64 = 0x0000_1234_5678_9abc;
const OUT: u64 = 0x0000_0080_4321_0000;

#[test]
fn page_walk_translates_with_four_loads_and_exact_span() {
    let w = page_tables(VA, OUT | PAGE | AF | AP_ALL_RW);
    let leaf = walk(&w, &el0(), VA, LeafAccess::Read).unwrap();
    assert_eq!(leaf.output().raw(), OUT | 0xabc);
    assert_eq!(leaf.span().base().raw(), OUT);
    assert_eq!(leaf.span().bytes(), 4096);
    assert_eq!(leaf.level(), Aarch64Level::L3);
    assert_eq!(leaf.range(), VaRange::Lower);
    assert_eq!(
        w.loads.get(),
        4,
        "a cold 48-bit walk reads four descriptors"
    );
}

#[test]
fn blocks_translate_at_l1_and_l2_with_their_spans() {
    let mut w = Words::new();
    let l0 = w.table(ROOT0);
    let l1 = w.table(0x11_0000);
    let l2 = w.table(0x12_0000);
    w.set(l0, 0, l1 | TABLE);
    // L1[1]: 1 GiB block at 0x80_0000_0000 (VA 0x4000_0000..).
    w.set(l1, 1, 0x80_0000_0000 | BLOCK | AF | AP_ALL_RW);
    // L1[2] -> L2; L2[3]: 2 MiB block at 0x40_0060_0000.
    w.set(l1, 2, l2 | TABLE);
    w.set(l2, 3, 0x40_0060_0000 | BLOCK | AF | AP_ALL_RW);
    let giant = walk(&w, &el0(), 0x7654_3210, LeafAccess::Read).unwrap();
    assert_eq!(giant.output().raw(), 0x80_0000_0000 + 0x3654_3210);
    assert_eq!(
        (giant.span().base().raw(), giant.span().bytes()),
        (0x80_0000_0000, 1 << 30)
    );
    assert_eq!(giant.level(), Aarch64Level::L1);
    let big_va = (2 << 30) | (3 << 21) | 0x1_2345;
    let big = walk(&w, &el0(), big_va, LeafAccess::Read).unwrap();
    assert_eq!(big.output().raw(), 0x40_0060_0000 + 0x1_2345);
    assert_eq!(big.span().bytes(), 1 << 21);
    assert_eq!(big.level(), Aarch64Level::L2);
}

#[test]
fn invalid_and_reserved_descriptors_fault_at_their_own_level() {
    use Aarch64FaultKind::Translation;
    // Empty L0 slot.
    let mut w = Words::new();
    w.table(ROOT0);
    assert_eq!(
        fault_of(walk(&w, &el1(), VA, LeafAccess::Read)),
        Some((Translation, Aarch64Level::L0))
    );
    // An L0 block is reserved without LPA2.
    let l0 = ROOT0;
    w.set(l0, (VA >> 39) & 511, 0x80_0000_0000 | BLOCK | AF);
    assert_eq!(
        fault_of(walk(&w, &el1(), VA, LeafAccess::Read)),
        Some((Translation, Aarch64Level::L0))
    );
    // Empty L2 slot.
    let mut w = page_tables(VA, 0);
    w.set(0x12_0000, (VA >> 21) & 511, 0);
    assert_eq!(
        fault_of(walk(&w, &el1(), VA, LeafAccess::Read)),
        Some((Translation, Aarch64Level::L2))
    );
    // L3 type 01 is reserved.
    let w = page_tables(VA, OUT | BLOCK | AF);
    assert_eq!(
        fault_of(walk(&w, &el1(), VA, LeafAccess::Read)),
        Some((Translation, Aarch64Level::L3))
    );
    // An invalid descriptor with a retained output (a prepared or retired
    // owner leaf) is architecturally invalid.
    let w = page_tables(VA, (OUT | PAGE | AF | (1 << 56)) & !1);
    assert_eq!(
        fault_of(walk(&w, &el1(), VA, LeafAccess::Read)),
        Some((Translation, Aarch64Level::L3))
    );
}

#[test]
fn access_flag_clear_faults_before_any_permission_check() {
    // EL0 write to an EL1-only read-only page with AF=0: AF wins (D5.8.3).
    let w = page_tables(VA, OUT | PAGE | AP_EL1_RO);
    assert_eq!(
        fault_of(walk(&w, &el0(), VA, LeafAccess::Write)),
        Some((Aarch64FaultKind::AccessFlag, Aarch64Level::L3))
    );
    let mut w = Words::new();
    let l0 = w.table(ROOT0);
    let l1 = w.table(0x11_0000);
    w.set(l0, 0, l1 | TABLE);
    w.set(l1, 1, 0x80_0000_0000 | BLOCK | AP_ALL_RW);
    assert_eq!(
        fault_of(walk(&w, &el1(), 1 << 30, LeafAccess::Read)),
        Some((Aarch64FaultKind::AccessFlag, Aarch64Level::L1))
    );
}

#[test]
fn ap_matrix_matches_d5_4_for_el0_el1_and_unprivileged_el1() {
    use LeafAccess::{Read, Write};
    let ldtr = ctx(
        Aarch64El::El1,
        Aarch64AccessClass::Unprivileged,
        false,
        false,
    );
    // (AP, EL0 read, EL0 write, EL1 read, EL1 write)
    let matrix = [
        (AP_EL1_RW, false, false, true, true),
        (AP_ALL_RW, true, true, true, true),
        (AP_EL1_RO, false, false, true, false),
        (AP_ALL_RO, true, false, true, false),
    ];
    for (ap, el0_r, el0_w, el1_r, el1_w) in matrix {
        let w = page_tables(VA, OUT | PAGE | AF | ap | D_UXN | D_PXN);
        let ok = |c: &Aarch64WalkContext, a| walk(&w, c, VA, a).is_ok();
        assert_eq!(ok(&el0(), Read), el0_r, "EL0 read AP={ap:#x}");
        assert_eq!(ok(&el0(), Write), el0_w, "EL0 write AP={ap:#x}");
        assert_eq!(ok(&el1(), Read), el1_r, "EL1 read AP={ap:#x}");
        assert_eq!(ok(&el1(), Write), el1_w, "EL1 write AP={ap:#x}");
        // LDTR/STTR at EL1 with UAO=0 use the EL0 column.
        assert_eq!(ok(&ldtr, Read), el0_r, "LDTR AP={ap:#x}");
        assert_eq!(ok(&ldtr, Write), el0_w, "STTR AP={ap:#x}");
        // At EL0 the unprivileged class is just an EL0 access.
        let el0_ldtr = ctx(
            Aarch64El::El0,
            Aarch64AccessClass::Unprivileged,
            false,
            false,
        );
        assert_eq!(ok(&el0_ldtr, Read), el0_r);
        if !el0_w {
            assert_eq!(
                fault_of(walk(&w, &el0(), VA, Write)),
                Some((Aarch64FaultKind::Permission, Aarch64Level::L3))
            );
        }
    }
}

#[test]
fn pan_denies_privileged_data_to_el0_pages_ldtr_bypasses_it_unless_uao() {
    use Aarch64AccessClass::{Ordinary, Unprivileged};
    use LeafAccess::{Execute, Read, Write};
    let user = page_tables(VA, OUT | PAGE | AF | AP_ALL_RW);
    let kernel = page_tables(VA, OUT | PAGE | AF | AP_EL1_RW | D_UXN);
    let pan = ctx(Aarch64El::El1, Ordinary, true, false);
    let ldtr_pan = ctx(Aarch64El::El1, Unprivileged, true, false);
    let ldtr_uao_pan = ctx(Aarch64El::El1, Unprivileged, true, true);
    let ldtr_uao = ctx(Aarch64El::El1, Unprivileged, false, true);
    // PAN=1: ordinary EL1 load/store to an EL0-accessible page faults.
    for access in [Read, Write] {
        assert_eq!(
            fault_of(walk(&user, &pan, VA, access)),
            Some((Aarch64FaultKind::Permission, Aarch64Level::L3))
        );
        assert!(walk(&kernel, &pan, VA, access).is_ok());
        // LDTR/STTR (UAO=0) check EL0 permissions: PAN does not apply.
        assert!(walk(&user, &ldtr_pan, VA, access).is_ok());
        assert!(walk(&kernel, &ldtr_pan, VA, access).is_err());
        // UAO=1: unprivileged instructions behave as ordinary EL1 accesses,
        // PAN included.
        assert!(walk(&user, &ldtr_uao_pan, VA, access).is_err());
        assert!(walk(&kernel, &ldtr_uao, VA, access).is_ok());
    }
    // PAN never restricts instruction fetch (FEAT_PAN3 not implemented, so
    // EPAN is RES0 even when set).
    let exec = page_tables(VA, OUT | PAGE | AF | AP_EL1_RO | D_UXN);
    let epan = Aarch64WalkContext {
        regime: regime(TCR_48, 1 << 57),
        ..pan
    };
    assert!(walk(&exec, &pan, VA, Execute).is_ok());
    assert!(walk(&exec, &epan, VA, Execute).is_ok());
}

#[test]
fn execute_never_rules_uxn_pxn_el0_writable_and_wxn() {
    use LeafAccess::Execute;
    let perm = Some((Aarch64FaultKind::Permission, Aarch64Level::L3));
    // EL0 execute-only: AP=00 with UXN=0 is executable at EL0.
    let xom = page_tables(VA, OUT | PAGE | AF | AP_EL1_RW | D_PXN);
    assert!(walk(&xom, &el0(), VA, Execute).is_ok());
    assert_eq!(fault_of(walk(&xom, &el1(), VA, Execute)), perm);
    // UXN denies EL0, PXN denies EL1.
    let kernel = page_tables(VA, OUT | PAGE | AF | AP_EL1_RO | D_UXN);
    assert_eq!(fault_of(walk(&kernel, &el0(), VA, Execute)), perm);
    assert!(walk(&kernel, &el1(), VA, Execute).is_ok());
    // EL0-writable memory is privileged execute-never even with PXN=0.
    let user_rw = page_tables(VA, OUT | PAGE | AF | AP_ALL_RW);
    assert_eq!(fault_of(walk(&user_rw, &el1(), VA, Execute)), perm);
    assert!(walk(&user_rw, &el0(), VA, Execute).is_ok());
    // WXN: writable at the fetching EL is execute-never.
    let wxn = |el| Aarch64WalkContext {
        regime: regime(TCR_48, 1 << 19),
        ..ctx(el, Aarch64AccessClass::Ordinary, false, false)
    };
    assert_eq!(
        fault_of(walk(&user_rw, &wxn(Aarch64El::El0), VA, Execute)),
        perm
    );
    let kernel_rw = page_tables(VA, OUT | PAGE | AF | AP_EL1_RW | D_UXN);
    assert!(walk(&kernel_rw, &el1(), VA, Execute).is_ok());
    assert_eq!(
        fault_of(walk(&kernel_rw, &wxn(Aarch64El::El1), VA, Execute)),
        perm
    );
    // Read-only memory stays executable under WXN.
    assert!(walk(&kernel, &wxn(Aarch64El::El1), VA, Execute).is_ok());
}

#[test]
fn table_restrictions_fold_into_the_leaf_permission() {
    use LeafAccess::{Execute, Read, Write};
    let perm = Some((Aarch64FaultKind::Permission, Aarch64Level::L3));
    let with_l1_table_bits = |bits: u64| {
        let mut w = page_tables(VA, OUT | PAGE | AF | AP_ALL_RW);
        w.set(ROOT0, (VA >> 39) & 511, 0x11_0000 | TABLE | bits);
        w
    };
    // APTable[0] (bit 61): no EL0 access, and so no PAN fault at EL1.
    let no_el0 = with_l1_table_bits(1 << 61);
    assert_eq!(fault_of(walk(&no_el0, &el0(), VA, Read)), perm);
    let pan = ctx(Aarch64El::El1, Aarch64AccessClass::Ordinary, true, false);
    assert!(walk(&no_el0, &pan, VA, Write).is_ok());
    // APTable[1] (bit 62): read-only at every EL.
    let ro = with_l1_table_bits(1 << 62);
    assert!(walk(&ro, &el0(), VA, Read).is_ok());
    assert_eq!(fault_of(walk(&ro, &el0(), VA, Write)), perm);
    assert_eq!(fault_of(walk(&ro, &el1(), VA, Write)), perm);
    // UXNTable (bit 60) and PXNTable (bit 59).
    let uxn = with_l1_table_bits(1 << 60);
    assert_eq!(fault_of(walk(&uxn, &el0(), VA, Execute)), perm);
    let mut kernel = page_tables(VA, OUT | PAGE | AF | AP_EL1_RO);
    assert!(walk(&kernel, &el1(), VA, Execute).is_ok());
    kernel.set(0x11_0000, (VA >> 30) & 511, 0x12_0000 | TABLE | (1 << 59));
    assert_eq!(fault_of(walk(&kernel, &el1(), VA, Execute)), perm);
}

#[test]
fn ttbr_split_selects_by_bit_55_under_tbi_and_checks_the_range() {
    use LeafAccess::Read;
    let low_va = 0x0000_0000_4000_1000_u64;
    let high_va = 0xffff_ffff_c000_1000_u64;
    let mut w = Words::new();
    let l0_low = w.table(ROOT0);
    let l1_low = w.table(0x11_0000);
    let l0_high = w.table(ROOT1);
    let l1_high = w.table(0x21_0000);
    w.set(l0_low, 0, l1_low | TABLE);
    w.set(l1_low, 1, 0x40_0000_0000 | BLOCK | AF | AP_ALL_RW);
    w.set(l0_high, 511, l1_high | TABLE);
    w.set(l1_high, 511, 0x50_0000_0000 | BLOCK | AF | AP_EL1_RW);
    let low = walk(&w, &el1(), low_va, Read).unwrap();
    assert_eq!(
        (low.output().raw(), low.range()),
        (0x40_0000_1000, VaRange::Lower)
    );
    let high = walk(&w, &el1(), high_va, Read).unwrap();
    assert_eq!(
        (high.output().raw(), high.range()),
        (0x50_0000_1000, VaRange::Upper)
    );
    // TBI: a tagged lower pointer translates as its untagged address.
    let tagged = walk(&w, &el1(), low_va | (0x5a << 56), Read).unwrap();
    assert_eq!(tagged.output(), low.output());
    // A tag on an upper pointer with bit 55 set still selects TTBR1.
    let tagged_high = walk(&w, &el1(), (high_va & !(0xff << 56)) | (0x12 << 56), Read).unwrap();
    assert_eq!(tagged_high.output(), high.output());
    // Bits 55:48 must equal the range bit.
    let hole = 0x0001_0000_0000_0000_u64;
    let err = walk(&w, &el1(), hole, Read).unwrap_err();
    assert_eq!(
        err,
        WalkError::Fault(Aarch64Fault {
            kind: Aarch64FaultKind::Translation,
            level: Aarch64Level::L0,
            va: GuestVa::new(hole),
            access: Read,
        })
    );
    // Without TBI0 the top byte is checked: a tag faults at level 0.
    let no_tbi = Aarch64WalkContext {
        regime: regime(TCR_48 & !(1 << 37), 0),
        ..el1()
    };
    assert_eq!(
        fault_of(walk(&w, &no_tbi, low_va | (0x5a << 56), Read)),
        Some((Aarch64FaultKind::Translation, Aarch64Level::L0))
    );
    assert!(walk(&w, &no_tbi, low_va, Read).is_ok());
    // EPD1 disables TTBR1 walks: a level-0 translation fault, no load.
    let epd1 = Aarch64WalkContext {
        regime: regime(TCR_48 | (1 << 23), 0),
        ..el1()
    };
    w.loads.set(0);
    assert_eq!(
        fault_of(walk(&w, &epd1, high_va, Read)),
        Some((Aarch64FaultKind::Translation, Aarch64Level::L0))
    );
    assert_eq!(w.loads.get(), 0);
    assert!(walk(&w, &epd1, low_va, Read).is_ok());
}

#[test]
fn root_switch_retranslates_the_same_va() {
    let a = page_tables(VA, OUT | PAGE | AF | AP_ALL_RW);
    let mut b = Words::new();
    let l0 = b.table(0x30_0000);
    let l1 = b.table(0x31_0000);
    b.set(l0, (VA >> 39) & 511, l1 | TABLE);
    b.set(
        l1,
        (VA >> 30) & 511,
        0x90_0000_0000 | BLOCK | AF | AP_ALL_RO | NG,
    );
    let mut context = el0();
    let first = walk(&a, &context, VA, LeafAccess::Write).unwrap();
    assert_eq!(first.output().raw(), OUT | 0xabc);
    context.regime = Aarch64Regime::new(TCR_48, 0x30_0000 | (7 << 48), ROOT1, 0).unwrap();
    let second = walk(&b, &context, VA, LeafAccess::Read).unwrap();
    assert_eq!(
        second.output().raw(),
        0x90_0000_0000 | (VA & ((1 << 30) - 1))
    );
    assert_eq!(
        fault_of(walk(&b, &context, VA, LeafAccess::Write)),
        Some((Aarch64FaultKind::Permission, Aarch64Level::L1))
    );
    // Through the first root's words the second root has no tables.
    assert_eq!(
        walk(&a, &context, VA, LeafAccess::Read),
        Err(WalkError::Refusal(DescriptorRefusal::MissingTable))
    );
}

#[test]
fn ng_and_the_tcr_selected_asid_are_reported() {
    let global = page_tables(VA, OUT | PAGE | AF | AP_ALL_RW | (0b101 << 2) | (1 << 52));
    let leaf = walk(&global, &el0(), VA, LeafAccess::Read).unwrap();
    assert!(leaf.global());
    assert_eq!(leaf.attr_index(), 0b101);
    assert!(leaf.contiguous_hint());
    assert_eq!(leaf.span().bytes(), 4096, "the hint never widens the span");
    let private = page_tables(VA, OUT | PAGE | AF | AP_ALL_RW | NG);
    let ttbr0 = ROOT0 | (0x1234 << 48);
    let ttbr1 = ROOT1 | (0x5678 << 48);
    let with = |tcr| Aarch64WalkContext {
        regime: Aarch64Regime::new(tcr, ttbr0, ttbr1, 0).unwrap(),
        ..el0()
    };
    let leaf = walk(&private, &with(TCR_48), VA, LeafAccess::Read).unwrap();
    assert!(!leaf.global());
    assert_eq!(leaf.asid(), 0x34, "AS=0: 8-bit ASID from TTBR0");
    let as16 = TCR_48 | (1 << 36);
    assert_eq!(with(as16).regime.asid(), 0x1234);
    assert_eq!(
        with(as16 | (1 << 22)).regime.asid(),
        0x5678,
        "A1 selects TTBR1"
    );
}

#[test]
fn address_size_faults_for_ttbr_table_and_output_above_ips() {
    use Aarch64FaultKind::AddressSize;
    // IPS = 36 bits: 1 << 36 faults at L0 (TTBR), L1 (table), and L3 (leaf), and succeeds at IPS = 40.
    let above_36 = 1u64 << 36;
    let tcr_36 = (TCR_48 & !(0b111 << 32)) | (0b001 << 32);
    let mut c36 = el1();
    c36.regime = Aarch64Regime::new(tcr_36, above_36, ROOT1, 0).unwrap();
    assert_eq!(c36.regime.output_bits(), 36);
    let w = page_tables(VA, OUT | PAGE | AF);
    assert_eq!(
        fault_of(walk(&w, &c36, VA, LeafAccess::Read)),
        Some((AddressSize, Aarch64Level::L0))
    );
    c36.regime = regime(tcr_36, 0);
    let mut w = page_tables(VA, OUT | PAGE | AF);
    w.set(0x11_0000, (VA >> 30) & 511, above_36 | TABLE);
    assert_eq!(
        fault_of(walk(&w, &c36, VA, LeafAccess::Read)),
        Some((AddressSize, Aarch64Level::L1))
    );
    let w36 = page_tables(VA, above_36 | PAGE | AF);
    assert_eq!(
        fault_of(walk(&w36, &c36, VA, LeafAccess::Read)),
        Some((AddressSize, Aarch64Level::L3))
    );
    assert_eq!(
        walk(&w36, &el1(), VA, LeafAccess::Read)
            .unwrap()
            .output()
            .raw(),
        above_36 | 0xabc
    );

    // D13.2.120: IPS larger than ID_AA64MMFR0_EL1.PARange (40 bits) is capped at 40 bits, so
    // 1 << 40 faults at L0, L1, and L3 even when TCR_EL1.IPS requests 42, 44, or 48 bits.
    let too_high = 1u64 << 40;
    let addr_size_at = |res: Result<Aarch64Leaf, WalkError<Aarch64Fault>>, level| matches!(res, Err(WalkError::Fault(f)) if f.kind == AddressSize && f.level == level);
    for ips in [0b010u64, 0b011, 0b100, 0b101] {
        let tcr = (TCR_48 & !(0b111 << 32)) | (ips << 32);
        let mut context = el1();
        context.regime = Aarch64Regime::new(tcr, too_high, ROOT1, 0).unwrap();
        assert_eq!(
            context.regime.output_bits(),
            40,
            "stage-1 walk allowed an output address above the 40-bit PARange (IPS={ips:#b} output_bits)"
        );
        let w = page_tables(VA, OUT | PAGE | AF);
        let res = walk(&w, &context, VA, LeafAccess::Read);
        assert!(
            addr_size_at(res, Aarch64Level::L0),
            "stage-1 walk allowed an output address above the 40-bit PARange (L0, IPS={ips:#b}, got {res:?})"
        );
        context.regime = regime(tcr, 0);
        let mut w = page_tables(VA, OUT | PAGE | AF);
        w.set(0x11_0000, (VA >> 30) & 511, too_high | TABLE);
        let res = walk(&w, &context, VA, LeafAccess::Read);
        assert!(
            addr_size_at(res, Aarch64Level::L1),
            "stage-1 walk allowed an output address above the 40-bit PARange (L1, IPS={ips:#b}, got {res:?})"
        );
        let w = page_tables(VA, too_high | PAGE | AF);
        let res = walk(&w, &context, VA, LeafAccess::Read);
        assert!(
            addr_size_at(res, Aarch64Level::L3),
            "stage-1 walk allowed an output address above the 40-bit PARange (L3, IPS={ips:#b}, got {res:?})"
        );
    }
}

#[test]
fn smaller_input_size_starts_at_a_later_level() {
    // T0SZ = 25: 39-bit input, start at L1 with a full 512-entry table.
    let tcr = (TCR_48 & !0x3f) | 25;
    let mut w = Words::new();
    let l1 = w.table(ROOT0);
    w.set(l1, 3, 0x80_0000_0000 | BLOCK | AF | AP_ALL_RW);
    let context = Aarch64WalkContext {
        regime: regime(tcr, 0),
        ..el0()
    };
    let leaf = walk(&w, &context, (3 << 30) | 0x10, LeafAccess::Read).unwrap();
    assert_eq!(leaf.output().raw(), 0x80_0000_0010);
    assert_eq!(w.loads.get(), 1);
    // Bit 39 is outside a 39-bit lower range.
    assert_eq!(
        fault_of(walk(&w, &context, 1 << 39, LeafAccess::Read)),
        Some((Aarch64FaultKind::Translation, Aarch64Level::L0))
    );
    // T0SZ = 24: 40-bit input, L0 start table of two entries (16 bytes).
    let tcr = (TCR_48 & !0x3f) | 24;
    let mut w = Words::new();
    let l0 = w.table(ROOT0);
    let l1 = w.table(0x11_0000);
    w.set(l0, 1, l1 | TABLE);
    w.set(l1, 0, 0x80_0000_0000 | BLOCK | AF | AP_ALL_RW);
    let context = Aarch64WalkContext {
        regime: regime(tcr, 0),
        ..el0()
    };
    let leaf = walk(&w, &context, 1 << 39, LeafAccess::Read).unwrap();
    assert_eq!(leaf.output().raw(), 0x80_0000_0000);
}

#[test]
fn descriptor_memory_refusal_is_not_a_guest_fault() {
    let w = Words::new();
    assert_eq!(
        walk(&w, &el1(), VA, LeafAccess::Read),
        Err(WalkError::Refusal(DescriptorRefusal::MissingTable))
    );
}

#[test]
fn regime_admission_refuses_what_the_profile_does_not_implement() {
    // MMU, caches, `DC ZVA`, `CTR_EL0` and `DC CVAU` for EL0, and shareable tables that the caches may hold.
    let sctlr = 1 | (1 << 2) | (1 << 12) | (1 << 14) | (1 << 15) | (1 << 26);
    assert!(Aarch64Regime::new(TCR_48 | (0x3f << 8) | (0x3f << 24), 0, 0, sctlr).is_ok());
    let refuse = |tcr| Aarch64Regime::new(tcr, 0, 0, 0).unwrap_err();
    assert_eq!(
        refuse(TCR_48 | (0b10 << 14)),
        UnsupportedRegime::Granule {
            upper: false,
            encoding: 0b10
        }
    );
    assert_eq!(
        refuse(TCR_48 & !(0b11 << 30) | (0b01 << 30)),
        UnsupportedRegime::Granule {
            upper: true,
            encoding: 0b01
        }
    );
    assert_eq!(
        refuse((TCR_48 & !0x3f) | 12),
        UnsupportedRegime::InputSize {
            upper: false,
            tnsz: 12
        }
    );
    assert_eq!(
        refuse((TCR_48 & !(0x3f << 16)) | (40 << 16)),
        UnsupportedRegime::InputSize {
            upper: true,
            tnsz: 40
        }
    );
    assert_eq!(
        refuse(TCR_48 | (0b110 << 32)),
        UnsupportedRegime::OutputSize { ips: 0b110 }
    );
    for bit in [39, 40, 41, 42, 43, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59] {
        assert_eq!(
            refuse(TCR_48 | (1 << bit)),
            UnsupportedRegime::Feature { bits: 1 << bit },
            "TCR bit {bit}"
        );
    }
}

/// A kernel that uses one half of the addresses leaves the other half's size and granule at 0, or at anything.
#[test]
fn a_range_that_is_off_may_have_any_size() {
    let words = Words::new();
    let (epd0, epd1) = (1 << 7, 1 << 23);
    let any = |shift: u32| [0, 12, 40, 63].map(|size: u64| size << shift);
    let lower = any(0).map(|size| (TCR_48 & !0x3f) | size | (0b10 << 14) | epd0);
    let upper = any(16).map(|size| (TCR_48 & !(0x3f << 16 | 0b11 << 30)) | size | epd1);
    for (tcrs, va) in [(lower, 0x1000), (upper, 0xffff_ffff_ffff_f000)] {
        for tcr in tcrs {
            let mut context = ctx(Aarch64El::El1, Aarch64AccessClass::Ordinary, false, false);
            context.regime = regime(tcr, 1);
            let walk = Aarch64Walker.walk(&words, &context, GuestVa::new(va), LeafAccess::Read);
            let Err(WalkError::Fault(fault)) = walk else {
                panic!("{tcr:#x}: {walk:?}");
            };
            let at = (fault.kind, fault.level);
            assert_eq!(at, (Aarch64FaultKind::Translation, Aarch64Level::L0));
        }
    }
    assert_eq!(words.loads.get(), 0);
}

#[test]
fn fault_status_codes_are_the_esr_fsc_values() {
    let f = |kind, level| {
        Aarch64Fault {
            kind,
            level,
            va: GuestVa::new(0),
            access: LeafAccess::Read,
        }
        .status_code()
    };
    use Aarch64FaultKind::*;
    use Aarch64Level::*;
    assert_eq!(f(AddressSize, L0), 0x00);
    assert_eq!(f(Translation, L0), 0x04);
    assert_eq!(f(Translation, L3), 0x07);
    assert_eq!(f(AccessFlag, L1), 0x09);
    assert_eq!(f(AccessFlag, L3), 0x0b);
    assert_eq!(f(Permission, L2), 0x0e);
    assert_eq!(f(Permission, L3), 0x0f);
}
