//! What an arm64 CPU must have.
use carrick_wire::arm64::{
    ID_AA64ISAR0_EL1, ID_AA64MMFR2_EL1, ID_AA64PFR0_EL1, SAYS_WHICH, SHOWN, lacks,
};

/// Whoever can't run us hears why. The registers are what Linux shows of a Neoverse N2, and `IDS`, which it hides. Then
/// each CPU lacks one thing. Where a feature is, and how a CPU says that it's not there, is from Arm's pages about these
/// registers (DDI 0601).
#[test]
fn a_cpu_that_lacks_something_is_named() {
    let real = |register| match register {
        ID_AA64PFR0_EL1 => 0x0000_0001_0011_0011,
        ID_AA64ISAR0_EL1 => 0x0021_1111_1021_2120,
        ID_AA64MMFR2_EL1 => 0x0000_0011_0000_0000,
        other => panic!("nobody needs {other:#x}"),
    };
    let needed = || SHOWN.iter().chain([&SAYS_WHICH]);
    assert_eq!(lacks(needed(), real), None);
    let lacks = |register, shift: u32, value: u64| {
        let read = |asked| match real(asked) {
            all if asked == register => all & !(0xf << shift) | value << shift,
            all => all,
        };
        lacks(needed(), read)
    };
    for (register, shift, value, name, who) in [
        (
            ID_AA64PFR0_EL1,
            16,
            0xf,
            "FEAT_FP",
            "without floating point",
        ),
        (ID_AA64PFR0_EL1, 20, 0xf, "FEAT_AdvSIMD", "without vectors"),
        (ID_AA64ISAR0_EL1, 4, 0, "FEAT_AES", "without AES"),
        (ID_AA64ISAR0_EL1, 4, 1, "FEAT_PMULL", "with AES alone"),
        (ID_AA64ISAR0_EL1, 8, 0, "FEAT_SHA1", "without SHA-1"),
        (ID_AA64ISAR0_EL1, 12, 0, "FEAT_SHA256", "without SHA-256"),
        (ID_AA64ISAR0_EL1, 16, 0, "FEAT_CRC32", "without checksums"),
        (ID_AA64ISAR0_EL1, 20, 0, "FEAT_LSE", "without atomics"),
        (
            ID_AA64MMFR2_EL1,
            36,
            0,
            "FEAT_IDST",
            "as they were before Armv8.4",
        ),
    ] {
        let says = lacks(register, shift, value);
        assert!(
            says.is_some_and(|says| says.contains(name)),
            "{who}: {says:?}"
        );
    }
    // Half-precision numbers are more than floating point, and do no harm.
    assert_eq!(lacks(ID_AA64PFR0_EL1, 16, 1), None);
}
