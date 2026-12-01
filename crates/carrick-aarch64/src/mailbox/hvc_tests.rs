use super::{HvcImmediateKind, classify_hvc_immediate, classify_hvc_syndrome};
use carrick_el1_abi::HostExitClass;
use carrick_hal::aarch64::{AARCH64_HVC_EXCEPTION_CLASS, AARCH64_SVC_EXCEPTION_CLASS};

#[test]
fn classify_hvc_syndrome_matches_canonical_immediates_and_exit_class() {
    let hvc = |imm: u16| (AARCH64_HVC_EXCEPTION_CLASS << 26) | u64::from(imm);

    // Every canonical HVC immediate classifies identically through both
    // `classify_hvc_immediate` and `classify_hvc_syndrome`, and agrees with
    // `HostExitClass::from_hvf`.
    let cases = [
        (
            1u16,
            HvcImmediateKind::Maintenance,
            HostExitClass::Maintenance,
        ),
        (2, HvcImmediateKind::SyscallOrFault, HostExitClass::Syscall),
        (3, HvcImmediateKind::CurrentElFault, HostExitClass::Fault),
        (4, HvcImmediateKind::Kick, HostExitClass::Kick),
        (5, HvcImmediateKind::Idle, HostExitClass::Idle),
        (6, HvcImmediateKind::MetadataGrant, HostExitClass::Metadata),
        (7, HvcImmediateKind::ServiceReturn, HostExitClass::Service),
    ];
    for (imm, expected_kind, expected_class) in cases {
        assert_eq!(classify_hvc_immediate(imm), expected_kind);
        assert_eq!(classify_hvc_syndrome(hvc(imm)), Some(expected_kind));
        assert_eq!(
            HostExitClass::from_hvf(false, true, hvc(imm)),
            expected_class
        );
    }

    // Unknown HVC immediates classify as Unknown(imm) and telemetry Fault.
    for unknown in [0u16, 8, 9, 0xffff] {
        assert_eq!(
            classify_hvc_syndrome(hvc(unknown)),
            Some(HvcImmediateKind::Unknown(unknown))
        );
        assert_eq!(
            HostExitClass::from_hvf(false, true, hvc(unknown)),
            HostExitClass::Fault
        );
    }

    // Non-HVC exception classes return None regardless of low 16 bits.
    let svc_with_imm4 = (AARCH64_SVC_EXCEPTION_CLASS << 26) | 4;
    let data_abort_with_imm2 = (0x24u64 << 26) | 2;
    assert_eq!(classify_hvc_syndrome(svc_with_imm4), None);
    assert_eq!(classify_hvc_syndrome(data_abort_with_imm2), None);
}

#[test]
fn hvf_trap_dispatch_has_no_independent_hvc_immediate_classifier() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let hvf_trap = manifest_dir.join("../carrick-vmm-hvf/src/trap.rs");
    let source = std::fs::read_to_string(&hvf_trap).expect("read carrick-vmm-hvf/src/trap.rs");

    // Inspect the production HVF run-loop and trap-dispatch section (from
    // `fn run_to_exit_inner` through the end of production code before
    // `mod frame_inventory_backend_tests`), with line comments stripped so
    // raw EC/ISS decoding cannot sneak past.
    let start = source
        .find("fn run_to_exit_inner")
        .expect("find run_to_exit_inner in carrick-vmm-hvf/src/trap.rs");
    let end = source[start..]
        .find("mod frame_inventory_backend_tests")
        .map(|off| start + off)
        .expect("find test module boundary in carrick-vmm-hvf/src/trap.rs");
    let dispatch_code: String = source[start..end]
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join(
            "
",
        );

    for forbidden in [
        "is_aarch64_hvc_fault(",
        "is_aarch64_hvc_idle(",
        "is_aarch64_hvc_kick(",
        "is_aarch64_hvc_maintenance(",
        "is_aarch64_hvc_metadata_grant(",
        "is_aarch64_hvc_service(",
        "is_aarch64_hvc_exception(",
        "AARCH64_HVC_",
        "0x16",
        "0X16",
        "0xffff",
        "0xFFFF",
        "syndrome >> 26",
        "aarch64_exception_class(",
    ] {
        assert!(
            !dispatch_code.contains(forbidden),
            "carrick-vmm-hvf/src/trap.rs dispatch must not decode HVC EC/ISS independently ({forbidden}); route through classify_hvc_syndrome / HostExitClass::from_hvf"
        );
    }
    for required in [
        "HostExitClass::from_hvf(",
        "classify_hvf_exception_route(exception.syndrome)",
        "classify_hvc_syndrome(",
    ] {
        assert!(
            dispatch_code.contains(required),
            "carrick-vmm-hvf/src/trap.rs dispatch must route through {required}"
        );
    }
}
