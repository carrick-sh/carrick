//! Hosted tests for the memory-protection leaves moved out of
//! `carrick-vmm-hvf` (#3368 S3-P2a cluster 4). The remap-limiter and
//! COW-history tests moved here from HVF's `trap/memory_protection/tests.rs`
//! and `trap/foreign_mm/tests.rs`; the rest are ported witnesses for the
//! moved predicates, fork index and disarm planner, driven through this
//! crate's own brand so they run in hosted CI.

use super::*;
use carrick_mem::memory::LINUX_ALIAS_IPA_BASE;

/// This module's alias-row brand; its seal is minted only here.
enum MpKey {}

struct MpSeal(());

impl AliasRowBrand for MpKey {
    type Seal = MpSeal;
}

const SEAL: MpSeal = MpSeal(());

const OWNER_LEN: usize = 0x4000;
const TEST_VA: u64 = 0x6000_2000_0000;

// Asymmetric, high-bit values: a truncated, sign-extended or swapped word
// changes every comparison below.
const SLOT: (u64, u64) = (0xffff_8000_0040_0000, 0x0000_0001_0000_0000);
const OTHER_SLOT_SAME_BASE: (u64, u64) = (0xffff_8000_0040_0000, 0x0000_0000_0040_0000);

fn container(raw: u64) -> ContainerRootToken {
    ContainerRootToken::from_raw(raw)
}

#[allow(clippy::too_many_arguments)]
fn row(
    start: u64,
    ipa: u64,
    host_addr: usize,
    size: usize,
    physical_ipa: u64,
    physical_size: usize,
    ownership_scope: AliasOwnershipScope,
    owner_generation: u64,
) -> AliasBacking<MpKey> {
    AliasBacking::from_parts(
        &SEAL,
        AliasBackingParts {
            start,
            ipa,
            host_addr,
            size,
            physical_ipa,
            physical_host_addr: host_addr,
            physical_size,
            perms: 0x3,
            guest_writable: true,
            sharing: GuestMappingSharing::Private,
            ownership_scope,
            inventory_backing: InventoryBackingIdentity::Private(owner_generation),
            shared_key_base: None,
            shared_key_offset: 0,
            owner_generation,
        },
    )
}

mod alias_remap_limiter_tests {
    use super::*;

    #[test]
    fn caps_repeated_faults_on_one_alias_backing() {
        let mut limiter = AliasRemapLimiter::<MpKey>::new(&SEAL);
        let ipa = LINUX_ALIAS_IPA_BASE + 0x20_0000;

        for _ in 0..AliasRemapLimiter::<MpKey>::MAX_ATTEMPTS_PER_IPA {
            assert!(limiter.allow(ipa));
        }
        assert!(!limiter.allow(ipa));
    }

    #[test]
    fn permits_many_distinct_alias_backings() {
        let mut limiter = AliasRemapLimiter::<MpKey>::new(&SEAL);

        for i in 0..64 {
            let ipa = LINUX_ALIAS_IPA_BASE + i * 0x20_0000;
            assert!(
                limiter.allow(ipa),
                "alias backing {i} should not hit a global cap"
            );
        }
    }

    #[test]
    fn exhausted_alias_does_not_block_a_different_alias() {
        let mut limiter = AliasRemapLimiter::<MpKey>::new(&SEAL);
        let first = LINUX_ALIAS_IPA_BASE;
        let second = first + 0x20_0000;

        for _ in 0..AliasRemapLimiter::<MpKey>::MAX_ATTEMPTS_PER_IPA {
            assert!(limiter.allow(first));
        }

        assert!(!limiter.allow(first));
        assert!(limiter.allow(second));
        assert!(!limiter.allow(first));
    }
}

mod cow_diagnostic_history_tests {
    use super::*;

    #[test]
    fn cow_refusal_history_is_bounded_and_selects_the_exact_carrier_extent() {
        let mut history = CowDiagnosticHistory::<MpKey>::new(&SEAL);
        for sequence in 0..(COW_DIAGNOSTIC_HISTORY_LIMIT as u64 + 4) {
            history.push(CowDiagnosticEvent::Retirement {
                custody: 7,
                ipa: 0x9b00_0000 + sequence * OWNER_LEN as u64,
                length: OWNER_LEN as u64,
                expected_generation: Some(sequence + 1),
                outcome: CowDiagnosticRetirementOutcome::Retired,
            });
        }
        history.push(CowDiagnosticEvent::Retirement {
            custody: 8,
            ipa: 0x9c00_0000,
            length: OWNER_LEN as u64,
            expected_generation: Some(99),
            outcome: CowDiagnosticRetirementOutcome::Retired,
        });

        assert_eq!(history.recent_len(), COW_DIAGNOSTIC_HISTORY_LIMIT);
        let target = 0x9b00_0000 + (COW_DIAGNOSTIC_HISTORY_LIMIT as u64 + 3) * OWNER_LEN as u64;
        let relevant = history.relevant(7, target, None, 8);
        assert_eq!(relevant.len(), 1);
        assert!(matches!(
            relevant[0],
            CowDiagnosticEvent::Retirement {
                custody: 7,
                ipa,
                length,
                ..
            } if ipa == target && length == OWNER_LEN as u64
        ));
    }

    #[test]
    fn cow_refusal_history_retains_exact_extent_across_unrelated_churn() {
        let mut history = CowDiagnosticHistory::<MpKey>::new(&SEAL);
        let target = 0x9b7f_0000;
        history.push(CowDiagnosticEvent::ReplacementCommitted {
            custody: 7,
            linux_pid: 41,
            mm: 43,
            semantic_va: TEST_VA,
            old_physical_ipa: 0x9b7e_c000,
            new_physical_ipa: target,
            new_host_addr: 0x7100_0000,
            new_owner_generation: 47,
            new_frame: 49,
            new_mapping: 51,
            retired_old_stage2: true,
        });
        for sequence in 0..(COW_DIAGNOSTIC_HISTORY_LIMIT as u64 + 4) {
            history.push(CowDiagnosticEvent::Retirement {
                custody: 7,
                ipa: 0x9c00_0000 + sequence * OWNER_LEN as u64,
                length: OWNER_LEN as u64,
                expected_generation: Some(sequence + 1),
                outcome: CowDiagnosticRetirementOutcome::Retired,
            });
        }

        let relevant = history.relevant(7, target, None, 8);
        assert!(
            relevant.iter().any(|event| matches!(
                event,
                CowDiagnosticEvent::ReplacementCommitted {
                    new_physical_ipa,
                    new_owner_generation: 47,
                    ..
                } if *new_physical_ipa == target
            )),
            "unrelated physical churn evicted the exact replacement lifecycle: {relevant:?}"
        );
    }
}

mod process_scope_tests {
    use super::*;

    /// Every scope against a root-slot process and a container-root process.
    #[test]
    fn process_scope_predicates_match_the_exact_scope_table() {
        let own = container(0x8000_0000_0000_0003);
        let foreign = container(0x0000_0000_0000_0003);
        let scopes = [
            AliasOwnershipScope::Global,
            AliasOwnershipScope::ContainerRoot(own),
            AliasOwnershipScope::ContainerRoot(foreign),
            AliasOwnershipScope::MmRootSlot {
                base: SLOT.0,
                size: SLOT.1,
            },
            AliasOwnershipScope::MmRootSlot {
                base: OTHER_SLOT_SAME_BASE.0,
                size: OTHER_SLOT_SAME_BASE.1,
            },
        ];
        // (matches, owned) per scope, for a container-root process.
        let root_process = [
            (true, false),
            (true, true),
            (false, false),
            (false, false),
            (false, false),
        ];
        // (matches, owned) per scope, for an mm-root-slot process.
        let slot_process = [
            (true, false),
            (false, false),
            (false, false),
            (true, true),
            (false, false),
        ];
        for (scope, (matches, owned)) in scopes.iter().zip(root_process) {
            assert_eq!(
                alias_matches_process_scope(*scope, None, own),
                matches,
                "root process visibility of {scope:?}"
            );
            assert_eq!(
                alias_is_owned_by_process(*scope, None, own),
                owned,
                "root process ownership of {scope:?}"
            );
        }
        for (scope, (matches, owned)) in scopes.iter().zip(slot_process) {
            assert_eq!(
                alias_matches_process_scope(*scope, Some(SLOT), own),
                matches,
                "slot process visibility of {scope:?}"
            );
            assert_eq!(
                alias_is_owned_by_process(*scope, Some(SLOT), own),
                owned,
                "slot process ownership of {scope:?}"
            );
        }
    }
}

mod fork_index_tests {
    use super::*;

    #[test]
    fn process_alias_key_names_the_five_identity_fields_in_order() {
        let alias = row(
            0xffff_0000_0000_1000,
            0x0000_0018_0000_2000,
            0x7fff_0000_3000,
            0x4000,
            0x0000_0019_0000_0000,
            0x8000,
            AliasOwnershipScope::Global,
            0x8000_0000_0000_0005,
        );
        assert_eq!(
            process_alias_key(alias),
            (
                0xffff_0000_0000_1000,
                0x0000_0018_0000_2000,
                0x7fff_0000_3000,
                0x4000,
                0x8000_0000_0000_0005,
            )
        );
    }

    #[test]
    fn process_alias_index_keeps_the_first_visible_row_per_key() {
        let scope = AliasOwnershipScope::MmRootSlot {
            base: SLOT.0,
            size: SLOT.1,
        };
        let first = row(
            0x4000_0000,
            LINUX_ALIAS_IPA_BASE + 0x1_0000,
            0x7000_0000,
            OWNER_LEN,
            LINUX_ALIAS_IPA_BASE + 0x1_0000,
            OWNER_LEN,
            scope,
            0x8000_0000_0000_0011,
        );
        // Same identity key, different physical extent: must not displace
        // the first row.
        let duplicate = row(
            0x4000_0000,
            LINUX_ALIAS_IPA_BASE + 0x1_0000,
            0x7000_0000,
            OWNER_LEN,
            LINUX_ALIAS_IPA_BASE + 0x9_0000,
            OWNER_LEN * 2,
            scope,
            0x8000_0000_0000_0011,
        );
        // Visible only to a different slot.
        let foreign = row(
            0x5000_0000,
            LINUX_ALIAS_IPA_BASE + 0x2_0000,
            0x7100_0000,
            OWNER_LEN,
            LINUX_ALIAS_IPA_BASE + 0x2_0000,
            OWNER_LEN,
            AliasOwnershipScope::MmRootSlot {
                base: OTHER_SLOT_SAME_BASE.0,
                size: OTHER_SLOT_SAME_BASE.1,
            },
            0x12,
        );
        let global = row(
            0x6000_0000,
            LINUX_ALIAS_IPA_BASE + 0x3_0000,
            0x7200_0000,
            OWNER_LEN,
            LINUX_ALIAS_IPA_BASE + 0x3_0000,
            OWNER_LEN,
            AliasOwnershipScope::Global,
            0x13,
        );
        let rows = [first, duplicate, foreign, global];
        let index = process_alias_index(&rows, Some(SLOT), ContainerRootToken::ROOT);

        assert_eq!(index.len(), 2, "{index:?}");
        assert_eq!(index.get(&process_alias_key(first)), Some(&first));
        assert_eq!(index.get(&process_alias_key(global)), Some(&global));
        assert!(!index.contains_key(&process_alias_key(foreign)));

        // The sibling diff: the forking vCPU already holds `first`, so only
        // the visible `global` row is missing; `foreign` is never offered.
        let local = ProcessAliasSet::from_iter([process_alias_key(first)]);
        assert_eq!(
            missing_process_aliases(&local, &rows, Some(SLOT), ContainerRootToken::ROOT),
            vec![global]
        );
    }

    #[test]
    fn fast_key_hasher_separates_keys_that_differ_only_in_high_bits() {
        use core::hash::{BuildHasher, Hasher};
        let build = FastKeyBuildHasher::default();
        let base: ProcessAliasKey = (0x1000, 0x2000, 0x3000, 0x4000, 0x5);
        let fields: [ProcessAliasKey; 5] = [
            (base.0 | 1 << 63, base.1, base.2, base.3, base.4),
            (base.0, base.1 | 1 << 63, base.2, base.3, base.4),
            (base.0, base.1, base.2 | 1 << 63, base.3, base.4),
            (base.0, base.1, base.2, base.3 | 1 << 40, base.4),
            (base.0, base.1, base.2, base.3, base.4 | 1 << 63),
        ];
        let base_hash = build.hash_one(base);
        for key in fields {
            assert_ne!(build.hash_one(key), base_hash, "{key:x?}");
        }
        // `write_usize` is `write_u64` of the widened value.
        let mut by_usize = FastKeyHasher::default();
        by_usize.write_usize(0x8000_0000_0000_0007);
        let mut by_u64 = FastKeyHasher::default();
        by_u64.write_u64(0x8000_0000_0000_0007);
        assert_eq!(by_usize.finish(), by_u64.finish());
    }
}

mod disarm_tests {
    use super::*;

    #[test]
    fn retired_alias_disarm_spans_clip_to_the_window_and_select_retired_leases() {
        let own = AliasOwnershipScope::MmRootSlot {
            base: SLOT.0,
            size: SLOT.1,
        };
        let retired_ipa = LINUX_ALIAS_IPA_BASE + 0x40_0000;
        let live_ipa = LINUX_ALIAS_IPA_BASE + 0x80_0000;
        // Straddles the window start: only its tail inside the window is
        // disarmed.
        let straddling = row(
            0x4000_0000,
            retired_ipa,
            0x7000_0000,
            OWNER_LEN * 2,
            retired_ipa,
            OWNER_LEN * 4,
            own,
            0x21,
        );
        // Same retired lease, inside the window, ending past it.
        let tail = row(
            0x4000_c000,
            retired_ipa + 0x8000,
            0x7000_8000,
            OWNER_LEN * 2,
            retired_ipa,
            OWNER_LEN * 4,
            own,
            0x21,
        );
        // Overlaps the window but its lease was not retired.
        let kept = row(
            0x4000_6000,
            live_ipa,
            0x7100_0000,
            OWNER_LEN,
            live_ipa,
            OWNER_LEN,
            own,
            0x22,
        );
        // Retired lease, but in another process's slot.
        let foreign = row(
            0x4000_4000,
            retired_ipa,
            0x7000_0000,
            OWNER_LEN,
            retired_ipa,
            OWNER_LEN * 4,
            AliasOwnershipScope::MmRootSlot {
                base: OTHER_SLOT_SAME_BASE.0,
                size: OTHER_SLOT_SAME_BASE.1,
            },
            0x21,
        );
        let rows = [straddling, tail, kept, foreign];
        let retired = std::collections::BTreeSet::from([(retired_ipa, (OWNER_LEN * 4) as u64)]);
        let va = 0x4000_4000;
        let len = 0xa000;

        let scanned_before = alias_state_rows_scanned();
        let spans = retired_alias_disarm_spans(
            &rows,
            va,
            len,
            Some(SLOT),
            ContainerRootToken::ROOT,
            &retired,
        );
        assert_eq!(
            alias_state_rows_scanned() - scanned_before,
            rows.len() as u64
        );
        assert_eq!(
            spans,
            vec![
                CowArmedSpan {
                    va: 0x4000_4000,
                    len: 0x4000,
                    executable: false,
                    kernel_only: false,
                },
                CowArmedSpan {
                    va: 0x4000_c000,
                    len: 0x2000,
                    executable: false,
                    kernel_only: false,
                },
            ]
        );
    }
}

mod retirement_outcome_tests {
    use super::*;

    #[test]
    fn global_frame_retirement_outcome_classifies_and_maps_every_variant() {
        let ipa = 0x0000_0019_0000_0000;
        let length = 0x4000;
        let current = 0x8000_0000_0000_0001;
        let expected = 0x0000_0000_0000_0002;
        let cases = [
            (
                GlobalFrameRetirementOutcome::RetiredUnmapped {
                    ipa,
                    length,
                    generation: current,
                },
                true,
                CowDiagnosticRetirementOutcome::Retired,
            ),
            (
                GlobalFrameRetirementOutcome::DeferredActivePins {
                    ipa,
                    length,
                    generation: current,
                },
                false,
                CowDiagnosticRetirementOutcome::DeferredActivePins,
            ),
            (
                GlobalFrameRetirementOutcome::RetryPending {
                    ipa,
                    length,
                    generation: current,
                    error: "busy".to_owned(),
                },
                false,
                CowDiagnosticRetirementOutcome::RetryPending,
            ),
            (
                GlobalFrameRetirementOutcome::TerminalizedByVmDestroy {
                    ipa,
                    length,
                    generation: current,
                },
                true,
                CowDiagnosticRetirementOutcome::TerminalizedByVmDestroy,
            ),
            (
                GlobalFrameRetirementOutcome::NotFound { ipa, length },
                false,
                CowDiagnosticRetirementOutcome::NotFound,
            ),
            (
                GlobalFrameRetirementOutcome::MismatchedGeneration {
                    ipa,
                    length,
                    current_generation: current,
                    expected_generation: expected,
                },
                false,
                CowDiagnosticRetirementOutcome::MismatchedGeneration {
                    current_generation: current,
                    expected_generation: expected,
                },
            ),
        ];
        for (outcome, retired, diagnostic) in cases {
            assert_eq!(outcome.is_retired(), retired, "{outcome:?}");
            assert_eq!(
                CowDiagnosticRetirementOutcome::from(&outcome),
                diagnostic,
                "{outcome:?}"
            );
        }
    }
}

/// Moved from HVF's `trap/memory_protection/tests.rs`: each drives only the
/// moved scope predicates and fork diff, so they run hosted here.
mod moved_process_scope_tests {
    use super::*;

    #[test]
    fn private_alias_scope_separates_root_and_child_mm_root_slots() {
        let root_slot = (
            carrick_mem::memory::LINUX_HVPATCH_ROOT_SLOT_BASE,
            2 * 1024 * 1024,
        );
        let container_a = ContainerRootToken::ROOT;
        let container_b = ContainerRootToken::from_raw(2);
        assert!(alias_matches_process_scope(
            AliasOwnershipScope::MmRootSlot {
                base: root_slot.0,
                size: root_slot.1
            },
            Some(root_slot),
            container_a,
        ));
        assert!(!alias_matches_process_scope(
            AliasOwnershipScope::ContainerRoot(container_a),
            Some(root_slot),
            container_a,
        ));
        assert!(alias_matches_process_scope(
            AliasOwnershipScope::ContainerRoot(container_a),
            None,
            container_a,
        ));
        assert!(!alias_matches_process_scope(
            AliasOwnershipScope::ContainerRoot(container_a),
            None,
            container_b,
        ));
        assert!(!alias_matches_process_scope(
            AliasOwnershipScope::MmRootSlot {
                base: root_slot.0,
                size: root_slot.1
            },
            None,
            container_a,
        ));
        assert!(!alias_matches_process_scope(
            AliasOwnershipScope::MmRootSlot {
                base: root_slot.0 + root_slot.1,
                size: root_slot.1
            },
            Some(root_slot),
            container_a,
        ));
        assert!(alias_matches_process_scope(
            AliasOwnershipScope::Global,
            Some(root_slot),
            container_a,
        ));
        assert!(alias_matches_process_scope(
            AliasOwnershipScope::Global,
            Some(root_slot),
            container_b,
        ));
    }

    #[test]
    fn fork_shared_anonymous_alias_stays_process_scoped() {
        let parent_root_slot = (
            carrick_mem::memory::LINUX_HVPATCH_ROOT_SLOT_BASE,
            2 * 1024 * 1024,
        );
        let foreign_root_slot = (parent_root_slot.0 + parent_root_slot.1, parent_root_slot.1);
        let requested = carrick_mem::memory::LINUX_ALIAS_IPA_BASE;
        let sharing = GuestMappingSharing::ForkSharedAnonymous;
        assert!(sharing.shares_across_fork());
        assert!(!sharing.uses_global_ipa());
        assert!(sharing.has_shared_futex_identity());

        // A MAP_SHARED anonymous alias needs a fork-shared backing, but that
        // does not make it a shared-file/futex identity. Its physical frame
        // still owns one stable global IPA; semantic visibility remains scoped
        // to the owning mm and explicitly inherited descendants.
        let ipa = requested;
        assert_eq!(ipa, requested);

        let alias = AliasBacking::<MpKey>::from_parts(
            &SEAL,
            AliasBackingParts {
                start: 0x1400_0000_0000,
                ipa,
                host_addr: 0x1000,
                size: 0x4000,
                physical_ipa: ipa,
                physical_host_addr: 0x1000,
                physical_size: 0x4000,
                perms: crate::stage2::stage2_perms_bits(carrick_hal::MemPerms::ReadWrite),
                guest_writable: true,
                sharing,
                ownership_scope: AliasOwnershipScope::MmRootSlot {
                    base: parent_root_slot.0,
                    size: parent_root_slot.1,
                },
                inventory_backing: InventoryBackingIdentity::SharedAnon(41),
                shared_key_base: None,
                shared_key_offset: 0,
                owner_generation: 0,
            },
        );
        assert_eq!(
            missing_process_aliases(
                &std::collections::HashSet::new(),
                &[alias],
                Some(parent_root_slot),
                ContainerRootToken::ROOT,
            )
            .len(),
            1,
            "the owning mm must inventory its sibling-owned alias"
        );
        assert!(
            missing_process_aliases(
                &std::collections::HashSet::new(),
                &[alias],
                Some(foreign_root_slot),
                ContainerRootToken::ROOT,
            )
            .is_empty(),
            "an unrelated mm must not acquire anonymous backing through global alias scope"
        );
    }

    #[test]
    fn address_space_replacement_drops_only_its_private_alias_scope() {
        let root_slot = (0x9000_0000, 0x20_0000);
        let container_a = ContainerRootToken::ROOT;
        let container_b = ContainerRootToken::from_raw(2);
        assert!(alias_is_owned_by_process(
            AliasOwnershipScope::ContainerRoot(container_a),
            None,
            container_a,
        ));
        assert!(!alias_is_owned_by_process(
            AliasOwnershipScope::ContainerRoot(container_a),
            None,
            container_b,
        ));
        assert!(!alias_is_owned_by_process(
            AliasOwnershipScope::ContainerRoot(container_a),
            Some(root_slot),
            container_a,
        ));
        assert!(alias_is_owned_by_process(
            AliasOwnershipScope::MmRootSlot {
                base: root_slot.0,
                size: root_slot.1,
            },
            Some(root_slot),
            container_a,
        ));
        assert!(!alias_is_owned_by_process(
            AliasOwnershipScope::MmRootSlot {
                base: root_slot.0 + root_slot.1,
                size: root_slot.1,
            },
            Some(root_slot),
            container_a,
        ));
        assert!(!alias_is_owned_by_process(
            AliasOwnershipScope::Global,
            Some(root_slot),
            container_a,
        ));
    }

    #[test]
    fn process_fork_includes_sibling_owned_private_aliases() {
        let root_slot = (
            carrick_mem::memory::LINUX_HVPATCH_ROOT_SLOT_BASE,
            2 * 1024 * 1024,
        );
        let local_ipa = root_slot.0 + 0x20_0000;
        let sibling_ipa = root_slot.0 + 0x40_0000;
        let foreign_ipa = root_slot.0 + root_slot.1 + 0x20_0000;
        let alias = |ipa, ownership_scope| {
            AliasBacking::<MpKey>::from_parts(
                &SEAL,
                AliasBackingParts {
                    start: 0x1400_0000_0000 + ipa,
                    ipa,
                    host_addr: 0x1000,
                    size: 0x4000,
                    physical_ipa: ipa,
                    physical_host_addr: 0x1000,
                    physical_size: 0x4000,
                    perms: crate::stage2::stage2_perms_bits(carrick_hal::MemPerms::ReadWrite),
                    guest_writable: true,
                    sharing: GuestMappingSharing::Private,
                    ownership_scope,
                    inventory_backing: InventoryBackingIdentity::Private(ipa),
                    shared_key_base: None,
                    shared_key_offset: 0,
                    owner_generation: 0,
                },
            )
        };
        let local_scope = AliasOwnershipScope::MmRootSlot {
            base: root_slot.0,
            size: root_slot.1,
        };
        let aliases = [
            alias(local_ipa, local_scope),
            alias(sibling_ipa, local_scope),
            alias(
                foreign_ipa,
                AliasOwnershipScope::MmRootSlot {
                    base: root_slot.0 + root_slot.1,
                    size: root_slot.1,
                },
            ),
        ];
        let local_aliases = std::collections::HashSet::from([process_alias_key(aliases[0])]);

        let missing = missing_process_aliases(
            &local_aliases,
            &aliases,
            Some(root_slot),
            ContainerRootToken::ROOT,
        );

        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].ipa(), sibling_ipa);
    }
}
