//! Hardware hooks for the one reservation/transfer owner. A translation is
//! physical evidence only; MmPortal authenticates Linux permission and lifetime.
use crate::aarch64::LeafAccess;
use crate::aarch64::descriptor_txn::LiveDescriptorWords;
use carrick_guest_arch::{FrameGpa, RootGpa, UserVa};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerTranslation {
    pub output: FrameGpa,
    pub executable: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerMmuRefusal {
    Protection,
    Unreachable,
    ExecutableCow,
}

/// The Linux permission a shared mapping gives a page a fork child
/// publishes for it ([`OwnerForkMmu::share_absent`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedLeafAccess {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

/// ISA hooks contain no reservation, permit, frame inventory or fault policy.
/// The caller holds the exact owner editor and supplies its admitted root.
pub trait OwnerMmu {
    fn root(register: u64) -> Result<RootGpa, OwnerMmuRefusal>;
    fn translate<W: LiveDescriptorWords + ?Sized>(
        words: &W,
        root: RootGpa,
        va: UserVa,
        access: LeafAccess,
        user: bool,
    ) -> Result<Option<OwnerTranslation>, OwnerMmuRefusal>;
    fn classify_cow<W: LiveDescriptorWords + ?Sized>(
        words: &W,
        root: RootGpa,
        va: UserVa,
        executable_publication: bool,
    ) -> Result<(), OwnerMmuRefusal>;
}

/// Descriptor geometry used by the owner's existing Fork transaction. VMA
/// inheritance, custody selection, admission and rollback stay in that owner.
pub trait OwnerForkMmu: OwnerMmu {
    const ADDRESS_MASK: u64;
    /// Descriptor bits this ISA's hardware walker sets by itself on a live
    /// word another CPU can reach (x86 Accessed and Dirty). A word that
    /// differs from what an edit stored only in these bits still holds that
    /// edit. AArch64 runs with hardware Access-flag and dirty-state updates
    /// off (TCR_EL1.HA/HD clear), so none.
    const WALKER_SET_BITS: u64 = 0;
    /// Supervisor root branches shared by this ISA's address spaces. Private
    /// branches retain the normal child clone and exact census. The default
    /// preserves the AArch64 walk of every root entry.
    fn is_shared_root_entry(_index: usize) -> bool {
        false
    }

    /// Half-open ISA-private control window. None means no such mappings.
    fn control_window() -> Option<(UserVa, UserVa)>;
    fn is_control_alias(va: UserVa) -> bool;
    fn control_alias_destination(
        va: UserVa,
        child_tables: FrameGpa,
    ) -> Result<FrameGpa, OwnerMmuRefusal>;
    fn control_copy_destination(
        va: UserVa,
        child_control: FrameGpa,
    ) -> Result<FrameGpa, OwnerMmuRefusal>;
    fn is_table(word: u64, level: usize) -> bool;
    /// Copy a table pointer to `output`, keeping its table attributes.
    fn table_word(output: FrameGpa, inherited: Option<u64>) -> u64;
    /// Link a table that replaces the split `leaf`. The new leaves carry the
    /// leaf's permissions; the table descriptor restricts nothing more than
    /// its privilege level. Leaf bits mean other things at a table level
    /// (#2276: AArch64 bit 59 is PXNTable, and an x86 leaf's NX or missing
    /// WRITE would restrict every page under it).
    fn split_table_word(output: FrameGpa, leaf: u64) -> u64;
    fn is_user(word: u64) -> bool;
    fn is_retired(word: u64) -> bool;
    fn is_absent_unowned(word: u64) -> bool;
    /// A Carrick reservation placeholder: an absent word no guest mapping
    /// owns, which a native fork child does not inherit (#3408). ISAs whose
    /// address spaces have none answer `false`.
    fn is_reservation_placeholder(_word: u64) -> bool {
        false
    }
    /// The leaf a fork child shares for an absent, unowned terminal inside
    /// a shared mapping whose pages are its parent's own outputs (#3415):
    /// the same output, published valid with the mapping's `access`. `None`
    /// keeps the word as it is: this ISA builds no such word, it records no
    /// output, or `access` grants nothing to publish.
    fn share_absent(_word: u64, _access: SharedLeafAccess) -> Option<u64> {
        None
    }
    fn is_owned_resident(word: u64) -> bool;
    fn is_writable_user(word: u64) -> bool;
    fn is_executable_control(word: u64) -> bool;
    fn control_needs_copy(va: UserVa, word: u64) -> bool;
    fn split(word: u64, level: usize, index: usize) -> Result<u64, OwnerMmuRefusal>;
    fn arm_private(word: u64, level: usize, va: UserVa) -> Result<u64, OwnerMmuRefusal>;
    fn needs_break_before_make(before: u64, after: u64, level: usize) -> bool;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Aarch64Mmu;
impl Aarch64Mmu {
    /// Translate through the exact retained root using authenticated descriptor
    /// loads. Read-only host consumers share the owner's block/page geometry
    /// without obtaining descriptor mutation authority.
    pub fn translate_with(
        root: RootGpa,
        va: UserVa,
        access: LeafAccess,
        user: bool,
        mut load: impl FnMut(u64) -> Result<u64, OwnerMmuRefusal>,
    ) -> Result<Option<OwnerTranslation>, OwnerMmuRefusal> {
        use crate::aarch64::terminal_descriptor_permits_el0;
        const PA: u64 = 0x0000_ffff_ffff_f000;
        let mut table = root.address().raw();
        for (level, shift) in [39, 30, 21, 12].into_iter().enumerate() {
            let descriptor = load(table + ((va.raw() >> shift) & 511) * 8)?;
            if descriptor & 1 == 0 {
                return Ok(None);
            }
            if level == 3 || descriptor & 3 == 1 {
                if level == 0 {
                    return Err(OwnerMmuRefusal::Unreachable);
                }
                if user && !terminal_descriptor_permits_el0(descriptor, access) {
                    return Err(OwnerMmuRefusal::Protection);
                }
                let mask = (1u64 << shift) - 1;
                return Ok(Some(OwnerTranslation {
                    output: FrameGpa::new((descriptor & PA & !mask) + (va.raw() & mask)),
                    executable: terminal_descriptor_permits_el0(descriptor, LeafAccess::Execute),
                }));
            }
            table = descriptor & PA;
        }
        Err(OwnerMmuRefusal::Unreachable)
    }
}
impl OwnerMmu for Aarch64Mmu {
    fn root(register: u64) -> Result<RootGpa, OwnerMmuRefusal> {
        RootGpa::page_aligned(FrameGpa::new(register & 0x0000_ffff_ffff_f000))
            .filter(|root| root.address().raw() != 0)
            .ok_or(OwnerMmuRefusal::Unreachable)
    }
    fn translate<W: LiveDescriptorWords + ?Sized>(
        words: &W,
        root: RootGpa,
        va: UserVa,
        access: LeafAccess,
        user: bool,
    ) -> Result<Option<OwnerTranslation>, OwnerMmuRefusal> {
        Self::translate_with(root, va, access, user, |address| {
            words
                .load(address)
                .map_err(|_| OwnerMmuRefusal::Unreachable)
        })
    }

    fn classify_cow<W: LiveDescriptorWords + ?Sized>(
        words: &W,
        root: RootGpa,
        va: UserVa,
        executable_publication: bool,
    ) -> Result<(), OwnerMmuRefusal> {
        use crate::aarch64::descriptor_txn::guest_cow::{
            GuestCowClass, GuestCowNotArmed, classify_guest_cow_write,
        };
        match classify_guest_cow_write(
            words,
            crate::aarch64::SubstrateGpa(root.address().raw()),
            va.raw(),
            executable_publication,
        ) {
            Ok(_) | Err(GuestCowClass::AlreadyWritable) => Ok(()),
            Err(GuestCowClass::NotArmed(GuestCowNotArmed::Executable)) => {
                Err(OwnerMmuRefusal::ExecutableCow)
            }
            Err(GuestCowClass::NotArmed(_)) => Err(OwnerMmuRefusal::Protection),
            Err(GuestCowClass::Unreachable(_)) => Err(OwnerMmuRefusal::Unreachable),
        }
    }
}

/// ISA descriptor publication for an already authenticated owner grant.
/// The entire prepared span and its first resident page share one journal.
pub trait OwnerGrantMmu: OwnerForkMmu {
    fn execute_grant<W: LiveDescriptorWords + ?Sized>(
        words: &W,
        register: u64,
        txn: &crate::aarch64::descriptor_txn::DescriptorTxn,
    ) -> crate::aarch64::descriptor_txn::DescriptorOutcome;
}
impl OwnerGrantMmu for Aarch64Mmu {
    fn execute_grant<W: LiveDescriptorWords + ?Sized>(
        words: &W,
        register: u64,
        txn: &crate::aarch64::descriptor_txn::DescriptorTxn,
    ) -> crate::aarch64::descriptor_txn::DescriptorOutcome {
        use crate::aarch64::descriptor_txn::{InlineJournal, execute_descriptor_txn};
        execute_descriptor_txn(
            words,
            crate::aarch64::SubstrateGpa(register & Self::ADDRESS_MASK),
            txn,
            &mut InlineJournal::new(),
        )
        .outcome
    }
}
