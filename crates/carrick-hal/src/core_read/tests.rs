use super::*;
use carrick_el1_abi::{El1MmHandle, ReservationMm};
use carrick_guest_mem::{
    LegacyProtectionRead, MemoryReadSuspension, OwnedReadContinuation,
    protections::MemoryProtections,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::num::NonZeroU64;

const MM: u64 = 41;
const OTHER_MM: u64 = 42;

fn wait(mm: u64, cause: PortalWaitCause) -> PortalOwnerWait {
    // SAFETY: a VM-free policy test; the receipt only names an owner.
    unsafe {
        PortalOwnerWait::from_owner(
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(7).unwrap(),
                ReservationMm::new(mm).unwrap(),
                NonZeroU64::new(1).unwrap(),
            ),
            cause,
            3,
        )
    }
}

fn suspended(wait: PortalOwnerWait) -> MemoryError {
    MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
        wait: MemoryReadWait::Owner(wait),
        continuation: OwnedReadContinuation::new(()),
    }))
}

/// Pages are identity-translated unless listed untranslated; the
/// ordinary (owner-portal) read always refuses on the MM's own gate.
#[derive(Default)]
struct Fake {
    prot: MemoryProtections,
    owner: Option<u64>,
    bytes: BTreeMap<u64, u8>,
    untranslated: Vec<u64>,
    staged: Vec<u64>,
    zero: Vec<u64>,
    refuse: BTreeMap<u64, PortalOwnerWait>,
    unbacked: Vec<u64>,
    physical: BTreeMap<u64, OwnedMemoryWait>,
    backing_reads: RefCell<Vec<(u64, usize)>>,
}

impl GuestMemory for Fake {
    fn protections(&self) -> Option<LegacyProtectionRead<'_>> {
        Some(LegacyProtectionRead::borrowed(&self.prot))
    }
    fn read_bytes_raw(&self, _address: u64, _length: usize) -> Result<Vec<u8>, MemoryError> {
        Err(suspended(wait(MM, PortalWaitCause::Gate)))
    }
    fn write_bytes_raw(&mut self, _address: u64, _bytes: &[u8]) -> Result<(), MemoryError> {
        Err(MemoryError::Unsupported)
    }
}

impl CoreMemorySource for Fake {
    fn core_memory_mm(&self) -> Option<u64> {
        self.owner
    }
    fn core_stage1_output(&self, va: GuestVa) -> Result<LeafRead<Option<Gpa>>, MemoryError> {
        let page = va.raw() & !0xfff;
        if self.staged.contains(&page) {
            return Ok(LeafRead::InFlight);
        }
        Ok(LeafRead::Settled(
            (!self.untranslated.contains(&page)).then_some(Gpa::new(va.raw())),
        ))
    }
    fn read_core_backing(
        &self,
        excluded: &ExcludedEditor<'_>,
        va: GuestVa,
        output: Gpa,
        length: usize,
    ) -> Result<Vec<u8>, MemoryError> {
        assert_eq!(excluded.key(), MM);
        assert_eq!(va.raw(), output.raw());
        self.backing_reads.borrow_mut().push((va.raw(), length));
        let page = va.raw() & !0xfff;
        if let Some(wait) = self.refuse.get(&page) {
            return Err(suspended(*wait));
        }
        if let Some(wait) = self.physical.get(&page) {
            return Err(MemoryError::Physical(wait.clone()));
        }
        if self.unbacked.contains(&page) {
            return Err(MemoryError::HostMap("no current backing".into()));
        }
        Ok(vec![self.bytes.get(&page).copied().unwrap_or(0xee); length])
    }
    fn core_untouched_zero(&self, page: GuestVa) -> bool {
        self.zero.contains(&page.raw())
    }
}

fn with_exclusion<R>(mm: u64, run: impl FnOnce(&ExcludedEditor<'_>) -> R) -> R {
    let spaces = Box::new(carrick_sched_core::AddressSpaces::new());
    let index = spaces.publish_closed(mm, 0x1000, 0).unwrap();
    let result = {
        let excluded = spaces.raise_and_wait_for_editor(index, || {});
        run(&excluded)
    };
    spaces.lower(index);
    result
}

fn owned() -> Fake {
    Fake {
        owner: Some(MM),
        bytes: [(0x1000, 0x11), (0x2000, 0x22), (0x3000, 0x33)].into(),
        ..Fake::default()
    }
}

#[test]
fn owner_mm_reads_every_page_through_backing_never_the_portal() {
    let fake = owned();
    let bytes = with_exclusion(MM, |excluded| {
        read_core_bytes(&fake, excluded, 0x1ff0, 0x1020).unwrap()
    });
    assert_eq!(bytes.len(), 0x1020);
    assert!(bytes[..0x10].iter().all(|&byte| byte == 0x11));
    assert!(bytes[0x10..0x1010].iter().all(|&byte| byte == 0x22));
    assert!(bytes[0x1010..].iter().all(|&byte| byte == 0x33));
    assert_eq!(
        *fake.backing_reads.borrow(),
        [(0x1ff0, 0x10), (0x2000, 0x1000), (0x3000, 0x10)]
    );
}

/// #3232: a leaf a move holds staged is a broken invariant under
/// capture's exclusion, on every ISA: the read stops at that fragment's
/// exact VA, copies nothing from it, and never answers it as a hole or
/// as the untouched zero page it would otherwise read as.
#[test]
fn a_staged_leaf_under_exclusion_is_an_invariant_violation() {
    let mut fake = owned();
    fake.staged.push(0x2000);
    fake.zero.push(0x2000);
    let error = with_exclusion(MM, |excluded| {
        read_core_bytes(&fake, excluded, 0x1ff0, 0x1020).unwrap_err()
    });
    assert!(
        matches!(error, CoreReadError::StagedUnderExclusion { va } if va == GuestVa::new(0x2000)),
        "{error:?}"
    );
    assert_eq!(*fake.backing_reads.borrow(), [(0x1ff0, 0x10)]);
}

#[test]
fn a_wait_on_the_excluded_gate_is_an_invariant_violation() {
    let mut fake = owned();
    fake.refuse.insert(0x2000, wait(MM, PortalWaitCause::Gate));
    let error = with_exclusion(MM, |excluded| {
        read_core_bytes(&fake, excluded, 0x1000, 0x3000).unwrap_err()
    });
    assert!(
        matches!(error, CoreReadError::OwnGate(wait) if wait.handle().mm().raw() == MM),
        "{error:?}"
    );
}

#[test]
fn another_holders_dependency_is_busy() {
    let refusal = wait(MM, PortalWaitCause::Reservations);
    let mut fake = owned();
    fake.refuse.insert(0x2000, refusal);
    let error = with_exclusion(MM, |excluded| {
        read_core_bytes(&fake, excluded, 0x1000, 0x3000).unwrap_err()
    });
    assert!(
        matches!(&error, CoreReadError::Wait(CoreReadWait::Owner(wait)) if *wait == refusal),
        "{error:?}"
    );
}

#[test]
fn a_retained_physical_reader_is_busy() {
    #[derive(Debug)]
    struct Reader;
    impl carrick_guest_mem::PhysicalMemoryWait for Reader {
        fn is_ready(&self) -> bool {
            false
        }
        fn enroll(
            &self,
            _: Arc<dyn Fn() + Send + Sync>,
        ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
            (Box::new(()), false)
        }
    }
    let reader = OwnedMemoryWait(Arc::new(Reader));
    let mut fake = owned();
    fake.physical.insert(0x2000, reader.clone());
    let error = with_exclusion(MM, |excluded| {
        read_core_bytes(&fake, excluded, 0x1000, 0x3000).unwrap_err()
    });
    assert!(
        matches!(&error, CoreReadError::Wait(CoreReadWait::Physical(wait)) if *wait == reader),
        "{error:?}"
    );
}

#[test]
fn a_wait_on_another_mms_owner_is_not_a_wait() {
    let mut fake = owned();
    fake.refuse
        .insert(0x2000, wait(OTHER_MM, PortalWaitCause::Gate));
    let error = with_exclusion(MM, |excluded| {
        read_core_bytes(&fake, excluded, 0x1000, 0x3000).unwrap_err()
    });
    assert!(
        matches!(error, CoreReadError::Memory(MemoryError::HostMap(_))),
        "{error:?}"
    );
}

#[test]
fn an_exclusion_of_another_mm_reads_nothing() {
    let fake = owned();
    let error = with_exclusion(OTHER_MM, |excluded| {
        read_core_bytes(&fake, excluded, 0x1000, 0x1000).unwrap_err()
    });
    assert!(matches!(
        error,
        CoreReadError::Memory(MemoryError::HostMap(_))
    ));
    assert!(fake.backing_reads.borrow().is_empty());
}

#[test]
fn an_untranslated_page_is_a_hole_only_when_authoritatively_untouched() {
    let mut fake = owned();
    fake.untranslated.push(0x2000);
    let error = with_exclusion(MM, |excluded| {
        read_core_bytes(&fake, excluded, 0x1000, 0x3000).unwrap_err()
    });
    assert!(matches!(
        error,
        CoreReadError::Memory(MemoryError::OutOfBounds {
            address: 0x2000,
            ..
        })
    ));
    fake.zero.push(0x2000);
    let bytes = with_exclusion(MM, |excluded| {
        read_core_bytes(&fake, excluded, 0x1000, 0x3000).unwrap()
    });
    assert!(bytes[0x1000..0x2000].iter().all(|&byte| byte == 0));
    assert!(bytes[0x2000..].iter().all(|&byte| byte == 0x33));
}

#[test]
fn unbacked_storage_is_a_hole_only_when_authoritatively_untouched() {
    let mut fake = owned();
    fake.unbacked.push(0x2000);
    assert!(matches!(
        with_exclusion(MM, |excluded| read_core_bytes(
            &fake, excluded, 0x2000, 0x10
        )),
        Err(CoreReadError::Memory(MemoryError::HostMap(_)))
    ));
    fake.zero.push(0x2000);
    let bytes = with_exclusion(MM, |excluded| {
        read_core_bytes(&fake, excluded, 0x1000, 0x3000).unwrap()
    });
    assert!(bytes[0x1000..0x2000].iter().all(|&byte| byte == 0));
}

#[test]
fn host_owned_memory_classifies_its_ordinary_read() {
    // A host-owned engine has no owner portal; were its ordinary read
    // ever to wait on the excluded gate, the policy still refuses to
    // treat that as contention.
    let fake = Fake::default();
    let error = with_exclusion(MM, |excluded| {
        read_core_bytes(&fake, excluded, 0x1000, 0x10).unwrap_err()
    });
    assert!(matches!(error, CoreReadError::OwnGate(_)), "{error:?}");
    assert!(fake.backing_reads.borrow().is_empty());
}
