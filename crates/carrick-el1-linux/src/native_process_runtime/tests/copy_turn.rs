//! A write into a thread's own memory that a fork held off is next at the MM
//! editor (#4374). The thread owns that turn as it owns a fork's: its member
//! row keeps it across the park, and whatever ends the write ends the turn.
use super::*;
use carrick_core::mm::transaction::{CopyoutDelivery, CopyoutRequest, HeldOutput};
use carrick_sched_core::object_wait::OperationToken;
use carrick_sched_core::spaces::SpaceEditor;
use carrick_sched_core::spaces::notification::{SpaceAccess, SpaceWaitCause};
use carrick_sched_core::{EditorHolder, ForkIntentSlot};
use core::cell::Cell;

/// How this thread's fixture writes meet the MM editor.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Editor {
    /// They do not, as every other fixture write.
    Unused,
    /// Each takes it for its own duration, in the caller's turn.
    Taken,
    /// As `Taken`, but the hold finds no page and selects a supply.
    TakenWithoutAPage,
}
thread_local! {
    static WRITES: Cell<Editor> = const { Cell::new(Editor::Unused) };
}

fn access<C: ProcessContext>(zone: &ZoneTables<C>, slot: SlotId) -> SpaceAccess<'_, C> {
    fn deliver<C: Copy + Send + Sync + zerocopy::FromZeros>(
        zone: &carrick_sched_core::ZoneTables<C>,
        _: carrick_sched_core::Waker,
        effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, C>,
    ) {
        crate::sched::object_wait::deliver_host_completion(zone, effects);
    }
    carrick_core::wait::space_access(zone, slot, deliver::<C>)
}

/// What the production venues do around a write, over the fixture's memory:
/// take the editor in the caller's turn, or name the release to wait for.
pub(super) fn editor_for_write<'a, C: ProcessContext>(
    zone: &'a ZoneTables<C>,
    slot: SlotId,
    handle: carrick_core_abi::El1MmHandle,
    mut turn: Option<&mut ForkIntentSlot>,
) -> Result<Option<SpaceEditor<'a, C>>, NativeProcessError> {
    let writes = WRITES.get();
    if writes == Editor::Unused {
        return Ok(None);
    }
    let space = zone
        .space_entry(NonZeroU64::new(handle.mm().raw()).unwrap())
        .unwrap();
    let observed = space
        .notifications(handle.incarnation())
        .unwrap()
        .observe(SpaceWaitCause::Editor);
    let editor = access(zone, slot).try_begin_edit_in_turn(
        space.index(),
        handle.mm().raw(),
        EditorHolder::from_slot(slot),
        turn.as_deref_mut(),
    );
    let Some(mut editor) = editor else {
        // SAFETY: the fixture owns this live MM and its release source.
        return Err(NativeProcessError::OwnerWait(unsafe {
            carrick_core_abi::PortalOwnerWait::from_owner(
                handle,
                carrick_core_abi::PortalWaitCause::Editor,
                observed.revision(),
            )
        }));
    };
    if writes == Editor::TakenWithoutAPage {
        editor.keep_copy_turn(turn.unwrap());
        return Err(NativeProcessError::SupplySelected);
    }
    Ok(Some(editor))
}

/// A process whose sibling thread forks beside the caller's write.
struct Beside<C: ProcessContext + 'static> {
    fixture: NativeSignalFixture<C>,
    space: carrick_sched_core::SpaceIndex,
    fork: core::cell::RefCell<ForkIntentSlot>,
    sibling: RecordRef,
}
impl<C: ProcessContext + 'static> Beside<C> {
    fn new<B: carrick_mmu_core::owner_mmu::OwnerForkMmu>(
        make_words: fn(AddressContext<RootGpa>) -> C,
    ) -> Self {
        let fixture = native_exec_fixture_for::<C, B>(make_words);
        let sibling = add_signal_sibling(&fixture, None, false).record;
        fixture.zone.publish_park(sibling.id, 1);
        // The writer has run before: a thread the host has only just loaded
        // has no published record to reserve the editor for until it parks.
        let owed = carrick_sched_core::OwedPasses::new();
        let writer = fixture.record.id;
        assert!(
            fixture
                .zone
                .requeue_preempted(fixture.slot, writer, &owed)
                .is_queued()
        );
        assert_eq!(fixture.zone.switch_in(fixture.slot, &owed), Some(writer));
        let handle = fixture
            .service()
            .service_mm_handle(&fixture.address)
            .unwrap();
        let space = fixture
            .zone
            .space_entry(NonZeroU64::new(handle.mm().raw()).unwrap())
            .unwrap();
        space
            .admit_notifications(
                handle.incarnation(),
                &carrick_sched_core::BoundedSpin(0),
                &|effects| {
                    let _ = effects.defer_handbacks();
                },
            )
            .unwrap();
        WRITES.set(Editor::Taken);
        take_signal_copies();
        Self {
            space: space.index(),
            fork: ForkIntentSlot::from_intent(fixture.zone.live_fork_intent(sibling)).into(),
            sibling,
            fixture,
        }
    }
    /// The sibling asks for its next fork. The fork holds the editor until
    /// the guard goes.
    fn fork(&self) -> Option<SpaceEditor<'static, C>> {
        let mut slot = self.fork.borrow_mut();
        let access = access(self.fixture.zone, self.fixture.slot);
        let mut editor = self
            .fixture
            .zone
            .spaces
            .try_begin_edit_intending(
                self.space,
                self.fixture.address.mm.raw().get(),
                EditorHolder::from_worker(2).unwrap(),
                access.venue(),
                &mut slot,
            )
            .ok()?;
        if let Some(claim) = slot.take_claim() {
            editor.clear_fork_intent(claim);
        }
        *slot = ForkIntentSlot::from_intent(self.fixture.zone.live_fork_intent(self.sibling));
        Some(editor)
    }
    /// Run `call` as the writing thread, entered from `words`.
    fn enter<R>(
        &self,
        words: &C,
        service: &mut Physical<'static, C>,
        call: impl FnOnce(
            &mut NativeProcessEntry<'_, 'static, AddressContext<RootGpa>, C, Physical<'static, C>>,
        ) -> R,
    ) -> R {
        let fixture = &self.fixture;
        let source = BornInZoneSource {
            zone: fixture.zone,
            slot: fixture.slot,
        };
        let mut entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                source,
                fixture.task,
                fixture.address,
                words,
                service,
            )
            .unwrap();
        call(&mut entry)
    }
    fn keeps_a_turn(&self) -> bool {
        self.fixture
            .runtime
            .graph
            .lock()
            .retains_fork_intent(&self.fixture.record)
    }
}
impl<C: ProcessContext + 'static> Drop for Beside<C> {
    fn drop(&mut self) {
        WRITES.set(Editor::Unused);
    }
}

/// A completed answer of two pages, held off by a fork: parked with its turn,
/// next once the fork is done, and then done with it, one page a hold. Killed
/// while parked, it leaves the editor to the next fork.
fn retained_answer_is_next<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
    killed: bool,
) {
    let beside = std::rc::Rc::new(Beside::new::<B>(make_words));
    let fixture = &beside.fixture;
    let mut service = fixture.service();
    let bytes: Vec<u8> = (0..8192).map(|at| (at % 251) as u8).collect();
    let fork = beside.fork().unwrap();
    beside.enter(&make_words(fixture.address), &mut service, |entry| {
        let parked = entry.finish_copyout(service::OwnedCopyout {
            effect: None,
            data: service::CopyoutData::Bytes {
                address: UserVa::new(0x10000),
                bytes: bytes.clone(),
            },
            offset: 0,
            result: SyscallResult::new(37),
            prefix_on_fault: false,
        });
        assert!(matches!(parked, Ok(NativeResume::Left(None))));
        assert!(entry.take_handoff_receipt().is_some());
    });
    assert!(take_signal_copies().is_empty());
    assert!(beside.keeps_a_turn(), "the turn is the parked thread's");
    drop(fork);
    assert!(
        beside.fork().is_none(),
        "the answer this fork held off is next"
    );
    if killed {
        fixture
            .page
            .process_exit_custody()
            .publish_cancellation(carrick_core::terminal::ProcessCancellation::FatalSignal);
        fixture
            .runtime
            .cancel_service(fixture.record, fixture.slot, &mut service)
            .unwrap();
        assert!(!beside.keeps_a_turn());
        assert!(beside.fork().is_some(), "a killed write leaves no turn");
        assert!(take_signal_copies().is_empty());
        return;
    }
    let selected = fixture
        .zone
        .switch_in(fixture.slot, &carrick_sched_core::OwedPasses::new());
    assert_eq!(
        selected,
        Some(fixture.record.id),
        "the fork's end wakes the answer"
    );
    // SAFETY: the release above selected this exact root record.
    let saved = unsafe { fixture.runtime.record_binding(fixture.record) }
        .unwrap()
        .words;
    let during = std::rc::Rc::clone(&beside);
    let holds = std::rc::Rc::new(Cell::new(0));
    let held = std::rc::Rc::clone(&holds);
    service.on_copy_complete = Some(Box::new(move |_| {
        assert!(during.fork().is_none(), "a fork waits for the page it met");
        held.set(held.get() + 1);
    }));
    let resumed = beside.enter(&saved, &mut service, |entry| {
        entry.resume_checkpoint(|_| Ok(None)).unwrap()
    });
    assert!(matches!(resumed, NativeResume::Returned(result) if result.raw() == 37));
    assert_eq!(holds.get(), 2);
    assert_eq!(
        take_signal_copies(),
        [
            (UserVa::new(0x10000), bytes[..4096].to_vec()),
            (UserVa::new(0x11000), bytes[4096..].to_vec()),
        ]
    );
    assert!(!beside.keeps_a_turn());
    assert!(beside.fork().is_some(), "then the fork's turn");
    service.on_copy_complete = None;
}

/// How a ring delivery whose turn was kept goes on.
#[derive(Clone, Copy, Debug)]
enum GoesOn {
    /// The woken operation delivers.
    Delivers,
    /// The operation ends first, as an interrupted read does.
    Ends,
    /// Its hold finds no page. The fault service that supplies one may need
    /// an ordinary editor, so the turn does not wait for it.
    NeedsAPage,
}

fn ring_delivery_is_next<
    C: ProcessContext + 'static,
    B: carrick_mmu_core::owner_mmu::OwnerForkMmu,
>(
    make_words: fn(AddressContext<RootGpa>) -> C,
    then: GoesOn,
) {
    let beside = Beside::new::<B>(make_words);
    let mut service = beside.fixture.service();
    let window = CopyoutRequest {
        address: UserVa::new(0x10000),
        len: carrick_guest_arch::GuestLen::new(8),
    };
    beside.enter(&make_words(beside.fixture.address), &mut service, |entry| {
        let fork = beside.fork().unwrap();
        let operation = OperationToken::new(7, 1).unwrap();
        let refused = entry.deliver_owned_copyout(window, operation, &mut |_, _| {
            panic!("a refused write never runs its source")
        });
        let CopyoutDelivery::Wait { operation, wait } = refused else {
            panic!("the editor's release is the write's to wait for");
        };
        assert_eq!(wait.cause(), carrick_core_abi::PortalWaitCause::Editor);
        assert!(entry.retains_copy_turn());
        drop(fork);
        assert!(beside.fork().is_none(), "the write it held off is next");
        let mut runs = 0;
        let mut source = |_: &OperationToken, held: &HeldOutput<'_>| {
            runs += 1;
            assert_eq!((held.address(), held.len()), (window.address, window.len));
            assert!(beside.fork().is_none(), "a fork waits for the page it met");
        };
        match then {
            GoesOn::Delivers => {
                let delivery = entry.deliver_owned_copyout(window, operation, &mut source);
                assert!(matches!(delivery, CopyoutDelivery::Delivered(_)));
                assert_eq!(runs, 1);
            }
            GoesOn::Ends => entry.end_copy_turn(),
            GoesOn::NeedsAPage => {
                WRITES.set(Editor::TakenWithoutAPage);
                let delivery = entry.deliver_owned_copyout(window, operation, &mut source);
                assert!(!matches!(delivery, CopyoutDelivery::Delivered(_)));
                assert_eq!(runs, 0);
            }
        }
        assert!(!entry.retains_copy_turn(), "{then:?}");
        assert!(beside.fork().is_some(), "{then:?}: then the fork's turn");
    });
}

macro_rules! on_both_isas {
    ($($arm:ident, $x86:ident: $test:ident($($end:expr),+);)+) => {$(
        #[test]
        fn $arm() {
            $($test::<carrick_el1_abi::Aarch64ParkedContext, carrick_mmu_core::owner_mmu::Aarch64Mmu>(
                arm_words, $end,
            );)+
        }
        #[test]
        fn $x86() {
            $($test::<ParkedContextWords, carrick_mmu_core::x86::owner_mmu::X86Mmu>(
                words, $end,
            );)+
        }
    )+};
}
on_both_isas! {
    a_completed_answer_a_fork_held_off_is_next_aarch64,
    a_completed_answer_a_fork_held_off_is_next_x86: retained_answer_is_next(false);
    a_killed_write_leaves_the_editor_to_the_next_fork_aarch64,
    a_killed_write_leaves_the_editor_to_the_next_fork_x86: retained_answer_is_next(true);
    a_ring_delivery_a_fork_held_off_is_next_aarch64,
    a_ring_delivery_a_fork_held_off_is_next_x86:
        ring_delivery_is_next(GoesOn::Delivers, GoesOn::Ends, GoesOn::NeedsAPage);
}
