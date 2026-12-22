//! #4386: an exit that meets a relative's in-flight birth waits for that
//! birth's release. A fork reserves the forking process across its MM
//! preparation; an exit must reserve itself, its children, the process that
//! adopts its orphans and a parent that reaps automatically.
use super::{NativeSignalFixture, Physical, ProcessContext, words};
use carrick_el1_abi::{BornInZoneSource, CurrentTask, SlotId, ThreadControlSlot};
use carrick_mmu_core::owner_mmu::{Aarch64Mmu, OwnerForkMmu};
use carrick_mmu_core::x86::owner_mmu::X86Mmu;
use carrick_personality_linux::lifecycle::{
    LifecycleOutcome, LinuxWaitOptions, LinuxWaitStatus, ProcessForkChildTid, ProcessNative,
    ProcessWaitPid,
};
use carrick_personality_linux::signal::ProcessSignals;
use carrick_sched_core::process::TaskKey;
use carrick_sched_core::{Aarch64ParkedContext, Claim, OwedPasses, RecordRef};
use carrick_signal_core::policy::{Action, Disposition, Signal};
use core::sync::atomic::Ordering;
use std::cell::Cell;
use std::rc::Rc;

/// Which process the blocking birth reserved, as the exit sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reserved {
    Itself,
    Child,
    Adopter,
    AutoreapingParent,
}

/// How the exiting process dies. Each enters the one process-exit owner.
#[derive(Clone, Copy, Debug)]
enum Death {
    ExitGroup,
    RawExit,
    FatalSignal,
}

impl Death {
    fn status(self) -> LinuxWaitStatus {
        match self {
            Self::ExitGroup | Self::RawExit => LinuxWaitStatus::exited(5),
            Self::FatalSignal => LinuxWaitStatus::signaled(9, false),
        }
    }
}

/// One CPU of the fixture, running one process at a time.
#[derive(Clone, Copy)]
struct Cpu {
    task: &'static CurrentTask,
    slot: SlotId,
}

/// A process tree whose members each run on a CPU of their own.
struct Family<C: ProcessContext + 'static> {
    fixture: &'static NativeSignalFixture<C>,
    root: TaskKey,
}
impl<C: ProcessContext + 'static> Clone for Family<C> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<C: ProcessContext + 'static> Copy for Family<C> {}

impl<C: ProcessContext + 'static> Family<C> {
    fn new<B: OwnerForkMmu>(
        make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    ) -> (Self, Cpu) {
        Self::of(NativeSignalFixture::<C>::with_identity_for::<B>(
            true,
            |_| {
                (
                    carrick_el1_abi::ExecutionBinding {
                        task: carrick_core_abi::EntryTaskKey::from_raw(7001),
                        generation: carrick_core_abi::SnapshotGeneration::INITIAL,
                        mm: carrick_core_abi::EntryMmKey::from_raw(1),
                        thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(1),
                    },
                    carrick_core_abi::EntryTaskKey::from_raw(7001),
                    carrick_core_abi::BirthSerial::of_task(
                        super::TaskSerial::from_registry_allocation(core::num::NonZeroU64::MIN),
                    ),
                    5,
                )
            },
            make_words,
            None,
        ))
    }

    fn of(fixture: NativeSignalFixture<C>) -> (Self, Cpu) {
        let fixture: &'static NativeSignalFixture<C> = Box::leak(Box::new(fixture));
        fixture.runtime.give_fixture_root_a_cwd();
        let root = fixture.runtime.graph.lock().root_key;
        (
            Self { fixture, root },
            Cpu {
                task: fixture.task,
                slot: fixture.slot,
            },
        )
    }

    /// A service whose next fork gets its own lifecycle page, as the
    /// production fork stock gives every birth.
    fn service(&self, cpu: Cpu) -> Physical<'static, C> {
        let mut service = self.fixture.service();
        service.page = Box::leak(Box::new(super::ThreadLifecyclePage::new()));
        service.controls = Box::leak(Box::new(core::array::from_fn::<_, 9, _>(|_| {
            ThreadControlSlot::new()
        })));
        service.waker_slot = cpu.slot;
        service
    }

    fn record(&self, key: TaskKey) -> RecordRef {
        let graph = self.fixture.runtime.graph.lock();
        graph.owner.task(key).unwrap().native().resources().record
    }

    /// Enter `key`'s only thread on `cpu` and run `step` on its entry.
    fn on<R>(
        &self,
        cpu: Cpu,
        key: TaskKey,
        step: impl FnOnce(
            &mut super::super::NativeProcessEntry<
                '_,
                'static,
                super::AddressContext<super::RootGpa>,
                C,
                Physical<'static, C>,
            >,
        ) -> R,
    ) -> R {
        let fixture = self.fixture;
        let address = fixture.runtime.task_binding(key).unwrap().address;
        let words = (fixture.make_words)(address);
        let mut service = self.service(cpu);
        let mut entry = fixture
            .runtime
            .enter_registered(
                fixture.registry,
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: cpu.slot,
                },
                cpu.task,
                address,
                &words,
                &mut service,
            )
            .unwrap();
        step(&mut entry)
    }

    fn fork(&self, cpu: Cpu, key: TaskKey) -> TaskKey {
        let outcome = self.on(cpu, key, |entry| entry.fork(ProcessForkChildTid::NONE));
        let LifecycleOutcome::Returned { result, .. } = outcome else {
            panic!("the fork of {key:?} did not return");
        };
        assert!(result.raw() > 0, "fork answered {}", result.raw());
        self.fixture
            .runtime
            .namespace_child_key(key, result.raw() as u32)
            .unwrap()
    }

    /// Bring up CPU `index` and run the queued process `key` on it, and on
    /// no other CPU: its wakes come back here.
    fn place(&self, index: u32, key: TaskKey) -> Cpu {
        let zone = self.fixture.zone;
        let slot = SlotId::new(index as u8);
        zone.drive(slot, u64::from(index) + 1, &OwedPasses::new());
        zone.publish_slot(slot, 1, Some(index), 1, &OwedPasses::new());
        zone.enter_guest(slot);
        let record = self.record(key);
        self.pin(key, index);
        assert_eq!(
            zone.claim_for_host(
                record,
                None,
                carrick_sched_core::Handback::Resumed,
                &carrick_sched_core::BoundedSpin(0),
                &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned),
                &OwedPasses::new(),
            ),
            carrick_sched_core::HostClaim::Claimed
        );
        assert!(
            zone.requeue_on(slot, record.id, &OwedPasses::new())
                .is_some()
        );
        let cpu = Cpu {
            task: Box::leak(Box::new(CurrentTask::new())),
            slot,
        };
        assert!(self.select(cpu, key), "a queued process must be selectable");
        cpu
    }

    fn pin(&self, key: TaskKey, index: u32) {
        let tid = self.namespace_pid(key);
        let graph = self.fixture.runtime.graph.lock();
        let resources = graph.owner.task(key).unwrap().native().resources();
        resources
            .affinity_control(tid)
            .unwrap()
            .initialize_affinity(carrick_core::affinity::CpuAffinity::from_words(&[
                1 << index
            ]));
    }

    /// Switch `key` in on `cpu`. False: nothing is runnable there.
    fn select(&self, cpu: Cpu, key: TaskKey) -> bool {
        self.select_record(cpu, key, self.record(key))
    }

    fn select_record(&self, cpu: Cpu, key: TaskKey, record: RecordRef) -> bool {
        let zone = self.fixture.zone;
        match zone.switch_in(cpu.slot, &OwedPasses::new()) {
            None => return false,
            Some(selected) => assert_eq!(selected, record.id),
        }
        let identity = zone.record(record.id).identity();
        zone.install_space(cpu.slot, identity.mm).unwrap();
        cpu.task.set(
            carrick_el1_abi::El1TaskId::from_linux_tid(identity.tid as i32),
            carrick_core_abi::SnapshotGeneration::from_raw(identity.generation),
            identity.file_table,
        );
        cpu.task.mm.key.store(identity.mm, Ordering::Release);
        cpu.task
            .mm
            .thread_generation
            .store(identity.serial, Ordering::Release);
        cpu.task.publish_visible_pid(self.namespace_pid(key));
        cpu.task
            .publish_lifecycle(identity.lifecycle_page, identity.control_slot);
        true
    }

    fn namespace_pid(&self, key: TaskKey) -> u32 {
        let graph = self.fixture.runtime.graph.lock();
        graph.owner.task(key).unwrap().metadata().namespace_pid
    }

    fn ignore_sigchld(&self, cpu: Cpu, key: TaskKey) {
        self.on(cpu, key, |entry| {
            entry
                .rt_sigaction(
                    Signal::CHLD,
                    Some(Action {
                        disposition: Disposition::Ignore,
                        ..Action::default()
                    }),
                )
                .unwrap();
        });
    }

    fn children(&self, key: TaskKey) -> usize {
        let graph = self.fixture.runtime.graph.lock();
        graph.owner.task(key).unwrap().children().len()
    }

    fn parent(&self, key: TaskKey) -> Option<TaskKey> {
        let graph = self.fixture.runtime.graph.lock();
        graph.owner.task(key).unwrap().parent()
    }

    fn is_live(&self, key: TaskKey) -> bool {
        let graph = self.fixture.runtime.graph.lock();
        graph.owner.task(key).is_ok()
    }

    /// The exit status a waiting parent would read, once it may read it.
    fn zombie_status(&self, key: TaskKey) -> Option<LinuxWaitStatus> {
        let graph = self.fixture.runtime.graph.lock();
        graph
            .owner
            .zombies()
            .get(&key.id)
            .filter(|row| row.receipt.key == key)
            .map(|row| row.receipt.status)
    }

    /// Kernel heap bytes the pending exit of `key` holds for the receipts
    /// its members owe. Any number of exits may wait at once.
    fn retained_member_list(&self, key: TaskKey) -> usize {
        let graph = self.fixture.runtime.graph.lock();
        let outstanding = &graph.pending.exit(&key).unwrap().outstanding;
        fn element<T>(_: &Vec<T>) -> usize {
            size_of::<T>()
        }
        outstanding.capacity() * element(outstanding)
    }

    fn is_parked(&self, record: RecordRef) -> bool {
        matches!(
            self.fixture.zone.record(record.id).claim(),
            Claim::Parked { .. }
        )
    }

    /// Take one unit of a fresh semaphore with `SEM_UNDO` as `key`: only its
    /// exit gives the unit back, so the value says whether the exit has torn
    /// its SysV IPC state down.
    fn take_semaphore_with_undo(&self, key: TaskKey) -> i32 {
        let pid = self.namespace_pid(key);
        let graph = self.fixture.runtime.graph.lock();
        let creds = graph
            .owner
            .task(self.root)
            .unwrap()
            .leader_credentials()
            .unwrap()
            .clone();
        let ipc = graph.ipc.clone();
        drop(graph);
        let mut ipc = ipc.lock();
        let set = ipc.semget(&creds, 0, 1, 0o600).unwrap();
        ipc.semctl_setval(&creds, pid, set, 0, 1).unwrap();
        ipc.semop(&creds, pid, set, &[(0, -1, 0x1000)]).unwrap();
        set
    }

    fn semaphore(&self, set: i32) -> i64 {
        let graph = self.fixture.runtime.graph.lock();
        let creds = graph
            .owner
            .task(self.root)
            .unwrap()
            .leader_credentials()
            .unwrap()
            .clone();
        let ipc = graph.ipc.clone();
        drop(graph);
        ipc.lock().semctl_getval(&creds, set, 0).unwrap()
    }

    /// `key` dies on `cpu` while another process's birth blocks its exit: it
    /// must leave its CPU parked, with nothing irreversible done.
    fn die_and_park(&self, cpu: Cpu, key: TaskKey, death: Death, semaphore: i32) {
        let record = self.record(key);
        let parent = self.parent(key);
        let (failure, receipt) = self.on(cpu, key, |entry| {
            let outcome = match death {
                Death::ExitGroup => entry.exit_group(5),
                Death::RawExit => entry
                    .retire_sole_surviving_raw_exit(5)
                    .expect("the last thread's raw exit retires its process"),
                Death::FatalSignal => entry.exit_with_signal(Signal::KILL).unwrap(),
            };
            let failure = entry.take_run_failure();
            assert!(
                failure.is_some() || matches!(outcome, LifecycleOutcome::Transferred { .. }),
                "an exit never returns to its caller"
            );
            (failure, entry.take_handoff_receipt())
        });
        assert_eq!(
            failure, None,
            "an exit that meets a relative's birth must wait, never end the run"
        );
        assert!(receipt.is_some(), "the waiting exit gives its CPU up");
        assert!(self.is_parked(record), "the exit waits for the release");
        assert!(self.fixture.zone.slot(cpu.slot).current().is_none());
        assert!(self.is_live(key), "a blocked exit has published nothing");
        assert_eq!(
            self.retained_member_list(key),
            0,
            "a waiting exit keeps no room for members it does not have"
        );
        assert_eq!(self.parent(key), parent);
        assert_eq!(self.zombie_status(key), None);
        assert_eq!(
            self.semaphore(semaphore),
            0,
            "a blocked exit has not torn its SysV IPC state down"
        );
        assert!(
            super::take_vfork_venue().retires.is_empty(),
            "a blocked exit keeps its MM"
        );
        assert!(
            !self.select(cpu, key),
            "no CPU may select the exit before the release"
        );
    }

    /// The released exit reruns on `cpu` and publishes its original status.
    fn finish_exit(&self, cpu: Cpu, key: TaskKey, status: LinuxWaitStatus, reaped: bool) {
        let mm = self
            .fixture
            .runtime
            .task_binding(key)
            .unwrap()
            .address
            .mm
            .raw()
            .get();
        assert!(!self.is_parked(self.record(key)), "the release wakes it");
        assert!(self.select(cpu, key), "a woken exit is runnable");
        let failure = self.on(cpu, key, |entry| {
            let outcome = entry
                .resume_pending_lifecycle()
                .expect("the woken owner reruns its exit");
            assert!(matches!(outcome, LifecycleOutcome::Transferred { .. }));
            assert!(entry.take_handoff_receipt().is_some());
            entry.take_run_failure()
        });
        assert_eq!(failure, None);
        assert!(!self.is_live(key), "the exit is published");
        assert_eq!(
            self.zombie_status(key),
            (!reaped).then_some(status),
            "the parent reads the status the process died with"
        );
        assert_eq!(super::take_vfork_venue().retires, [mm]);
    }
}

/// The exiting process, the process whose birth blocks it, and the exiting
/// process's child if the case needs one, each on its own CPU.
struct Scene<C: ProcessContext + 'static> {
    family: Family<C>,
    exiting: (Cpu, TaskKey),
    forking: (Cpu, TaskKey),
    orphan: Option<TaskKey>,
}

fn scene<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    reserved: Reserved,
) -> Scene<C>
where
    C: ProcessContext + 'static,
    B: OwnerForkMmu,
{
    let (family, root_cpu) = Family::<C>::new::<B>(make_words);
    let root = family.root;
    if reserved == Reserved::AutoreapingParent {
        family.ignore_sigchld(root_cpu, root);
    }
    let exiting = family.fork(root_cpu, root);
    let exit_cpu = family.place(1, exiting);
    let orphan = matches!(reserved, Reserved::Child | Reserved::Adopter).then(|| {
        let child = family.fork(exit_cpu, exiting);
        (family.place(2, child), child)
    });
    let forking = match reserved {
        Reserved::Itself => (exit_cpu, exiting),
        Reserved::Child => orphan.unwrap(),
        Reserved::Adopter | Reserved::AutoreapingParent => (root_cpu, root),
    };
    let _ = super::take_vfork_venue();
    Scene {
        family,
        exiting: (exit_cpu, exiting),
        forking,
        orphan: orphan.map(|(_, child)| child),
    }
}

/// Every way to die, met by a birth of each relative an exit reserves: the
/// exit waits without doing anything it can't undo, the fork's own release
/// wakes it, and it then publishes the status the process died with.
fn exit_waits_for_the_birth_reserving<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    reserved: Reserved,
) where
    C: ProcessContext + 'static,
    B: OwnerForkMmu,
{
    for death in [Death::ExitGroup, Death::RawExit, Death::FatalSignal] {
        let Scene {
            family,
            exiting: (exit_cpu, exiting),
            forking: (fork_cpu, forking),
            orphan,
        } = scene::<C, B>(make_words, reserved);
        let semaphore = family.take_semaphore_with_undo(exiting);
        if reserved == Reserved::Itself {
            // A process's forking thread retires before its exit gets this
            // far, so no live run holds this reservation. The exit owner
            // doesn't rely on that: hold it by hand, then release it as the
            // fork owner does.
            let birth = family.on(exit_cpu, exiting, |entry| {
                entry.fork_reserve(false).unwrap()
            });
            family.die_and_park(exit_cpu, exiting, death, semaphore);
            let root_cpu = Cpu {
                task: family.fixture.task,
                slot: family.fixture.slot,
            };
            assert!(
                family
                    .fixture
                    .runtime
                    .graph
                    .lock()
                    .owner
                    .rollback_birth(&birth.permit)
            );
            family.on(root_cpu, family.root, |entry| {
                entry.release_reservation_waiters(exiting).unwrap();
            });
            drop(birth);
        } else {
            let met = Rc::new(Cell::new(false));
            super::on_next_prepare_mm(Box::new({
                let met = met.clone();
                move || {
                    family.die_and_park(exit_cpu, exiting, death, semaphore);
                    met.set(true);
                }
            }));
            let born = family.fork(fork_cpu, forking);
            assert!(met.get(), "the exit ran inside the relative's fork");
            assert_eq!(family.parent(born), Some(forking));
        }
        family.finish_exit(
            exit_cpu,
            exiting,
            death.status(),
            reserved == Reserved::AutoreapingParent,
        );
        assert_eq!(family.semaphore(semaphore), 1, "the exit undid SEM_UNDO");
        if let Some(orphan) = orphan {
            assert_eq!(family.parent(orphan), Some(family.root));
        }
    }
}

/// The exit that waits for `reserved` holds back that process's next fork,
/// and nothing else: its `wait4` still reaps. Otherwise a parent that forks
/// in a loop could reserve itself again before each woken exit runs. The
/// end of the exit wakes the fork, which then completes.
fn waiting_exit_holds_back_the_next_fork<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
    reserved: Reserved,
) where
    C: ProcessContext + 'static,
    B: OwnerForkMmu,
{
    let Scene {
        family,
        exiting: (exit_cpu, exiting),
        forking: (fork_cpu, forking),
        ..
    } = scene::<C, B>(make_words, reserved);
    family.pin(forking, u32::from(fork_cpu.slot.raw()));
    // An adopter that doesn't reap automatically has a zombie to wait for.
    let zombie = (reserved == Reserved::Adopter).then(|| {
        let zombie = family.fork(fork_cpu, forking);
        let pid = family.namespace_pid(zombie);
        let cpu = family.place(3, zombie);
        family.on(cpu, zombie, |entry| {
            assert!(matches!(
                entry.exit_group(3),
                LifecycleOutcome::Transferred { .. }
            ));
            assert_eq!(entry.take_run_failure(), None);
        });
        assert!(family.zombie_status(zombie).is_some());
        pid
    });
    let _ = super::take_vfork_venue();
    let semaphore = family.take_semaphore_with_undo(exiting);
    super::on_next_prepare_mm(Box::new(move || {
        family.die_and_park(exit_cpu, exiting, Death::ExitGroup, semaphore);
    }));
    let first = family.fork(fork_cpu, forking);
    family.place(4, first);
    let exit_record = family.record(exiting);
    assert!(!family.is_parked(exit_record), "the release wakes the exit");

    if let Some(zombie) = zombie {
        let reaped = family.on(fork_cpu, forking, |entry| {
            entry.wait4(
                ProcessWaitPid::from_syscall_argument(u64::MAX),
                super::UserVa::new(0x1000),
                LinuxWaitOptions::WNOHANG,
                super::UserVa::new(0),
            )
        });
        assert!(
            matches!(reaped, LifecycleOutcome::Returned { result, .. } if result.raw() == i64::from(zombie)),
            "a waiting exit holds back forks only"
        );
    }

    // The exit is runnable but hasn't run: the next fork must not overtake
    // it, however often it is tried.
    let children = family.children(forking);
    let held = family.on(fork_cpu, forking, |entry| {
        let outcome = entry.fork(ProcessForkChildTid::NONE);
        assert!(entry.take_handoff_receipt().is_some());
        assert_eq!(entry.take_run_failure(), None);
        outcome
    });
    assert!(matches!(held, LifecycleOutcome::Transferred { .. }));
    let fork_record = family.record(forking);
    assert!(
        family.is_parked(fork_record),
        "the fork waits for the exit it would have blocked"
    );
    assert_eq!(family.children(forking), children);

    family.finish_exit(
        exit_cpu,
        exiting,
        Death::ExitGroup.status(),
        reserved == Reserved::AutoreapingParent,
    );
    let Claim::Queued { slot, .. } = family.fixture.zone.record(fork_record.id).claim() else {
        panic!("the end of the exit wakes the fork it held back");
    };
    let fork_cpu = Cpu { slot, ..fork_cpu };
    assert!(family.select(fork_cpu, forking));
    family.on(fork_cpu, forking, |entry| {
        assert!(matches!(
            entry.resume_pending_lifecycle(),
            Some(LifecycleOutcome::Redispatch)
        ));
    });
    let born = family.fork(fork_cpu, forking);
    assert_eq!(family.parent(born), Some(forking));
}

/// The birth is released after the exit enrolled on it and before the exit
/// parked. The release finds no parked owner to wake, so the exit must see
/// that it already happened and rerun at once: a park here has no later wake.
fn release_before_the_park_reruns_the_exit<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) where
    C: ProcessContext + 'static,
    B: OwnerForkMmu,
{
    let Scene {
        family,
        exiting: (exit_cpu, exiting),
        forking: (fork_cpu, forking),
        ..
    } = scene::<C, B>(make_words, Reserved::AutoreapingParent);
    let birth = family.on(fork_cpu, forking, |entry| {
        entry.fork_reserve(false).unwrap()
    });
    let released = Rc::new(Cell::new(false));
    super::on_next_reserved_exit(Box::new({
        let released = released.clone();
        move || {
            assert!(
                family
                    .fixture
                    .runtime
                    .graph
                    .lock()
                    .owner
                    .rollback_birth(&birth.permit)
            );
            family.on(fork_cpu, forking, |entry| {
                entry.release_reservation_waiters(forking).unwrap();
            });
            released.set(true);
        }
    }));
    let failure = family.on(exit_cpu, exiting, |entry| {
        assert!(matches!(
            entry.exit_group(5),
            LifecycleOutcome::Transferred { .. }
        ));
        assert!(entry.take_handoff_receipt().is_some());
        entry.take_run_failure()
    });
    assert_eq!(failure, None);
    assert!(released.get(), "the exit met the birth");
    assert!(
        !family.is_live(exiting),
        "an exit whose release already happened must not park"
    );
}

/// The two waits of one exit, in order: `exit_group` first waits for a live
/// sibling thread, and the exit that thread's retirement wakes then meets a
/// forking child. Each wait has its own wake, and only the last one lets the
/// exit publish.
fn exit_waits_for_a_sibling_then_for_a_birth<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) where
    C: ProcessContext + 'static,
    B: OwnerForkMmu,
{
    let (family, root_cpu) = Family::of(super::native_exec_fixture_for::<C, B>(make_words));
    let root = family.root;
    let sibling = super::add_service_sibling(family.fixture, None);
    let sibling_cpu = Cpu {
        task: sibling.task,
        slot: sibling.slot,
    };
    sibling_cpu
        .task
        .publish_visible_pid(family.namespace_pid(root));
    let child = family.fork(root_cpu, root);
    let fork_cpu = family.place(2, child);
    let root_record = family.fixture.record;
    let step = Rc::new(Cell::new(0));
    super::on_next_prepare_mm(Box::new({
        let step = step.clone();
        move || {
            // The caller parks for its sibling, not for the birth.
            family.on(root_cpu, root, |entry| {
                assert!(matches!(
                    entry.exit_group(5),
                    LifecycleOutcome::Transferred { .. }
                ));
                assert_eq!(entry.take_run_failure(), None);
                assert_eq!(entry.take_root_exit(), None);
                assert!(entry.take_handoff_receipt().is_some());
            });
            assert!(family.is_parked(root_record));
            step.set(1);
            // The cancelled sibling retires, which wakes the caller.
            family.on(sibling_cpu, root, |entry| {
                assert!(matches!(
                    entry.retire_closing_entry(),
                    Ok(super::super::NativeResume::Left(None))
                ));
            });
            assert!(!family.is_parked(root_record), "the last sibling wakes it");
            assert!(family.select_record(root_cpu, root, root_record));
            // The rerun meets the birth and waits again, for that.
            family.on(root_cpu, root, |entry| {
                assert!(matches!(
                    entry.resume_pending_lifecycle(),
                    Some(LifecycleOutcome::Transferred { .. })
                ));
                assert_eq!(entry.take_run_failure(), None);
                assert_eq!(entry.take_root_exit(), None);
                assert!(entry.take_handoff_receipt().is_some());
            });
            assert!(family.is_parked(root_record), "it waits for the birth");
            assert!(family.is_live(root));
            step.set(2);
        }
    }));
    let born = family.fork(fork_cpu, child);
    assert_eq!(step.get(), 2);
    assert_eq!(family.parent(born), Some(child));
    assert!(!family.is_parked(root_record), "the release wakes it");
    assert!(family.select_record(root_cpu, root, root_record));
    let exited = family.on(root_cpu, root, |entry| {
        assert!(entry.resume_pending_lifecycle().is_some());
        assert_eq!(entry.take_run_failure(), None);
        entry.take_root_exit()
    });
    assert_eq!(exited, Some(LinuxWaitStatus::exited(5)));
    assert!(!family.is_live(root));
}

/// Linux undoes a dying process's semaphores before its children see their new
/// parent: a child that watches `getppid` may take the unit at once.
fn semaphores_are_undone_before_the_children_are_reparented<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) where
    C: ProcessContext + 'static,
    B: OwnerForkMmu,
{
    let Scene {
        family,
        exiting: (exit_cpu, exiting),
        orphan,
        ..
    } = scene::<C, B>(make_words, Reserved::Child);
    let orphan = orphan.unwrap();
    let semaphore = family.take_semaphore_with_undo(exiting);
    let seen = Rc::new(Cell::new(None));
    super::on_next_published_exit(Box::new({
        let seen = seen.clone();
        move || seen.set(Some((family.parent(orphan), family.semaphore(semaphore))))
    }));
    family.on(exit_cpu, exiting, |entry| {
        assert!(matches!(
            entry.exit_group(5),
            LifecycleOutcome::Transferred { .. }
        ));
        assert_eq!(entry.take_run_failure(), None);
    });
    assert_eq!(
        seen.get(),
        Some((Some(family.root), 1)),
        "the child sees its new parent and the semaphore its old one gave back"
    );
}

/// The container's first process adopts orphans, so its relatives can grow
/// while its exit waits. No process may start a fork behind that exit, a
/// grandchild included: each could be orphaned mid-fork and make it wait again.
fn waiting_init_exit_holds_back_every_fork<C, B>(
    make_words: fn(super::AddressContext<super::RootGpa>) -> C,
) where
    C: ProcessContext + 'static,
    B: OwnerForkMmu,
{
    let (family, root_cpu) = Family::<C>::new::<B>(make_words);
    let root = family.root;
    let root_record = family.fixture.record;
    let child = family.fork(root_cpu, root);
    let child_cpu = family.place(1, child);
    let grandchild = family.fork(child_cpu, child);
    let grandchild_cpu = family.place(2, grandchild);
    let grandchild_record = family.record(grandchild);
    let met = Rc::new(Cell::new(false));
    super::on_next_prepare_mm(Box::new({
        let met = met.clone();
        move || {
            family.on(root_cpu, root, |entry| {
                assert!(matches!(
                    entry.exit_group(5),
                    LifecycleOutcome::Transferred { .. }
                ));
                assert_eq!(entry.take_run_failure(), None);
                assert_eq!(entry.take_root_exit(), None);
                assert!(entry.take_handoff_receipt().is_some());
            });
            assert!(family.is_parked(root_record), "it waits for its child");
            let children = family.children(grandchild);
            family.on(grandchild_cpu, grandchild, |entry| {
                let _ = entry.fork(ProcessForkChildTid::NONE);
                assert_eq!(entry.take_run_failure(), None);
                let _ = entry.take_handoff_receipt();
            });
            assert_eq!(
                family.children(grandchild),
                children,
                "no process forks while the first process waits to exit"
            );
            assert!(family.is_parked(grandchild_record));
            met.set(true);
        }
    }));
    family.fork(child_cpu, child);
    assert!(met.get(), "the exit ran inside the child's fork");
    assert!(!family.is_parked(root_record), "the release wakes the exit");
    assert!(
        family.is_parked(grandchild_record),
        "the child's release is not the end of the exit"
    );
    assert!(family.select_record(root_cpu, root, root_record));
    let exited = family.on(root_cpu, root, |entry| {
        assert!(entry.resume_pending_lifecycle().is_some());
        assert_eq!(entry.take_run_failure(), None);
        entry.take_root_exit()
    });
    assert_eq!(exited, Some(LinuxWaitStatus::exited(5)));
    assert!(
        !family.is_parked(grandchild_record),
        "no fork stays held back by an exit that has ended"
    );
}

macro_rules! both_isas {
    ($contract:ident, $reserved:expr, $x86:ident, $aarch64:ident) => {
        #[test]
        fn $x86() {
            $contract::<super::ParkedContextWords, X86Mmu>(words, $reserved);
        }
        #[test]
        fn $aarch64() {
            $contract::<Aarch64ParkedContext, Aarch64Mmu>(
                super::terminal_park_tests::arm_syscall_words,
                $reserved,
            );
        }
    };
}

both_isas!(
    exit_waits_for_the_birth_reserving,
    Reserved::Itself,
    exit_waits_for_its_own_birth_reservation_x86,
    exit_waits_for_its_own_birth_reservation_aarch64
);
both_isas!(
    exit_waits_for_the_birth_reserving,
    Reserved::Child,
    exit_waits_for_a_forking_child_x86,
    exit_waits_for_a_forking_child_aarch64
);
both_isas!(
    exit_waits_for_the_birth_reserving,
    Reserved::Adopter,
    exit_waits_for_a_forking_adopter_x86,
    exit_waits_for_a_forking_adopter_aarch64
);
both_isas!(
    exit_waits_for_the_birth_reserving,
    Reserved::AutoreapingParent,
    exit_waits_for_a_forking_autoreaping_parent_x86,
    exit_waits_for_a_forking_autoreaping_parent_aarch64
);
both_isas!(
    waiting_exit_holds_back_the_next_fork,
    Reserved::Child,
    waiting_exit_holds_back_its_childs_next_fork_x86,
    waiting_exit_holds_back_its_childs_next_fork_aarch64
);
both_isas!(
    waiting_exit_holds_back_the_next_fork,
    Reserved::Adopter,
    waiting_exit_holds_back_its_adopters_next_fork_x86,
    waiting_exit_holds_back_its_adopters_next_fork_aarch64
);
both_isas!(
    waiting_exit_holds_back_the_next_fork,
    Reserved::AutoreapingParent,
    waiting_exit_holds_back_its_autoreaping_parents_next_fork_x86,
    waiting_exit_holds_back_its_autoreaping_parents_next_fork_aarch64
);

#[test]
fn release_before_the_park_reruns_the_exit_x86() {
    release_before_the_park_reruns_the_exit::<super::ParkedContextWords, X86Mmu>(words);
}

#[test]
fn release_before_the_park_reruns_the_exit_aarch64() {
    release_before_the_park_reruns_the_exit::<Aarch64ParkedContext, Aarch64Mmu>(
        super::terminal_park_tests::arm_syscall_words,
    );
}

#[test]
fn exit_waits_for_a_sibling_then_for_a_birth_x86() {
    exit_waits_for_a_sibling_then_for_a_birth::<super::ParkedContextWords, X86Mmu>(words);
}

#[test]
fn exit_waits_for_a_sibling_then_for_a_birth_aarch64() {
    exit_waits_for_a_sibling_then_for_a_birth::<Aarch64ParkedContext, Aarch64Mmu>(
        super::terminal_park_tests::arm_syscall_words,
    );
}

#[test]
fn semaphores_are_undone_before_the_children_are_reparented_x86() {
    semaphores_are_undone_before_the_children_are_reparented::<super::ParkedContextWords, X86Mmu>(
        words,
    );
}

#[test]
fn semaphores_are_undone_before_the_children_are_reparented_aarch64() {
    semaphores_are_undone_before_the_children_are_reparented::<Aarch64ParkedContext, Aarch64Mmu>(
        super::terminal_park_tests::arm_syscall_words,
    );
}

#[test]
fn waiting_init_exit_holds_back_every_fork_x86() {
    waiting_init_exit_holds_back_every_fork::<super::ParkedContextWords, X86Mmu>(words);
}

#[test]
fn waiting_init_exit_holds_back_every_fork_aarch64() {
    waiting_init_exit_holds_back_every_fork::<Aarch64ParkedContext, Aarch64Mmu>(
        super::terminal_park_tests::arm_syscall_words,
    );
}
