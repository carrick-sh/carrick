use super::*;
use crate::dispatch::fd_table::{OpenDescription, OpenDescriptionBase};
use crate::dispatch::net::unix_pure::{LinuxUcred, PureSocketInner};
use crate::kernel::FileDescription;
use crate::kernel::continuation::wait_service::CarrierWaitService;
use carrick_abi::{LINUX_AF_INET, LINUX_IPPROTO_TCP, LINUX_SOCK_STREAM};
use carrick_core_abi::host_file::ReadinessSetEntry;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Instant;

/// One readiness-set member: the in-memory stream half `description`,
/// registered on `epoll` as the readiness set's carrier does.
fn member(description: &Arc<FileDescription>, fd: i32) -> SetMember {
    let identity = HostReadinessToken::new();
    SetMember {
        source: identity.source(),
        identity: Some(identity),
        level: Level::Description(Arc::clone(description)),
        entry: ReadinessSetEntry {
            token: 1,
            file_key: 0x4007_0000 | fd as u64,
            fd,
            events: (LinuxEpollEvents::IN | LinuxEpollEvents::ET).bits(),
            data: 0,
        },
    }
}

const GATE_IDLE: u8 = 0;
const GATE_TAKEN: u8 = 1;
const GATE_NEVER_TAKEN: u8 = 2;

/// #4007: a send on an in-memory stream wakes its peer's wait queue
/// while it holds both halves' locks, and a readiness set's member
/// callback on that queue records its token in the producer's pending
/// set. The carrier's reactor drains that set and samples each member's
/// level, which takes the same halves' locks. The pending set must never
/// be held across a sample: the send then waits for the pending set
/// while the reactor waits for the send's locks, and the guest's select
/// and the run's sending task hang for good (KVM run `d1-base-69`:
/// `NativeSocketEpolls.pending` held by the reactor in `drain_zone`, the
/// peer half's state held by the executor in `send_stream`).
///
/// The interleaving is ordered on events, never on timing: the half is
/// a member of two sets, so its queue publishes member A's callback, a
/// gate, then member B's callback. A's callback schedules the reactor;
/// the gate, still under the send's locks, waits until the reactor has
/// taken the pending set; B's callback then records its own token.
#[test]
fn a_member_wake_under_its_objects_lock_never_waits_on_the_reactor_drain() {
    let (kernel, _) = crate::kernel::continuation::test_support::bootstrap(40_07);
    let service = CarrierWaitService::new(Arc::new(crate::kernel::Scheduler::new(kernel)));
    let reactor = Arc::new(HostReadinessReactor::default());
    reactor.bind(&service);
    let owner = Arc::new(HostIpc::new(1 << 20).expect("ipc region"));
    let epolls = owner.native_socket_epolls(&reactor).expect("set producer");

    let (selected, sender) = PureSocketInner::pair_with_family(
        LINUX_AF_INET,
        LINUX_SOCK_STREAM,
        LINUX_IPPROTO_TCP,
        LinuxUcred::default(),
        LinuxUcred::default(),
    );
    let queue = Arc::clone(&selected.wait_queue);
    let description = Arc::new(
        FileDescription::concrete_with_status_flags(
            Arc::new(parking_lot::RwLock::new(OpenDescription::InMemorySocket {
                base: OpenDescriptionBase::new(0),
                socket: selected,
            })),
            carrick_abi::LINUX_O_RDWR,
        )
        .expect("in-memory stream description"),
    );

    let first = owner.create_epoll().expect("first set's epoll");
    epolls
        .register_set(&owner, first, vec![member(&description, 3)])
        .expect("register the first set");
    let armed = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(AtomicU8::new(GATE_IDLE));
    let _gate = queue.enroll_callback({
        let armed = Arc::clone(&armed);
        let gate = Arc::clone(&gate);
        let epolls = Arc::downgrade(&epolls);
        move |_| {
            if !armed.swap(false, Ordering::AcqRel) {
                return;
            }
            let Some(epolls) = epolls.upgrade() else {
                return;
            };
            // Bounded: the reactor takes the set member A just filled.
            let until = Instant::now() + Duration::from_secs(10);
            let mut outcome = GATE_NEVER_TAKEN;
            while Instant::now() < until {
                if epolls.pending.try_lock().is_none_or(|set| set.is_empty()) {
                    outcome = GATE_TAKEN;
                    break;
                }
                std::thread::yield_now();
            }
            gate.store(outcome, Ordering::Release);
        }
    });
    let second = owner.create_epoll().expect("second set's epoll");
    epolls
        .register_set(&owner, second, vec![member(&description, 4)])
        .expect("register the second set");

    armed.store(true, Ordering::Release);
    let (sent, done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(sender.send_stream(b"s", Vec::new()));
    });
    let Ok(answer) = done.recv_timeout(Duration::from_secs(30)) else {
        // The reactor and the send wait on each other for good: dropping
        // the wait service would join the stuck reactor.
        std::mem::forget(epolls);
        std::mem::forget(owner);
        std::mem::forget(service);
        panic!(
            "the send's wake waited on the producer's pending set while the reactor \
             held it across a member sample that waits on the send's locks"
        );
    };
    assert_eq!(answer, Ok(1));
    assert_eq!(
        gate.load(Ordering::Acquire),
        GATE_TAKEN,
        "the reactor took the pending set while the send held its locks"
    );
}
