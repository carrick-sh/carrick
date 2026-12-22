//! #2955: teardown after the guest's vCPUs stopped for good.
//!
//! Stopping a run cuts a vCPU off wherever it is, also inside a ring section
//! that holds a lock in memory the host shares with it. Nobody releases that
//! lock again. Each test leaves one such lock behind, records the stop as
//! `ExecutorPool::shutdown` does once every worker has joined, and runs the
//! production teardown that needs the lock. The teardown must return.

use super::*;
use crate::kernel::ids::ObjectIdRegistry;
use crate::kernel::{FileSlotNumber, FileTable};
use carrick_el1_abi::ipc::{IPC_DESCRIPTOR_STORAGE_OFFSET, IpcBacking};
use carrick_el1_abi::ipc_tables::IpcTableMap;
use std::sync::atomic::AtomicU32;

/// Drop `value` on its own thread after the stop. The bound only reports a
/// teardown that spins: one that returns answers at once.
fn tears_down_after_the_stop<T: Send + 'static>(owner: &HostIpc, value: T, waits_for: &str) {
    owner.region().stop_guest();
    let (done, returned) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(value);
        let _ = done.send(());
    });
    assert!(
        returned
            .recv_timeout(std::time::Duration::from_secs(10))
            .is_ok(),
        "teardown waits for {waits_for} a stopped vCPU holds"
    );
}

/// Take the lock word at `word` as a section that never ends.
///
/// # Safety
/// `word` is a live lock word, only ever accessed atomically.
unsafe fn cut_off_holding(word: *mut u8) {
    // SAFETY: caller contract.
    let taken = unsafe { &*word.cast::<AtomicU32>() }.swap(1, Ordering::Acquire);
    assert_eq!(taken, 0, "the lock was free");
}

fn table_map() -> &'static IpcTableMap {
    // SAFETY: the map is zero-initialized atomics, leaked for the process.
    unsafe {
        &*std::alloc::alloc_zeroed(std::alloc::Layout::new::<IpcTableMap>()).cast::<IpcTableMap>()
    }
}

/// The lock every hung run was seen on: `fork` and `exit` take it in the ring
/// to allocate and free a table's descriptor storage, and dropping the last
/// task's file table frees that table's storage on the host.
#[test]
fn a_table_drop_leaves_descriptor_storage_a_stopped_vcpu_holds() {
    let owner = Arc::new(HostIpc::new(1 << 20).unwrap());
    let table = HostTable::create(Arc::clone(&owner), 64, 4).unwrap();
    // SAFETY: the storage starts with its lock word inside the owned directory.
    unsafe {
        cut_off_holding(
            owner
                .directory_ptr()
                .cast::<u8>()
                .add(IPC_DESCRIPTOR_STORAGE_OFFSET),
        );
    }
    tears_down_after_the_stop(&owner, table, "the descriptor storage lock");
}

#[test]
fn a_table_drop_leaves_a_table_lock_a_stopped_vcpu_holds() {
    let owner = Arc::new(HostIpc::new(1 << 20).unwrap());
    let table = HostTable::create(Arc::clone(&owner), 64, 4).unwrap();
    let (id, ring) = (table.id(), Arc::clone(&owner));
    let (held, holds) = std::sync::mpsc::channel();
    // A fork publishes its child under the parent's table lock.
    std::thread::spawn(move || {
        let _ = ring
            .region()
            .for_el1_slot(1)
            .fork_descriptors(id, &HostLockWait, |_| {
                held.send(()).unwrap();
                loop {
                    std::thread::park();
                }
            });
    });
    holds.recv().unwrap();
    tears_down_after_the_stop(&owner, table, "the table lock");
}

#[test]
fn a_description_close_leaves_an_object_lock_a_stopped_vcpu_holds() {
    let owner = Arc::new(HostIpc::new(1 << 20).unwrap());
    let object = owner.create_eventfd(7, pipe::EventMode::Counter).unwrap();
    let description = owner
        .admit_description(fd::Description::new(
            IpcBacking::EventFd { object }.encode(),
            fd::AccessMode::ReadWrite,
            fd::StatusFlags::default(),
        ))
        .unwrap();
    std::mem::forget(
        owner
            .region()
            .for_el1_slot(1)
            .lock(object, &HostLockWait)
            .unwrap(),
    );
    tears_down_after_the_stop(&owner, description, "the eventfd's lock");
}

/// The last close of a pipe end leaves every zone epoll before it closes the
/// end; both steps take the pipe's lock.
#[test]
fn a_file_table_drop_leaves_a_pipe_lock_a_stopped_vcpu_holds() {
    use crate::dispatch::fd_table::{
        OpenDescription, OpenDescriptionBase, kernel_file_description,
    };
    use crate::dispatch::fs::pipe::PipeInner;
    let ids = ObjectIdRegistry::new();
    let owner = Arc::new(HostIpc::new(1 << 20).unwrap());
    let table = FileTable::new(ids.file_table_id().unwrap());
    let pipe = Arc::new(PipeInner::create(Arc::clone(&owner), 0, 4096).unwrap());
    let description = kernel_file_description(
        Arc::new(parking_lot::RwLock::new(OpenDescription::PipeReader {
            base: OpenDescriptionBase::new(carrick_abi::LINUX_O_RDONLY),
            pipe: Arc::clone(&pipe),
        })),
        carrick_abi::LINUX_O_RDONLY,
    );
    description.retain_fd_ref();
    table.install(FileSlotNumber::for_open_fd(3).unwrap(), description, false);
    assert!(
        pipe.zone_member(pipe::End::Reader).is_some(),
        "the reader's last close detaches it from the zone epolls"
    );
    std::mem::forget(
        owner
            .region()
            .for_el1_slot(1)
            .lock(pipe.ipc_object(), &HostLockWait)
            .unwrap(),
    );
    tears_down_after_the_stop(&owner, table, "the pipe's lock");
}

/// Dropping a published file table withdraws it from the carrier's map, whose
/// one writer at a time may be a ring fork or exit.
#[test]
fn a_file_table_drop_leaves_a_table_map_a_stopped_vcpu_writes() {
    let ids = ObjectIdRegistry::new();
    let owner = Arc::new(HostIpc::new(1 << 20).unwrap());
    let map = table_map();
    let table = FileTable::new(ids.file_table_id().unwrap());
    table.publish_ipc(Arc::clone(&owner), map).unwrap();
    // SAFETY: the map starts with its writer lock word.
    unsafe { cut_off_holding(std::ptr::from_ref(map).cast_mut().cast()) };
    tears_down_after_the_stop(&owner, table, "the table map's writer lock");
}

/// The stop does not make a live host holder's lock look abandoned: its
/// contender still waits for it, and gets it.
#[test]
fn a_host_holder_is_still_waited_for_after_the_stop() {
    struct Waits(std::sync::mpsc::Sender<()>);
    impl carrick_el1_abi::LockWait for Waits {
        fn wait(&self, _attempt: u32) -> bool {
            let _ = self.0.send(());
            std::thread::yield_now();
            true
        }
    }
    let owner = Arc::new(HostIpc::new(1 << 20).unwrap());
    let object = owner.create_eventfd(7, pipe::EventMode::Counter).unwrap();
    let region = owner.region();
    let guard = region.lock(object, &HostLockWait).unwrap();
    region.stop_guest();
    let contender = Arc::clone(&owner);
    let (waits, waiting) = std::sync::mpsc::channel();
    let contends =
        std::thread::spawn(move || contender.region().lock(object, &Waits(waits)).map(drop));
    waiting
        .recv()
        .expect("the contender waits for a live holder");
    drop(guard);
    assert_eq!(contends.join().unwrap(), Ok(()));
}
