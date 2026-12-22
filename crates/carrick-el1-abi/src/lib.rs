//! ABI contracts, memory layouts, and definitions shared between the host
//! runtime and the bare-metal in-guest EL1 kernel (`carrick-el1`).
//!
//! # Region Layout
//!
//! The EL1 kernel occupies [`EL1_REGION_SIZE`] bytes at [`EL1_REGION_BASE`].
//! This region is mapped kernel-only (`AP=00`, `UXN=1`, `PXN=0`) in stage-1
//! page tables: EL0 userspace code cannot read, write, or execute within it.
//!
//! Within this region:
//! - Image: [`EL1_IMAGE_OFFSET`] plus the typed [`EL1_IMAGE_SIZE`] (2 MiB).
//! - Counters and control tables: [`EL1_COUNTERS_OFFSET`] (1 MiB).
//! - Per-vCPU stacks: [`EL1_STACKS_OFFSET`] (8 MiB), 256 slots of
//!   [`EL1_STACK_STRIDE`] (32 KiB): an unmapped [`EL1_STACK_GUARD_SIZE`]
//!   (16 KiB) guard below each 16 KiB usable stack ([`EL1_STACK_SIZE`]).
//! - Current tasks: [`EL1_CURRENT_TASKS_OFFSET`] (1 MiB).
//! - Bootstrap metadata: [`EL1_BOOTSTRAP_METADATA_OFFSET`] (9 MiB).
//! - Fixed-table heap: [`EL1_HEAP_OFFSET`] to the end of the region, including
//!   page-rounded scheduler storage ([`EL1_ZONE_SIZE`]).
//!
//! A separate kernel-only window at [`EL1_IPC_BASE`] (after the dynamic
//! metadata aperture) maps the host IPC authority's [`ipc::IpcDirectory`] and
//! byte pool; the [`ipc_tables::IpcTableMap`] lives in this region.

#![no_std]
extern crate alloc;

pub use carrick_guest_arch::ContextGeneration;

use carrick_core_abi::{ExclusiveSeq, OpenLifetime, SeqByteBuf, SeqLockAtomic, SeqWriteGuard};
mod entry_binding_fatal;
mod panic_report;
mod stack_overflow;
pub use stack_overflow::*;
#[cfg(all(test, not(feature = "loom")))]
mod image_layout_tests;
#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ForwardedInterruptedOrdinal {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |v: &Self| {
            let Self(_) = v;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(|v: &Self| &v.0, base_offset, sink);
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for HostLoadedBinding {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                visible_pid: _,
                root_generation: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.visible_pid,
            base_offset + ::core::mem::offset_of!(Self, visible_pid) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.root_generation,
            base_offset + ::core::mem::offset_of!(Self, root_generation) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for CurrentTask {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                execution: _,
                linux: _,
                mm: _,
                metadata: _,
                root_generation: _,
                service_notice: _,
                host_loaded: _,
                forwarded_interrupted_ordinal: _,
                _reserved: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.execution,
            base_offset + ::core::mem::offset_of!(Self, execution) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.linux,
            base_offset + ::core::mem::offset_of!(Self, linux) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.mm,
            base_offset + ::core::mem::offset_of!(Self, mm) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.metadata,
            base_offset + ::core::mem::offset_of!(Self, metadata) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.root_generation,
            base_offset + ::core::mem::offset_of!(Self, root_generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.service_notice,
            base_offset + ::core::mem::offset_of!(Self, service_notice) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_loaded,
            base_offset + ::core::mem::offset_of!(Self, host_loaded) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.forwarded_interrupted_ordinal,
            base_offset + ::core::mem::offset_of!(Self, forwarded_interrupted_ordinal) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for MetadataGrantMailbox {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                state: _,
                op: _,
                status: _,
                arg1: _,
                arg2: _,
                arg3: _,
                cookie: _,
                request_generation: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.op,
            base_offset + ::core::mem::offset_of!(Self, op) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.status,
            base_offset + ::core::mem::offset_of!(Self, status) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.arg1,
            base_offset + ::core::mem::offset_of!(Self, arg1) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.arg2,
            base_offset + ::core::mem::offset_of!(Self, arg2) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.arg3,
            base_offset + ::core::mem::offset_of!(Self, arg3) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.cookie,
            base_offset + ::core::mem::offset_of!(Self, cookie) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.request_generation,
            base_offset + ::core::mem::offset_of!(Self, request_generation) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for DelegatedInodeIdentity {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self { dev: _, ino: _ } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.dev,
            base_offset + ::core::mem::offset_of!(Self, dev) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.ino,
            base_offset + ::core::mem::offset_of!(Self, ino) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for DelegatedFile {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                state: _,
                lock: _,
                generation: _,
                size: _,
                dirty_mask: _,
                zero_filled_mask: _,
                notification_generation: _,
                inode: _,
                num_marks: _,
                host_recall_generation: _,
                host_recall_owed: _,
                _reserved_offset: _,
                _reserved_flags: _,
                _reserved0: _,
                _reserved1: _,
                marks: _,
                _pad: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.lock,
            base_offset + ::core::mem::offset_of!(Self, lock) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.generation,
            base_offset + ::core::mem::offset_of!(Self, generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.size,
            base_offset + ::core::mem::offset_of!(Self, size) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.dirty_mask,
            base_offset + ::core::mem::offset_of!(Self, dirty_mask) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.zero_filled_mask,
            base_offset + ::core::mem::offset_of!(Self, zero_filled_mask) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.notification_generation,
            base_offset + ::core::mem::offset_of!(Self, notification_generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.inode,
            base_offset + ::core::mem::offset_of!(Self, inode) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.num_marks,
            base_offset + ::core::mem::offset_of!(Self, num_marks) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_recall_generation,
            base_offset + ::core::mem::offset_of!(Self, host_recall_generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_recall_owed,
            base_offset + ::core::mem::offset_of!(Self, host_recall_owed) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for DelegatedOpenFile {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                state: _,
                flags: _,
                generation: _,
                inode_handle: _,
                host_fd: _,
                inode_generation: _,
                offset: _,
                lifetime: _,
                _pad: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.flags,
            base_offset + ::core::mem::offset_of!(Self, flags) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.generation,
            base_offset + ::core::mem::offset_of!(Self, generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.inode_handle,
            base_offset + ::core::mem::offset_of!(Self, inode_handle) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_fd,
            base_offset + ::core::mem::offset_of!(Self, host_fd) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.inode_generation,
            base_offset + ::core::mem::offset_of!(Self, inode_generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.offset,
            base_offset + ::core::mem::offset_of!(Self, offset) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.lifetime,
            base_offset + ::core::mem::offset_of!(Self, lifetime) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for FdMapSlot {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                file_table: _,
                fd: _,
                handle: _,
                incarnation: _,
                fd_flags: _,
                mutation_lock: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.file_table,
            base_offset + ::core::mem::offset_of!(Self, file_table) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fd,
            base_offset + ::core::mem::offset_of!(Self, fd) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.handle,
            base_offset + ::core::mem::offset_of!(Self, handle) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.incarnation,
            base_offset + ::core::mem::offset_of!(Self, incarnation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fd_flags,
            base_offset + ::core::mem::offset_of!(Self, fd_flags) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.mutation_lock,
            base_offset + ::core::mem::offset_of!(Self, mutation_lock) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for Counters {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                served: _,
                forwarded: _,
                irq_taken: _,
                fault_taken: _,
                exit_reasons: _,
                ipc_leaves: _,
                lifecycle_declines: _,
                anonymous_leaves: _,
                refused: _,
                refused_child: _,
                venue_refused: _,
                venue_refused_child: _,
                copy_refusals: _,
                copy_refusal_slots: _,
                syscall_frames: _,
                syscall_frame_slots: _,
                fault_parks_on_probed_cause: _,
                process_entries: _,
                ipc_waits: _,
                capacity: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.served,
            base_offset + ::core::mem::offset_of!(Self, served) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.forwarded,
            base_offset + ::core::mem::offset_of!(Self, forwarded) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.irq_taken,
            base_offset + ::core::mem::offset_of!(Self, irq_taken) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fault_taken,
            base_offset + ::core::mem::offset_of!(Self, fault_taken) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.exit_reasons,
            base_offset + ::core::mem::offset_of!(Self, exit_reasons) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.ipc_leaves,
            base_offset + ::core::mem::offset_of!(Self, ipc_leaves) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.lifecycle_declines,
            base_offset + ::core::mem::offset_of!(Self, lifecycle_declines) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.anonymous_leaves,
            base_offset + ::core::mem::offset_of!(Self, anonymous_leaves) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.refused,
            base_offset + ::core::mem::offset_of!(Self, refused) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.refused_child,
            base_offset + ::core::mem::offset_of!(Self, refused_child) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.venue_refused,
            base_offset + ::core::mem::offset_of!(Self, venue_refused) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.venue_refused_child,
            base_offset + ::core::mem::offset_of!(Self, venue_refused_child) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.copy_refusals,
            base_offset + ::core::mem::offset_of!(Self, copy_refusals) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.copy_refusal_slots,
            base_offset + ::core::mem::offset_of!(Self, copy_refusal_slots) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.syscall_frames,
            base_offset + ::core::mem::offset_of!(Self, syscall_frames) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.syscall_frame_slots,
            base_offset + ::core::mem::offset_of!(Self, syscall_frame_slots) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fault_parks_on_probed_cause,
            base_offset + ::core::mem::offset_of!(Self, fault_parks_on_probed_cause) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.process_entries,
            base_offset + ::core::mem::offset_of!(Self, process_entries) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.ipc_waits,
            base_offset + ::core::mem::offset_of!(Self, ipc_waits) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.capacity,
            base_offset + ::core::mem::offset_of!(Self, capacity) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ApertureControl {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self { control: _ } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.control,
            base_offset + ::core::mem::offset_of!(Self, control) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for DelegatedInotify {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                state: _,
                lock: _,
                generation: _,
                flags: _,
                next_wd: _,
                queued_bytes: _,
                spilled: _,
                num_watches: _,
                host_observed: _,
                wake_owed: _,
                _reserved: _,
                watches: _,
                queue: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.lock,
            base_offset + ::core::mem::offset_of!(Self, lock) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.generation,
            base_offset + ::core::mem::offset_of!(Self, generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.flags,
            base_offset + ::core::mem::offset_of!(Self, flags) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.next_wd,
            base_offset + ::core::mem::offset_of!(Self, next_wd) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.queued_bytes,
            base_offset + ::core::mem::offset_of!(Self, queued_bytes) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.spilled,
            base_offset + ::core::mem::offset_of!(Self, spilled) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.num_watches,
            base_offset + ::core::mem::offset_of!(Self, num_watches) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.host_observed,
            base_offset + ::core::mem::offset_of!(Self, host_observed) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.wake_owed,
            base_offset + ::core::mem::offset_of!(Self, wake_owed) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl<A: carrick_guest_arch::host_shared_abi::HostSharedAbiLayout, const WORDS: usize>
    carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for InotifyNameCacheEntry<A, WORDS>
{
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                seq: _,
                file_table: _,
                cwd_generation: _,
                path_len: _,
                delegated_file_handle: _,
                path_hash: _,
                path_bytes: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.seq,
            base_offset + ::core::mem::offset_of!(Self, seq) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.file_table,
            base_offset + ::core::mem::offset_of!(Self, file_table) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.cwd_generation,
            base_offset + ::core::mem::offset_of!(Self, cwd_generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.path_len,
            base_offset + ::core::mem::offset_of!(Self, path_len) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.delegated_file_handle,
            base_offset + ::core::mem::offset_of!(Self, delegated_file_handle) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.path_hash,
            base_offset + ::core::mem::offset_of!(Self, path_hash) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.path_bytes,
            base_offset + ::core::mem::offset_of!(Self, path_bytes) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl<
    A: carrick_guest_arch::host_shared_abi::HostSharedAbiLayout,
    const N: usize,
    const WORDS: usize,
> carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for InotifyNameCache<A, N, WORDS>
{
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                global_cwd_generation: _,
                entries: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.global_cwd_generation,
            base_offset + ::core::mem::offset_of!(Self, global_cwd_generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.entries,
            base_offset + ::core::mem::offset_of!(Self, entries) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
/// Emit every fixed host-shared atomic ABI field inside the EL1 region
/// mapped at `region_base`, excluding `EL1_IMAGE`, `EL1_STACKS`,
/// `EL1_COW_COPY`, `EL1_STACK_GUARD_TABLES`, `EL1_BOOTSTRAP_METADATA`,
/// `EL1_CACHE`, and all non-atomic `UnsafeCell` payloads and padding.
///
/// `R` is the carrier's concrete `SharedReservations<Policy, Geometry>` type.
#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
pub fn describe_el1_region_host_shared<
    R: carrick_guest_arch::host_shared_abi::HostSharedAbiLayout,
    S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
>(
    region_base: u64,
    sink: &mut S,
) {
    const {
        assert!(
            core::mem::size_of::<R>() <= (EL1_RESERVATIONS_END - EL1_RESERVATIONS_OFFSET) as usize
        );
    }
    use carrick_guest_arch::host_shared_abi::HostSharedAbiLayout;
    Counters::describe_host_shared_abi(region_base + EL1_COUNTERS_OFFSET, sink);
    R::describe_host_shared_abi(region_base + EL1_RESERVATIONS_OFFSET, sink);
    DescriptorTxnSlots::describe_host_shared_abi(region_base + EL1_DESCRIPTOR_TXN_OFFSET, sink);
    ServiceCopyTable::describe_host_shared_abi(region_base + EL1_SERVICE_COPY_TABLE_OFFSET, sink);
    ApertureControl::describe_host_shared_abi(region_base + EL1_APERTURE_CONTROL_OFFSET, sink);
    MmPortalSlots::describe_host_shared_abi(region_base + EL1_MM_PORTAL_OFFSET, sink);
    sink.push_array::<CurrentTask>(region_base + EL1_CURRENT_TASKS_OFFSET, EL1_STACK_SLOTS);
    MetadataGrantMailbox::describe_host_shared_abi(region_base + EL1_METADATA_MAILBOX_OFFSET, sink);
    FrameGrantMailboxes::describe_host_shared_abi(
        region_base + EL1_FRAME_GRANT_MAILBOX_OFFSET,
        sink,
    );
    FrameGrantResidencyTable::<carrick_core_abi::mm::residency::ResidencyStorage>::describe_host_shared_abi(
        region_base + EL1_FRAME_GRANT_RESIDENCY_OFFSET,
        sink,
    );
    SharedSignalIngressQueue::describe_host_shared_abi(
        region_base + EL1_SIGNAL_INGRESS_OFFSET,
        sink,
    );
    sink.push_array::<DelegatedFile>(
        region_base + EL1_OBJECT_TABLE_OFFSET,
        MAX_DELEGATED_FILES as u64,
    );
    sink.push_array::<FdMapSlot>(region_base + EL1_FD_MAP_OFFSET, FD_MAP_CAPACITY as u64);
    sink.push_array::<DelegatedOpenFile>(
        region_base + EL1_OPEN_FILE_TABLE_OFFSET,
        MAX_ZONE_OPEN_FILES as u64,
    );
    OpenReferencePending::describe_host_shared_abi(
        region_base + OPEN_REFERENCE_PENDING_OFFSET,
        sink,
    );
    file_region::describe_file_region_header_host_shared(
        region_base + EL1_FILE_REGION_HEADER_OFFSET,
        sink,
    );
    ipc_tables::IpcTableMap::describe_host_shared_abi(region_base + EL1_IPC_TABLE_MAP_OFFSET, sink);
    CowGrantPool::describe_host_shared_abi(region_base + EL1_COW_GRANT_POOL_OFFSET, sink);
    sink.push_array::<DelegatedInotify>(
        region_base + EL1_INOTIFY_TABLE_OFFSET,
        MAX_DELEGATED_INOTIFY as u64,
    );
    InotifyNameCache::<AtomicU64, NAME_CACHE_ENTRIES, NAME_CACHE_PATH_WORDS>::describe_host_shared_abi(
        region_base + EL1_NAME_CACHE_OFFSET,
        sink,
    );
    ZoneTables::describe_host_shared_abi(region_base + EL1_ZONE_OFFSET, sink);
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
/// Emit the exact two 32-bit host-shared atomic words (`ceiling` at +0 and
/// `gate` at +4) in the carrier descriptor-ceiling control page.
pub fn describe_fd_ceiling_host_shared<
    S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
>(
    base: u64,
    sink: &mut S,
) {
    sink.push_word(
        base + fd_ceiling::EL1_FD_CEILING_OFF_CEILING,
        carrick_guest_arch::host_shared_abi::HostSharedAtomicWidth::U32,
    );
    sink.push_word(
        base + fd_ceiling::EL1_FD_CEILING_OFF_GATE,
        carrick_guest_arch::host_shared_abi::HostSharedAtomicWidth::U32,
    );
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
pub use carrick_core_abi::mm::residency::ResidencySegment;

#[cfg(all(test, feature = "loom"))]
mod loom_models;
pub use entry_binding_fatal::*;
pub use panic_report::*;
mod open_lifetime;
pub use open_lifetime::*;
mod cow_grants;
pub use cow_grants::*;
mod descriptor_txn;
pub use descriptor_txn::*;
mod guest_mmu_publication;
pub use guest_mmu_publication::*;
mod fork_stock;
pub use fork_stock::*;
mod vfork_lifecycle;
pub use vfork_lifecycle::{VforkBorrower, VforkLifecycleExchange, VforkLifecycleKind};
mod capacity_census;
pub use capacity_census::*;
mod delegated_notification;
pub use delegated_notification::*;
mod mm_portal;
mod mm_portal_fork;
mod mm_portal_grant;
pub use carrick_core_abi::{
    ExtentGrantReceipt, MetadataExtent, MetadataExtentResolver, MetadataResolutionError,
    PinnedMetadataExtent, entry, lifecycle, mm, service, wait,
};
pub use carrick_core_abi::{entry::*, lifecycle::*, mm::*, wait::*};
pub mod entry_state;
pub use entry_state::*;
pub use mm_portal::*;
pub use mm_portal_fork::*;
pub use mm_portal_grant::*;

mod reservations;
pub use reservations::*;
mod signal_ingress;
pub use signal_ingress::*;
pub mod thread_lifecycle;
pub use thread_lifecycle::*;
mod fd_ceiling;
mod service_copy;
pub use fd_ceiling::*;
pub use service_copy::*;
mod internal_read;
pub use internal_read::*;
mod kernel_fault_venues;
pub use kernel_fault_venues::*;
mod file_region;
pub use file_region::*;

use core::cell::UnsafeCell;

pub mod ipc;
pub mod ipc_tables;

/// Guest VA/IPA base of the EL1 kernel region, defined in `carrick-mmu-core`.
pub use carrick_mmu_core::aarch64::EL1_REGION_BASE;

/// Total size, rounded to the region mapping granule. Fixed tables precede
/// the scheduler, whose readiness capacity follows the IPC object ceiling.
pub const EL1_REGION_SIZE: u64 = (EL1_NAME_CACHE_OFFSET + EL1_NAME_CACHE_SIZE + EL1_ZONE_SIZE)
    .div_ceil(0x0400_0000)
    * 0x0400_0000;

/// Byte offset of the executable EL1 image within the region.
pub const EL1_IMAGE_OFFSET: u64 = 0x0;

/// Byte offset of the per-syscall counters within the region.
pub const EL1_COUNTERS_OFFSET: u64 = EL1_IMAGE_OFFSET + EL1_IMAGE_SIZE.raw();

/// Base guest virtual address of the per-syscall counters page.
pub const EL1_COUNTERS_BASE: u64 = EL1_REGION_BASE + EL1_COUNTERS_OFFSET;

/// Explicit ARM opt-out bit. A zero control word enforces strict admission.
pub const APERTURE_CONTROL_ARM_RING_FIRST_OPT_OUT: u64 = 1 << 3;

/// Byte offset of the aperture control word within the region.
pub const EL1_APERTURE_CONTROL_OFFSET: u64 =
    EL1_SERVICE_COPY_TABLE_OFFSET + core::mem::size_of::<ServiceCopyTable>() as u64;

/// Base guest virtual address of the aperture control word.
pub const EL1_APERTURE_CONTROL_BASE: u64 = EL1_REGION_BASE + EL1_APERTURE_CONTROL_OFFSET;

/// Byte offset of the per-vCPU stack arena within the region.
pub const EL1_STACKS_OFFSET: u64 = EL1_COUNTERS_OFFSET + EL1_COUNTERS_SIZE;

/// Base guest virtual address of the per-vCPU stack arena.
pub const EL1_STACKS_BASE: u64 = EL1_REGION_BASE + EL1_STACKS_OFFSET;

/// Unmapped guard below each vCPU's usable EL1 stack: 16 KiB.
///
/// A ring stack overflow runs into this range, which no stage-1 root maps,
/// so it takes a translation fault at EL1 instead of writing the CPU slot
/// below it (#338, #369). It is a whole number of the ring's own 4 KiB
/// stage-1 granules and equals the 16 KiB host and stage-2 page, so the
/// usable stacks stay host-page aligned and the stride stays a power of two
/// (the current-EL vector tests one address bit to reject an SP in a guard
/// before it stores anything).
pub const EL1_STACK_GUARD_SIZE: u64 = 0x4000;

/// Usable bytes of each vCPU's EL1 kernel stack: 16 KiB.
pub const EL1_STACK_SIZE: u64 = 0x4000;

/// Stride between consecutive vCPU stack slots: guard plus usable stack.
pub const EL1_STACK_STRIDE: u64 = EL1_STACK_GUARD_SIZE + EL1_STACK_SIZE;

/// `log2(EL1_STACK_STRIDE)`: the vector page derives a slot from SP with it.
pub const EL1_STACK_STRIDE_SHIFT: u32 = EL1_STACK_STRIDE.trailing_zeros();

/// The address bit that is set in every usable stack byte and clear in every
/// guard byte of the stack arena (the guard is the low half of each stride).
pub const EL1_STACK_USABLE_BIT: u32 = EL1_STACK_GUARD_SIZE.trailing_zeros();

/// Number of vCPU stack slots supported in the stack arena (matches mailbox slots).
pub const EL1_STACK_SLOTS: u64 = 256;

/// Total size of the per-vCPU stack arena (8 MiB: 256 slots of 32 KiB).
pub const EL1_STACKS_SIZE: u64 = EL1_STACK_SLOTS * EL1_STACK_STRIDE;

/// Bytes of the region one stage-1 level-3 table translates (2 MiB).
pub const EL1_STACK_TABLE_SPAN: u64 = 0x20_0000;

/// First region offset the stack arena's level-3 tables translate: the
/// arena is not 2 MiB aligned, so its first table also covers the end of
/// the counters area (mapped exactly as the 2 MiB block did).
pub const EL1_STACK_TABLES_FIRST_OFFSET: u64 =
    EL1_STACKS_OFFSET / EL1_STACK_TABLE_SPAN * EL1_STACK_TABLE_SPAN;

/// Level-3 tables that translate the stack arena page by page.
pub const EL1_STACK_TABLE_PAGES: usize =
    ((EL1_STACKS_OFFSET + EL1_STACKS_SIZE).div_ceil(EL1_STACK_TABLE_SPAN)
        - EL1_STACK_TABLES_FIRST_OFFSET / EL1_STACK_TABLE_SPAN) as usize;

/// Byte offset of the level-3 tables through which the carrier maintenance
/// root translates the stack arena (guards invalid). That root's own pages
/// are full, and an idle vCPU runs the EL1 scheduler on it, so its stack
/// guards need tables of their own; they sit in the counters area's free
/// gap after the COW copy window. Every MM root writes private copies with
/// the same leaf rule.
pub const EL1_STACK_GUARD_TABLES_OFFSET: u64 = EL1_COW_COPY_OFFSET + 0x4000;

/// Guest-physical base of [`EL1_STACK_GUARD_TABLES_OFFSET`].
pub const EL1_STACK_GUARD_TABLES_BASE: u64 = EL1_REGION_BASE + EL1_STACK_GUARD_TABLES_OFFSET;

/// Bytes of the maintenance root's stack-arena level-3 tables.
pub const EL1_STACK_GUARD_TABLES_SIZE: u64 = EL1_STACK_TABLE_PAGES as u64 * 4096;

const _: () = {
    assert!(EL1_STACK_GUARD_SIZE >= carrick_mmu_core::aarch64::owner_fork::GRANULE_SIZE);
    assert!(
        EL1_STACK_GUARD_SIZE.is_multiple_of(carrick_mmu_core::aarch64::owner_fork::GRANULE_SIZE)
    );
    assert!(EL1_STACK_STRIDE.is_power_of_two());
    // The one-bit guard test in the vector page relies on these three facts.
    assert!(EL1_STACK_GUARD_SIZE == EL1_STACK_SIZE);
    assert!(EL1_STACK_STRIDE == 1 << (EL1_STACK_USABLE_BIT + 1));
    assert!(EL1_STACKS_BASE.is_multiple_of(EL1_STACK_STRIDE));
    assert!(EL1_REGION_BASE.is_multiple_of(EL1_STACK_TABLE_SPAN));
    assert!(EL1_COW_COPY_OFFSET + EL1_COW_COPY_SIZE <= EL1_STACK_GUARD_TABLES_OFFSET);
    assert!(
        EL1_STACK_GUARD_TABLES_OFFSET + EL1_STACK_GUARD_TABLES_SIZE
            <= EL1_SERVICE_COPY_TABLE_OFFSET
    );
    assert!(EL1_STACK_GUARD_TABLES_OFFSET.is_multiple_of(4096));
};

/// Every occupant of the counters area (`EL1_COUNTERS_OFFSET` up to
/// [`EL1_STACKS_OFFSET`]), as `(name, region offset, size)`. The maintenance
/// root's stack-guard level-3 tables sit from `counters+0xA_4000` (one page
/// per table, within `..0xA_A000`) in the gap after the COW copy window,
/// with no struct field of their own: a
/// future counters field placed by bare offset could silently overlap them.
/// The entries are in bounds and pairwise disjoint (asserted below, at
/// compile time, via [`first_region_overlap`]).
pub const EL1_COUNTERS_AREA_OCCUPANTS: [(&str, u64, u64); 8] = [
    (
        "counters",
        EL1_COUNTERS_OFFSET,
        core::mem::size_of::<Counters>() as u64,
    ),
    (
        "reservations",
        EL1_RESERVATIONS_OFFSET,
        EL1_RESERVATIONS_END - EL1_RESERVATIONS_OFFSET,
    ),
    (
        "descriptor transactions",
        EL1_DESCRIPTOR_TXN_OFFSET,
        core::mem::size_of::<DescriptorTxnSlots>() as u64,
    ),
    ("COW copy window", EL1_COW_COPY_OFFSET, EL1_COW_COPY_SIZE),
    (
        "stack-guard level-3 tables",
        EL1_STACK_GUARD_TABLES_OFFSET,
        EL1_STACK_GUARD_TABLES_SIZE,
    ),
    (
        "service copy table",
        EL1_SERVICE_COPY_TABLE_OFFSET,
        core::mem::size_of::<ServiceCopyTable>() as u64,
    ),
    (
        "aperture control",
        EL1_APERTURE_CONTROL_OFFSET,
        core::mem::size_of::<ApertureControl>() as u64,
    ),
    (
        "mm portal",
        EL1_MM_PORTAL_OFFSET,
        core::mem::size_of::<MmPortalSlots>() as u64,
    ),
];

/// The first pair of `(name, offset, size)` regions (as indices) that is
/// empty, escapes `[floor, ceiling)` or overlaps an earlier region, or
/// `None` when the table is a valid disjoint layout. Reports the first
/// offending index twice for an empty or out-of-bounds entry.
pub const fn first_region_overlap(
    regions: &[(&str, u64, u64)],
    floor: u64,
    ceiling: u64,
) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < regions.len() {
        let (_, a, a_len) = regions[i];
        if a_len == 0 || a < floor || a > ceiling || a_len > ceiling - a {
            return Some((i, i));
        }
        let mut j = i + 1;
        while j < regions.len() {
            let (_, b, b_len) = regions[j];
            if !(a + a_len <= b || b + b_len <= a) {
                return Some((i, j));
            }
            j += 1;
        }
        i += 1;
    }
    None
}

const _: () = assert!(
    first_region_overlap(
        &EL1_COUNTERS_AREA_OCCUPANTS,
        EL1_COUNTERS_OFFSET,
        EL1_COUNTERS_OFFSET + EL1_COUNTERS_SIZE,
    )
    .is_none(),
    "counters area occupants overlap or escape the area"
);

/// Lowest address of `slot`'s unmapped guard.
#[inline(always)]
pub const fn stack_slot_guard_base(slot: usize) -> u64 {
    EL1_STACKS_BASE + (slot as u64) * EL1_STACK_STRIDE
}

/// Lowest usable address of `slot`'s stack (just above its guard).
#[inline(always)]
pub const fn stack_slot_usable_base(slot: usize) -> u64 {
    stack_slot_guard_base(slot) + EL1_STACK_GUARD_SIZE
}

/// One past the highest byte of `slot`'s stack: its initial SP.
#[inline(always)]
pub const fn stack_slot_top(slot: usize) -> u64 {
    stack_slot_guard_base(slot) + EL1_STACK_STRIDE
}

/// The slot whose usable stack holds `sp`, or `None` for an address outside
/// the arena or inside a guard. The one rule for deriving the executing CPU
/// from its EL1 stack pointer.
#[inline(always)]
pub const fn el1_stack_slot(sp: u64) -> Option<usize> {
    let Some(offset) = sp.checked_sub(EL1_STACKS_BASE) else {
        return None;
    };
    if offset >= EL1_STACKS_SIZE || offset % EL1_STACK_STRIDE < EL1_STACK_GUARD_SIZE {
        return None;
    }
    Some((offset >> EL1_STACK_STRIDE_SHIFT) as usize)
}

/// The slot whose guard holds `va` (the guard directly below that slot's
/// usable stack), or `None` when `va` is in no guard.
#[inline(always)]
pub const fn el1_stack_guard_slot(va: u64) -> Option<usize> {
    let Some(offset) = va.checked_sub(EL1_STACKS_BASE) else {
        return None;
    };
    if offset >= EL1_STACKS_SIZE || offset % EL1_STACK_STRIDE >= EL1_STACK_GUARD_SIZE {
        return None;
    }
    Some((offset >> EL1_STACK_STRIDE_SHIFT) as usize)
}

/// Whether `va` lies in a stack guard. Every stage-1 builder leaves exactly
/// these pages without a translation.
#[inline(always)]
pub const fn is_el1_stack_guard(va: u64) -> bool {
    el1_stack_guard_slot(va).is_some()
}

/// Carrick's `access_ok` for an ARM user pointer: whether `[va, va + len)`
/// touches the EL1 kernel window (the EL1 region, the dynamic metadata
/// aperture and the IPC window, contiguous and EL1-only). The window lies
/// below the user ceiling, so a range check alone accepts it. Every
/// fixup-guarded user copy refuses such a range with EFAULT before it arms
/// a fixup, so a fault in a stack guard under an armed fixup can only be the
/// kernel's own overflow and the vector fails it loud (#369).
#[inline(always)]
pub const fn user_range_overlaps_el1_kernel(va: u64, len: usize) -> bool {
    let end = match va.checked_add(len as u64) {
        Some(end) => end,
        None => return true,
    };
    len != 0 && va < EL1_KERNEL_WINDOW_END && end > EL1_REGION_BASE
}

/// One past the EL1 kernel window [`user_range_overlaps_el1_kernel`] refuses.
pub const EL1_KERNEL_WINDOW_END: u64 = EL1_IPC_BASE + EL1_IPC_SIZE;
const _: () = {
    assert!(EL1_REGION_BASE + EL1_REGION_SIZE == EL1_DYNAMIC_METADATA_BASE);
    assert!(EL1_DYNAMIC_METADATA_BASE + EL1_DYNAMIC_METADATA_SIZE == EL1_IPC_BASE);
};

/// Every stack guard as `(base, len)`, lowest first.
pub fn el1_stack_guards() -> impl Iterator<Item = (u64, u64)> {
    (0..EL1_STACK_SLOTS as usize).map(|slot| (stack_slot_guard_base(slot), EL1_STACK_GUARD_SIZE))
}

/// Byte offset of the per-vCPU current-task array within the region.
pub const EL1_CURRENT_TASKS_OFFSET: u64 = EL1_STACKS_OFFSET + EL1_STACKS_SIZE;

/// Base guest virtual address of the per-vCPU current-task array.
pub const EL1_CURRENT_TASKS_BASE: u64 = EL1_REGION_BASE + EL1_CURRENT_TASKS_OFFSET;

/// Size of the per-vCPU current-task array area (1 MiB).
pub const EL1_CURRENT_TASKS_SIZE: u64 = 0x10_0000;

/// Shared single-flight metadata request mailbox. The guest publishes only
/// bounded request data here, then unwinds to the ordinary pending-host-work
/// boundary; the host never services a metadata grant on the guest's EL1
/// allocator stack.
pub const EL1_METADATA_MAILBOX_OFFSET: u64 = EL1_CURRENT_TASKS_OFFSET + 0x10_000;
pub const EL1_METADATA_MAILBOX_BASE: u64 = EL1_REGION_BASE + EL1_METADATA_MAILBOX_OFFSET;

/// Dedicated metadata readiness queue, outside guest IPC queue admission.
pub const METADATA_WAIT_QUEUE_INDEX: u32 =
    carrick_sched_core::object_wait::ADDRESS_SPACE_WAIT_BASE as u32;

pub const METADATA_MAILBOX_IDLE: u32 = 0;
pub const METADATA_MAILBOX_GUEST_WRITING: u32 = 1;
pub const METADATA_MAILBOX_REQUESTED: u32 = 2;
pub const METADATA_MAILBOX_HOST_WORKING: u32 = 3;
pub const METADATA_MAILBOX_RESPONSE: u32 = 4;
pub const METADATA_MAILBOX_GUEST_CONSUMING: u32 = 5;

/// Per-vCPU single-flight anonymous-frame grant mailboxes. EL1 publishes a
/// fault request in the current slot and leaves through the ordinary host
/// boundary. The host may publish a successful response only after the named
/// stage-2 owner and frame inventory mapping are live and authenticated.
pub const EL1_FRAME_GRANT_MAILBOX_OFFSET: u64 = EL1_CURRENT_TASKS_OFFSET + 0x20_000;
pub const EL1_FRAME_GRANT_MAILBOX_BASE: u64 = EL1_REGION_BASE + EL1_FRAME_GRANT_MAILBOX_OFFSET;

/// Shared residency journal for up to 4096 live bulk grants. It occupies the
/// otherwise unused tail of the current-task area, after the mailboxes.
pub const EL1_FRAME_GRANT_RESIDENCY_OFFSET: u64 = EL1_CURRENT_TASKS_OFFSET + 0x30_000;
pub const EL1_FRAME_GRANT_RESIDENCY_BASE: u64 = EL1_REGION_BASE + EL1_FRAME_GRANT_RESIDENCY_OFFSET;

/// One shared external-signal ingress reservation in either ISA's kernel
/// region, after the frame residency inventory. The record carries the exact
/// neutral identity also used by terminal retirement receipts.
pub const EL1_SIGNAL_INGRESS_OFFSET: u64 = (EL1_FRAME_GRANT_RESIDENCY_OFFSET
    + core::mem::size_of::<FrameGrantResidencyTable>() as u64
    + 63)
    & !63;
pub const EL1_SIGNAL_INGRESS_RESERVED_SIZE: u64 = 0x4000;
pub const EL1_SIGNAL_INGRESS_BASE: u64 = EL1_REGION_BASE + EL1_SIGNAL_INGRESS_OFFSET;
pub const X86_CPL0_SIGNAL_INGRESS_BASE: u64 = X86_CPL0_REGION_BASE + EL1_SIGNAL_INGRESS_OFFSET;

/// Guest VA/IPA base of the 2 MiB AArch64 kernel control window (L1 index 180).
pub const AARCH64_KERNEL_CONTROL_BASE: u64 =
    carrick_mmu_core::aarch64::owner_fork::KERNEL_CONTROL_BASE;

/// Span of the AArch64 kernel control window (exactly one 2 MiB Level-2 block).
pub const AARCH64_KERNEL_CONTROL_SIZE: u64 =
    carrick_mmu_core::aarch64::owner_fork::KERNEL_CONTROL_SPAN;

/// EL1-only virtual alias of the current MM's primary AArch64 stage-1 table
/// arena. Every published address space maps its own arena at this fixed VA.
pub const AARCH64_STAGE1_TABLES_ALIAS_BASE: u64 =
    carrick_mmu_core::aarch64::owner_fork::STAGE1_TABLES_ALIAS_BASE;

/// Bytes available through [`AARCH64_STAGE1_TABLES_ALIAS_BASE`]. Guest leaf
/// publication must reject every descriptor outside this primary arena.
pub const AARCH64_STAGE1_TABLES_PRIMARY_SIZE: u64 =
    carrick_mmu_core::aarch64::owner_fork::STAGE1_TABLES_PRIMARY_SIZE;

/// Guest-physical base of the carrier's dense pool of 2 MiB stage-1 table
/// arenas: every MM's primary arena (its root slot) and every extension arena
/// it grows into are slots of this pool. Every HVPatch image maps the whole
/// pool EL1-only at its own address (VA == IPA, EL0 no access, never
/// executable), so EL1 reaches every table of every arena the host grants it
/// and the guest lane's table supply grows exactly like the host lane's.
pub const AARCH64_STAGE1_TABLE_POOL_BASE: u64 = 0x9A_0000_0000;

/// Bytes of [`AARCH64_STAGE1_TABLE_POOL_BASE`]'s pool (2048 arenas).
pub const AARCH64_STAGE1_TABLE_POOL_SIZE: u64 = 4 * 1024 * 1024 * 1024;

/// EL1's window over every stage-1 table arena of the pool (each MM's
/// extension arenas, and its primary arena when that is a pool slot). The
/// MM's primary arena is also reachable through
/// [`AARCH64_STAGE1_TABLES_ALIAS_BASE`]. Only meaningful on the guest (EL1),
/// where the pool is mapped.
#[must_use]
pub const fn stage1_table_pool_window() -> carrick_mmu_core::aarch64::descriptor_txn::TableWindow {
    carrick_mmu_core::aarch64::descriptor_txn::TableWindow {
        words: AARCH64_STAGE1_TABLE_POOL_BASE as *mut core::sync::atomic::AtomicU64,
        physical_base: AARCH64_STAGE1_TABLE_POOL_BASE,
        byte_len: AARCH64_STAGE1_TABLE_POOL_SIZE as usize,
    }
}

/// Canonical accessible user address used when adopting a live AArch64 table
/// image and detecting its ASID-scoped construction mode.
pub const AARCH64_USER_LEAF_CHECK_VA: u64 = 0x1_0000;

/// Guest-physical window reserved for the in-kernel GIC implementation.
/// A stage-1 publication must never expose this range as ordinary memory.
pub const AARCH64_GIC_WINDOW_BASE: u64 = 0x2F_0000_0000;
pub const AARCH64_GIC_WINDOW_SIZE: u64 = 0x1000_0000;

/// Byte offset of the EL1 bootstrap metadata allocator arena within the region.
pub const EL1_BOOTSTRAP_METADATA_OFFSET: u64 = EL1_CURRENT_TASKS_OFFSET + EL1_CURRENT_TASKS_SIZE;

/// Base guest virtual address of the EL1 bootstrap metadata allocator arena.
pub const EL1_BOOTSTRAP_METADATA_BASE: u64 = EL1_REGION_BASE + EL1_BOOTSTRAP_METADATA_OFFSET;

/// Base guest virtual address of the x86 CPL0 bootstrap metadata allocator arena.
pub const X86_CPL0_BOOTSTRAP_METADATA_BASE: u64 = 0xffff_ffff_a800_0000;
/// Checked extent shared by the CPL0 linker and host ELF admission.
pub const X86_CPL0_SUPERVISOR_IMAGE_BASE: u64 = 0xffff_ffff_8000_0000;
/// Guest-physical base shared by the CPL0 image loader and fixture table grant.
pub const X86_CPL0_SUPERVISOR_IMAGE_GPA: u64 = 0x10_0000;
pub const X86_CPL0_SUPERVISOR_IMAGE_SIZE: u64 = 0x40_0000;
/// The supervisor VAs the CPL0 image may occupy; every image-entry bound
/// checks against this one range.
pub const X86_CPL0_SUPERVISOR_IMAGE_EXTENT: core::ops::Range<u64> =
    X86_CPL0_SUPERVISOR_IMAGE_BASE..X86_CPL0_SUPERVISOR_IMAGE_BASE + X86_CPL0_SUPERVISOR_IMAGE_SIZE;
const _: () = {
    assert!(X86_CPL0_SUPERVISOR_IMAGE_SIZE.is_power_of_two());
    assert!(X86_CPL0_SUPERVISOR_IMAGE_SIZE.is_multiple_of(4096));
};
/// CPL0's one upper-half supervisor window for retained physical pages.
pub const X86_CPL0_DIRECT_VA: u64 = 0xffff_ffff_9000_0000;
/// Bytes of guest-physical space (from GPA 0) the direct window maps.
pub const X86_CPL0_DIRECT_WINDOW_BYTES: u64 = 0x0200_0000;

/// Guest-physical base of the CPL0 per-CPU kernel stacks, reached through
/// the direct window. Each CPU's slot is an unmapped guard page below its
/// usable stack; the carrier never maps the guard in any supervisor alias
/// the CPU executes on (#369).
pub const X86_CPL0_KERNEL_STACKS_GPA: u64 = 0xe0_0000;
/// Stride between CPL0 kernel stack slots: guard plus usable stack.
pub const X86_CPL0_KERNEL_STACK_STRIDE: u64 = 0x1_0000;
/// Unmapped guard below each CPL0 kernel stack: one page of the 4 KiB x86
/// translation granule. The guard is a missing stage-1 leaf, so it does not
/// depend on the host leaving any stage-2 range unmapped.
pub const X86_CPL0_KERNEL_STACK_GUARD_SIZE: u64 = carrick_mmu_core::x86::descriptor_txn::PAGE;
/// Usable bytes of each CPL0 kernel stack.
pub const X86_CPL0_KERNEL_STACK_SIZE: u64 =
    X86_CPL0_KERNEL_STACK_STRIDE - X86_CPL0_KERNEL_STACK_GUARD_SIZE;
/// CPL0 kernel stack slots below the carrier's IST stacks (`0xf0_0000`).
pub const X86_CPL0_KERNEL_STACK_SLOTS: u64 = 16;
/// Bytes the CPU binding keeps above the initial RSP (`kernel_stack + 16`
/// is the stack end).
pub const X86_CPL0_KERNEL_STACK_TOP_RESERVE: u64 = 16;
const _: () = {
    assert!(X86_CPL0_KERNEL_STACK_GUARD_SIZE >= carrick_mmu_core::x86::descriptor_txn::PAGE);
    assert!(
        X86_CPL0_KERNEL_STACK_GUARD_SIZE
            .is_multiple_of(carrick_mmu_core::x86::descriptor_txn::PAGE)
    );
    assert!(
        X86_CPL0_KERNEL_STACK_STRIDE.is_multiple_of(carrick_mmu_core::x86::descriptor_txn::PAGE)
    );
    assert!(X86_CPL0_KERNEL_STACK_SIZE >= EL1_STACK_SIZE);
    // The CPL0 #PF fixup tests CR2 with a mask and 32-bit immediates.
    assert!(X86_CPL0_KERNEL_STACK_STRIDE.is_power_of_two());
    assert!(X86_CPL0_KERNEL_STACK_SLOTS * X86_CPL0_KERNEL_STACK_STRIDE < 1 << 31);
    assert!(
        X86_CPL0_KERNEL_STACKS_GPA + X86_CPL0_KERNEL_STACK_SLOTS * X86_CPL0_KERNEL_STACK_STRIDE
            <= 0xf0_0000
    );
};

/// Guest-physical base of CPL0 `slot`'s unmapped guard page.
pub const fn x86_cpl0_kernel_stack_guard_gpa(slot: usize) -> u64 {
    X86_CPL0_KERNEL_STACKS_GPA + slot as u64 * X86_CPL0_KERNEL_STACK_STRIDE
}

/// Guest-physical end (one past the highest byte) of CPL0 `slot`'s stack.
pub const fn x86_cpl0_kernel_stack_end_gpa(slot: usize) -> u64 {
    x86_cpl0_kernel_stack_guard_gpa(slot) + X86_CPL0_KERNEL_STACK_STRIDE
}

/// Every CPL0 kernel stack guard as a `(va, len)` range of the supervisor
/// direct window, the alias the CPU executes its stack on.
pub fn x86_cpl0_kernel_stack_guards() -> impl Iterator<Item = (u64, u64)> {
    (0..X86_CPL0_KERNEL_STACK_SLOTS as usize).map(|slot| {
        (
            X86_CPL0_DIRECT_VA + x86_cpl0_kernel_stack_guard_gpa(slot),
            X86_CPL0_KERNEL_STACK_GUARD_SIZE,
        )
    })
}
pub const X86_CPL0_REGION_BASE: u64 = 0xffff_ffff_c000_0000;
/// Supervisor-only alias of the original shared descriptor authority.
pub const X86_CPL0_IPC_BASE: u64 = 0xffff_fffc_0000_0000;
pub const X86_CPL0_IPC_POOL_BASE: u64 = X86_CPL0_IPC_BASE + EL1_IPC_DIRECTORY_SPAN;
/// MM-private temporary supervisor copy pair.
pub const X86_CPL0_COW_COPY_BASE: u64 = carrick_mmu_core::x86::copy_window::COW_COPY_WINDOW_BASE;
pub const X86_CPL0_COW_COPY_SIZE: u64 = carrick_mmu_core::x86::copy_window::COW_COPY_WINDOW_LEN;
/// Retained CPL0 root arena reachable through the supervisor direct window.
pub const X86_CPL0_TABLE_ARENA_BYTES: u64 = 448 * 4096;

/// The supervisor alias through which CPL0 reaches a retained page-table
/// frame: frames below the initial extent through the direct window, frames
/// in the initial extent (initial table grants, so the carrier maintenance
/// root) through the initial-extent alias. `None` for an unaligned frame or
/// one whose page is not wholly inside either mapping. The one rule for the
/// guest's root readers and the carrier's admission checks.
pub fn x86_cpl0_table_alias(
    frame: carrick_guest_arch::FrameGpa,
) -> Option<carrick_guest_arch::KernelVa> {
    let gpa = frame.raw();
    if gpa & 4095 != 0 {
        return None;
    }
    let end = gpa.checked_add(4096)?;
    let address = if gpa < carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA {
        if end > X86_CPL0_DIRECT_WINDOW_BYTES {
            return None;
        }
        X86_CPL0_DIRECT_VA.checked_add(gpa)?
    } else {
        let offset = gpa - carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA;
        if offset.checked_add(4096)? > carrick_core_abi::X86_CPL0_INITIAL_EXTENT_MAX_SIZE {
            return None;
        }
        carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA.checked_add(offset)?
    };
    Some(carrick_guest_arch::KernelVa::new(address))
}

/// Size of the EL1 bootstrap metadata allocator arena (9 MiB).
pub const EL1_BOOTSTRAP_METADATA_SIZE: u64 = 0x90_0000;

/// Base guest virtual address of the dynamic metadata grant aperture (64 MiB window).
pub const X86_CPL0_DYNAMIC_METADATA_BASE: u64 = 0xffff_ffff_a000_0000;
pub const EL1_DYNAMIC_METADATA_BASE: u64 = EL1_REGION_BASE + EL1_REGION_SIZE;

const fn disjoint(a: u64, a_size: u64, b: u64, b_size: u64) -> bool {
    a + a_size <= b || b + b_size <= a
}

const _: () = {
    // Every fixed x86 supervisor alias, including the full initial-image
    // capacity, must be disjoint. This is checked at compile time for both
    // guest and host builds so a new map cannot silently replace another PTE.
    const WINDOWS: [(u64, u64); 10] = [
        (
            X86_CPL0_SUPERVISOR_IMAGE_BASE,
            X86_CPL0_SUPERVISOR_IMAGE_SIZE,
        ),
        (X86_CPL0_COW_COPY_BASE, X86_CPL0_COW_COPY_SIZE),
        (X86_CPL0_DIRECT_VA, X86_CPL0_DIRECT_WINDOW_BYTES), // bootstrap direct window
        (X86_CPL0_DYNAMIC_METADATA_BASE, 0x0400_0000),
        (
            X86_CPL0_BOOTSTRAP_METADATA_BASE,
            EL1_BOOTSTRAP_METADATA_SIZE,
        ),
        (0xffff_ffff_b000_0000, 0x100_0000), // progress aliases
        (X86_CPL0_REGION_BASE, EL1_REGION_SIZE),
        (X86_CPL0_IPC_BASE, EL1_IPC_SIZE),
        (0xffff_ffff_d000_0000, 0x1000), // local APIC
        (
            carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA,
            carrick_core_abi::X86_CPL0_INITIAL_EXTENT_MAX_SIZE,
        ),
    ];
    let mut i = 0;
    while i < WINDOWS.len() {
        let mut j = i + 1;
        while j < WINDOWS.len() {
            assert!(disjoint(
                WINDOWS[i].0,
                WINDOWS[i].1,
                WINDOWS[j].0,
                WINDOWS[j].1
            ));
            j += 1;
        }
        i += 1;
    }
};

/// Total size of the dynamic metadata grant aperture (64 MiB).
pub const EL1_DYNAMIC_METADATA_SIZE: u64 = 0x0400_0000;

/// Standard quantum size of a dynamic metadata extent granted by the host (512 KiB).
pub use carrick_core_abi::EL1_DYNAMIC_METADATA_EXTENT_SIZE;

/// Operation code for requesting an extent grant from the host (HVC #6).
pub const METADATA_GRANT_OP_ALLOC: u64 = 1;

/// Operation code for returning an unused extent to the host (HVC #6).
pub const METADATA_GRANT_OP_FREE: u64 = 2;

/// Operation code for physical page-table stock loans and settlements (HVC #6).
pub const GRANT_OP_FORK_STOCK: u64 = 3;

/// Operation code for root container exit notification (HVC #6).
pub const GRANT_OP_ROOT_EXIT: u64 = 4;

/// Operation code for child retirement notification (HVC #6).
pub const GRANT_OP_CHILD_RETIRE: u64 = 5;
/// Physical COW supply selected by an exact-MM native user write.
pub const GRANT_OP_COW_SUPPLY: u64 = 6;
/// Runtime handback of a terminal child's unplaceable parent wait.
pub const GRANT_OP_WAIT_CHANNEL_WAKE: u64 = 7;

/// Failure-only native operation diagnostic. This crossing grants no authority.
pub const GRANT_OP_DIAGNOSTIC: u64 = 8;
/// Kick an excluded, host-owned execution residency on an issued CPU slot.
pub const GRANT_OP_RESIDENCY_KICK: u64 = 9;
/// Drain physical child stock after switching off its retired root.
pub const GRANT_OP_CHILD_RECLAIM: u64 = 10;
/// Consume one authenticated native exec preparation and adopt its physical
/// successor backing for the stopped execution.
pub const GRANT_OP_EXEC_ADOPT: u64 = 11;
/// Settle the exact native-exec predecessor after the ring has switched to
/// the authenticated successor translation and retired the old MM owner.
pub const GRANT_OP_EXEC_SETTLE: u64 = 12;
/// Cancel one authenticated native-exec preparation before adoption. The
/// retained receipt and stopped predecessor MM select exactly one host owner.
pub const GRANT_OP_EXEC_CANCEL: u64 = 13;
/// Read the host-served root's live cwd and root once, for a child it is
/// forking ([`carrick_core_abi::service::RootForkSeed`], #1392). A
/// #1393(a) `RootOnly` crossing: deleted when the root becomes a ring task.
pub const GRANT_OP_ROOT_FORK_SEED: u64 = 14;
/// Ring a ring-owned MM's owed-return settlement doorbell (#1369 slice 3):
/// x1 = MM, x2 = claim word, x3 = claimant slot of the
/// [`carrick_core_abi::ReturnSettlementDoorbell`]; the answer returns in x1
/// to x3 ([`carrick_core_abi::SettlementDoorbellAnswer::to_words`]).
/// A physical-service doorbell, never a syscall crossing.
pub const GRANT_OP_RETURN_SETTLE: u64 = 15;

/// Bounded debug rendering of a typed refusal, retained on the stopped EL1 stack.
#[repr(C, align(64))]
pub struct NativeDiagnostic {
    bytes: [u8; 256],
    len: u32,
}

impl Default for NativeDiagnostic {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeDiagnostic {
    pub const fn new() -> Self {
        Self {
            bytes: [0; 256],
            len: 0,
        }
    }

    pub fn message(&self) -> Option<&str> {
        core::str::from_utf8(self.bytes.get(..self.len as usize)?).ok()
    }
}

impl core::fmt::Write for NativeDiagnostic {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let start = self.len as usize;
        let end = start.checked_add(text.len()).ok_or(core::fmt::Error)?;
        let destination = self.bytes.get_mut(start..end).ok_or(core::fmt::Error)?;
        destination.copy_from_slice(text.as_bytes());
        self.len = end as u32;
        Ok(())
    }
}

#[cfg(test)]
mod native_diagnostic_tests {
    use super::NativeDiagnostic;
    use core::fmt::Write;

    #[test]
    fn diagnostic_is_bounded_and_rejects_malformed_wire_text() {
        let mut record = NativeDiagnostic::new();
        assert!(record.write_str(&"x".repeat(256)).is_ok());
        assert!(record.write_str("y").is_err());
        assert_eq!(record.message().map(str::len), Some(256));
        record.len = 257;
        assert_eq!(record.message(), None);
        record.len = 1;
        record.bytes[0] = 0xff;
        assert_eq!(record.message(), None);
    }
}

/// Metadata grant hypercall outcome: successful extent allocation or return.
pub const METADATA_GRANT_SUCCESS: u64 = 0;

/// Metadata grant hypercall outcome: host denied allocation request.
pub const METADATA_GRANT_ERR_DENIED: u64 = 1;

/// Metadata grant hypercall outcome: invalid arguments or parameters.
pub const METADATA_GRANT_ERR_INVALID: u64 = 2;

/// Metadata grant hypercall outcome: extent not found in active grant registry.
pub const METADATA_GRANT_ERR_NOT_FOUND: u64 = 3;

/// Metadata grant hypercall outcome: extent overlaps existing allocation or region.
pub const METADATA_GRANT_ERR_OVERLAP: u64 = 4;

/// Metadata grant hypercall outcome: extent alignment violation.
pub const METADATA_GRANT_ERR_ALIGNMENT: u64 = 5;

/// COW supply hypercall outcome: the MM is a native (ring-forked) child,
/// whose copy-on-write pages the native fault service supplies at a service
/// boundary, as it does the child's own writes. The host supplied nothing;
/// the caller retains its copy and submits the published selection (#2976).
pub const METADATA_GRANT_ERR_NATIVE_SERVICE: u64 = 6;

// The guest-facing control syscall constants live in the dependency-free
// leaf crate that signed fixtures build against (#891); this crate re-exports
// them so host and EL1 code keep one spelling. The assertions pin the ABI
// values every published fixture executable has baked in.
pub use carrick_el1_control_abi::{METADATA_GRANT_PENDING, SYS_CARRICK_EL1_CONTROL};
const _: () = assert!(METADATA_GRANT_PENDING == u64::MAX - 1);
const _: () = assert!(SYS_CARRICK_EL1_CONTROL == 0xCA88_0001);

/// Byte offset of the EL1 kernel heap within the region.
pub const EL1_HEAP_OFFSET: u64 = EL1_BOOTSTRAP_METADATA_OFFSET + EL1_BOOTSTRAP_METADATA_SIZE;

/// Base guest virtual address of the EL1 kernel heap.
pub const EL1_HEAP_BASE: u64 = EL1_REGION_BASE + EL1_HEAP_OFFSET;

/// Size of the fixed-table heap, from bootstrap metadata to the region end.
pub const EL1_HEAP_SIZE: u64 = EL1_REGION_SIZE - EL1_HEAP_OFFSET;

/// Guest VA/IPA of the shared IPC window (kernel-only, identity mapped).
/// The host's IPC authority owns the memory (directory and pool, two host
/// allocations); the runtime maps the directory at [`EL1_IPC_BASE`] and the
/// pool at [`EL1_IPC_POOL_BASE`]. EL1 attaches only once the directory is
/// published, so an unmapped or unpublished window fails closed.
pub const EL1_IPC_BASE: u64 = EL1_DYNAMIC_METADATA_BASE + EL1_DYNAMIC_METADATA_SIZE;
/// IPA span reserved for the directory mapping: the fixed directory head
/// and the reservations of its elastic stores
/// ([`ipc::IPC_DIRECTORY_BYTES`] must fit). Address space only: the host
/// commits a store's pages as it publishes segments.
pub const EL1_IPC_DIRECTORY_SPAN: u64 = 0x800_0000;
/// Guest VA/IPA of the IPC byte pool.
pub const EL1_IPC_POOL_BASE: u64 = EL1_IPC_BASE + EL1_IPC_DIRECTORY_SPAN;
/// Length of the IPC byte pool (the authority's pool is exactly this long):
/// descriptor-table extents and the rings of pipes that hold (or held)
/// data; a pipe's ring is allocated at its first write.
pub const EL1_IPC_POOL_SPAN: u64 = 0x2000_0000;
/// The whole kernel-only IPC window.
pub const EL1_IPC_SIZE: u64 = EL1_IPC_DIRECTORY_SPAN + EL1_IPC_POOL_SPAN;
/// Offset, within the EL1 region, of the [`ipc_tables::IpcTableMap`]
/// (region memory the carrier owns, so it exists before any IPC authority).
pub const EL1_IPC_TABLE_MAP_OFFSET: u64 = EL1_OPEN_FILE_TABLE_OFFSET + EL1_OPEN_FILE_TABLE_SIZE;

const _: () = assert!(ipc::IPC_DIRECTORY_BYTES as u64 <= EL1_IPC_DIRECTORY_SPAN);
const _: () = assert!(
    EL1_IPC_TABLE_MAP_OFFSET + core::mem::size_of::<ipc_tables::IpcTableMap>() as u64
        <= EL1_CACHE_OFFSET
);
const _: () = assert!(EL1_IPC_TABLE_MAP_OFFSET.is_multiple_of(64));
const _: () = assert!(EL1_IPC_BASE.is_multiple_of(0x20_0000));
const _: () = assert!(EL1_IPC_POOL_BASE.is_multiple_of(0x20_0000));
const _: () = assert!(EL1_IPC_BASE + EL1_IPC_SIZE <= 0x2D_4000_0000);

/// Byte offset of the object table within the region (at start of heap).
pub const EL1_OBJECT_TABLE_OFFSET: u64 = EL1_HEAP_OFFSET;

/// Base guest virtual address of the object table.
pub const EL1_OBJECT_TABLE_BASE: u64 = EL1_REGION_BASE + EL1_OBJECT_TABLE_OFFSET;

/// Size of the object table area (64 KiB).
pub const EL1_OBJECT_TABLE_SIZE: u64 = 0x1_0000;

/// Byte offset of the fd map within the region.
pub const EL1_FD_MAP_OFFSET: u64 = EL1_OBJECT_TABLE_OFFSET + EL1_OBJECT_TABLE_SIZE;

/// Base guest virtual address of the fd map.
pub const EL1_FD_MAP_BASE: u64 = EL1_REGION_BASE + EL1_FD_MAP_OFFSET;

/// Size of the fd map area (64 KiB).
pub const EL1_FD_MAP_SIZE: u64 = 0x1_0000;

/// Offset of the in-zone open-file table (one record per open description of
/// an in-zone inode), right after the fd map.
pub const EL1_OPEN_FILE_TABLE_OFFSET: u64 = EL1_FD_MAP_OFFSET + EL1_FD_MAP_SIZE;

/// Guest virtual base of the in-zone open-file table.
pub const EL1_OPEN_FILE_TABLE_BASE: u64 = EL1_REGION_BASE + EL1_OPEN_FILE_TABLE_OFFSET;

/// Size of the in-zone open-file table.
pub const EL1_OPEN_FILE_TABLE_SIZE: u64 = 0x1_0000;

/// Maximum open-file records (open descriptions of in-zone inodes).
pub const MAX_ZONE_OPEN_FILES: usize = 512;

/// Dedicated supervisor crossing for host-bound poll readiness. It is not a
/// Linux syscall number and cannot alias an allowed guest forward.
pub struct HostReadinessCrossing;

/// Result carried beside the x86 CPL0 fault record, before the carrier
/// applies the unresolved-fault policy.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum X86FaultDisposition {
    PolicyDeclined,
}

impl X86FaultDisposition {
    pub const fn raw(self) -> u64 {
        match self {
            Self::PolicyDeclined => 6,
        }
    }

    pub const fn from_raw(raw: u64) -> Option<Self> {
        match raw {
            6 => Some(Self::PolicyDeclined),
            _ => None,
        }
    }
}

/// Millisecond timeout carried by the private readiness request. Negative
/// values mean no deadline, matching Linux `poll`.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct HostReadinessTimeout(i32);

impl HostReadinessTimeout {
    pub const fn from_wire(raw: u64) -> Option<Self> {
        let millis = raw as i32;
        if millis as i64 as u64 == raw {
            Some(Self(millis))
        } else {
            None
        }
    }

    pub const fn millis(self) -> i32 {
        self.0
    }
}

impl HostReadinessCrossing {
    pub const NUMBER: u64 = u64::MAX - 0x100;
    pub const MASK_NONE: u64 = 0;
    pub const MASK_REPLACE: u64 = 1;
    /// `SYSCALL` captures the user return PC in RCX before EL1 writes this
    /// supervisor-only tag. The adapter restores RCX before returning.
    pub const FRAME_TAG: u64 = u64::MAX - 1;

    pub const fn is_crossing(tag: u64) -> bool {
        tag == Self::FRAME_TAG
    }
}

/// One host-bound description in a readiness request. The guest file owner
/// supplies `host_fd`; the carrier fills `revents` without changing identity
/// or interest. `poll_index` keeps duplicate guest entries independent.
#[repr(C)]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct HostReadinessEntry {
    pub binding: HostObjectBinding,
    pub events: i16,
    pub revents: i16,
    pub poll_index: u32,
}

/// Typed write of an in-ring descriptor's host-bound object. The object id
/// travels in RDI, byte address in RSI, length in RDX; the saved native frame
/// is restored by the guest after this synchronous crossing completes.
pub struct HostObjectWriteCrossing;
impl HostObjectWriteCrossing {
    pub const NUMBER: u64 = 0x4341_5252_574f_424a;
    pub const FRAME_TAG: u64 = 0x574f_424a_4543_5431;
}

/// Synchronous transport of the existing ring-owned host-file record.
/// RDI is retained kernel storage, RSI its checked byte length. The carrier
/// authenticates supervisor storage before parsing; user pointers confer no authority.
pub struct HostFileCrossing;
impl HostFileCrossing {
    pub const NUMBER: u64 = 0x4341_5252_4846_494c;
    pub const FRAME_TAG: u64 = 0x484f_5354_4649_4c45;
}

/// Synchronous x86 CPL0 transport of one bounded ring-owned clock-resource
/// record (`carrick_core_abi::clock`). RDI is retained supervisor storage, RSI
/// its exact `CLOCK_RECORD_BYTES` length. User pointers never cross this port.
pub struct ClockResourceCrossing;
impl ClockResourceCrossing {
    pub const NUMBER: u64 = 0x4341_5252_434c_4b52;
    pub const FRAME_TAG: u64 = 0x434c_4f43_4b52_4553;
}

/// Last guest reference to one host object description. RDI carries the
/// binding, RSI the description handle, RDX its incarnation.
pub struct HostObjectReleaseCrossing;
impl HostObjectReleaseCrossing {
    pub const NUMBER: u64 = 0x4341_5252_5245_4c53;
    pub const FRAME_TAG: u64 = 0x5245_4c45_4153_4531;
}

const _: () = assert!(core::mem::size_of::<HostReadinessEntry>() == 12);

/// Byte offset of the file page cache arena within the region.
pub const EL1_CACHE_OFFSET: u64 = EL1_HEAP_OFFSET + 0x10_0000; // 1 MiB into heap

/// Base guest virtual address of the file page cache arena.
pub const EL1_CACHE_BASE: u64 = EL1_REGION_BASE + EL1_CACHE_OFFSET;

/// Size of the file page cache arena (32 MiB).
pub const EL1_CACHE_SIZE: u64 = (MAX_DELEGATED_FILES as u64) * DELEGATED_FILE_MAX_SIZE;

/// GIC INTID of the kick a vCPU owes at its next EL0 boundary: an SGI the
/// HVF host makes pending in the vCPU's redistributor when a host kick stops
/// the vCPU inside Carrick's EL1 code (EL1 plan 1a).
pub const GIC_KICK_INTID: u32 = 15;
/// GIC INTID of the EL1 virtual timer (Hypervisor.framework
/// `HV_GIC_INT_EL1_VIRTUAL_TIMER`, checked at every GIC creation).
pub const GIC_VTIMER_INTID: u32 = 27;
/// What `ICC_IAR1_EL1` returns when no interrupt is pending.
pub const GIC_SPURIOUS_INTID: u32 = 1023;
/// GIC INTID of the reschedule SGI one vCPU's EL1 sends another when it
/// queues a thread there (EL1 plan 1c): it ends the target's WFI, or makes
/// a running target look at its run queue.
pub const GIC_RESCHED_INTID: u32 = 14;
/// GIC priority of the virtual timer PPI. Lower values are higher priority:
/// the timer outranks a reschedule, which outranks the kick. EL1
/// acknowledges by polling with IRQs masked, so the order only decides
/// which of several pending interrupts it sees first. Every carrier's
/// redistributor bring-up programs these.
pub const GIC_VTIMER_PRIORITY: u8 = 0x80;
/// GIC priority of the reschedule SGI ([`GIC_VTIMER_PRIORITY`]).
pub const GIC_RESCHED_PRIORITY: u8 = 0x90;
/// GIC priority of the kick SGI ([`GIC_VTIMER_PRIORITY`]).
pub const GIC_KICK_PRIORITY: u8 = 0xa0;
/// `ICC_PMR_EL1` every carrier programs: every Carrick priority passes.
pub const GIC_PRIORITY_MASK: u8 = 0xf0;

/// Magic bytes at offset 0 of the EL1 image header: `CEL1`.
pub const IMAGE_MAGIC: [u8; 4] = *b"CEL1";

/// Current version of the EL1 image format. Version 2 adds the ABI layout
/// hash ([`ImageHeader::abi_hash_offset`]). Version 3 admits the retained
/// forwarded-interruption ordinal in `CurrentTask`.
pub const IMAGE_VERSION: u32 = 3;

/// Why an EL1 image cannot be used with this host.
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum ImageAbiError {
    /// No complete header, or the wrong magic.
    NotAnImage,
    /// An image format this host does not read.
    Version { found: u32 },
    /// The hash offset lies outside the image.
    HashOutOfBounds,
    /// The image was built against a different layout of the shared records.
    LayoutMismatch { expected: u64, found: u64 },
}

/// Check that `image` was built against this crate's shared-record layout
/// (a stale image once served nothing, silently).
pub fn check_image_abi(image: &[u8]) -> Result<ImageHeader, ImageAbiError> {
    let header = ImageHeader::read_from_prefix(image).ok_or(ImageAbiError::NotAnImage)?;
    if header.magic != IMAGE_MAGIC {
        return Err(ImageAbiError::NotAnImage);
    }
    if header.version != IMAGE_VERSION {
        return Err(ImageAbiError::Version {
            found: header.version,
        });
    }
    let at = usize::try_from(header.abi_hash_offset).map_err(|_| ImageAbiError::HashOutOfBounds)?;
    let bytes = image
        .get(at..at.checked_add(8).ok_or(ImageAbiError::HashOutOfBounds)?)
        .ok_or(ImageAbiError::HashOutOfBounds)?;
    let mut word = [0u8; 8];
    word.copy_from_slice(bytes);
    let found = u64::from_le_bytes(word);
    if found != EL1_ABI_LAYOUT_HASH {
        return Err(ImageAbiError::LayoutMismatch {
            expected: EL1_ABI_LAYOUT_HASH,
            found,
        });
    }
    Ok(header)
}

/// FNV-1a over the layout facts both sides depend on: every shared record's
/// size, alignment and field offsets, and the region layout. Computed at
/// compile time; the EL1 image embeds its copy and the host refuses an image
/// whose copy differs.
pub const EL1_ABI_LAYOUT_HASH: u64 = image_layout_hash(ipc::IPC_LAYOUT_HASH);

// Shared in place by a CPL0 host and image (#3680): every top-level field
// offset joins the CPL0 image's admitted layout identity.
carrick_core_abi::shared_layout!(CurrentTask {
    execution,
    linux,
    mm,
    metadata,
    root_generation,
    service_notice,
    host_loaded,
    forwarded_interrupted_ordinal,
    _reserved,
});
carrick_core_abi::shared_layout!(Counters {
    served,
    forwarded,
    irq_taken,
    fault_taken,
    exit_reasons,
    ipc_leaves,
    lifecycle_declines,
    anonymous_leaves,
    refused,
    refused_child,
    venue_refused,
    venue_refused_child,
    copy_refusals,
    copy_refusal_slots,
    syscall_frames,
    syscall_frame_slots,
    fault_parks_on_probed_cause,
    process_entries,
    ipc_waits,
    capacity,
});

const fn image_layout_hash(ipc_layout_hash: u64) -> u64 {
    image_layout_hash_with(
        ipc_layout_hash,
        ZoneTables::process_alarm_offset() as u64,
        &carrick_sched_core::PROCESS_ALARM_WORD_LAYOUT_FACTS,
        &FRAME_GRANT_RESIDENCY_INDEX_LAYOUT_FACTS,
    )
}

/// [`image_layout_hash`] over the given facts for the records that fit in
/// existing padding, so a test can perturb each one and see the hash move.
const fn image_layout_hash_with(
    ipc_layout_hash: u64,
    process_alarm_offset: u64,
    process_alarm_facts: &[u64; 4],
    residency_index_facts: &[u64; 12],
) -> u64 {
    let facts: &[u64] = &[
        // Keep the ARM EL1 layout hash stable across x86-only boot-header bumps (was X86_INITIAL_BOOT_VERSION = 8).
        8,
        EL1_REGION_BASE,
        EL1_REGION_SIZE,
        EL1_IMAGE_SIZE.raw(),
        EL1_COUNTERS_OFFSET,
        EL1_SERVICE_COPY_TABLE_OFFSET,
        core::mem::size_of::<ServiceCopyTable>() as u64,
        EL1_SERVICE_COPY_BASE,
        EL1_SERVICE_COPY_SIZE,
        EL1_CARRIER_MAINT_ROOT_BASE,
        EL1_CARRIER_MAINT_ROOT_SIZE,
        EL1_RESERVATIONS_OFFSET,
        EL1_RESERVATIONS_END,
        RESERVATION_PROTOCOL_VERSION,
        SIGNAL_INGRESS_PROTOCOL,
        core::mem::size_of::<ExternalSignalRecord>() as u64,
        core::mem::align_of::<ExternalSignalRecord>() as u64,
        core::mem::size_of::<SharedSignalIngressQueue>() as u64,
        core::mem::align_of::<SharedSignalIngressQueue>() as u64,
        signal_ingress_offsets_hash(),
        EL1_SIGNAL_INGRESS_OFFSET,
        EL1_SIGNAL_INGRESS_RESERVED_SIZE,
        SIGNAL_INGRESS_CAPACITY as u64,
        MM_PORTAL_PROTOCOL,
        MM_TRANSFER_LAYOUT_HASH,
        mm_portal_fork::FORK_WAIT_COMPLETED,
        MM_PORTAL_BIND_ESR,
        MM_PORTAL_SELECT_ESR,
        MM_PORTAL_SERVICE_ESR,
        MM_PORTAL_GRANT_ESR,
        MM_PORTAL_MAINTENANCE_ESR,
        core::mem::size_of::<PortalGrantSlot>() as u64,
        core::mem::size_of::<carrick_core_abi::PortalExecutableSlot>() as u64,
        core::mem::size_of::<carrick_core_abi::PortalExecutablePublication>() as u64,
        MM_PORTAL_MAX_BYTES,
        EL1_MM_PORTAL_OFFSET,
        core::mem::size_of::<PortalTransferSlot>() as u64,
        core::mem::size_of::<MmPortalSlots>() as u64,
        core::mem::align_of::<MmPortalSlots>() as u64,
        core::mem::size_of::<ReservationRequest>() as u64,
        core::mem::size_of::<ReservationCompletion>() as u64,
        ReservationNodeFlags::ATTRIBUTES.bits() as u64,
        EL1_STACKS_OFFSET,
        EL1_STACK_SIZE,
        EL1_STACK_GUARD_SIZE,
        EL1_STACK_STRIDE,
        EL1_STACK_GUARD_TABLES_OFFSET,
        EL1_CURRENT_TASKS_OFFSET,
        EL1_METADATA_MAILBOX_OFFSET,
        EL1_FRAME_GRANT_MAILBOX_OFFSET,
        EL1_FRAME_GRANT_RESIDENCY_OFFSET,
        FRAME_GRANT_RESIDENCY_SLOTS as u64,
        EL1_FRAME_GRANT_TARGET_SIZE,
        EL1_BOOTSTRAP_METADATA_OFFSET,
        EL1_BOOTSTRAP_METADATA_SIZE,
        EL1_DYNAMIC_METADATA_BASE,
        EL1_DYNAMIC_METADATA_SIZE,
        METADATA_GRANT_OP_ALLOC,
        METADATA_GRANT_OP_FREE,
        SYS_CARRICK_EL1_CONTROL,
        EL1_OBJECT_TABLE_OFFSET,
        EL1_FD_MAP_OFFSET,
        EL1_OPEN_FILE_TABLE_OFFSET,
        OPEN_REFERENCE_PENDING_OFFSET,
        core::mem::size_of::<OpenReferencePending>() as u64,
        FdMapSlot::HOST_VIEW as u64,
        EL1_FILE_REGION_HEADER_OFFSET,
        core::mem::size_of::<FileRegionBinding>() as u64,
        EL1_CACHE_OFFSET,
        EL1_INOTIFY_TABLE_OFFSET,
        EL1_NAME_CACHE_OFFSET,
        EL1_IPC_BASE,
        EL1_IPC_DIRECTORY_SPAN,
        EL1_IPC_POOL_BASE,
        EL1_IPC_POOL_SPAN,
        EL1_IPC_TABLE_MAP_OFFSET,
        ipc_layout_hash,
        core::mem::size_of::<ipc_tables::IpcTableMap>() as u64,
        ipc_tables::RETIREMENT_OWNER_OFFSET,
        ipc_tables::RETIREMENT_PROTOCOL_VERSION,
        MAX_DELEGATED_FILES as u64,
        MAX_ZONE_OPEN_FILES as u64,
        MAX_DELEGATED_INOTIFY as u64,
        MAX_DELEGATED_WATCHES as u64,
        MAX_DELEGATED_MARKS_PER_FILE as u64,
        FD_MAP_CAPACITY as u64,
        DELEGATED_FILE_MAX_SIZE,
        DELEGATED_PAGE_SIZE,
        INOTIFY_QUEUE_BYTES as u64,
        FD_HANDLE_INOTIFY_TAG as u64,
        core::mem::size_of::<TrapFrame>() as u64,
        core::mem::size_of::<Counters>() as u64,
        core::mem::offset_of!(Counters, irq_taken) as u64,
        core::mem::offset_of!(Counters, fault_taken) as u64,
        core::mem::offset_of!(Counters, ipc_leaves) as u64,
        core::mem::offset_of!(Counters, anonymous_leaves) as u64,
        core::mem::offset_of!(Counters, refused) as u64,
        core::mem::offset_of!(Counters, capacity) as u64,
        core::mem::size_of::<CurrentTask>() as u64,
        core::mem::offset_of!(CurrentTask, linux.file_table) as u64,
        (core::mem::offset_of!(CurrentTask, linux) + LinuxTaskState::PENDING_HOST_WORK_OFFSET)
            as u64,
        (core::mem::offset_of!(CurrentTask, linux) + LinuxTaskState::SERVED_WITH_WORK_OFFSET)
            as u64,
        core::mem::offset_of!(CurrentTask, mm.key) as u64,
        core::mem::offset_of!(CurrentTask, mm.thread_generation) as u64,
        core::mem::offset_of!(CurrentTask, metadata.lifecycle_page) as u64,
        core::mem::offset_of!(CurrentTask, metadata.control_slot) as u64,
        core::mem::offset_of!(CurrentTask, root_generation) as u64,
        core::mem::offset_of!(CurrentTask, service_notice) as u64,
        core::mem::offset_of!(CurrentTask, forwarded_interrupted_ordinal) as u64,
        carrick_core_abi::service::NATIVE_SERVICE_PROTOCOL,
        core::mem::size_of::<carrick_core_abi::service::ServiceNotice>() as u64,
        core::mem::size_of::<carrick_core_abi::service::ServiceCell>() as u64,
        core::mem::size_of::<MetadataGrantMailbox>() as u64,
        core::mem::align_of::<MetadataGrantMailbox>() as u64,
        core::mem::offset_of!(MetadataGrantMailbox, request_generation) as u64,
        carrick_sched_core::object_wait::OBJECT_WAIT_QUEUES as u64,
        FRAME_GRANT_PROTOCOL_VERSION,
        core::mem::size_of::<FrameGrantMailbox>() as u64,
        core::mem::align_of::<FrameGrantMailbox>() as u64,
        core::mem::size_of::<FrameGrantMailboxes>() as u64,
        core::mem::align_of::<FrameGrantMailboxes>() as u64,
        FrameGrantMailboxes::PENDING_OFFSET as u64,
        FRAME_GRANT_PENDING_WORDS as u64,
        FrameGrantMailbox::STATE_OFFSET as u64,
        FrameGrantMailbox::STATUS_OFFSET as u64,
        FrameGrantMailbox::MM_KEY_OFFSET as u64,
        FrameGrantMailbox::RESERVATION_INCARNATION_OFFSET as u64,
        FrameGrantMailbox::REQUEST_GENERATION_OFFSET as u64,
        FrameGrantMailbox::FAULT_VA_OFFSET as u64,
        FrameGrantMailbox::REQUESTED_LEN_OFFSET as u64,
        FrameGrantMailbox::ACCESS_OFFSET as u64,
        FrameGrantMailbox::SEMANTIC_BASE_OFFSET as u64,
        FrameGrantMailbox::PHYSICAL_IPA_OFFSET as u64,
        FrameGrantMailbox::GRANTED_LEN_OFFSET as u64,
        FrameGrantMailbox::PERMISSIONS_OFFSET as u64,
        FrameGrantMailbox::FRAME_ID_OFFSET as u64,
        FrameGrantMailbox::MAPPING_ID_OFFSET as u64,
        FrameGrantMailbox::OWNER_GENERATION_OFFSET as u64,
        FrameGrantMailbox::INVENTORY_REVISION_OFFSET as u64,
        core::mem::size_of::<FrameGrantResidencyRecord>() as u64,
        core::mem::align_of::<FrameGrantResidencyRecord>() as u64,
        core::mem::size_of::<FrameGrantResidencyTable>() as u64,
        FrameGrantResidencyRecord::COMMITTED_OFFSET as u64,
        FrameGrantResidencyRecord::TRANSFER_PINS_OFFSET as u64,
        TRANSFER_PIN_RETIRED,
        EL1_ZONE_OFFSET,
        carrick_sched_core::CLAIM_WORD_PROTOCOL,
        carrick_sched_core::affinity_source::AFFINITY_SOURCE_PROTOCOL,
        core::mem::size_of::<carrick_sched_core::AffinitySource>() as u64,
        core::mem::align_of::<carrick_sched_core::AffinitySource>() as u64,
        carrick_sched_core::HOST_REQUEST_PROTOCOL,
        HOST_WORK_PROTOCOL,
        carrick_sched_core::TIMER_INDEX_PROTOCOL,
        carrick_sched_core::process::identity_allocator::SERIAL_ISSUER_PROTOCOL,
        carrick_sched_core::process::identity_allocator::NAMESPACE_TABLE_PROTOCOL,
        core::mem::size_of::<carrick_sched_core::process::identity_allocator::NamespaceTable>()
            as u64,
        ZoneTables::namespace_offset() as u64,
        core::mem::size_of::<carrick_sched_core::process::identity_allocator::SerialIssuerWord>()
            as u64,
        core::mem::align_of::<carrick_sched_core::process::identity_allocator::SerialIssuerWord>()
            as u64,
        ZoneTables::serial_issuer_offset() as u64,
        ZoneTables::mm_issuer_offset() as u64,
        core::mem::size_of::<carrick_sched_core::process::identity_allocator::MmIssuerWord>()
            as u64,
        core::mem::align_of::<carrick_sched_core::process::identity_allocator::MmIssuerWord>()
            as u64,
        carrick_sched_core::Claim::OnCpuRequested {
            slot: SlotId::new(0),
            seq: 0,
        }
        .encode(),
        // Claim protocol semantics participate even when record layout is
        // unchanged: older images must not decode a transfer as Free.
        carrick_sched_core::Claim::Transferring {
            seq: 0,
            cancelled: false,
            host_requested: false,
        }
        .encode(),
        carrick_sched_core::Claim::Transferring {
            seq: 0,
            cancelled: false,
            host_requested: true,
        }
        .encode(),
        carrick_sched_core::Claim::Transferring {
            seq: 0,
            cancelled: true,
            host_requested: false,
        }
        .encode(),
        carrick_sched_core::object_wait::OBJECT_WAIT_LAYOUT_HASH,
        core::mem::size_of::<ZoneTables>() as u64,
        ZoneTables::carrier_capabilities_offset() as u64,
        process_alarm_offset,
        core::mem::align_of::<ZoneTables>() as u64,
        core::mem::size_of::<ZoneRecord>() as u64,
        core::mem::size_of::<carrick_sched_core::ZoneSlot>() as u64,
        GIC_RESCHED_INTID as u64,
        GIC_KICK_INTID as u64,
        GIC_VTIMER_INTID as u64,
        core::mem::size_of::<ThreadCtx>() as u64,
        carrick_sched_core::THREAD_CTX_V_OFFSET as u64,
        carrick_sched_core::THREAD_CTX_FPSR_OFFSET as u64,
        carrick_sched_core::ZONE_RECORDS as u64,
        carrick_sched_core::ZONE_ENTRIES as u64,
        carrick_sched_core::ZONE_BUCKETS as u64,
        carrick_sched_core::ZONE_SLOTS as u64,
        carrick_sched_core::ZONE_SLOT_WORDS as u64,
        core::mem::size_of::<carrick_sched_core::ZoneCounters>() as u64,
        core::mem::offset_of!(ZoneTables, occupancy) as u64,
        core::mem::offset_of!(ZoneTables, spaces) as u64,
        core::mem::size_of::<carrick_sched_core::Occupancy>() as u64,
        core::mem::size_of::<carrick_sched_core::AddressSpaces>() as u64,
        core::mem::size_of::<carrick_sched_core::spaces::SpaceEntry>() as u64,
        carrick_sched_core::SPACE_ENTRY_ACTIVE_EDITOR_OFFSET as u64,
        carrick_sched_core::EDITOR_WORD_LAYOUT_VERSION,
        carrick_sched_core::EDITOR_WORD_LAYOUT_HASH,
        core::mem::offset_of!(carrick_sched_core::spaces::SpaceEntry, mmap_next) as u64,
        core::mem::offset_of!(carrick_sched_core::spaces::SpaceEntry, brk_current) as u64,
        carrick_sched_core::ADDRESS_SPACES as u64,
        carrick_sched_core::EXECUTION_SLOTS as u64,
        carrick_sched_core::GATE_CLOSED,
        EL1_STACK_SLOTS,
        core::mem::size_of::<FdMapSlot>() as u64,
        FD_MAP_MUTATION_LOCK_OFFSET as u64,
        core::mem::offset_of!(FdMapSlot, handle) as u64,
        core::mem::offset_of!(FdMapSlot, incarnation) as u64,
        core::mem::size_of::<DelegatedFile>() as u64,
        core::mem::align_of::<DelegatedFile>() as u64,
        core::mem::offset_of!(DelegatedFile, size) as u64,
        core::mem::offset_of!(DelegatedFile, dirty_mask) as u64,
        core::mem::offset_of!(DelegatedFile, notification_generation) as u64,
        core::mem::offset_of!(DelegatedFile, host_recall_generation) as u64,
        core::mem::offset_of!(DelegatedFile, host_recall_owed) as u64,
        core::mem::offset_of!(DelegatedFile, marks) as u64,
        core::mem::size_of::<DelegatedOpenFile>() as u64,
        core::mem::offset_of!(DelegatedOpenFile, inode_handle) as u64,
        core::mem::offset_of!(DelegatedOpenFile, host_fd) as u64,
        core::mem::offset_of!(DelegatedOpenFile, inode_generation) as u64,
        core::mem::offset_of!(DelegatedOpenFile, offset) as u64,
        core::mem::offset_of!(DelegatedOpenFile, lifetime) as u64,
        core::mem::size_of::<DelegatedMark>() as u64,
        core::mem::size_of::<DelegatedWatch>() as u64,
        core::mem::size_of::<DelegatedInotify>() as u64,
        core::mem::offset_of!(DelegatedInotify, queued_bytes) as u64,
        core::mem::offset_of!(DelegatedInotify, host_observed) as u64,
        core::mem::offset_of!(DelegatedInotify, wake_owed) as u64,
        core::mem::offset_of!(DelegatedInotify, watches) as u64,
        core::mem::offset_of!(DelegatedInotify, queue) as u64,
        core::mem::size_of::<InotifyNameCache>() as u64,
        core::mem::offset_of!(InotifyNameCacheEntry, seq) as u64,
        core::mem::offset_of!(InotifyNameCacheEntry, path_bytes) as u64,
    ];
    hash_layout_facts(&[
        facts,
        &DESCRIPTOR_TXN_LAYOUT_FACTS,
        &COW_GRANT_LAYOUT_FACTS,
        &THREAD_LIFECYCLE_LAYOUT_FACTS,
        &carrick_core_abi::carrier_capabilities::CARRIER_CAPABILITIES_LAYOUT_FACTS,
        &carrick_sched_core::CARRIER_CAPABILITIES_SLOT_LAYOUT_FACTS,
        process_alarm_facts,
        &carrick_core_abi::carrier_capabilities::ROOT_IDENTITY_LAYOUT_FACTS,
        residency_index_facts,
        &EL1_ABI_BOUNDARY_FACTS,
    ])
}

#[cfg(not(feature = "loom"))]
const _: () = {
    const fn eq_words<const N: usize>(actual: &[u64; N], expected: &[u64; N]) -> bool {
        let mut i = 0;
        while i < N {
            if actual[i] != expected[i] {
                return false;
            }
            i += 1;
        }
        true
    }
    assert!(eq_words(
        &carrick_core_abi::carrier_capabilities::CARRIER_CAPABILITIES_LAYOUT_FACTS,
        &[
            2, 24, 8, 0, 1, 4, 8, 16, 17, 18, 19, 20, 21, 22, 23, 1, 2, 3, 1, 2, 1, 2, 1, 2, 1, 2,
            1, 2, 1, 2, 1, 2, 1, 2
        ],
    ));
    assert!(eq_words(
        &carrick_sched_core::CARRIER_CAPABILITIES_SLOT_LAYOUT_FACTS,
        &[2, 32, 8, 0, 8, 16, 24],
    ));
    assert!(eq_words(
        &carrick_sched_core::PROCESS_ALARM_WORD_LAYOUT_FACTS,
        &[16, 8, 0, 8],
    ));
    assert!(ZoneTables::process_alarm_offset() == ZoneTables::carrier_capabilities_offset() + 32);
    assert!(eq_words(
        &carrick_core_abi::carrier_capabilities::ROOT_IDENTITY_LAYOUT_FACTS,
        &[1, 8, 4, 0, 4],
    ));
    assert!(eq_words(
        &FRAME_GRANT_RESIDENCY_INDEX_LAYOUT_FACTS,
        &EL1_PINNED_RESIDENCY_INDEX_LAYOUT_FACTS,
    ));
    assert!(FRAME_GRANT_PROTOCOL_VERSION == 6);
    assert!(core::mem::size_of::<FrameGrantResidencyRecord>() == 192);
};

/// The residency segment index's layout as this image ABI pins it
/// literally (#3855): `index` at 144, `class_rows` at 152, sixteen 4-bit
/// counters per word (65,536 per segment) saturating at 15, ten size
/// classes, and the chain-counter hash.
#[cfg(not(feature = "loom"))]
const EL1_PINNED_RESIDENCY_INDEX_LAYOUT_FACTS: [u64; 12] = [
    144,
    152,
    4,
    65_536,
    15,
    10,
    0xd6e8_feb8_6659_fd93,
    0xa076_1d64_78bd_642f,
    0xe703_7ed1_a0b4_28db,
    0x9e37_79b9_7f4a_7c15,
    32,
    29,
];

/// Host/image protocol facts no record layout shows: encodings, reply
/// states and crossing ports whose meaning one side must share with the
/// other. Hashed into [`EL1_ABI_LAYOUT_HASH`], so a host and an image that
/// disagree on any of them refuse each other at boot.
pub const EL1_ABI_BOUNDARY_FACTS: [u64; 12] = [
    EL1_APERTURE_CONTROL_OFFSET,
    core::mem::size_of::<ApertureControl>() as u64,
    core::mem::align_of::<ApertureControl>() as u64,
    core::mem::offset_of!(ApertureControl, control) as u64,
    APERTURE_CONTROL_ARM_RING_FIRST_OPT_OUT,
    2,                          // control encoding: zero is strict; bit 3 opts out.
    SERVED_FORWARD_WORK as u64, // effect-free retry differs from an owed commit.
    PortalGrantSlot::PREPARED_SELECTION_STATE,
    // The table supply (#3017, #3030): a fault refused for capacity, a
    // fault parked on the reservation pool, the space-retired crossing,
    // and the image licensing the extent's table reserve.
    PortalGrantSlot::REFUSED_SELECTION_STATE,
    PortalGrantSlot::POOL_WAIT_STATE,
    NATIVE_SPACE_RETIRED_PORT as u64,
    carrick_core_abi::X86TableReserve::LICENSE_PROTOCOL,
];

/// Fingerprint ordered layout facts with one shared FNV-1a implementation.
pub const fn hash_layout_facts(groups: &[&[u64]]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut g = 0;
    while g < groups.len() {
        let mut i = 0;
        while i < groups[g].len() {
            let mut word = groups[g][i];
            let mut b = 0;
            while b < 8 {
                hash ^= word & 0xff;
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                word >>= 8;
                b += 1;
            }
            i += 1;
        }
        g += 1;
    }
    hash
}

/// Fixed header placed at the beginning of the `carrick-el1` binary image.
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct ImageHeader {
    /// Magic identifier (`b"CEL1"`).
    pub magic: [u8; 4],
    /// Header / ABI version (currently 1).
    pub version: u32,
    /// Offset from the start of the image to the `carrick_el1_syscall` entry point.
    pub entry_offset: u64,
    /// Total binary size of the loaded image in bytes.
    pub image_size: u64,
    /// Offset from the start of the image to the `u64` layout hash the
    /// image was built against ([`EL1_ABI_LAYOUT_HASH`]).
    pub abi_hash_offset: u64,
}

impl ImageHeader {
    /// Read and parse an [`ImageHeader`] from the beginning of a byte slice,
    /// safely handling any alignment.
    pub fn read_from_prefix(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < core::mem::size_of::<Self>() {
            return None;
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
        let entry_offset = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        let image_size = u64::from_le_bytes(bytes[16..24].try_into().ok()?);
        let abi_hash_offset = u64::from_le_bytes(bytes[24..32].try_into().ok()?);
        Some(Self {
            magic,
            version,
            entry_offset,
            image_size,
            abi_hash_offset,
        })
    }
}

/// Action returned by the EL1 kernel syscall dispatcher to the exception vector.
#[repr(u64)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum Action {
    /// Sycall was serviced entirely at EL1 in-guest; restore registers and `eret` to EL0.
    Served = 0,
    /// Syscall was not handled at EL1; restore registers and fall through to host mailbox capture.
    Forward = 1,
    /// Syscall was serviced at EL1, but return-to-user host work is pending; take the forward path
    /// with the completed result in frame.x0 to deliver to the host without replaying the syscall.
    ServedWithWork = 2,
    /// The syscall parked its thread, nothing else was runnable, and host
    /// work arrived while the vCPU idled in EL1: leave through the host with
    /// no thread on the vCPU (`hvc #5`). The parked thread's context is in its
    /// zone record.
    Idle = 3,
    /// Exact raw thread exit custody is routed to the host retirement lane.
    /// The vector captures the syscall without classifying it as Forward.
    HostCustody = 4,
}

/// Register trap frame saved by the exception vector before calling `carrick_el1_syscall`.
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
)]
pub struct TrapFrame {
    /// General-purpose registers x0 through x30.
    pub x: [u64; 31],
    /// Exception Link Register (PC where the exception was taken).
    pub elr: u64,
    /// Saved Program Status Register.
    pub spsr: u64,
    /// Exception Syndrome Register.
    pub esr: u64,
    /// Syscall mailbox / vCPU slot index derived from SP_EL1.
    pub slot: u64,
    /// Fault Address Register (FAR_EL1) for data/instruction aborts.
    pub far: u64,
    /// Where `elr` sits relative to its `SVC` (#2900). The EL1 hook stores
    /// the entry's position (after the `SVC` for a syscall or a host signal
    /// checkpoint, a resume point for an interrupt or a fault); every later
    /// writer of `elr` (a rewind, a sigreturn, a handler entry, a context
    /// load) sets it with the PC.
    pub syscall_position: carrick_guest_arch::SavedSyscallPcWord,
}
impl carrick_personality_api::SyscallFrame for TrapFrame {
    fn canonical_ordinal(&self) -> carrick_syscall_abi::CanonicalNr {
        carrick_syscall_abi::CanonicalNr::new(self.x[8])
    }
    fn argument(&self, index: usize) -> Option<u64> {
        self.x.get(index).copied()
    }
    fn result(&self) -> carrick_guest_arch::NativeReturnWord {
        carrick_guest_arch::NativeReturnWord(self.x[0])
    }
    fn set_result(&mut self, result: carrick_guest_arch::NativeReturnWord) {
        self.x[0] = result.0;
    }
    fn slot(&self) -> Option<carrick_guest_arch::SlotId> {
        usize::try_from(self.slot)
            .ok()
            .and_then(carrick_guest_arch::SlotId::from_index)
    }
    fn user_sp(&self) -> Option<carrick_guest_arch::UserVa> {
        None
    }
}

impl carrick_guest_arch::SyscallReturnRegisters for TrapFrame {
    const SYSCALL_LEN: u64 = carrick_guest_arch::AARCH64_SVC_LEN;
    fn return_pc(&self) -> u64 {
        self.elr
    }
    fn set_return_pc(&mut self, pc: u64) {
        self.elr = pc;
    }
    fn set_entry_word(&mut self, entry_word: u64) {
        self.x[0] = entry_word;
    }
}

/// The frame carries its own position word, stored by the EL1 hook (#2900).
impl carrick_guest_arch::SyscallReturnFrame for TrapFrame {
    fn syscall_position(&self) -> Option<carrick_guest_arch::SavedSyscallPc> {
        self.syscall_position.get()
    }
    fn set_syscall_position(&mut self, position: carrick_guest_arch::SavedSyscallPc) {
        self.syscall_position = carrick_guest_arch::SavedSyscallPcWord::new(position);
    }
}

impl carrick_guest_arch::Aarch64Registers for TrapFrame {
    fn read(&self, register: carrick_guest_arch::Aarch64Register) -> u64 {
        use carrick_guest_arch::Aarch64Register::*;
        match register {
            X0 => self.x[0],
            X1 => self.x[1],
            X2 => self.x[2],
            X3 => self.x[3],
            X4 => self.x[4],
            X5 => self.x[5],
            X6 => self.x[6],
            X7 => self.x[7],
            X8 => self.x[8],
            X9 => self.x[9],
            X10 => self.x[10],
            X11 => self.x[11],
            X12 => self.x[12],
            X13 => self.x[13],
            X14 => self.x[14],
            X15 => self.x[15],
            X16 => self.x[16],
            X17 => self.x[17],
            X18 => self.x[18],
            X19 => self.x[19],
            X20 => self.x[20],
            X21 => self.x[21],
            X22 => self.x[22],
            X23 => self.x[23],
            X24 => self.x[24],
            X25 => self.x[25],
            X26 => self.x[26],
            X27 => self.x[27],
            X28 => self.x[28],
            X29 => self.x[29],
            X30 => self.x[30],
            Sp => 0,
            Pc => self.elr,
            Pstate => self.spsr,
        }
    }
}
const _: () = {
    assert!(core::mem::offset_of!(TrapFrame, x) == 0);
    assert!(core::mem::offset_of!(TrapFrame, elr) == 248);
    assert!(core::mem::offset_of!(TrapFrame, spsr) == 256);
    assert!(core::mem::offset_of!(TrapFrame, esr) == 264);
    assert!(core::mem::offset_of!(TrapFrame, slot) == 272);
    assert!(core::mem::offset_of!(TrapFrame, far) == 280);
    assert!(core::mem::offset_of!(TrapFrame, syscall_position) == 288);
    assert!(core::mem::size_of::<TrapFrame>() == 296);
};

pub use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Linux thread identity as published into a [`CurrentTask`] record.
///
/// The record stores a `u64` word; this newtype is the only way to produce or
/// compare that word, so a bare `tid as u64` (which sign-extends) can never
/// cross the host/EL1 boundary. `NONE` (0) means no task is bound.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::fmt::Debug,
    ::core::default::Default,
)]
#[repr(transparent)]
pub struct El1TaskId(u64);

impl From<carrick_sched_core::process::TaskId> for El1TaskId {
    fn from(id: carrick_sched_core::process::TaskId) -> Self {
        Self::from_linux_tid(id.raw())
    }
}

impl El1TaskId {
    /// No task bound to the slot.
    pub const NONE: Self = Self(0);

    /// Zero-extend a Linux tid (always positive) into the record word.
    pub const fn from_linux_tid(tid: i32) -> Self {
        Self(tid as u32 as u64)
    }

    /// The record word.
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// A thread group's process binding on a vCPU slot: the namespace PID and
/// the root incarnation that admission authenticates together. A switch-in
/// publishes both from one owner, never one half from another thread (#1958).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct ProcessBinding {
    pub visible_pid: core::num::NonZeroU32,
    pub root_generation: carrick_guest_arch::ContextGeneration,
}

/// Per-vCPU slot task record published by the host runtime before running
/// a vCPU and cleared when unloaded.
#[repr(C, align(8))]
#[derive(::core::fmt::Debug)]
pub struct CurrentTask {
    pub execution: ExecutionIdentity,
    pub linux: LinuxTaskState,
    pub mm: ExecutionMm,
    pub metadata: LinuxTaskMetadata,
    root_generation: AtomicU64,
    pub service_notice: carrick_core_abi::service::ServiceNotice,
    /// The process binding the host published for the thread it loaded on
    /// this slot. EL1 switching another process's record in overwrites the
    /// live `visible_pid` and `root_generation`; switching the host-loaded
    /// thread's home record back in restores them from here (#1958).
    host_loaded: HostLoadedBinding,
    /// One interrupted forwarded syscall, for native signal restart policy.
    forwarded_interrupted_ordinal: ForwardedInterruptedOrdinal,
    _reserved: [u64; 13],
}

/// Atomic, optional native syscall identity retained across a host forward.
/// Zero means empty; every valid ordinal is stored one greater than its value.
#[repr(transparent)]
#[derive(::core::fmt::Debug)]
struct ForwardedInterruptedOrdinal(AtomicU64);

impl ForwardedInterruptedOrdinal {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    fn publish(&self, ordinal: Option<carrick_guest_arch::NativeOrdinal>) {
        let encoded = ordinal
            .and_then(|ordinal| ordinal.raw().checked_add(1))
            .unwrap_or(0);
        self.0.store(encoded, Ordering::Release);
    }

    fn take(&self) -> Option<carrick_guest_arch::NativeOrdinal> {
        self.0
            .swap(0, Ordering::AcqRel)
            .checked_sub(1)
            .map(carrick_guest_arch::NativeOrdinal::new)
    }
}

/// The host-loaded thread's namespace PID and translation-root incarnation,
/// written only by the host's load publication.
#[repr(C, align(8))]
#[derive(::core::fmt::Debug)]
struct HostLoadedBinding {
    visible_pid: AtomicU32,
    root_generation: AtomicU64,
}

pub const CURRENT_TASK_STRIDE_SHIFT: u32 = 8;
const _: () = assert!(core::mem::size_of::<CurrentTask>() == 1 << CURRENT_TASK_STRIDE_SHIFT);

const _: () = {
    assert!(core::mem::align_of::<CurrentTask>() == 8);
    assert!(core::mem::offset_of!(CurrentTask, execution.generation) == 0);
    assert!(core::mem::offset_of!(CurrentTask, execution.task) == 8);
    assert!(core::mem::offset_of!(CurrentTask, linux.file_table) == 16);
    assert!(core::mem::offset_of!(CurrentTask, linux.fixup_pc) == 24);
    assert!(core::mem::offset_of!(CurrentTask, linux.orig_arg0) == 32);
    assert!(
        core::mem::offset_of!(CurrentTask, linux) + LinuxTaskState::PENDING_HOST_WORK_OFFSET == 40
    );
    assert!(
        core::mem::offset_of!(CurrentTask, linux) + LinuxTaskState::SERVED_WITH_WORK_OFFSET == 44
    );
    assert!(core::mem::offset_of!(CurrentTask, mm.key) == 48);
    assert!(core::mem::offset_of!(CurrentTask, mm.thread_generation) == 56);
    assert!(core::mem::offset_of!(CurrentTask, metadata.lifecycle_page) == 64);
    assert!(core::mem::offset_of!(CurrentTask, metadata.control_slot) == 72);
    assert!(core::mem::offset_of!(CurrentTask, metadata.visible_pid) == 80);
    assert!(core::mem::offset_of!(CurrentTask, metadata.ptrace_traced) == 84);
    assert!(core::mem::offset_of!(CurrentTask, root_generation) == 88);
    assert!(core::mem::offset_of!(CurrentTask, forwarded_interrupted_ordinal) == 144);
};

impl CurrentTask {
    pub const fn new() -> Self {
        Self {
            execution: ExecutionIdentity::new(),
            linux: LinuxTaskState::new(),
            mm: ExecutionMm::new(),
            metadata: LinuxTaskMetadata::new(),
            root_generation: AtomicU64::new(0),
            service_notice: carrick_core_abi::service::ServiceNotice::new(),
            host_loaded: HostLoadedBinding {
                visible_pid: AtomicU32::new(0),
                root_generation: AtomicU64::new(0),
            },
            forwarded_interrupted_ordinal: ForwardedInterruptedOrdinal::new(),
            _reserved: [0; 13],
        }
    }

    /// A stopped host forward owns the original syscall number until the
    /// native signal checkpoint decides whether its handler restarts it.
    pub fn publish_forwarded_interrupted_ordinal(
        &self,
        ordinal: Option<carrick_guest_arch::NativeOrdinal>,
    ) {
        self.forwarded_interrupted_ordinal.publish(ordinal);
    }

    pub fn take_forwarded_interrupted_ordinal(&self) -> Option<carrick_guest_arch::NativeOrdinal> {
        self.forwarded_interrupted_ordinal.take()
    }

    /// The lifecycle page and control slot published for the running task.
    ///
    /// Both addresses live in the retained EL1 metadata window. Keeping the
    /// validation here gives substrate schedulers and Linux-personality code
    /// one typed boundary for the host-published addresses.
    pub fn lifecycle_refs(&self) -> Option<(&ThreadLifecyclePage, &ThreadControlSlot)> {
        let page = self.metadata.lifecycle_page.load(Ordering::Acquire);
        let slot = self.metadata.control_slot.load(Ordering::Acquire);
        let expected_base = {
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            {
                X86_CPL0_DYNAMIC_METADATA_BASE
            }
            #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
            {
                EL1_DYNAMIC_METADATA_BASE
            }
        };
        let contains = |address: u64, len: usize| {
            address >= expected_base
                && address
                    .checked_add(len as u64)
                    .is_some_and(|end| end <= expected_base + EL1_DYNAMIC_METADATA_SIZE)
        };
        // A thread born into an extension entry (#2734) keeps its control in
        // a lifecycle segment, which the ring's metadata allocator may place
        // in its bootstrap arena rather than a granted extent.
        let bootstrap_base = {
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            {
                X86_CPL0_BOOTSTRAP_METADATA_BASE
            }
            #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
            {
                EL1_BOOTSTRAP_METADATA_BASE
            }
        };
        let in_bootstrap = |address: u64, len: usize| {
            address >= bootstrap_base
                && address
                    .checked_add(len as u64)
                    .is_some_and(|end| end <= bootstrap_base + EL1_BOOTSTRAP_METADATA_SIZE)
        };
        let slot_len = core::mem::size_of::<ThreadControlSlot>();
        if !page.is_multiple_of(16384)
            || !slot.is_multiple_of(core::mem::align_of::<ThreadControlSlot>() as u64)
            || !contains(page, core::mem::size_of::<ThreadLifecyclePage>())
            || !(contains(slot, slot_len) || in_bootstrap(slot, slot_len))
        {
            return None;
        }
        // SAFETY: only the runtime publishes these EL1-only addresses; its
        // carrier owner pins both allocations while this task is runnable.
        Some(unsafe {
            (
                &*(page as *const ThreadLifecyclePage),
                &*(slot as *const ThreadControlSlot),
            )
        })
    }

    /// Publication belongs to the loaded task, never to the executor itself.
    pub fn publish_lifecycle(&self, page: u64, slot: u64) {
        self.metadata.control_slot.store(slot, Ordering::Relaxed);
        self.metadata.lifecycle_page.store(page, Ordering::Release);
    }

    /// Whether the loaded task's published lifecycle-page address names `page`.
    pub fn owns_lifecycle_page(&self, page: &ThreadLifecyclePage) -> bool {
        self.metadata.lifecycle_page.load(Ordering::Acquire)
            == core::ptr::from_ref(page).addr() as u64
    }

    /// Whether the loaded task's published control-slot address names `control`.
    pub fn owns_control_slot(&self, control: &ThreadControlSlot) -> bool {
        self.metadata.control_slot.load(Ordering::Acquire)
            == core::ptr::from_ref(control).addr() as u64
    }

    /// The process leader's namespace PID, shared by every thread in its
    /// process and cleared before a task slot is reused.
    pub fn publish_visible_pid(&self, pid: u32) {
        self.metadata.visible_pid.store(pid, Ordering::Release);
    }

    pub fn visible_pid(&self) -> Option<u32> {
        let pid = self.metadata.visible_pid.load(Ordering::Acquire);
        (pid != 0).then_some(pid)
    }

    /// Whether the exact host-loaded task has an attached ptrace tracer.
    pub fn ptrace_traced(&self) -> bool {
        self.metadata.ptrace_traced.load(Ordering::Acquire) != 0
    }

    /// Publish the ptrace state before making a loaded execution visible.
    pub fn publish_ptrace_traced(&self, traced: bool) {
        self.metadata
            .ptrace_traced
            .store(u32::from(traced), Ordering::Relaxed);
    }

    /// The exact incarnation of the host-loaded ARM translation root.
    /// A scheduler record's incarnation and execution generation are separate.
    pub fn root_generation(&self) -> Option<carrick_guest_arch::ContextGeneration> {
        core::num::NonZeroU64::new(self.root_generation.load(Ordering::Acquire))
            .map(carrick_guest_arch::ContextGeneration::new)
    }

    pub fn publish_root_generation(&self, generation: carrick_guest_arch::ContextGeneration) {
        self.root_generation
            .store(generation.raw().get(), Ordering::Release);
    }

    /// The process binding of the thread a switch-in selected.
    pub fn publish_process_binding(&self, binding: ProcessBinding) {
        self.publish_visible_pid(binding.visible_pid.get());
        self.publish_root_generation(binding.root_generation);
    }

    /// The host's load publication of its thread's process binding: the
    /// live values, and the copy a home-record switch-in restores.
    pub fn publish_host_loaded(
        &self,
        visible_pid: u32,
        root_generation: carrick_guest_arch::ContextGeneration,
    ) {
        self.host_loaded
            .visible_pid
            .store(visible_pid, Ordering::Relaxed);
        self.host_loaded
            .root_generation
            .store(root_generation.raw().get(), Ordering::Release);
        self.publish_visible_pid(visible_pid);
        self.publish_root_generation(root_generation);
    }

    /// EL1 switched the host-loaded thread's home record back in: it runs
    /// in its own process again, whatever another record published here.
    pub fn restore_host_loaded(&self) {
        let root_generation = self.host_loaded.root_generation.load(Ordering::Acquire);
        self.publish_visible_pid(self.host_loaded.visible_pid.load(Ordering::Relaxed));
        self.root_generation
            .store(root_generation, Ordering::Release);
    }

    #[inline]
    pub fn clear(&self) {
        self.linux.file_table.store(0, Ordering::Release);
        self.execution
            .generation
            .store(SnapshotGeneration::UNISSUED, Ordering::Release);
        self.execution.task.store(0, Ordering::Release);
        self.linux.fixup_pc.store(0, Ordering::Relaxed);
        self.linux.orig_arg0.store(0, Ordering::Relaxed);
        self.forwarded_interrupted_ordinal.publish(None);
        // The host-work doorbell survives: only a settling boundary takes it.
        self.linux.retire_served_boundary();
        self.mm.key.store(0, Ordering::Release);
        self.mm.thread_generation.store(0, Ordering::Release);
        self.root_generation.store(0, Ordering::Release);
        self.host_loaded.visible_pid.store(0, Ordering::Relaxed);
        self.host_loaded.root_generation.store(0, Ordering::Release);
        self.publish_lifecycle(0, 0);
        self.publish_visible_pid(0);
        self.publish_ptrace_traced(false);
    }

    #[inline]
    pub fn set(&self, task_id: El1TaskId, generation: SnapshotGeneration, file_table: u64) {
        self.forwarded_interrupted_ordinal.publish(None);
        self.execution.task.store(task_id.raw(), Ordering::Relaxed);
        self.execution
            .generation
            .store(generation, Ordering::Release);
        self.linux.file_table.store(file_table, Ordering::Release);
        // The host-work doorbell survives rebinding: it announces owed work
        // that is not this task's (owed wakes, deferred completions), and
        // only a settling boundary may take it (#641). The previous task's
        // served boundary moves its owed work there too.
        self.linux.retire_served_boundary();
    }
}

impl Default for CurrentTask {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct MetadataGrantRequest {
    pub op: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub cookie: u64,
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct MetadataGrantResponse {
    pub op: u64,
    pub status: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub cookie: u64,
}

/// One carrier-wide single-flight request. The allocator lock serializes guest
/// publication/consumption; the state word transfers ownership to and from the
/// host with release/acquire ordering. Host service happens only after EL1 has
/// unwound to its normal pending-host-work boundary.
#[repr(C, align(64))]
#[derive(::core::fmt::Debug)]
pub struct MetadataGrantMailbox {
    pub state: AtomicU32,
    op: AtomicU32,
    status: AtomicU64,
    arg1: AtomicU64,
    arg2: AtomicU64,
    arg3: AtomicU64,
    cookie: AtomicU64,
    request_generation: AtomicU64,
}

impl MetadataGrantMailbox {
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(METADATA_MAILBOX_IDLE),
            op: AtomicU32::new(0),
            status: AtomicU64::new(METADATA_GRANT_ERR_INVALID),
            arg1: AtomicU64::new(0),
            arg2: AtomicU64::new(0),
            arg3: AtomicU64::new(0),
            cookie: AtomicU64::new(0),
            request_generation: AtomicU64::new(0),
        }
    }

    pub fn request_generation(&self) -> u64 {
        self.request_generation.load(Ordering::Acquire)
    }

    pub fn try_publish_request(&self, request: MetadataGrantRequest) -> bool {
        self.try_publish_request_prepared(request, |_| true)
    }

    /// Bind the wait queue before the host can claim this incarnation.
    pub fn try_publish_request_prepared(
        &self,
        request: MetadataGrantRequest,
        prepare: impl FnOnce(u64) -> bool,
    ) -> bool {
        let Ok(op) = u32::try_from(request.op) else {
            return false;
        };
        if self
            .state
            .compare_exchange(
                METADATA_MAILBOX_IDLE,
                METADATA_MAILBOX_GUEST_WRITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        let Some(generation) = self
            .request_generation
            .load(Ordering::Relaxed)
            .checked_add(1)
        else {
            self.state.store(METADATA_MAILBOX_IDLE, Ordering::Release);
            return false;
        };
        if !prepare(generation) {
            self.state.store(METADATA_MAILBOX_IDLE, Ordering::Release);
            return false;
        }
        self.request_generation.store(generation, Ordering::Relaxed);
        self.op.store(op, Ordering::Relaxed);
        self.status
            .store(METADATA_GRANT_ERR_INVALID, Ordering::Relaxed);
        self.arg1.store(request.arg1, Ordering::Relaxed);
        self.arg2.store(request.arg2, Ordering::Relaxed);
        self.arg3.store(request.arg3, Ordering::Relaxed);
        self.cookie.store(request.cookie, Ordering::Relaxed);
        self.state
            .store(METADATA_MAILBOX_REQUESTED, Ordering::Release);
        true
    }

    pub fn claim_request(&self) -> Option<MetadataGrantRequest> {
        self.state
            .compare_exchange(
                METADATA_MAILBOX_REQUESTED,
                METADATA_MAILBOX_HOST_WORKING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()?;
        Some(MetadataGrantRequest {
            op: self.op.load(Ordering::Relaxed) as u64,
            arg1: self.arg1.load(Ordering::Relaxed),
            arg2: self.arg2.load(Ordering::Relaxed),
            arg3: self.arg3.load(Ordering::Relaxed),
            cookie: self.cookie.load(Ordering::Relaxed),
        })
    }

    pub fn publish_response(&self, status: u64, arg1: u64, arg2: u64, arg3: u64) {
        debug_assert_eq!(
            self.state.load(Ordering::Acquire),
            METADATA_MAILBOX_HOST_WORKING
        );
        self.status.store(status, Ordering::Relaxed);
        // FREE completion preserves the exact request identity. Backend
        // status carries no authority to substitute a successor extent.
        if self.op.load(Ordering::Relaxed) as u64 != METADATA_GRANT_OP_FREE {
            self.arg1.store(arg1, Ordering::Relaxed);
            self.arg2.store(arg2, Ordering::Relaxed);
            self.arg3.store(arg3, Ordering::Relaxed);
        }
        self.state
            .store(METADATA_MAILBOX_RESPONSE, Ordering::Release);
    }

    pub fn claim_response(&self) -> Option<MetadataGrantResponse> {
        if self.state.load(Ordering::Acquire) != METADATA_MAILBOX_RESPONSE {
            return None;
        }
        self.state
            .compare_exchange(
                METADATA_MAILBOX_RESPONSE,
                METADATA_MAILBOX_GUEST_CONSUMING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()?;
        Some(MetadataGrantResponse {
            op: self.op.load(Ordering::Relaxed) as u64,
            status: self.status.load(Ordering::Relaxed),
            arg1: self.arg1.load(Ordering::Relaxed),
            arg2: self.arg2.load(Ordering::Relaxed),
            arg3: self.arg3.load(Ordering::Relaxed),
            cookie: self.cookie.load(Ordering::Relaxed),
        })
    }

    pub fn finish_response(&self) {
        debug_assert_eq!(
            self.state.load(Ordering::Acquire),
            METADATA_MAILBOX_GUEST_CONSUMING
        );
        self.state.store(METADATA_MAILBOX_IDLE, Ordering::Release);
    }

    pub fn has_guest_work(&self) -> bool {
        self.state.load(Ordering::Acquire) != METADATA_MAILBOX_IDLE
    }
}

/// Host completion publishes under the exact request's waiter queue lock.
/// The implementation delivers record wakes only after that lock is released.
pub trait MetadataCompletionWake: Send + Sync + core::fmt::Debug {
    fn publish_and_wake(&self, mailbox: &MetadataGrantMailbox, generation: u64, response: [u64; 4]);
}

impl Default for MetadataGrantMailbox {
    fn default() -> Self {
        Self::new()
    }
}

/// Lifecycle state of a delegated file object in the EL1 object table: Dead.
pub const DELEGATED_STATE_DEAD: u32 = 0;
/// Lifecycle state of a delegated file object in the EL1 object table: Guest-owned.
pub const DELEGATED_STATE_GUEST: u32 = 1;
/// Lifecycle state of a delegated file object in the EL1 object table: Being recalled by host.
pub const DELEGATED_STATE_RECALLING: u32 = 2;

/// File access flag: Readable.
pub const DELEGATED_FLAG_READABLE: u32 = 1 << 0;
/// File access flag: Writable.
pub const DELEGATED_FLAG_WRITABLE: u32 = 1 << 1;
/// File access flag: Append.
pub const DELEGATED_FLAG_APPEND: u32 = 1 << 2;

/// Maximum number of simultaneously delegated files.
pub const MAX_DELEGATED_FILES: usize = carrick_sched_core::object_wait::DELEGATED_FILE_WAIT_QUEUES;

/// Maximum size of a delegated regular file (256 KiB).
pub const DELEGATED_FILE_MAX_SIZE: u64 = 256 * 1024;

/// Page size used for delegated cache pages (4 KiB).
pub const DELEGATED_PAGE_SIZE: u64 = 4096;

/// Number of 4 KiB pages per delegated file cache (64 pages).
pub const DELEGATED_MAX_PAGES: usize = 64;

/// Capacity of the EL1 fd map (512 slots).
pub const FD_MAP_CAPACITY: usize = 512;

/// Inode identity of a delegated file matching the host inotify model.
#[repr(C)]
#[derive(::core::fmt::Debug, ::core::default::Default)]
pub struct DelegatedInodeIdentity {
    pub dev: AtomicU64,
    pub ino: AtomicU64,
}

impl DelegatedInodeIdentity {
    pub const fn new(dev: u64, ino: u64) -> Self {
        Self {
            dev: AtomicU64::new(dev),
            ino: AtomicU64::new(ino),
        }
    }

    #[inline]
    pub fn get(&self) -> (u64, u64) {
        (
            self.dev.load(Ordering::Relaxed),
            self.ino.load(Ordering::Relaxed),
        )
    }

    #[inline]
    pub fn set(&self, dev: u64, ino: u64) {
        self.dev.store(dev, Ordering::Relaxed);
        self.ino.store(ino, Ordering::Relaxed);
    }
}

/// In-guest notification mark attached to a delegated file.
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
)]
pub struct DelegatedMark {
    pub inotify_handle: u32,
    pub wd: i32,
    pub mask: u32,
    pub _pad: u32,
}

/// Maximum in-guest notification marks attached to a single delegated file.
pub const MAX_DELEGATED_MARKS_PER_FILE: usize = 8;

/// EL1 object table entry representing a delegated regular file.
#[repr(C)]
#[repr(align(64))]
pub struct DelegatedFile {
    /// Object lifecycle state: Dead (0), Guest (1), Recalling (2).
    pub state: AtomicU32,
    /// Spinlock word usable by both host and guest: 0 = unlocked, 1 = locked.
    pub lock: AtomicU32,
    /// Owner generation word.
    pub generation: AtomicU64,
    /// Formerly the offset: offsets belong to each open file
    /// ([`DelegatedOpenFile`]), never to the inode.
    pub _reserved_offset: u64,
    /// Current file size in bytes.
    pub size: AtomicU64,
    /// Formerly the access flags: they belong to each open file.
    pub _reserved_flags: u32,
    pub _reserved0: u32,
    /// 64-bit dirty page mask (bit i indicates 4 KiB page i is dirty).
    pub dirty_mask: AtomicU64,
    /// 64-bit zero-filled gap page mask (bit i indicates 4 KiB page i was zero-filled on extension and never written).
    pub zero_filled_mask: AtomicU64,
    /// Exact incarnation of the detached notification source base pin.
    /// Admission and retirement are protected by this inode's lock.
    pub(crate) notification_generation: AtomicU64,
    /// Exact host inode identity for inotify correspondence.
    pub inode: DelegatedInodeIdentity,
    /// Count of active marks currently attached.
    pub num_marks: AtomicU32,
    pub _reserved1: u32,
    /// Fixed table of active marks attached to this file.
    pub marks: UnsafeCell<[DelegatedMark; MAX_DELEGATED_MARKS_PER_FILE]>,
    /// Exact owner-only recall subscription and its owed release edge.
    pub(crate) host_recall_generation: AtomicU64,
    pub(crate) host_recall_owed: AtomicU64,
    pub _pad: [u8; 24],
}

unsafe impl Sync for DelegatedFile {}

/// A descriptor in the carrier's host file table, distinct from a guest fd
/// and from a delegated inode identity.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(transparent)]
pub struct HostBoundFd(i32);

impl HostBoundFd {
    pub const STDOUT: Self = Self(1);
    pub const STDERR: Self = Self(2);

    pub const fn new(raw: i32) -> Option<Self> {
        if raw < 0 { None } else { Some(Self(raw)) }
    }

    pub const fn raw(self) -> i32 {
        self.0
    }
}

/// Host-owned object identity. Stdio streams keep the dispatcher's chosen
/// Captured/Piped/Inherit route; they are not carrier descriptor numbers.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(transparent)]
pub struct HostObjectBinding(u32);

impl HostObjectBinding {
    pub const STDIN: Self = Self(1);
    pub const STDOUT: Self = Self(2);
    pub const STDERR: Self = Self(3);

    pub const fn from_encoded(encoded: u32) -> Option<Self> {
        if encoded == 0 {
            None
        } else {
            Some(Self(encoded))
        }
    }

    pub const fn from_host_fd(fd: HostBoundFd) -> Self {
        Self(fd.raw() as u32 + 4)
    }

    pub const fn encoded(self) -> u32 {
        self.0
    }

    pub const fn stdio_fd(self) -> Option<i32> {
        if self.0 >= 1 && self.0 <= 3 {
            Some(self.0 as i32 - 1)
        } else {
            None
        }
    }

    pub const fn host_fd(self) -> Option<HostBoundFd> {
        if self.0 < 4 {
            None
        } else {
            HostBoundFd::new((self.0 - 4) as i32)
        }
    }
}

/// One open description of an in-zone inode (open(2): an open file
/// description has its own offset and status flags; every description of an
/// inode shares its bytes). Guarded by its inode's lock.
#[repr(C, align(64))]
#[derive(::core::fmt::Debug)]
pub struct DelegatedOpenFile {
    /// Dead (0) or Guest (1).
    pub state: AtomicU32,
    /// Access flags (`DELEGATED_FLAG_*`).
    pub flags: AtomicU32,
    /// This record's incarnation; the fd map publishes it.
    pub generation: AtomicU64,
    /// 1-based handle of the inode record ([`DelegatedFile`]).
    pub inode_handle: AtomicU32,
    /// Host object binding: 1..3 are the dispatcher's stdio routes, and
    /// values >= 4 name explicit host descriptors as fd + 4.
    host_fd: AtomicU32,
    /// The inode's generation when this record joined it: an inode handle
    /// reused by another inode never matches.
    pub inode_generation: AtomicU64,
    /// Current file offset of this description.
    pub offset: AtomicU64,
    pub lifetime: OpenLifetime,
    pub _pad: [u64; 2],
}

impl DelegatedOpenFile {
    pub fn bind_host_fd(&self, fd: HostBoundFd) {
        self.host_fd.store(fd.raw() as u32 + 4, Ordering::Release);
    }

    pub fn bind_host_object(&self, binding: HostObjectBinding) {
        self.host_fd.store(binding.encoded(), Ordering::Release);
    }

    pub fn host_object(&self) -> Option<HostObjectBinding> {
        HostObjectBinding::from_encoded(self.host_fd.load(Ordering::Acquire))
    }

    pub fn host_fd(&self) -> Option<HostBoundFd> {
        let encoded = self.host_fd.load(Ordering::Acquire);
        if encoded < 4 {
            None
        } else {
            HostBoundFd::new((encoded - 4) as i32)
        }
    }

    /// Clear the binding before publishing a reused description as live.
    pub fn clear_host_fd(&self) {
        self.host_fd.store(0, Ordering::Release);
    }

    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(DELEGATED_STATE_DEAD),
            flags: AtomicU32::new(0),
            generation: AtomicU64::new(0),
            inode_handle: AtomicU32::new(0),
            host_fd: AtomicU32::new(0),
            inode_generation: AtomicU64::new(0),
            offset: AtomicU64::new(0),
            lifetime: OpenLifetime::new(),
            _pad: [0; 2],
        }
    }

    /// Whether this record is live and still bound to `inode`'s current
    /// incarnation. The caller holds `inode`'s lock.
    #[inline]
    pub fn is_bound_to(&self, inode: &DelegatedFile) -> bool {
        self.state.load(Ordering::Acquire) == DELEGATED_STATE_GUEST
            && inode.state.load(Ordering::Acquire) == DELEGATED_STATE_GUEST
            && self.inode_generation.load(Ordering::Acquire)
                == inode.generation.load(Ordering::Acquire)
    }
}

impl Default for DelegatedOpenFile {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = assert!(core::mem::size_of::<DelegatedOpenFile>() == 64);
const _: () = assert!(
    MAX_ZONE_OPEN_FILES as u64 * core::mem::size_of::<DelegatedOpenFile>() as u64
        <= EL1_OPEN_FILE_TABLE_SIZE
);
const _: () = assert!(EL1_OPEN_FILE_TABLE_OFFSET + EL1_OPEN_FILE_TABLE_SIZE <= EL1_CACHE_OFFSET);

impl DelegatedFile {
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(DELEGATED_STATE_DEAD),
            lock: AtomicU32::new(0),
            generation: AtomicU64::new(0),
            _reserved_offset: 0,
            size: AtomicU64::new(0),
            _reserved_flags: 0,
            _reserved0: 0,
            dirty_mask: AtomicU64::new(0),
            zero_filled_mask: AtomicU64::new(0),
            notification_generation: AtomicU64::new(0),
            inode: DelegatedInodeIdentity::new(0, 0),
            num_marks: AtomicU32::new(0),
            _reserved1: 0,
            marks: UnsafeCell::new(
                [const {
                    DelegatedMark {
                        inotify_handle: 0,
                        wd: 0,
                        mask: 0,
                        _pad: 0,
                    }
                }; MAX_DELEGATED_MARKS_PER_FILE],
            ),
            host_recall_generation: AtomicU64::new(0),
            host_recall_owed: AtomicU64::new(0),
            _pad: [0; 24],
        }
    }

    /// Clear all marks from this file.
    pub fn clear_marks(&self) {
        let marks = unsafe { &mut *self.marks.get() };
        for m in marks.iter_mut() {
            *m = DelegatedMark::default();
        }
        self.num_marks.store(0, Ordering::Release);
    }

    /// Remove all marks belonging to a specific inotify handle.
    pub fn remove_marks_for_inotify(&self, inotify_handle: u32) {
        let marks = unsafe { &mut *self.marks.get() };
        let mut count = 0;
        for m in marks.iter_mut() {
            if m.inotify_handle == inotify_handle {
                *m = DelegatedMark::default();
                count += 1;
            }
        }
        if count > 0 {
            self.num_marks.fetch_sub(count, Ordering::Release);
        }
    }

    /// Attach a mark to this delegated file.
    pub fn add_mark(&self, mark: DelegatedMark) -> bool {
        let marks = unsafe { &mut *self.marks.get() };
        for m in marks.iter() {
            if m.inotify_handle == mark.inotify_handle && m.wd == mark.wd {
                return true;
            }
        }
        for m in marks.iter_mut() {
            if m.inotify_handle == 0 {
                *m = mark;
                self.num_marks.fetch_add(1, Ordering::Release);
                return true;
            }
        }
        false
    }

    /// Detach a mark from this delegated file.
    pub fn remove_mark(&self, inotify_handle: u32, wd: i32) -> bool {
        let marks = unsafe { &mut *self.marks.get() };
        for m in marks.iter_mut() {
            if m.inotify_handle == inotify_handle && m.wd == wd {
                *m = DelegatedMark::default();
                self.num_marks.fetch_sub(1, Ordering::Release);
                return true;
            }
        }
        false
    }

    /// Iterate over active marks.
    pub fn for_each_mark<F: FnMut(&DelegatedMark)>(&self, mut f: F) {
        let marks = unsafe { &*self.marks.get() };
        for m in marks.iter() {
            if m.inotify_handle != 0 {
                f(m);
            }
        }
    }

    /// Whether any marks are currently attached.
    #[inline]
    pub fn has_marks(&self) -> bool {
        self.num_marks.load(Ordering::Acquire) > 0
    }

    /// Try to acquire the spinlock without blocking.
    /// Guest calls this; if it returns `false`, guest must FORWARD.
    #[inline]
    pub fn try_lock(&self) -> bool {
        // Strong: a spurious LL/SC failure must not look like contention.
        self.lock
            .compare_exchange(0, LOCK_GUEST, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    /// EL1 acquire: wait a bounded while only for another vCPU's in-guest
    /// critical section (short, and completed even across kicks); a host
    /// holder may be a long recall, so forward at once. Bounded, so a lock
    /// order inversion between vCPUs costs a forward, never a deadlock.
    #[inline]
    pub fn lock_guest_bounded(&self, max_spins: u32) -> bool {
        for _ in 0..max_spins {
            match self
                .lock
                .compare_exchange(0, LOCK_GUEST, Ordering::Acquire, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(LOCK_HOST) => return false,
                Err(_) => core::hint::spin_loop(),
            }
        }
        false
    }

    /// Release the spinlock.
    #[inline]
    pub fn unlock(&self) {
        assert_eq!(
            self.notification_generation.load(Ordering::Acquire),
            0,
            "admitted delegated inode requires owned release custody"
        );
        self.lock.store(0, Ordering::Release);
    }

    /// Check if the lock is currently held.
    #[inline]
    pub fn is_locked(&self) -> bool {
        self.lock.load(Ordering::Relaxed) != 0
    }

    /// Host spin-waits until the lock is acquired, up to a bounded spin limit.
    /// Returns true if locked, false if timed out / exceeded max spins.
    pub fn host_lock_bounded(&self, max_spins: u64) -> bool {
        for _ in 0..max_spins {
            if self
                .lock
                .compare_exchange(0, LOCK_HOST, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }
}

impl Default for DelegatedFile {
    fn default() -> Self {
        Self::new()
    }
}

/// Mapping from `(file_table, fd)` to a 1-based delegated file `handle` and its host incarnation.
#[repr(C)]
#[derive(::core::fmt::Debug)]
pub struct FdMapSlot {
    /// Owning FileTableId (0 = empty).
    pub file_table: AtomicU64,
    /// Guest file descriptor number.
    pub fd: AtomicU32,
    /// 1-based delegated file handle (0 = empty).
    pub handle: AtomicU32,
    /// Host-assigned incarnation of the delegated file.
    pub incarnation: AtomicU64,
    /// Per-descriptor flags; these are not open-description status flags.
    pub fd_flags: AtomicU32,
    /// Slot zero owns the map-wide descriptor transaction lock.
    /// This occupies existing padding; clearing a descriptor never clears it.
    mutation_lock: AtomicU32,
}

/// Shared descriptor lock word inside the first record's existing padding.
pub const FD_MAP_MUTATION_LOCK_OFFSET: usize = core::mem::offset_of!(FdMapSlot, mutation_lock);

/// Non-cloning descriptor transaction guard. The x86 host and CPL0 image share
/// this word; ARM host delegation still uses its separate host-side Mutex.
pub struct FdMapMutationGuard<'a>(&'a AtomicU32);
impl Drop for FdMapMutationGuard<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

enum FdMapLockOp {
    Read,
    /// The word read as held: the waiter is about to spin once more.
    Wait,
    CompareExchange,
}

// The observer exposes atomic work to the structural-budget witness; the
// production monomorphization has an empty observer.
fn acquire_fd_map(
    word: &AtomicU32,
    mut observe: impl FnMut(FdMapLockOp),
) -> FdMapMutationGuard<'_> {
    loop {
        // TTAS: wait with read-only cache traffic before competing for ownership.
        while {
            observe(FdMapLockOp::Read);
            word.load(Ordering::Relaxed) != 0
        } {
            observe(FdMapLockOp::Wait);
            core::hint::spin_loop();
        }
        observe(FdMapLockOp::CompareExchange);
        if word
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return FdMapMutationGuard(word);
        }
    }
}

pub fn lock_fd_map(fd_map: &[FdMapSlot]) -> Option<FdMapMutationGuard<'_>> {
    Some(acquire_fd_map(&fd_map.first()?.mutation_lock, |_| {}))
}

/// [`lock_fd_map`] for a waiter that owes other CPUs work while it spins:
/// `relax` runs once for every read that found the lock held, before the
/// next read. A guest CPU waits here with interrupts masked, and the
/// holder may be waiting for that CPU's acknowledgement (an exec that
/// builds its successor while it holds the descriptor stage, #3860), so
/// the ring passes the wait step that keeps acknowledging.
pub fn lock_fd_map_relaxing(
    fd_map: &[FdMapSlot],
    relax: impl FnMut(),
) -> Option<FdMapMutationGuard<'_>> {
    Some(acquire_fd_map(
        &fd_map.first()?.mutation_lock,
        relax_on_wait(relax),
    ))
}

/// The lock observer that runs `relax` at each wait step and nothing else.
fn relax_on_wait(mut relax: impl FnMut()) -> impl FnMut(FdMapLockOp) {
    move |operation| {
        if matches!(operation, FdMapLockOp::Wait) {
            relax();
        }
    }
}

impl FdMapSlot {
    pub fn mutation_active(&self) -> bool {
        self.mutation_lock.load(Ordering::Acquire) != 0
    }

    /// Reserved while a publisher fills a vacant slot; never a live incarnation.
    pub const CLAIMED: u64 = u64::MAX;
    /// Non-owning view; the host file table owns the functional reference.
    pub const HOST_VIEW: u32 = 1 << 31;

    #[inline]
    pub fn try_claim(&self) -> bool {
        self.incarnation
            .compare_exchange(0, Self::CLAIMED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
    /// Reserve an exact published incarnation before replacing its fields.
    pub fn try_claim_live(&self, incarnation: u64) -> bool {
        incarnation != 0
            && incarnation != Self::CLAIMED
            && self
                .incarnation
                .compare_exchange(
                    incarnation,
                    Self::CLAIMED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
    }
    pub const fn new() -> Self {
        Self {
            file_table: AtomicU64::new(0),
            fd: AtomicU32::new(0),
            handle: AtomicU32::new(0),
            incarnation: AtomicU64::new(0),
            fd_flags: AtomicU32::new(0),
            mutation_lock: AtomicU32::new(0),
        }
    }

    #[inline]
    pub fn clear(&self) {
        self.incarnation.store(Self::CLAIMED, Ordering::Release);
        self.handle.store(0, Ordering::Relaxed);
        self.fd.store(0, Ordering::Relaxed);
        self.file_table.store(0, Ordering::Relaxed);
        self.fd_flags.store(0, Ordering::Relaxed);
        self.incarnation.store(0, Ordering::Release);
    }

    #[inline]
    pub fn set(&self, file_table: u64, fd: u32, handle: u32, incarnation: u64) {
        self.set_with_flags(file_table, fd, handle, incarnation, 0);
    }

    #[inline]
    pub fn set_with_flags(
        &self,
        file_table: u64,
        fd: u32,
        handle: u32,
        incarnation: u64,
        fd_flags: u32,
    ) {
        self.file_table.store(file_table, Ordering::Relaxed);
        self.fd.store(fd, Ordering::Relaxed);
        self.handle.store(handle, Ordering::Relaxed);
        self.fd_flags.store(fd_flags, Ordering::Relaxed);
        self.incarnation.store(incarnation, Ordering::Release);
    }
}

impl Default for FdMapSlot {
    fn default() -> Self {
        Self::new()
    }
}

/// Flag set on `handle` indicating the slot references a delegated inotify instance.
pub const FD_HANDLE_INOTIFY_TAG: u32 = 0x8000_0000;

/// Kind of delegated object bound to an fd-map slot.
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum FdSlotKind {
    File(u32),
    Inotify(u32),
}

/// Lookup a delegated file handle and slot index for a given `(file_table, fd)`.
pub fn fd_map_lookup(map: &[FdMapSlot], file_table: u64, fd: i32) -> Option<(u32, usize)> {
    if file_table == 0 || fd < 0 {
        return None;
    }
    let ufd = fd as u32;
    for (idx, slot) in map.iter().take(FD_MAP_CAPACITY).enumerate() {
        let inc = slot.incarnation.load(Ordering::Acquire);
        if inc != 0
            && inc != FdMapSlot::CLAIMED
            && slot.fd.load(Ordering::Relaxed) == ufd
            && slot.file_table.load(Ordering::Relaxed) == file_table
        {
            let h = slot.handle.load(Ordering::Relaxed);
            if h != 0 && (h & FD_HANDLE_INOTIFY_TAG) == 0 {
                return Some((h, idx));
            }
        }
    }
    None
}

/// Lookup a delegated inotify handle and slot index for a given `(file_table, fd)`.
pub fn fd_map_lookup_inotify(map: &[FdMapSlot], file_table: u64, fd: i32) -> Option<(u32, usize)> {
    if file_table == 0 || fd < 0 {
        return None;
    }
    let ufd = fd as u32;
    for (idx, slot) in map.iter().take(FD_MAP_CAPACITY).enumerate() {
        let inc = slot.incarnation.load(Ordering::Acquire);
        if inc != 0
            && inc != FdMapSlot::CLAIMED
            && slot.fd.load(Ordering::Relaxed) == ufd
            && slot.file_table.load(Ordering::Relaxed) == file_table
        {
            let h = slot.handle.load(Ordering::Relaxed);
            if (h & FD_HANDLE_INOTIFY_TAG) != 0 {
                return Some((h & !FD_HANDLE_INOTIFY_TAG, idx));
            }
        }
    }
    None
}

/// Lookup either kind of delegated descriptor handle.
pub fn fd_map_lookup_kind(
    map: &[FdMapSlot],
    file_table: u64,
    fd: i32,
) -> Option<(FdSlotKind, usize)> {
    if file_table == 0 || fd < 0 {
        return None;
    }
    let ufd = fd as u32;
    for (idx, slot) in map.iter().take(FD_MAP_CAPACITY).enumerate() {
        let inc = slot.incarnation.load(Ordering::Acquire);
        if inc != 0
            && inc != FdMapSlot::CLAIMED
            && slot.fd.load(Ordering::Relaxed) == ufd
            && slot.file_table.load(Ordering::Relaxed) == file_table
        {
            let h = slot.handle.load(Ordering::Relaxed);
            if h != 0 {
                let kind = if (h & FD_HANDLE_INOTIFY_TAG) != 0 {
                    FdSlotKind::Inotify(h & !FD_HANDLE_INOTIFY_TAG)
                } else {
                    FdSlotKind::File(h)
                };
                return Some((kind, idx));
            }
        }
    }
    None
}

/// Calculate the guest virtual address of a delegated file's cache.
#[inline]
pub const fn delegated_file_cache_va(handle: u32) -> u64 {
    EL1_CACHE_BASE + ((handle - 1) as u64) * DELEGATED_FILE_MAX_SIZE
}

/// Total size of the EL1 kernel image area (2 MiB).
pub use carrick_mmu_core::aarch64::EL1_IMAGE_SIZE;

/// Total size of the EL1 kernel counters area (1 MiB).
pub const EL1_COUNTERS_SIZE: u64 = 0x10_0000;

/// Sentinel value written by `carrick-el1` panic handler into [`Counters`] before spinning.
pub const PANIC_SENTINEL: u64 = 0xDEAD_CAFE_DEAD_BEEF;

/// Syscall counter index used by the panic handler to store the sentinel.
pub const PANIC_SENTINEL_SYSCALL_NR: usize = 511;

/// Stable classes for one `hv_vcpu_run` return. The host increments exactly
/// one class at the return boundary, including exits it resumes internally.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(usize)]
pub enum HostExitClass {
    Canceled,
    Idle,
    Kick,
    Syscall,
    Metadata,
    Maintenance,
    Fault,
    Other,
    Service,
}

/// Architectural `HVC #imm` carrier exit classification shared across all
/// AArch64 backends (HVF, soft CPU), HAL predicates, and exit telemetry (#2682).
///
/// This is the single canonical HVC immediate classifier in the workspace.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum HvcImmediateKind {
    /// `hvc #1`: stage-1 TLBI maintenance trampoline finished.
    Maintenance,
    /// `hvc #2`: EL1 syscall forward or non-SVC lower-EL synchronous fault.
    SyscallOrFault,
    /// `hvc #3`: unexpected current-EL synchronous exception trap.
    CurrentElFault,
    /// `hvc #4`: lower-EL IRQ kick boundary trap.
    Kick,
    /// `hvc #5`: in-guest scheduler idle exit.
    Idle,
    /// `hvc #6`: EL1 dynamic metadata extent grant/return hypercall.
    MetadataGrant,
    /// `hvc #7`: host-driven EL1 service return or effect yield.
    ServiceReturn,
    /// Any unallocated `HVC` immediate.
    Unknown(u16),
}

pub const AARCH64_HVC_MAINTENANCE_IMM_U16: u16 = 1;
pub const AARCH64_HVC_SYSCALL_IMM_U16: u16 = 2;
pub const AARCH64_HVC_FAULT_IMM_U16: u16 = 3;
pub const AARCH64_HVC_KICK_IMM_U16: u16 = 4;
pub const AARCH64_HVC_IDLE_IMM_U16: u16 = 5;
pub const AARCH64_HVC_METADATA_GRANT_IMM_U16: u16 = 6;
pub const AARCH64_HVC_SERVICE_IMM_U16: u16 = 7;

#[must_use]
pub const fn classify_hvc_immediate(immediate: u16) -> HvcImmediateKind {
    match immediate {
        AARCH64_HVC_MAINTENANCE_IMM_U16 => HvcImmediateKind::Maintenance,
        AARCH64_HVC_SYSCALL_IMM_U16 => HvcImmediateKind::SyscallOrFault,
        AARCH64_HVC_FAULT_IMM_U16 => HvcImmediateKind::CurrentElFault,
        AARCH64_HVC_KICK_IMM_U16 => HvcImmediateKind::Kick,
        AARCH64_HVC_IDLE_IMM_U16 => HvcImmediateKind::Idle,
        AARCH64_HVC_METADATA_GRANT_IMM_U16 => HvcImmediateKind::MetadataGrant,
        AARCH64_HVC_SERVICE_IMM_U16 => HvcImmediateKind::ServiceReturn,
        other => HvcImmediateKind::Unknown(other),
    }
}

impl HostExitClass {
    pub const COUNT: usize = 9;

    /// Every class in ordinal order: `ALL[c.ordinal() as usize] == c`. The
    /// ordinal is the wire value of the `vcpu-run-exit` USDT probe, so a
    /// trace reader decodes it here instead of keeping its own copy.
    pub const ALL: [Self; Self::COUNT] = [
        Self::Canceled,
        Self::Idle,
        Self::Kick,
        Self::Syscall,
        Self::Metadata,
        Self::Maintenance,
        Self::Fault,
        Self::Other,
        Self::Service,
    ];

    /// The stable wire ordinal (also the index of the exit counters).
    pub const fn ordinal(self) -> u32 {
        self as u32
    }

    /// Decode a wire ordinal; `None` for a value no class carries.
    pub const fn from_ordinal(ordinal: u32) -> Option<Self> {
        if (ordinal as usize) < Self::COUNT {
            Some(Self::ALL[ordinal as usize])
        } else {
            None
        }
    }

    /// Stable kebab-case name used in trace summaries.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Canceled => "canceled",
            Self::Idle => "idle",
            Self::Kick => "kick",
            Self::Syscall => "syscall",
            Self::Metadata => "metadata",
            Self::Maintenance => "maintenance",
            Self::Fault => "fault",
            Self::Other => "other",
            Self::Service => "service",
        }
    }

    /// `exception` means HVF reported EXCEPTION; `canceled` means CANCELED.
    /// The syndrome is authoritative only for EXCEPTION. Keep every unknown
    /// exception in `Fault` so the accounting remains exhaustive.
    pub const fn from_hvf(canceled: bool, exception: bool, syndrome: u64) -> Self {
        if canceled {
            return Self::Canceled;
        }
        if !exception {
            return Self::Other;
        }
        match (syndrome >> 26) & 0x3f {
            0x15 => Self::Syscall,
            0x16 => match classify_hvc_immediate((syndrome & 0xffff) as u16) {
                HvcImmediateKind::Maintenance => Self::Maintenance,
                HvcImmediateKind::SyscallOrFault => Self::Syscall,
                HvcImmediateKind::CurrentElFault | HvcImmediateKind::Unknown(_) => Self::Fault,
                HvcImmediateKind::Kick => Self::Kick,
                HvcImmediateKind::Idle => Self::Idle,
                HvcImmediateKind::MetadataGrant => Self::Metadata,
                HvcImmediateKind::ServiceReturn => Self::Service,
            },
            _ => Self::Fault,
        }
    }
}

/// Saved ESR_EL1 reason behind an HVC #2 vector trampoline. The HVF HVC
/// immediate is always 2; the exception class and fault status distinguish
/// the underlying EL0 exception from an actual forwarded syscall.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct HvcNotSvcReason {
    pub ec: u8,
    pub fault_status: Option<u8>,
}

impl HvcNotSvcReason {
    pub const COUNT: usize = 64;

    pub const fn from_esr(esr: u64) -> Self {
        let ec = ((esr >> 26) & 0x3f) as u8;
        let fault_status = if matches!(ec, 0x20 | 0x21 | 0x24 | 0x25) {
            Some((esr & 0x3f) as u8)
        } else {
            None
        };
        Self { ec, fault_status }
    }
}

/// Process-lifetime HVC #2 returns that were not SVC, grouped by the saved
/// ESR_EL1 exception class and (for aborts) fault status code.
#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct HvcNotSvcCounts {
    pub by_ec: [u64; HvcNotSvcReason::COUNT],
    pub fault_status: [u64; HvcNotSvcReason::COUNT],
    pub sysreg: [u64; HvcSysregKind::COUNT],
    pub emulated_sys64: u64,
}

/// A SYS64 MRS register behind the EL1 HVC #2 vector trampoline.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(usize)]
pub enum HvcSysregKind {
    Cntfrq,
    Cntvct,
    Ctr,
    Dczid,
    FeatureId,
    Other,
}

impl HvcSysregKind {
    pub const COUNT: usize = 6;
}

/// Decode the register fields of ESR_EL1 for EC=0x18 (SYS64).
pub const fn sys64_sysreg_kind(esr: u64) -> HvcSysregKind {
    if esr & 1 == 0 {
        return HvcSysregKind::Other;
    }
    let op0 = (esr >> 20) & 0x3;
    let op1 = (esr >> 14) & 0x7;
    let crn = (esr >> 10) & 0xf;
    let crm = (esr >> 1) & 0xf;
    let op2 = (esr >> 17) & 0x7;
    let enc = (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2;
    match enc {
        0xdf00 => HvcSysregKind::Cntfrq,
        0xdf02 => HvcSysregKind::Cntvct,
        0xd801 => HvcSysregKind::Ctr,
        0xd807 => HvcSysregKind::Dczid,
        _ if op0 == 3 && op1 == 0 && crn == 0 => HvcSysregKind::FeatureId,
        _ => HvcSysregKind::Other,
    }
}

/// EL1's reason for an `Idle` or `Kick` HVC. These counters complement the
/// HVF class: an HVC can be attributed to host work, a service queue, or a
/// failed address-space switch without guessing from total exit counts.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(usize)]
pub enum El1ExitReason {
    IdleHostWork,
    IdleEntryHostWork,
    Service,
    InterruptHostWork,
}

impl El1ExitReason {
    pub const COUNT: usize = 4;
}

/// Why the EL1 pipe/eventfd adapter left a read or write for the host:
/// forwarded unchanged before any effect, or its owned operation handed
/// back. The normal routing of a host-backed description is not counted.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(usize)]
pub enum IpcLeave {
    /// The task's descriptor table is not published to EL1.
    NoTable,
    /// The table lock stayed contended past EL1's bounded spin (lookup).
    TableContended,
    /// The table lookup was refused otherwise (stale table), not EBADF.
    TableRefused,
    /// The table lock stayed contended past EL1's bounded spin (pin).
    PinContended,
    /// The description could not be pinned otherwise (stale table).
    PinRefused,
    /// No operation record was free (or one could not be taken back).
    NoOperationRecord,
    /// An eventfd write's value, or an `epoll_pwait2` timeout, could not be
    /// copied in.
    CopyInFault,
    /// A resumed operation's token or record did not resolve.
    StaleOperation,
    /// A resumed operation belongs to another task or address space.
    ForeignOperation,
    /// The pinned description's flags could not be read.
    FlagsRefused,
    /// The object lock stayed contended past EL1's bounded spin (and was
    /// free again when EL1 looked at its holder).
    ObjectBusy,
    /// ... held by a host thread.
    ObjectBusyHost,
    /// ... held by EL1 on another vCPU.
    ObjectBusyEl1,
    /// The object refused the transfer (e.g. a pipe with no ring).
    TransferRefused,
    /// A would-block call could not be parked.
    ParkRefused,
    /// EPIPE with no progress: the host re-runs the call (SIGPIPE).
    BrokenFirst,
    /// A first copy faulted: the host resolves it.
    FaultFirst,
    /// A broken pipe after progress: handed back for SIGPIPE.
    SigpipeHandback,
    /// A description replaced by a host-backed one since the snapshot.
    Restart,
    /// `epoll_pwait` with a signal mask EL1 cannot honour (unreadable, or
    /// the caller has no native signal owner): the host swaps the mask.
    EpollSigmask,
    /// `epoll_pwait` on a set with host-half items: the host harvests both.
    EpollHostItems,
    /// `epoll_pwait` with a finite timeout and nothing ready: the host waits
    /// with its deadline.
    EpollTimedWait,
    /// The harvested events could not be copied out: the items are
    /// restored and the host resolves the fault.
    EpollCopyOut,
    /// `epoll_pwait` on a descriptor that is not a zone epoll (a host-backed
    /// epoll, or a non-epoll object the host answers EINVAL for).
    EpollNotZone,
    /// `epoll_pwait` with no IPC venue published for this entry.
    EpollNoVenue,
    /// `epoll_pwait` with a venue but no execution binding (no scheduler
    /// zone or current task: every x86 entry today).
    EpollNoExecution,
}

impl IpcLeave {
    pub const COUNT: usize = 26;

    /// Every variant, in ordinal order.
    pub const ALL: [IpcLeave; Self::COUNT] = [
        Self::NoTable,
        Self::TableContended,
        Self::TableRefused,
        Self::PinContended,
        Self::PinRefused,
        Self::NoOperationRecord,
        Self::CopyInFault,
        Self::StaleOperation,
        Self::ForeignOperation,
        Self::FlagsRefused,
        Self::ObjectBusy,
        Self::ObjectBusyHost,
        Self::ObjectBusyEl1,
        Self::TransferRefused,
        Self::ParkRefused,
        Self::BrokenFirst,
        Self::FaultFirst,
        Self::SigpipeHandback,
        Self::Restart,
        Self::EpollSigmask,
        Self::EpollHostItems,
        Self::EpollTimedWait,
        Self::EpollCopyOut,
        Self::EpollNotZone,
        Self::EpollNoVenue,
        Self::EpollNoExecution,
    ];

    /// The stable snake_case name reports key this variant by.
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoTable => "no_table",
            Self::TableContended => "table_contended",
            Self::TableRefused => "table_refused",
            Self::PinContended => "pin_contended",
            Self::PinRefused => "pin_refused",
            Self::NoOperationRecord => "no_operation_record",
            Self::CopyInFault => "copy_in_fault",
            Self::StaleOperation => "stale_operation",
            Self::ForeignOperation => "foreign_operation",
            Self::FlagsRefused => "flags_refused",
            Self::ObjectBusy => "object_busy",
            Self::ObjectBusyHost => "object_busy_host",
            Self::ObjectBusyEl1 => "object_busy_el1",
            Self::TransferRefused => "transfer_refused",
            Self::ParkRefused => "park_refused",
            Self::BrokenFirst => "broken_first",
            Self::FaultFirst => "fault_first",
            Self::SigpipeHandback => "sigpipe_handback",
            Self::Restart => "restart",
            Self::EpollSigmask => "epoll_sigmask",
            Self::EpollHostItems => "epoll_host_items",
            Self::EpollTimedWait => "epoll_timed_wait",
            Self::EpollCopyOut => "epoll_copy_out",
            Self::EpollNotZone => "epoll_not_zone",
            Self::EpollNoVenue => "epoll_no_venue",
            Self::EpollNoExecution => "epoll_no_execution",
        }
    }
}

/// Why EL1 left a delegated-MM anonymous `brk`/`mmap`/`munmap`/`mprotect`
/// (an MM with an admitted reservation root) for the host, counted beside
/// `forwarded[nr]` so a signed run names each remaining forward cause.
/// Append only: the embed witnesses read the ordinals.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(usize)]
pub enum AnonymousLeave {
    /// Host work was pending at entry (a kick, a signal, an owed wake).
    PendingHostWork,
    /// The root guard was held (by the host venue, or EL1 on another vCPU).
    RootBusy,
    /// The root refused a commit or permission step after deciding (the
    /// decision's own refusals are split below, #1369).
    RootUnavailable,
    /// The root model routed the call to the host (a host-owned node, a
    /// shape EL1 does not serve).
    RootDeclined,
    /// The MM's address space has no grant (gate closed) or no owner.
    NoGrant,
    /// Another EL1 editor holds the MM's descriptor editor.
    EditorBusy,
    /// The range's backing has a terminal the host owns (a leaf without
    /// EL1 tags).
    BackingHostOwnedLeaf,
    /// The range's backing has an L1/L2 block terminal.
    BackingBlock,
    /// The range's backing has a malformed terminal, or a table outside
    /// the primary arena.
    BackingMalformed,
    /// The range's backing has a retired terminal whose return is owed.
    BackingRetired,
    /// The descriptor step refused (permission or retirement edit).
    EditRefused,
    /// No owed-return journal slot was free.
    JournalFull,
    /// The root's decision refused `Busy`.
    RootUnavailableBusy,
    /// The root's decision refused `Stale`: no origin for the current task,
    /// another MM, or a root not yet admitted.
    RootUnavailableStale,
    /// The root's decision refused `MetadataRequired`, and no bank could
    /// be provisioned for it. A held bank window is not a leave: the call
    /// parks on its space's `Metadata` release (#3259).
    RootUnavailableMetadataRequired,
}

impl AnonymousLeave {
    pub const COUNT: usize = 15;

    /// Every variant, in ordinal order.
    pub const ALL: [AnonymousLeave; Self::COUNT] = [
        Self::PendingHostWork,
        Self::RootBusy,
        Self::RootUnavailable,
        Self::RootDeclined,
        Self::NoGrant,
        Self::EditorBusy,
        Self::BackingHostOwnedLeaf,
        Self::BackingBlock,
        Self::BackingMalformed,
        Self::BackingRetired,
        Self::EditRefused,
        Self::JournalFull,
        Self::RootUnavailableBusy,
        Self::RootUnavailableStale,
        Self::RootUnavailableMetadataRequired,
    ];

    /// The stable snake_case name reports key this variant by.
    pub const fn name(self) -> &'static str {
        match self {
            Self::PendingHostWork => "pending_host_work",
            Self::RootBusy => "root_busy",
            Self::RootUnavailable => "root_unavailable",
            Self::RootDeclined => "root_declined",
            Self::NoGrant => "no_grant",
            Self::EditorBusy => "editor_busy",
            Self::BackingHostOwnedLeaf => "backing_host_owned_leaf",
            Self::BackingBlock => "backing_block",
            Self::BackingMalformed => "backing_malformed",
            Self::BackingRetired => "backing_retired",
            Self::EditRefused => "edit_refused",
            Self::JournalFull => "journal_full",
            Self::RootUnavailableBusy => "root_unavailable_busy",
            Self::RootUnavailableStale => "root_unavailable_stale",
            Self::RootUnavailableMetadataRequired => "root_unavailable_metadata_required",
        }
    }
}

/// Provenance only: permission faults do not establish COW ownership.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum CopyRefusalReason {
    ForbiddenRange,
    Validator,
    GuardedFault,
    OwnerFault,
    ArmTranslation(u8),
    OwnerAbsent,
    OwnerMismatch,
    OwnerBusy,
    OwnerDependency,
}

impl CopyRefusalReason {
    pub const fn code(self) -> u64 {
        match self {
            Self::ForbiddenRange => 1,
            Self::Validator => 2,
            Self::GuardedFault => 3,
            Self::OwnerFault => 4,
            Self::OwnerAbsent => 5,
            Self::OwnerMismatch => 6,
            Self::OwnerBusy => 7,
            Self::OwnerDependency => 8,
            Self::ArmTranslation(fst) => 0x100 | fst as u64,
        }
    }
}

/// The code boundary that produced a frame sample. A fresh trap can itself
/// be an SVC replay: correlate its PC/binding with the preceding replay row.
/// These observations never change execution or claim to be a full census.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(u64)]
pub enum SyscallFrameSource {
    FreshTrap = 1,
    DecodedDispatch = 2,
    OwnerInputRedispatch = 3,
    SchedulerSavedReturn = 4,
    SchedulerObjectReplay = 5,
    SchedulerOwnerReplay = 6,
    SchedulerSavedReplay = 7,
    HostIpcReplay = 8,
    FutexErrorReturn = 9,
}
impl SyscallFrameSource {
    pub const fn label(self) -> &'static str {
        match self {
            Self::FreshTrap => "fresh-trap",
            Self::DecodedDispatch => "decoded-dispatch",
            Self::OwnerInputRedispatch => "owner-input-redispatch",
            Self::SchedulerSavedReturn => "scheduler-saved-return",
            Self::SchedulerObjectReplay => "scheduler-object-replay",
            Self::SchedulerOwnerReplay => "scheduler-owner-replay",
            Self::SchedulerSavedReplay => "scheduler-saved-replay",
            Self::HostIpcReplay => "host-ipc-replay",
            Self::FutexErrorReturn => "futex-error-return",
        }
    }
    fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::FreshTrap,
            2 => Self::DecodedDispatch,
            3 => Self::OwnerInputRedispatch,
            4 => Self::SchedulerSavedReturn,
            5 => Self::SchedulerObjectReplay,
            6 => Self::SchedulerOwnerReplay,
            7 => Self::SchedulerSavedReplay,
            8 => Self::HostIpcReplay,
            9 => Self::FutexErrorReturn,
            _ => return None,
        })
    }
}

/// One diagnostic sample. It is observational and grants no copy authority.
pub struct CopyRefusal {
    /// The argument words actually decoded at the copy site (zero-based).
    pub arguments: [u64; 6],
    pub pc: u64,
    pub ordinal: carrick_syscall_abi::CanonicalNr,
    pub address: carrick_guest_arch::UserVa,
    pub len: carrick_guest_arch::GuestLen,
    pub argument: Option<usize>,
    pub access: carrick_guest_arch::Access,
    pub reason: CopyRefusalReason,
    pub owner_present: bool,
    pub presented: Option<ExecutionBinding>,
    pub expected: Option<ExecutionBinding>,
}

/// Per-syscall accounting counters maintained by the EL1 kernel in the shared aperture.
#[repr(C)]
pub struct Counters {
    /// Number of times syscall nr was serviced at EL1 without VM exit.
    pub served: [AtomicU64; 512],
    /// Number of times syscall nr was forwarded to the host.
    pub forwarded: [AtomicU64; 512],
    /// GIC interrupts EL1 took and completed, by INTID (SGIs 0-15, PPIs
    /// 16-31); written by the vector page's IRQ hook.
    pub irq_taken: [AtomicU64; 32],
    /// Data/memory abort exceptions taken into EL1.
    pub fault_taken: AtomicU64,
    /// EL1 scheduler exits indexed by [`El1ExitReason`].
    pub exit_reasons: [AtomicU64; El1ExitReason::COUNT],
    /// Pipe/eventfd calls the EL1 adapter left for the host, by [`IpcLeave`].
    pub ipc_leaves: [AtomicU64; IpcLeave::COUNT],
    /// Exact lifecycle declines; separate from the eventual host exit class.
    pub lifecycle_declines: [AtomicU64; LifecycleDecline::COUNT],
    /// Delegated-MM anonymous calls EL1 left for the host, by
    /// [`AnonymousLeave`].
    pub anonymous_leaves: [AtomicU64; AnonymousLeave::COUNT],
    /// Syscall refusals answering -ENOSYS directly from kernel entry, indexed
    /// by native ordinal 0..512 plus one overflow bucket for values >= 512
    /// and unmapped/undecodable natives.
    pub refused: [AtomicU64; 513],
    /// Subset of refusals issued for a process other than the namespace root.
    pub refused_child: [AtomicU64; 513],
    /// Carrier venue refusals, separate from ring routing refusals.
    pub venue_refused: [AtomicU64; 513],
    pub venue_refused_child: [AtomicU64; 513],
    /// First 16 argument-copy refusals. Each immutable row is published by
    /// word 0 (1 = committed): ordinal, VA, length, argument (6 = derived),
    /// direction (0 = in, 1 = out), reason, owner-present, then the presented
    /// and expected binding (MM, execution generation, task, thread generation).
    /// Then PC and the six raw decoded argument words (indices 0 through 5).
    /// Zero binding words denote an absent identity, never a matching owner.
    pub copy_refusals: [[AtomicU64; 23]; 16],
    pub copy_refusal_slots: AtomicU64,
    /// First 32 ppoll frame-source or unexpected futex-error samples,
    /// not a complete execution census.
    /// commit, source, ordinal, PC, slot, `binding[4]`, `arguments[6]`, syndrome.
    pub syscall_frames: [[AtomicU64; 16]; 32],
    pub syscall_frame_slots: AtomicU64,
    /// Contended user faults that parked on the key their probe named when
    /// that key belongs to another cause than the one that first refused the
    /// fault: the holder changed between the refusal and the probe (#2763).
    pub fault_parks_on_probed_cause: AtomicU64,
    /// Entries into the shared Linux process runtime that a ring syscall
    /// paid, by [`ProcessEntrySite`] (#3229): one served call owes at most
    /// one, the dispatch entry, when its return has no work.
    pub process_entries: [AtomicU64; ProcessEntrySite::COUNT],
    /// Pipe, eventfd and epoll waits the EL1 adapter served in the ring, by
    /// [`IpcWait`]: each cause counted where it happens, beside
    /// [`Self::ipc_leaves`] (#4118).
    pub ipc_waits: [AtomicU64; IpcWait::COUNT],
    /// Fork refusals, unavailable fault selections and the kernel heap
    /// gauge (#3231 section 5).
    pub capacity: CapacityCensus,
}

/// How a pipe, eventfd or epoll wait the EL1 adapter served in the ring
/// progressed (#4118): the call enrolled on its object's wait queue and
/// parked, and a ring writer's notification of that queue either queued
/// the waiter in the ring or deferred it to the host. Append only.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(usize)]
pub enum IpcWait {
    /// A would-block call enrolled on its object's wait queue and parked.
    Parked = 0,
    /// Waiters a ring notification of an object's wait queue queued in the
    /// ring (an in-ring wake).
    WokeInRing = 1,
    /// Waiters a ring notification left to the host (a stopped home slot
    /// or address-space admission prevented placement).
    WokeDeferred = 2,
}

impl IpcWait {
    pub const COUNT: usize = 3;

    /// Every variant, in ordinal order.
    pub const ALL: [IpcWait; Self::COUNT] = [Self::Parked, Self::WokeInRing, Self::WokeDeferred];

    /// The stable snake_case name reports key this variant by.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Parked => "parked",
            Self::WokeInRing => "woke_in_ring",
            Self::WokeDeferred => "woke_deferred",
        }
    }
}

/// Where a ring syscall entered the shared Linux process runtime (#3229).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(usize)]
pub enum ProcessEntrySite {
    /// The syscall's own dispatch entry.
    Dispatch = 0,
    /// The return-to-user signal checkpoint after a syscall.
    SyscallReturn = 1,
    /// The return-to-user signal checkpoint after an interrupt.
    IrqReturn = 2,
}

impl ProcessEntrySite {
    pub const COUNT: usize = 3;
}

/// The authority that declined to serve the operation.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum RefusalVenue {
    Ring,
    Carrier,
}

impl Counters {
    pub const fn new() -> Self {
        Self {
            served: [const { AtomicU64::new(0) }; 512],
            forwarded: [const { AtomicU64::new(0) }; 512],
            irq_taken: [const { AtomicU64::new(0) }; 32],
            fault_taken: AtomicU64::new(0),
            exit_reasons: [const { AtomicU64::new(0) }; El1ExitReason::COUNT],
            ipc_leaves: [const { AtomicU64::new(0) }; IpcLeave::COUNT],
            lifecycle_declines: [const { AtomicU64::new(0) }; LifecycleDecline::COUNT],
            anonymous_leaves: [const { AtomicU64::new(0) }; AnonymousLeave::COUNT],
            refused: [const { AtomicU64::new(0) }; 513],
            refused_child: [const { AtomicU64::new(0) }; 513],
            venue_refused: [const { AtomicU64::new(0) }; 513],
            venue_refused_child: [const { AtomicU64::new(0) }; 513],
            copy_refusals: [const { [const { AtomicU64::new(0) }; 23] }; 16],
            copy_refusal_slots: AtomicU64::new(0),
            syscall_frames: [const { [const { AtomicU64::new(0) }; 16] }; 32],
            syscall_frame_slots: AtomicU64::new(0),
            fault_parks_on_probed_cause: AtomicU64::new(0),
            process_entries: [const { AtomicU64::new(0) }; ProcessEntrySite::COUNT],
            ipc_waits: [const { AtomicU64::new(0) }; IpcWait::COUNT],
            capacity: CapacityCensus::new(),
        }
    }

    pub fn copy_snapshot(&self) -> Self {
        let snapshot = Self::new();
        for i in 0..512 {
            snapshot.served[i].store(self.served[i].load(Ordering::Relaxed), Ordering::Relaxed);
            snapshot.forwarded[i]
                .store(self.forwarded[i].load(Ordering::Relaxed), Ordering::Relaxed);
        }
        for i in 0..32 {
            snapshot.irq_taken[i]
                .store(self.irq_taken[i].load(Ordering::Relaxed), Ordering::Relaxed);
        }
        snapshot
            .fault_taken
            .store(self.fault_taken.load(Ordering::Relaxed), Ordering::Relaxed);
        for i in 0..El1ExitReason::COUNT {
            snapshot.exit_reasons[i].store(
                self.exit_reasons[i].load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
        }
        for i in 0..IpcLeave::COUNT {
            snapshot.ipc_leaves[i].store(
                self.ipc_leaves[i].load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
        }
        for (target, source) in snapshot
            .lifecycle_declines
            .iter()
            .zip(&self.lifecycle_declines)
        {
            target.store(source.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        for i in 0..AnonymousLeave::COUNT {
            snapshot.anonymous_leaves[i].store(
                self.anonymous_leaves[i].load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
        }
        for i in 0..513 {
            snapshot.refused[i].store(self.refused[i].load(Ordering::Relaxed), Ordering::Relaxed);
            snapshot.refused_child[i].store(
                self.refused_child[i].load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            snapshot.venue_refused[i].store(
                self.venue_refused[i].load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            snapshot.venue_refused_child[i].store(
                self.venue_refused_child[i].load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
        }
        for row in &self.copy_refusals {
            if row[0].load(Ordering::Acquire) == 1 {
                snapshot.publish_copy_refusal(core::array::from_fn(|i| {
                    row[i + 1].load(Ordering::Relaxed)
                }));
            }
        }
        for row in &self.syscall_frames {
            if row[0].load(Ordering::Acquire) == 1 {
                snapshot.publish_syscall_frame(core::array::from_fn(|i| {
                    row[i + 1].load(Ordering::Relaxed)
                }));
            }
        }
        snapshot.fault_parks_on_probed_cause.store(
            self.fault_parks_on_probed_cause.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        for (target, source) in snapshot.process_entries.iter().zip(&self.process_entries) {
            target.store(source.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        for (target, source) in snapshot.ipc_waits.iter().zip(&self.ipc_waits) {
            target.store(source.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        snapshot.capacity.copy_from(&self.capacity);
        snapshot
    }

    /// Bounded, non-blocking diagnostic publication; a full buffer is retained.
    pub fn record_copy_refusal(&self, refusal: CopyRefusal) {
        self.publish_copy_refusal([
            refusal.ordinal.raw(),
            refusal.address.raw(),
            refusal.len.raw(),
            refusal.argument.filter(|&i| i < 6).unwrap_or(6) as u64,
            u64::from(refusal.access == carrick_guest_arch::Access::Write),
            refusal.reason.code(),
            u64::from(refusal.owner_present),
            refusal.presented.map_or(0, |b| b.mm.raw()),
            refusal.presented.map_or(0, |b| b.generation.raw()),
            refusal.presented.map_or(0, |b| b.task.raw()),
            refusal.presented.map_or(0, |b| b.thread_generation.raw()),
            refusal.expected.map_or(0, |b| b.mm.raw()),
            refusal.expected.map_or(0, |b| b.generation.raw()),
            refusal.expected.map_or(0, |b| b.task.raw()),
            refusal.expected.map_or(0, |b| b.thread_generation.raw()),
            refusal.pc,
            refusal.arguments[0],
            refusal.arguments[1],
            refusal.arguments[2],
            refusal.arguments[3],
            refusal.arguments[4],
            refusal.arguments[5],
        ]);
    }

    fn publish_copy_refusal(&self, words: [u64; 22]) {
        let Ok(slot) =
            self.copy_refusal_slots
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    (n < 16).then_some(n + 1)
                })
        else {
            return;
        };
        let row = &self.copy_refusals[slot as usize];
        for (target, value) in row[1..].iter().zip(words) {
            target.store(value, Ordering::Relaxed);
        }
        row[0].store(1, Ordering::Release);
    }

    /// Stream committed diagnostic rows without allocating or copying the store.
    pub fn write_copy_refusals(&self, output: &mut impl core::fmt::Write) -> core::fmt::Result {
        let mut found = false;
        for row in &self.copy_refusals {
            if row[0].load(Ordering::Acquire) != 1 {
                continue;
            }
            found = true;
            let word = |i: usize| row[i].load(Ordering::Relaxed);
            let reason = word(6);
            let label = match reason {
                1 => "forbidden-range",
                2 => "validator-other",
                3 => "guarded-fault",
                4 => "owner-efault",
                5 => "owner-absent",
                6 => "owner-mismatch",
                7 => "owner-busy",
                8 => "owner-wait",
                _ if reason & 0x100 != 0 => "arm-translation",
                _ => "unknown",
            };
            write!(
                output,
                "copy-refusal nr={} va={:#x} len={} argument={} direction={} reason={label}",
                word(1),
                word(2),
                word(3),
                word(4),
                if word(5) == 0 { "in" } else { "out" }
            )?;
            if reason & 0x100 != 0 {
                write!(output, "(PAR.FST={:#x})", reason & 0x3f)?;
            }
            writeln!(
                output,
                " owner={} presented[mm={},generation={},task={},thread={}] expected[mm={},generation={},task={},thread={}] source=decoded-dispatch pc={:#x} args=[{:#x},{:#x},{:#x},{:#x},{:#x},{:#x}]",
                word(7),
                word(8),
                word(9),
                word(10),
                word(11),
                word(12),
                word(13),
                word(14),
                word(15),
                word(16),
                word(17),
                word(18),
                word(19),
                word(20),
                word(21),
                word(22)
            )?;
        }
        if !found {
            writeln!(output, "copy-refusal: no committed rows")?;
        }
        Ok(())
    }

    /// Sample the real ppoll frame at a named execution boundary. Limit the
    /// store to ppoll so unrelated startup calls cannot evict the failing call.
    pub fn record_syscall_frame(
        &self,
        source: SyscallFrameSource,
        frame: &TrapFrame,
        binding: ExecutionBinding,
    ) {
        if frame.x[8] != carrick_syscall_abi::nr::PPOLL.raw() {
            return;
        }
        self.publish_syscall_frame([
            source as u64,
            frame.x[8],
            frame.elr,
            frame.slot,
            binding.mm.raw(),
            binding.generation.raw(),
            binding.task.raw(),
            binding.thread_generation.raw(),
            frame.x[0],
            frame.x[1],
            frame.x[2],
            frame.x[3],
            frame.x[4],
            frame.x[5],
            frame.esr,
        ]);
    }

    /// Retain unexpected in-ring futex errors in the existing bounded diagnostic
    /// buffer. Normal wait outcomes do not consume samples. This is observation,
    /// never syscall completion authority; a full prefix cannot prove absence.
    pub fn record_futex_error(
        &self,
        arguments: [u64; 6],
        result: i64,
        pc: u64,
        slot: u64,
        binding: Option<ExecutionBinding>,
    ) {
        let wait = matches!(
            arguments[1] & carrick_syscall_abi::LINUX_FUTEX_CMD_MASK,
            carrick_syscall_abi::LINUX_FUTEX_WAIT | carrick_syscall_abi::LINUX_FUTEX_WAIT_BITSET
        );
        if result == 0
            || result == carrick_syscall_abi::LINUX_EINTR.guest_retval()
            || result == carrick_syscall_abi::LINUX_EAGAIN.guest_retval()
            || result == carrick_syscall_abi::LINUX_ETIMEDOUT.guest_retval()
            || (result > 0 && !wait)
        {
            return;
        }
        self.publish_syscall_frame([
            SyscallFrameSource::FutexErrorReturn as u64,
            carrick_syscall_abi::nr::FUTEX.raw(),
            pc,
            slot,
            binding.map_or(0, |binding| binding.mm.raw()),
            binding.map_or(0, |binding| binding.generation.raw()),
            binding.map_or(0, |binding| binding.task.raw()),
            binding.map_or(0, |binding| binding.thread_generation.raw()),
            arguments[0],
            arguments[1],
            arguments[2],
            arguments[3],
            arguments[4],
            arguments[5],
            result as u64,
        ]);
    }

    /// The final ARM native refusal owns the actual errno 38 decision but has
    /// no execution binding parameter. Zero identity fields mean unavailable.
    pub fn record_futex_refusal(&self, frame: &TrapFrame) {
        if frame.x[8] == carrick_syscall_abi::nr::FUTEX.raw() {
            self.record_futex_error(
                core::array::from_fn(|i| frame.x[i]),
                carrick_syscall_abi::LINUX_ENOSYS.guest_retval(),
                frame.elr,
                frame.slot,
                None,
            );
        }
    }

    fn publish_syscall_frame(&self, words: [u64; 15]) {
        let Ok(slot) =
            self.syscall_frame_slots
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    (n < 32).then_some(n + 1)
                })
        else {
            return;
        };
        let row = &self.syscall_frames[slot as usize];
        for (target, value) in row[1..].iter().zip(words) {
            target.store(value, Ordering::Relaxed);
        }
        row[0].store(1, Ordering::Release);
    }

    pub fn write_syscall_frames(&self, output: &mut impl core::fmt::Write) -> core::fmt::Result {
        for (sample, row) in self.syscall_frames.iter().enumerate() {
            if row[0].load(Ordering::Acquire) != 1 {
                continue;
            }
            let word = |i: usize| row[i].load(Ordering::Relaxed);
            let source = SyscallFrameSource::from_code(word(1)).map_or("unknown", |s| s.label());
            if word(1) == SyscallFrameSource::FutexErrorReturn as u64 {
                Self::write_futex_error_sample(output, sample, row)?;
                continue;
            }

            writeln!(
                output,
                "syscall-frame sample={sample} source={source} nr={} pc={:#x} slot={} binding[mm={},generation={},task={},thread={}] args=[{:#x},{:#x},{:#x},{:#x},{:#x},{:#x}] {}={:#x}",
                word(2),
                word(3),
                word(4),
                word(5),
                word(6),
                word(7),
                word(8),
                word(9),
                word(10),
                word(11),
                word(12),
                word(13),
                word(14),
                if word(1) == SyscallFrameSource::HostIpcReplay as u64 {
                    "argument-write-mask"
                } else {
                    "esr"
                },
                word(15)
            )?;
        }
        writeln!(
            output,
            "syscall-frame samples={}/32 (bounded prefix; not a census)",
            self.syscall_frame_slots.load(Ordering::Relaxed)
        )
    }

    fn write_futex_error_sample(
        output: &mut impl core::fmt::Write,
        sample: usize,
        row: &[AtomicU64; 16],
    ) -> core::fmt::Result {
        let word = |i: usize| row[i].load(Ordering::Relaxed);
        writeln!(
            output,
            "futex-error sample={sample} pc={:#x} slot={} task={} thread={} address={:#x} op={} value={} timeout={:#x} uaddr2={:#x} mask={:#x} result={} errno={}",
            word(3),
            word(4),
            word(7),
            word(8),
            word(9),
            word(10),
            word(11),
            word(12),
            word(13),
            word(14),
            word(15) as i64,
            if (word(15) as i64) < 0 {
                (word(15) as i64).unsigned_abs()
            } else {
                0
            }
        )?;
        Ok(())
    }

    /// A futex-only view; ppoll frames cannot masquerade as futex evidence.
    pub fn write_futex_errors(&self, output: &mut impl core::fmt::Write) -> core::fmt::Result {
        let mut count = 0;
        for (sample, row) in self.syscall_frames.iter().enumerate() {
            if row[0].load(Ordering::Acquire) == 1
                && row[1].load(Ordering::Relaxed) == SyscallFrameSource::FutexErrorReturn as u64
            {
                Self::write_futex_error_sample(output, sample, row)?;
                count += 1;
            }
        }
        writeln!(
            output,
            "futex-error samples={count} shared-slots={}/32 (bounded prefix; not a census)",
            self.syscall_frame_slots.load(Ordering::Relaxed)
        )
    }

    /// Count one entry into the shared Linux process runtime at `site`.
    pub fn record_process_entry(&self, site: ProcessEntrySite) {
        self.process_entries[site as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_refusal(
        &self,
        ordinal: carrick_guest_arch::NativeOrdinal,
        origin: carrick_core_abi::service::ServiceOrigin,
        venue: RefusalVenue,
    ) {
        let bucket = ordinal.raw().min(512) as usize;
        let (total, children) = match venue {
            RefusalVenue::Ring => (&self.refused, &self.refused_child),
            RefusalVenue::Carrier => (&self.venue_refused, &self.venue_refused_child),
        };
        total[bucket].fetch_add(1, Ordering::Relaxed);
        if origin == carrick_core_abi::service::ServiceOrigin::Descendant {
            children[bucket].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_lifecycle_decline(&self, reason: LifecycleDecline) {
        self.lifecycle_declines[reason as usize].fetch_add(1, Ordering::Relaxed);
    }
}

const _: () = assert!(core::mem::size_of::<Counters>() as u64 <= EL1_COUNTERS_SIZE);

impl Default for Counters {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Counters {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Counters")
            .field("forwarded_64", &self.forwarded[64].load(Ordering::Relaxed))
            .finish()
    }
}

/// Byte offset of the inotify table within the region.
pub const EL1_INOTIFY_TABLE_OFFSET: u64 = EL1_CACHE_OFFSET + EL1_CACHE_SIZE;

/// Base guest virtual address of the inotify table.
pub const EL1_INOTIFY_TABLE_BASE: u64 = EL1_REGION_BASE + EL1_INOTIFY_TABLE_OFFSET;

/// Size of the inotify table (3 MiB).
pub const EL1_INOTIFY_TABLE_SIZE: u64 = 0x30_0000;

/// Byte offset of the name cache within the region.
pub const EL1_NAME_CACHE_OFFSET: u64 = EL1_INOTIFY_TABLE_OFFSET + EL1_INOTIFY_TABLE_SIZE;

/// Base guest virtual address of the name cache.
pub const EL1_NAME_CACHE_BASE: u64 = EL1_REGION_BASE + EL1_NAME_CACHE_OFFSET;

/// Size of the name cache (64 KiB).
pub const EL1_NAME_CACHE_SIZE: u64 = 0x1_0000;

pub use carrick_sched_core::process::identity_allocator::VisibleNamespace;
pub use carrick_sched_core::{
    Aarch64ParkedContext, AddressSpaces, BoundedSpin, Claim, CurrentHandback, CurrentRelease,
    ExcludedEditor, Exhausted, FirstEntryActivation, Handback, HomeRetention, HostClaim,
    HostPlacement, HostTransfer, LockWait, OwedPasses, ParkedContextRead, ParkedSnapshotBusy,
    RecordId, RecordRef, Requeue, RetainedHome, RetainedHomeRefusal, RetainedHomeTerminal,
    ServiceHead, SlotDrain, SlotId, SlotState, SwitchedIn, ThreadCtx, ThreadIdentity, WakeEffects,
    WakeRecord, Waker, ZONE_SLOTS, ZoneCredentials, ZoneNamespaceIds, ZoneNamespaceSource,
};

/// The ARM guest and its carrier share one record context type. Every zone
/// reference uses these aliases, including host tests on non-ARM machines.
/// CPL0 uses its separate `ZoneTables<ParkedContextWords>` ABI.
pub type ZoneTables = carrick_sched_core::ZoneTables<Aarch64ParkedContext>;
pub type ZoneRecord = carrick_sched_core::ZoneRecord<Aarch64ParkedContext>;

/// Byte offset of the in-guest scheduler's tables ([`ZoneTables`]: futex
/// wait queues, parked-thread records, per-vCPU run queues).
pub const EL1_ZONE_OFFSET: u64 = EL1_REGION_SIZE - EL1_ZONE_SIZE;

/// Base guest virtual address of the zone tables.
pub const EL1_ZONE_BASE: u64 = EL1_REGION_BASE + EL1_ZONE_OFFSET;

/// Page-rounded scheduler storage at the end of the region. Its object
/// readiness arrays cover the same ceiling as the elastic IPC object store.
pub const EL1_ZONE_SIZE: u64 =
    (core::mem::size_of::<ZoneTables>() as u64).div_ceil(0x4000) * 0x4000;

const _: () = assert!(core::mem::size_of::<ZoneTables>() as u64 <= EL1_ZONE_SIZE);
const _: () = assert!(EL1_ZONE_OFFSET.is_multiple_of(core::mem::align_of::<ZoneTables>() as u64));
const _: () = assert!(carrick_sched_core::ZONE_SLOTS as u64 >= EL1_STACK_SLOTS);

const _: () = assert!(EL1_REGION_BASE.is_multiple_of(0x0400_0000));
const _: () = assert!(EL1_REGION_SIZE.is_multiple_of(0x0400_0000));
const _: () = assert!(EL1_IMAGE_OFFSET + EL1_IMAGE_SIZE.raw() <= EL1_COUNTERS_OFFSET);
const _: () = assert!(EL1_COUNTERS_OFFSET + EL1_COUNTERS_SIZE <= EL1_STACKS_OFFSET);
const _: () = assert!(
    EL1_STACKS_OFFSET + EL1_STACK_SLOTS * EL1_STACK_STRIDE <= EL1_STACKS_OFFSET + EL1_STACKS_SIZE
);
const _: () = assert!(EL1_STACKS_OFFSET + EL1_STACKS_SIZE <= EL1_CURRENT_TASKS_OFFSET);
const _: () = assert!(
    EL1_CURRENT_TASKS_OFFSET + EL1_STACK_SLOTS * core::mem::size_of::<CurrentTask>() as u64
        <= EL1_METADATA_MAILBOX_OFFSET
);
const _: () = assert!(
    EL1_METADATA_MAILBOX_OFFSET
        .is_multiple_of(core::mem::align_of::<MetadataGrantMailbox>() as u64)
);
const _: () = assert!(
    EL1_METADATA_MAILBOX_OFFSET + core::mem::size_of::<MetadataGrantMailbox>() as u64
        <= EL1_FRAME_GRANT_MAILBOX_OFFSET
);
const _: () = assert!(
    EL1_FRAME_GRANT_MAILBOX_OFFSET
        .is_multiple_of(core::mem::align_of::<FrameGrantMailboxes>() as u64)
);
const _: () = assert!(
    EL1_FRAME_GRANT_MAILBOX_OFFSET + core::mem::size_of::<FrameGrantMailboxes>() as u64
        <= EL1_FRAME_GRANT_RESIDENCY_OFFSET
);
const _: () = assert!(
    EL1_FRAME_GRANT_RESIDENCY_OFFSET
        .is_multiple_of(core::mem::align_of::<FrameGrantResidencyTable>() as u64)
);
const _: () = assert!(
    EL1_FRAME_GRANT_RESIDENCY_OFFSET + core::mem::size_of::<FrameGrantResidencyTable>() as u64
        <= EL1_CURRENT_TASKS_OFFSET + EL1_CURRENT_TASKS_SIZE
);
const _: () = assert!(
    EL1_SIGNAL_INGRESS_OFFSET + EL1_SIGNAL_INGRESS_RESERVED_SIZE
        <= EL1_CURRENT_TASKS_OFFSET + EL1_CURRENT_TASKS_SIZE
);
const _: () = assert!(
    core::mem::size_of::<SharedSignalIngressQueue>() as u64 <= EL1_SIGNAL_INGRESS_RESERVED_SIZE
);
const _: () = assert!(
    EL1_SIGNAL_INGRESS_OFFSET
        .is_multiple_of(core::mem::align_of::<SharedSignalIngressQueue>() as u64)
);
const _: () = assert!(EL1_SIGNAL_INGRESS_OFFSET.is_multiple_of(64));
const _: () =
    assert!(EL1_CURRENT_TASKS_OFFSET + EL1_CURRENT_TASKS_SIZE <= EL1_BOOTSTRAP_METADATA_OFFSET);
const _: () =
    assert!(EL1_BOOTSTRAP_METADATA_OFFSET + EL1_BOOTSTRAP_METADATA_SIZE <= EL1_HEAP_OFFSET);
const _: () = assert!(EL1_OBJECT_TABLE_OFFSET + EL1_OBJECT_TABLE_SIZE <= EL1_FD_MAP_OFFSET);
const _: () = assert!(EL1_FD_MAP_OFFSET + EL1_FD_MAP_SIZE <= EL1_CACHE_OFFSET);
const _: () = assert!(EL1_CACHE_OFFSET + EL1_CACHE_SIZE <= EL1_INOTIFY_TABLE_OFFSET);
const _: () = assert!(EL1_INOTIFY_TABLE_OFFSET + EL1_INOTIFY_TABLE_SIZE <= EL1_NAME_CACHE_OFFSET);
const _: () = assert!(EL1_NAME_CACHE_OFFSET + EL1_NAME_CACHE_SIZE <= EL1_ZONE_OFFSET);
const _: () = assert!(EL1_ZONE_OFFSET + EL1_ZONE_SIZE <= EL1_REGION_SIZE);

use core::sync::atomic::AtomicUsize;

static EL1_REGION_HOST_PTR: AtomicUsize = AtomicUsize::new(0);

/// Record the host virtual address of the mapped EL1 region.
pub fn record_el1_region_host_ptr(ptr: usize) {
    EL1_REGION_HOST_PTR.store(ptr, Ordering::Release);
}

/// Read the host virtual address of the mapped EL1 region.
pub fn get_el1_region_host_ptr() -> usize {
    EL1_REGION_HOST_PTR.load(Ordering::Acquire)
}

/// Clear a retired aperture only if it is still the published mapping.
/// A late drop of an old VM cannot revoke a successor VM's aperture.
pub fn clear_el1_region_host_ptr_if(expected: usize) -> bool {
    EL1_REGION_HOST_PTR
        .compare_exchange(expected, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

/// A host reader's share of the mapping behind the published EL1 region.
///
/// It grants no access; it keeps the region's bytes mapped while held.
pub type El1RegionMappingPin = alloc::sync::Arc<dyn core::any::Any + Send + Sync>;

/// One consistent reading of the published EL1 region for a host reader that
/// keeps addressing it after the read (carrick#4063).
pub struct El1RegionHostSample {
    /// The published host address, or zero when no region is published.
    pub ptr: usize,
    /// Ownership of the mapping at `ptr`, when its publisher shares it. A
    /// reader that keeps this alive may address the region after the
    /// publisher withdrew it. `None` means the publisher keeps sole
    /// ownership (a carrier's region lives as long as its VM) and the reader
    /// relies on that publisher's own retirement order, as before.
    pub mapping: Option<El1RegionMappingPin>,
}

/// Reads the published word together with the ownership its publisher
/// shares, atomically with respect to that publisher's withdrawal.
pub type El1RegionHostSampler = fn() -> El1RegionHostSample;

static EL1_REGION_HOST_SAMPLER: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Install the sampler of a publisher that shares ownership of the regions
/// it publishes. One publisher kind per process installs one; installing the
/// same sampler again is a no-op.
///
/// # Safety
///
/// Host readers dereference what the sampler returns, so every sample it
/// returns must satisfy, for as long as the sample lives:
///
/// - `ptr` is zero, or the host address of a mapped EL1 region of at least
///   [`EL1_REGION_SIZE`] bytes that was published in this process's EL1
///   region word ([`record_el1_region_host_ptr`]) when it was sampled;
/// - a `Some(mapping)` keeps exactly that region mapped while it is held,
///   even after its publisher withdraws and drops the region;
/// - a `None` mapping is only returned for a region whose publisher keeps it
///   mapped until it withdraws the word, as [`record_el1_region_host_ptr`]
///   requires of every publisher;
/// - the sampler reads the word and the mapping atomically with respect to
///   its publisher's withdrawal, so a sample never pairs one region's address
///   with another region's mapping.
///
/// A safe caller cannot install a sampler (carrick#4064):
///
/// ```compile_fail,E0133
/// fn forged() -> carrick_el1_abi::El1RegionHostSample {
///     carrick_el1_abi::El1RegionHostSample { ptr: 0x1000, mapping: None }
/// }
/// carrick_el1_abi::install_el1_region_host_sampler(forged);
/// ```
///
/// # Panics
///
/// When a different sampler is already installed: two publishers would each
/// believe they order every withdrawal against every sample.
pub unsafe fn install_el1_region_host_sampler(sampler: El1RegionHostSampler) {
    let new = sampler as *mut ();
    match EL1_REGION_HOST_SAMPLER.compare_exchange(
        core::ptr::null_mut(),
        new,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => {}
        Err(installed) => assert!(
            core::ptr::fn_addr_eq(
                // SAFETY: the only values stored are null and
                // `El1RegionHostSampler` pointers, and this one is not null.
                unsafe { core::mem::transmute::<*mut (), El1RegionHostSampler>(installed) },
                sampler
            ),
            "a different EL1 region host sampler is already installed"
        ),
    }
}

/// Read the published EL1 region for a host reader that keeps addressing it:
/// the address, and the mapping ownership its publisher shares, if any.
pub fn sample_el1_region_host() -> El1RegionHostSample {
    sample_el1_region_host_around(|| {})
}

/// [`sample_el1_region_host`], running `between` after the publication word
/// is read and before the installed sampler is: the one point where a first
/// installation and publication can interleave with a reader (carrick#4064).
/// Only a witness of that interleaving passes anything but a no-op.
///
/// The order is the guarantee. A publisher installs its sampler before it
/// stores a word, so a reader whose acquire load of the word sees a sharing
/// publisher's address also sees that publisher's sampler, and takes its
/// locked sample instead of the word. Only a word stored by a publisher that
/// installed no sampler (a carrier, which keeps its region mapped until it
/// withdraws the word) is returned without ownership.
#[doc(hidden)]
pub fn sample_el1_region_host_around(between: impl FnOnce()) -> El1RegionHostSample {
    let ptr = get_el1_region_host_ptr();
    between();
    let installed = EL1_REGION_HOST_SAMPLER.load(Ordering::Acquire);
    if installed.is_null() {
        return El1RegionHostSample { ptr, mapping: None };
    }
    // SAFETY: the only non-null values stored are `El1RegionHostSampler`
    // pointers (see `install_el1_region_host_sampler`).
    let sampler = unsafe { core::mem::transmute::<*mut (), El1RegionHostSampler>(installed) };
    sampler()
}

/// Shared aperture control word.
#[repr(C, align(64))]
pub struct ApertureControl {
    pub control: core::sync::atomic::AtomicU64,
}

impl ApertureControl {
    pub const fn new() -> Self {
        Self {
            control: core::sync::atomic::AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn is_strict(&self) -> bool {
        (self.control.load(Ordering::Acquire) & APERTURE_CONTROL_ARM_RING_FIRST_OPT_OUT) == 0
    }

    #[inline]
    pub fn set_strict(&self, strict: bool) {
        if strict {
            self.control
                .fetch_and(!APERTURE_CONTROL_ARM_RING_FIRST_OPT_OUT, Ordering::Release);
        } else {
            self.control
                .fetch_or(APERTURE_CONTROL_ARM_RING_FIRST_OPT_OUT, Ordering::Release);
        }
    }
}

impl Default for ApertureControl {
    fn default() -> Self {
        Self::new()
    }
}

/// Read the ARM guest aperture control word.
///
/// # Safety
/// The caller must have mapped and initialized the ABI aperture at the ARM
/// kernel VA and retain that mapping for the returned reference's lifetime.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[inline]
pub unsafe fn aperture_control() -> &'static ApertureControl {
    unsafe { &*(EL1_APERTURE_CONTROL_BASE as *const ApertureControl) }
}

fn checked_aperture_host_address(base: usize, region_len: usize) -> Option<usize> {
    let offset = usize::try_from(EL1_APERTURE_CONTROL_OFFSET).ok()?;
    let end = offset.checked_add(core::mem::size_of::<ApertureControl>())?;
    if base == 0 || end > region_len {
        return None;
    }
    let address = base.checked_add(offset)?;
    base.checked_add(end)?;
    address
        .is_multiple_of(core::mem::align_of::<ApertureControl>())
        .then_some(address)
}

/// Read the host view of the guest aperture control word, if mapped.
///
/// # Safety
/// The caller must retain the registered, initialized EL1 region mapping
/// (EL1_REGION_SIZE bytes) throughout use of the returned reference. The
/// registration must not be replaced or unmapped while the reference is live.
pub unsafe fn host_aperture_control() -> Option<&'static ApertureControl> {
    let address =
        checked_aperture_host_address(get_el1_region_host_ptr(), EL1_REGION_SIZE as usize)?;
    // SAFETY: checked geometry keeps this aligned object within the registered
    // region; the caller retains the mapping and its initialized atomic word.
    unsafe { Some(&*(address as *const ApertureControl)) }
}

/// The shared IPC memory as one venue addresses it: the directory and the
/// pool at this venue's addresses (the host authority's allocations, or the
/// fixed EL1 VAs). Nothing here is persisted in shared memory.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct IpcWindow {
    directory: usize,
    directory_len: usize,
    pool: usize,
    pool_len: usize,
}

impl IpcWindow {
    /// Describe a venue's mapping. Fails closed on a directory that does not
    /// fit its span or a pool whose length is not the ABI's.
    ///
    /// # Safety
    /// Both ranges are mapped, shared with the other venue, for `'static`.
    pub unsafe fn new(
        directory: usize,
        directory_len: usize,
        pool: usize,
        pool_len: usize,
    ) -> Option<Self> {
        (directory != 0
            && pool != 0
            && directory_len >= ipc::IPC_DIRECTORY_BYTES
            && directory_len as u64 <= EL1_IPC_DIRECTORY_SPAN
            && pool_len as u64 == EL1_IPC_POOL_SPAN)
            .then_some(Self {
                directory,
                directory_len,
                pool,
                pool_len,
            })
    }
    pub const fn directory_ptr(self) -> usize {
        self.directory
    }
    pub const fn directory_len(self) -> usize {
        self.directory_len
    }
    pub const fn pool_ptr(self) -> usize {
        self.pool
    }
    pub const fn pool_len(self) -> usize {
        self.pool_len
    }
    /// Attach to the published directory; fails closed (`BadRegion`) until
    /// the host authority has published it.
    pub fn attach(self) -> Result<ipc::IpcRegion<'static>, ipc::IpcError> {
        // SAFETY: `new`'s contract; `attach` authenticates the header.
        unsafe {
            ipc::IpcRegion::attach(
                self.directory as *mut ipc::IpcDirectory,
                self.directory_len,
                self.pool as *mut u8,
                self.pool_len,
            )
        }
    }
}

/// The host IPC authority's memory, in the shape of the kernel authority's
/// accessors: what the carrier maps into the IPC window (the directory at
/// [`EL1_IPC_BASE`], the pool at [`EL1_IPC_POOL_BASE`]).
pub trait IpcWindowBacking: Send + Sync {
    fn directory_ptr(&self) -> *mut u8;
    fn directory_len(&self) -> usize;
    fn pool_ptr(&self) -> *mut u8;
    fn pool_len(&self) -> usize;
}

static IPC_WINDOW_HOST: [AtomicUsize; 4] = [const { AtomicUsize::new(0) }; 4];
static IPC_WINDOW_HOST_LIVE: AtomicU32 = AtomicU32::new(0);

/// Record the host's view of the window the carrier mapped (`None`: the
/// carrier retired it). Recorded by the mapping owner only.
pub fn record_ipc_window_host(window: Option<IpcWindow>) {
    IPC_WINDOW_HOST_LIVE.store(0, Ordering::Release);
    if let Some(w) = window {
        IPC_WINDOW_HOST[0].store(w.directory, Ordering::Relaxed);
        IPC_WINDOW_HOST[1].store(w.directory_len, Ordering::Relaxed);
        IPC_WINDOW_HOST[2].store(w.pool, Ordering::Relaxed);
        IPC_WINDOW_HOST[3].store(w.pool_len, Ordering::Relaxed);
        IPC_WINDOW_HOST_LIVE.store(1, Ordering::Release);
    }
}

/// The host's view of the mapped IPC window, if the carrier mapped one.
pub fn ipc_window_host() -> Option<IpcWindow> {
    if IPC_WINDOW_HOST_LIVE.load(Ordering::Acquire) == 0 {
        return None;
    }
    // SAFETY: recorded by the mapping owner, which retains the memory while
    // the record is live.
    unsafe {
        IpcWindow::new(
            IPC_WINDOW_HOST[0].load(Ordering::Relaxed),
            IPC_WINDOW_HOST[1].load(Ordering::Relaxed),
            IPC_WINDOW_HOST[2].load(Ordering::Relaxed),
            IPC_WINDOW_HOST[3].load(Ordering::Relaxed),
        )
    }
}

/// EL1's view of the IPC window (identity mapped kernel-only).
#[cfg(target_os = "none")]
pub fn ipc_window_guest() -> Option<IpcWindow> {
    // SAFETY: the window is mapped in every EL1 translation regime; an
    // unmapped window never has a published header, so attach fails.
    #[cfg(target_arch = "aarch64")]
    let (directory, pool) = (EL1_IPC_BASE, EL1_IPC_POOL_BASE);
    #[cfg(target_arch = "x86_64")]
    let (directory, pool) = (X86_CPL0_IPC_BASE, X86_CPL0_IPC_POOL_BASE);
    unsafe {
        IpcWindow::new(
            directory as usize,
            EL1_IPC_DIRECTORY_SPAN as usize,
            pool as usize,
            EL1_IPC_POOL_SPAN as usize,
        )
    }
}

/// Sample the host replay boundary in the existing bounded frame store.
/// The last word is an argument-register write mask for this source, rather
/// than an ESR. This is observational; it grants no execution authority.
pub fn record_host_ipc_replay(
    slot: Option<usize>,
    ordinal: carrick_syscall_abi::CanonicalNr,
    pc: u64,
    arguments: [u64; 6],
    argument_write_mask: u64,
) {
    let ptr = get_el1_region_host_ptr();
    let Some(slot) = slot.filter(|slot| *slot < EL1_STACK_SLOTS as usize) else {
        return;
    };
    if ptr == 0 || !matches!(ordinal.raw(), 22 | 73) {
        return;
    }
    // SAFETY: the published aperture outlives this carrier boundary. Only
    // atomics in the current-task snapshot and diagnostic store are accessed.
    let (counters, task) = unsafe {
        (
            &*((ptr + EL1_COUNTERS_OFFSET as usize) as *const Counters),
            &*((ptr
                + EL1_CURRENT_TASKS_OFFSET as usize
                + slot * core::mem::size_of::<CurrentTask>()) as *const CurrentTask),
        )
    };
    counters.publish_syscall_frame([
        SyscallFrameSource::HostIpcReplay as u64,
        ordinal.raw(),
        pc,
        slot as u64,
        task.mm.key.load(Ordering::Acquire),
        task.execution.generation.load(Ordering::Acquire).raw(),
        task.execution.task.load(Ordering::Acquire),
        task.mm.thread_generation.load(Ordering::Acquire),
        arguments[0],
        arguments[1],
        arguments[2],
        arguments[3],
        arguments[4],
        arguments[5],
        argument_write_mask,
    ]);
}

/// The IPC table map in the EL1 region, as the host maps it.
pub fn ipc_table_map_host() -> Option<&'static ipc_tables::IpcTableMap> {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 {
        return None;
    }
    // SAFETY: the EL1 region mapping outlives the carrier; the map is at an
    // aligned offset inside it and all-zero is an empty map.
    Some(unsafe { &*((ptr + EL1_IPC_TABLE_MAP_OFFSET as usize) as *const ipc_tables::IpcTableMap) })
}

/// The IPC table map in the EL1 region, as EL1 maps it.
#[cfg(target_os = "none")]
pub fn ipc_table_map_guest() -> &'static ipc_tables::IpcTableMap {
    // SAFETY: the EL1 region is mapped for EL1's lifetime.
    #[cfg(target_arch = "aarch64")]
    let base = EL1_REGION_BASE;
    #[cfg(target_arch = "x86_64")]
    let base = X86_CPL0_REGION_BASE;
    unsafe { &*((base + EL1_IPC_TABLE_MAP_OFFSET) as *const ipc_tables::IpcTableMap) }
}

/// Host view of the shared metadata mailbox, if an EL1 region is installed.
pub fn metadata_mailbox_host() -> Option<&'static MetadataGrantMailbox> {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 {
        return None;
    }
    // SAFETY: the EL1 region owner keeps this shared mapping alive until it
    // first clears EL1_REGION_HOST_PTR; the mailbox contains only atomics.
    Some(unsafe { &*((ptr + EL1_METADATA_MAILBOX_OFFSET as usize) as *const MetadataGrantMailbox) })
}

/// Host view of one slot's anonymous-frame mailbox, if an EL1 region is
/// installed and `slot` names a persistent vCPU slot.
pub fn frame_grant_mailbox_host_for_slot(slot: usize) -> Option<FrameGrantSlot<'static>> {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 {
        return None;
    }
    // SAFETY: the EL1 region owner keeps this shared mapping alive until it
    // first clears EL1_REGION_HOST_PTR; the arena and its mailboxes contain
    // only atomics and the ABI offset preserves the declared alignment.
    let mailboxes = unsafe {
        &*((ptr + EL1_FRAME_GRANT_MAILBOX_OFFSET as usize) as *const FrameGrantMailboxes)
    };
    mailboxes.housed(slot)
}

pub fn frame_grant_residency_host() -> Option<&'static FrameGrantResidencyTable> {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 {
        return None;
    }
    // SAFETY: the EL1 region owner retains this mapping.
    Some(unsafe { frame_grant_residency_in(ptr) })
}

/// The residency table of the EL1 region mapped at `region_ptr`, for a host
/// reader that sampled the address once and must not read the word again.
///
/// # Safety
///
/// `region_ptr` is the host address of a mapped EL1 region that stays mapped
/// for as long as the returned reference is used.
pub unsafe fn frame_grant_residency_in(region_ptr: usize) -> &'static FrameGrantResidencyTable {
    // SAFETY: the caller retains the mapping; the table contains only
    // atomics and its layout is checked against the image hash.
    unsafe {
        &*((region_ptr + EL1_FRAME_GRANT_RESIDENCY_OFFSET as usize)
            as *const FrameGrantResidencyTable)
    }
}

/// Host view of the retained external-signal ingress reservation. The region
/// owner initializes the queue before publishing the aperture pointer.
pub fn signal_ingress_host() -> Option<&'static SharedSignalIngressQueue> {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 {
        return None;
    }
    // SAFETY: the region owner keeps this mapping alive until it clears the
    // aperture pointer; the queue uses atomic slot publication throughout.
    Some(unsafe {
        &*((ptr + EL1_SIGNAL_INGRESS_OFFSET as usize) as *const SharedSignalIngressQueue)
    })
}

/// Guest view of the shared metadata mailbox. Call only while executing in
/// the installed Carrick EL1 image.
#[cfg(target_os = "none")]
pub fn metadata_mailbox_guest() -> &'static MetadataGrantMailbox {
    // SAFETY: EL1_METADATA_MAILBOX_BASE is part of the mapped kernel-only EL1
    // ABI region and the object layout is included in EL1_ABI_LAYOUT_HASH.
    unsafe { &*(EL1_METADATA_MAILBOX_BASE as *const MetadataGrantMailbox) }
}

/// Guest view of every slot's anonymous-frame mailbox. Call only while
/// executing in the installed Carrick EL1 image.
#[cfg(target_os = "none")]
pub fn frame_grant_mailboxes_guest() -> &'static FrameGrantMailboxes {
    // SAFETY: identical to `frame_grant_mailbox_guest_for_slot`.
    unsafe { &*(EL1_FRAME_GRANT_MAILBOX_BASE as *const FrameGrantMailboxes) }
}

/// Guest view of one slot's anonymous-frame mailbox. Call only while executing
/// in the installed Carrick EL1 image.
#[cfg(target_os = "none")]
pub fn frame_grant_mailbox_guest_for_slot(slot: usize) -> Option<&'static FrameGrantMailbox> {
    // SAFETY: EL1_FRAME_GRANT_MAILBOX_BASE is part of the mapped kernel-only
    // EL1 ABI region and the arena layout is included in EL1_ABI_LAYOUT_HASH.
    let mailboxes = unsafe { &*(EL1_FRAME_GRANT_MAILBOX_BASE as *const FrameGrantMailboxes) };
    mailboxes.slot(slot)
}

/// Guest view of one current-task record.
#[cfg(target_os = "none")]
pub fn current_task_guest(slot: usize) -> Option<&'static CurrentTask> {
    if slot >= EL1_STACK_SLOTS as usize {
        return None;
    }
    // SAFETY: the array is part of the mapped kernel-only EL1 ABI region and
    // CurrentTask's layout is included in EL1_ABI_LAYOUT_HASH.
    Some(unsafe {
        &*((EL1_CURRENT_TASKS_BASE as usize + slot * core::mem::size_of::<CurrentTask>())
            as *const CurrentTask)
    })
}

/// End the current-task record of mailbox `slot`: it names no thread, so EL1
/// forwards every syscall trapped through that slot until a host boundary
/// publishes the thread that holds it. The mailbox slot allocator calls this
/// when a slot's lease begins and ends, so a record never outlives, or
/// predates, the lease of the vCPU that reads it.
pub fn clear_current_task_record(slot: usize) {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 || slot >= EL1_STACK_SLOTS as usize {
        return;
    }
    let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
    // SAFETY: the record lives in the EL1 region; only atomics are touched.
    let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
    current_task.clear();
}

impl CurrentTask {
    /// One census line for the record of `slot`: the loaded task, its
    /// address space and process, the boundary flags and the slot's service
    /// notice. An empty record writes nothing. Zero stores; values may be
    /// torn. `pending_host_work` or `served_with_work` still set on a slot
    /// that waits in the guest is host work EL1 announced and no host
    /// boundary took: EL1 announces an owed host IPC wake solely through
    /// these flags. A notice left on a slot nobody serves is stranded.
    pub fn write_census(&self, slot: usize, out: &mut impl core::fmt::Write) -> core::fmt::Result {
        let tid = self.execution.task.load(Ordering::Acquire);
        let pending = u32::from(self.linux.has_pending_host_work());
        let served = self.linux.served_word();
        let notice = self.service_notice.census_words();
        if tid == 0 && pending == 0 && served == 0 && notice.is_empty() {
            return Ok(());
        }
        writeln!(
            out,
            "el1 task slot {slot}: tid={tid} serial={} mm={} pending_host_work={pending} served_with_work={served} generation={} pid={} service_notice={notice}",
            self.mm.thread_generation.load(Ordering::Acquire),
            self.mm.key.load(Ordering::Acquire),
            self.execution.generation.load(Ordering::Relaxed).raw(),
            self.metadata.visible_pid.load(Ordering::Relaxed),
        )
    }
}

/// [`CurrentTask::write_census`] for each record of a current-task array,
/// indexed by slot.
pub fn write_current_tasks_census(
    tasks: &[CurrentTask],
    out: &mut impl core::fmt::Write,
) -> core::fmt::Result {
    for (slot, task) in tasks.iter().enumerate() {
        task.write_census(slot, out)?;
    }
    Ok(())
}

/// Bytes the EL1 hooks reserve at the top of each slot's stack for the
/// [`TrapFrame`] (its size rounded up to 16 bytes).
pub const TRAP_FRAME_ALLOCATION: u64 = 0x130;
const _: () = assert!(
    core::mem::size_of::<TrapFrame>() as u64 <= TRAP_FRAME_ALLOCATION
        && TRAP_FRAME_ALLOCATION.is_multiple_of(16)
);

/// Offset of [`TrapFrame::syscall_position`], which the EL1 hooks store.
pub const TRAP_FRAME_POSITION_OFFSET: u64 =
    core::mem::offset_of!(TrapFrame, syscall_position) as u64;
/// The position word the hooks store for an interrupt, a fault or a late-work
/// recast (a resume point); they store `xzr`, after the `SVC`, otherwise.
pub const TRAP_FRAME_AT_SYSCALL_WORD: u16 =
    carrick_guest_arch::SavedSyscallPc::AtSyscall.word() as u16;
const _: () = assert!(
    carrick_guest_arch::SavedSyscallPc::AfterSyscall.word() == 0
        && carrick_guest_arch::SavedSyscallPc::AtSyscall.word() <= u16::MAX as u64
);

/// Scratch the current-EL synchronous vector pushes below the faulting SP
/// before it decides between an exception fixup and a fatal report. A
/// faulting SP with less room than this above its slot's guard is reported
/// as a stack overflow without any store.
pub const EL1_FAULT_VECTOR_SCRATCH: u64 = 32;

/// The guest virtual address of `slot`'s [`TrapFrame`] on its EL1 stack: the
/// frame the EL1 hooks save and the idle entry starts from.
pub const fn el1_slot_frame_va(slot: usize) -> u64 {
    stack_slot_top(slot) - TRAP_FRAME_ALLOCATION
}

/// Prepare `slot` for the idle entry (EL1 plan 1d): its task record names no
/// thread and no address space (pending host work is kept: a kick owed now
/// makes the idle vCPU leave at once), and its frame is the idle-entry frame
/// (the slot index, syndrome and ELR 0). Returns the frame's address, for
/// `x16` at the entry; `None` if the region is not mapped.
pub fn prepare_idle_entry(slot: usize) -> Option<u64> {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 || slot >= EL1_STACK_SLOTS as usize {
        return None;
    }
    let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
    // SAFETY: the record lives in the EL1 region; only atomics are touched.
    let task = unsafe { &*((ptr + offset) as *const CurrentTask) };
    task.execution.task.store(0, Ordering::Relaxed);
    task.execution
        .generation
        .store(SnapshotGeneration::UNISSUED, Ordering::Relaxed);
    task.linux.file_table.store(0, Ordering::Relaxed);
    task.mm.thread_generation.store(0, Ordering::Relaxed);
    task.publish_lifecycle(0, 0);
    task.linux.retire_served_boundary();
    task.mm.key.store(0, Ordering::Release);
    prepare_idle_frame(slot)
}

/// Prepare only `slot`'s idle-entry frame (the slot index, syndrome and ELR
/// 0), keeping its task record: the slot's executor still has its task
/// loaded, parked by EL1 in the zone, and returns the vCPU to the EL1 idle
/// loop it left. Returns the frame's address, for `x16` at the entry;
/// `None` if the region is not mapped.
pub fn prepare_idle_frame(slot: usize) -> Option<u64> {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 || slot >= EL1_STACK_SLOTS as usize {
        return None;
    }
    let frame = el1_slot_frame_va(slot);
    let frame_offset = (frame - EL1_REGION_BASE) as usize;
    // SAFETY: the frame lies on the slot's EL1 stack in the mapped region,
    // and the slot's vCPU is stopped (its executor calls this): nothing else
    // reads or writes that stack now.
    unsafe {
        ::core::ptr::write(
            (ptr + frame_offset) as *mut TrapFrame,
            TrapFrame {
                slot: slot as u64,
                ..TrapFrame::default()
            },
        );
    }
    Some(frame)
}

/// Host publication path for a vCPU's pending-work bit.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
#[repr(usize)]
pub enum HostWorkPublishReason {
    DirectSlot,
    AllSlots,
    ExactTask,
    FileTable,
}

impl HostWorkPublishReason {
    pub const COUNT: usize = 4;
}

static HOST_WORK_PUBLICATIONS: [AtomicU64; HostWorkPublishReason::COUNT] =
    [const { AtomicU64::new(0) }; HostWorkPublishReason::COUNT];

/// Process-lifetime count of pending-host-work publications by source.
pub fn host_work_publication_counts() -> [u64; HostWorkPublishReason::COUNT] {
    core::array::from_fn(|i| HOST_WORK_PUBLICATIONS[i].load(Ordering::Relaxed))
}

/// Per-vCPU-slot run sequence, host-process state: odd while the slot's vCPU
/// is inside the host run loop (`carrick_vmm_hvf` `run_to_exit`), which
/// resumes an interrupted EL1 critical section to completion before it
/// returns; even otherwise. Bumped at every entry and every return, so a
/// host thread that reads the same even value twice knows that slot's vCPU
/// executed nothing in between: EL1 there can neither take nor release a
/// lock.
static SLOT_RUN_SEQUENCE: [AtomicU64; EL1_STACK_SLOTS as usize] =
    [const { AtomicU64::new(0) }; EL1_STACK_SLOTS as usize];

/// The slot's run sequence (see [`SlotRun`]); 0 for a slot out of range.
pub fn slot_run_sequence(slot: usize) -> u64 {
    SLOT_RUN_SEQUENCE
        .get(slot)
        .map_or(0, |sequence| sequence.load(Ordering::SeqCst))
}

/// The host run loop's residence on one vCPU slot: entered when the loop
/// starts running the slot's vCPU, left when it returns to its caller.
pub struct SlotRun(Option<usize>);

impl SlotRun {
    pub fn enter(slot: Option<usize>) -> Self {
        let slot = slot.filter(|slot| *slot < EL1_STACK_SLOTS as usize);
        if let Some(slot) = slot {
            SLOT_RUN_SEQUENCE[slot].fetch_add(1, Ordering::SeqCst);
        }
        Self(slot)
    }
}

impl Drop for SlotRun {
    fn drop(&mut self) {
        if let Some(slot) = self.0 {
            SLOT_RUN_SEQUENCE[slot].fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// Mark return-to-user work pending for the vCPU at `slot`.
pub fn mark_pending_host_work(slot: usize) {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 || slot >= EL1_STACK_SLOTS as usize {
        return;
    }
    let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
    let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
    current_task.linux.mark_pending_host_work();
    HOST_WORK_PUBLICATIONS[HostWorkPublishReason::DirectSlot as usize]
        .fetch_add(1, Ordering::Relaxed);
}

/// Mark an asynchronous host boundary kick pending for the vCPU at `slot`.
/// Keeps `has_pending_host_work()` true so EL1 bounces to the host before EL0
/// runs, without claiming unsettled EL1 return work (`has_owed_return_work()`).
pub fn mark_pending_host_kick(slot: usize) {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 || slot >= EL1_STACK_SLOTS as usize {
        return;
    }
    let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
    let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
    current_task.linux.mark_pending_host_kick();
    HOST_WORK_PUBLICATIONS[HostWorkPublishReason::DirectSlot as usize]
        .fetch_add(1, Ordering::Relaxed);
}

/// Whether host work is published to the vCPU at `slot`, without consuming
/// the doorbell.
pub fn peek_pending_host_work(slot: SlotId) -> bool {
    let ptr = get_el1_region_host_ptr();
    let slot = usize::from(slot.raw());
    if ptr == 0 || slot >= EL1_STACK_SLOTS as usize {
        return false;
    }
    let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
    // SAFETY: the record lives in the EL1 region; only atomics are touched.
    let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
    current_task.linux.has_pending_host_work()
}

/// Consume the host-work doorbell of the vCPU at `slot`. The token must be
/// passed to the boundary that settles the work it announces.
pub fn take_host_work_doorbell(slot: usize) -> Option<HostWorkDoorbell> {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 || slot >= EL1_STACK_SLOTS as usize {
        return None;
    }
    let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
    let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
    current_task.linux.take_host_work_doorbell()
}

/// Mark return-to-user work pending for all vCPU slots.
pub fn mark_pending_host_work_all() {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 {
        return;
    }
    HOST_WORK_PUBLICATIONS[HostWorkPublishReason::AllSlots as usize]
        .fetch_add(1, Ordering::Relaxed);
    for slot in 0..EL1_STACK_SLOTS as usize {
        let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
        let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
        current_task.linux.mark_pending_host_work();
    }
}

/// Mark an asynchronous host boundary kick pending for all vCPU slots.
pub fn mark_pending_host_kick_all() {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 {
        return;
    }
    HOST_WORK_PUBLICATIONS[HostWorkPublishReason::AllSlots as usize]
        .fetch_add(1, Ordering::Relaxed);
    for slot in 0..EL1_STACK_SLOTS as usize {
        let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
        let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
        current_task.linux.mark_pending_host_kick();
    }
}

/// Mark return-to-user work pending for any vCPU slot running the given task identity (tid).
pub fn mark_pending_host_work_for_task(tid: El1TaskId) {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 {
        return;
    }
    for slot in 0..EL1_STACK_SLOTS as usize {
        let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
        let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
        if current_task.execution.task.load(Ordering::Relaxed) == tid.raw() {
            current_task.linux.mark_pending_host_work();
            HOST_WORK_PUBLICATIONS[HostWorkPublishReason::ExactTask as usize]
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Mark an asynchronous host boundary kick pending for any vCPU slot running
/// the given task identity (tid), without claiming unsettled return work.
pub fn mark_pending_host_kick_for_task(tid: El1TaskId) {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 {
        return;
    }
    for slot in 0..EL1_STACK_SLOTS as usize {
        let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
        let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
        if current_task.execution.task.load(Ordering::Relaxed) == tid.raw() {
            current_task.linux.mark_pending_host_kick();
            HOST_WORK_PUBLICATIONS[HostWorkPublishReason::ExactTask as usize]
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Mark return-to-user work pending for any vCPU slot running a task whose `file_table`
/// matches one of the given tables. Slots with no task (`task_id == 0`) are never marked.
pub fn mark_pending_host_work_for_file_tables(tables: &[u64]) {
    if tables.is_empty() {
        return;
    }
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    let ptr = EL1_REGION_BASE as usize;
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    let ptr = X86_CPL0_REGION_BASE as usize;
    #[cfg(not(target_os = "none"))]
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 {
        return;
    }
    for slot in 0..EL1_STACK_SLOTS as usize {
        let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
        let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
        if current_task.execution.task.load(Ordering::Relaxed) == 0 {
            continue;
        }
        let ft = current_task.linux.file_table.load(Ordering::Relaxed);
        if tables.contains(&ft) {
            current_task.linux.mark_pending_host_work();
            HOST_WORK_PUBLICATIONS[HostWorkPublishReason::FileTable as usize]
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Update the file table for any vCPU slot running the given task identity (tid).
pub fn update_current_task_file_table_for_task(tid: El1TaskId, file_table: u64) {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 {
        return;
    }
    for slot in 0..EL1_STACK_SLOTS as usize {
        let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
        let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
        if current_task.execution.task.load(Ordering::Relaxed) == tid.raw() {
            current_task
                .linux
                .file_table
                .store(file_table, Ordering::Release);
        }
    }
}

/// The zone tables through the host's mapping of the EL1 region, when it is
/// mapped. The tables are shared with guest EL1; every access follows the
/// ownership protocol of `carrick_sched_core`.
pub fn zone_tables() -> Option<&'static ZoneTables> {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 {
        return None;
    }
    // SAFETY: the region is mapped for the carrier's life while the pointer
    // is recorded, zero-initialised (a valid empty zone), suitably aligned
    // (the region base is 64 MiB aligned and the offset is checked above),
    // and ZoneTables is atomics plus claim-protected context.
    Some(unsafe { &*((ptr + EL1_ZONE_OFFSET as usize) as *const ZoneTables) })
}

/// Publish the zone identity of the task loaded on `slot` (0 disables
/// in-guest futex service for it).
pub fn publish_zone_identity(slot: usize, zone_mm: u64, thread_serial: u64) {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 || slot >= EL1_STACK_SLOTS as usize {
        return;
    }
    let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
    // SAFETY: the record lives in the EL1 region; only atomics are touched.
    let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
    current_task
        .mm
        .thread_generation
        .store(thread_serial, Ordering::Relaxed);
    current_task.mm.key.store(zone_mm, Ordering::Release);
}

/// For a wedge post-mortem: every slot's task record with its boundary
/// flags and service notice ([`CurrentTask::write_census`]). Nothing when
/// the region is not mapped.
pub fn write_current_task_census(out: &mut impl core::fmt::Write) -> core::fmt::Result {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 {
        return Ok(());
    }
    // SAFETY: the array lives in the mapped EL1 region for EL1_STACK_SLOTS
    // slots; the census only loads its atomics.
    let tasks = unsafe {
        core::slice::from_raw_parts(
            (ptr + EL1_CURRENT_TASKS_OFFSET as usize) as *const CurrentTask,
            EL1_STACK_SLOTS as usize,
        )
    };
    write_current_tasks_census(tasks, out)
}

/// Read the task record of `slot` (what EL1 last published as running): the
/// task id and thread serial.
pub fn current_task_snapshot(slot: usize) -> Option<(El1TaskId, u64)> {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 || slot >= EL1_STACK_SLOTS as usize {
        return None;
    }
    let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
    // SAFETY: the record lives in the EL1 region; only atomics are touched.
    let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
    Some((
        El1TaskId(current_task.execution.task.load(Ordering::Acquire)),
        current_task.mm.thread_generation.load(Ordering::Acquire),
    ))
}

/// Check and atomically clear the `served_with_work` flag for an executor slot.
pub fn take_served_with_work(slot: usize) -> bool {
    take_served_boundary(slot).is_some()
}

/// Whether the syscall the vCPU at `slot` last left EL1 with was served at
/// EL1 and forwarded only for pending host work, without consuming the flag.
pub fn peek_served_with_work(slot: usize) -> bool {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 || slot >= EL1_STACK_SLOTS as usize {
        return false;
    }
    let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
    let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
    current_task.linux.served_boundary_pending()
}

/// Atomically take the served-with-work boundary of an executor slot: `None`
/// when the slot's last call left no work, else what it owes.
pub fn take_served_boundary(slot: usize) -> Option<ServedBoundary> {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 || slot >= EL1_STACK_SLOTS as usize {
        return None;
    }
    let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
    let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
    current_task.linux.take_served_boundary()
}

/// Read the preserved original argument 0 for an executor slot.
pub fn get_orig_arg0(slot: usize) -> u64 {
    let ptr = get_el1_region_host_ptr();
    if ptr == 0 || slot >= EL1_STACK_SLOTS as usize {
        return 0;
    }
    let offset = EL1_CURRENT_TASKS_OFFSET as usize + slot * core::mem::size_of::<CurrentTask>();
    let current_task = unsafe { &*((ptr + offset) as *const CurrentTask) };
    current_task.linux.orig_arg0.load(Ordering::Relaxed)
}

pub use carrick_inotify_core::QueuePush;
use carrick_inotify_core::{
    INOTIFY_EVENT_HEADER_SIZE, INOTIFY_MAX_QUEUED_EVENTS, InotifyEventQueue, LinuxErrno, alloc_wd,
};
use core::sync::atomic::AtomicI32;

/// Lock word values for delegated objects: which side holds the lock.
pub const LOCK_GUEST: u32 = 1;
pub const LOCK_HOST: u32 = 2;
/// How long EL1 waits for another vCPU's in-guest critical section before
/// forwarding (a few hundred nanoseconds; those sections copy a page at most).
pub const EL1_GUEST_LOCK_SPINS: u32 = 1024;

/// Maximum number of simultaneously delegated inotify instances.
pub const MAX_DELEGATED_INOTIFY: usize = 8;

/// Maximum number of live watches per delegated inotify instance.
pub const MAX_DELEGATED_WATCHES: usize = 64;

/// In-guest record of a live watch descriptor registered on an inotify instance.
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
)]
pub struct DelegatedWatch {
    pub wd: i32,
    pub file_handle: u32,
    pub mask: u32,
    pub alive: u32,
}

/// EL1 inotify instance object table entry.
#[repr(C)]
#[repr(align(64))]
pub struct DelegatedInotify {
    pub state: AtomicU32,
    pub lock: AtomicU32,
    pub generation: AtomicU64,
    pub flags: AtomicU32,
    pub next_wd: AtomicI32,
    /// Mirror of the queue's byte count, published under the lock so
    /// readiness and FIONREAD can read it without the lock.
    pub queued_bytes: AtomicUsize,
    /// Nonzero while the host holds an ordered spill of records that did not
    /// fit the queue: EL1 then forwards reads and marked writes, so FIFO order
    /// is kept by the host until the spill drains.
    pub spilled: AtomicU32,
    pub num_watches: AtomicU32,
    /// Nonzero once a host thread has waited on (polled, epolled or blocked
    /// reading) this instance: from then on an EL1 enqueue onto an empty
    /// queue owes that waiter a wake.
    pub host_observed: AtomicU32,
    /// Set by an enqueue that owes a host waiter a wake; the host delivers
    /// it at its next boundary and clears it.
    pub wake_owed: AtomicU32,
    pub _reserved: [u32; 2],
    pub watches: UnsafeCell<[DelegatedWatch; MAX_DELEGATED_WATCHES]>,
    /// The instance's one event queue (shared implementation with the host).
    pub queue: UnsafeCell<InotifyEventQueue<INOTIFY_QUEUE_BYTES>>,
}

/// Byte capacity of an in-zone instance's queue: every header-only event up
/// to the event limit plus the overflow marker; named events beyond that
/// spill to the host in order.
pub const INOTIFY_QUEUE_BYTES: usize = (INOTIFY_MAX_QUEUED_EVENTS + 1) * INOTIFY_EVENT_HEADER_SIZE;

unsafe impl Sync for DelegatedInotify {}

impl DelegatedInotify {
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(DELEGATED_STATE_DEAD),
            lock: AtomicU32::new(0),
            generation: AtomicU64::new(0),
            flags: AtomicU32::new(0),
            next_wd: AtomicI32::new(1),
            queued_bytes: AtomicUsize::new(0),
            spilled: AtomicU32::new(0),
            num_watches: AtomicU32::new(0),
            host_observed: AtomicU32::new(0),
            wake_owed: AtomicU32::new(0),
            _reserved: [0; 2],
            watches: UnsafeCell::new(
                [const {
                    DelegatedWatch {
                        wd: 0,
                        file_handle: 0,
                        mask: 0,
                        alive: 0,
                    }
                }; MAX_DELEGATED_WATCHES],
            ),
            queue: UnsafeCell::new(InotifyEventQueue::new()),
        }
    }

    #[inline]
    pub fn try_lock(&self) -> bool {
        // Strong: a spurious LL/SC failure must not look like contention.
        self.lock
            .compare_exchange(0, LOCK_GUEST, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    /// EL1 acquire: wait a bounded while only for another vCPU's in-guest
    /// critical section (short, and completed even across kicks); a host
    /// holder may be a long recall, so forward at once. Bounded, so a lock
    /// order inversion between vCPUs costs a forward, never a deadlock.
    #[inline]
    pub fn lock_guest_bounded(&self, max_spins: u32) -> bool {
        for _ in 0..max_spins {
            match self
                .lock
                .compare_exchange(0, LOCK_GUEST, Ordering::Acquire, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(LOCK_HOST) => return false,
                Err(_) => core::hint::spin_loop(),
            }
        }
        false
    }

    #[inline]
    pub fn unlock(&self) {
        self.lock.store(0, Ordering::Release);
    }

    #[inline]
    pub fn is_locked(&self) -> bool {
        self.lock.load(Ordering::Relaxed) != 0
    }

    pub fn host_lock_bounded(&self, max_spins: u64) -> bool {
        for _ in 0..max_spins {
            if self
                .lock
                .compare_exchange(0, LOCK_HOST, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    pub fn alloc_wd(&self) -> Result<i32, LinuxErrno> {
        let mut next = self.next_wd.load(Ordering::Relaxed);
        let live_count = self.num_watches.load(Ordering::Relaxed) as usize;
        let wd = alloc_wd(&mut next, live_count, |w| self.find_watch(w).is_some())?;
        self.next_wd.store(next, Ordering::Relaxed);
        Ok(wd)
    }

    pub fn find_watch(&self, wd: i32) -> Option<(usize, DelegatedWatch)> {
        if wd <= 0 {
            return None;
        }
        let watches = unsafe { &*self.watches.get() };
        for (i, w) in watches.iter().enumerate() {
            if w.alive != 0 && w.wd == wd {
                return Some((i, *w));
            }
        }
        None
    }

    pub fn add_watch(&self, wd: i32, file_handle: u32, mask: u32) -> bool {
        let watches = unsafe { &mut *self.watches.get() };
        for w in watches.iter_mut() {
            if w.alive == 0 {
                *w = DelegatedWatch {
                    wd,
                    file_handle,
                    mask,
                    alive: 1,
                };
                self.num_watches.fetch_add(1, Ordering::Release);
                return true;
            }
        }
        false
    }

    /// Point live watch `wd` at delegated file `file_handle` with `mask`,
    /// adding the entry if the watch is not in the table yet. The caller holds
    /// the instance lock.
    pub fn attach_watch_file(&self, wd: i32, file_handle: u32, mask: u32) -> bool {
        let watches = unsafe { &mut *self.watches.get() };
        if let Some(w) = watches.iter_mut().find(|w| w.alive != 0 && w.wd == wd) {
            w.file_handle = file_handle;
            w.mask = mask;
            return true;
        }
        self.add_watch(wd, file_handle, mask)
    }

    pub fn remove_watch(&self, wd: i32) -> Option<u32> {
        let watches = unsafe { &mut *self.watches.get() };
        for w in watches.iter_mut() {
            if w.alive != 0 && w.wd == wd {
                let file_handle = w.file_handle;
                *w = DelegatedWatch::default();
                self.num_watches.fetch_sub(1, Ordering::Release);
                return Some(file_handle);
            }
        }
        None
    }

    /// Queue one event. The caller holds the instance lock.
    pub fn push_record(&self, wd: i32, mask: u32, cookie: u32, name: Option<&[u8]>) -> QueuePush {
        // SAFETY: the queue is only touched under the instance lock.
        let queue = unsafe { &mut *self.queue.get() };
        let was_empty = queue.is_empty();
        let result = queue.push(wd, mask, cookie, name);
        // SeqCst store and load: pairs with the host's `host_observed` store
        // and its readiness probe, so a waiter either sees the record or is
        // owed the wake.
        self.queued_bytes
            .store(queue.queued_bytes(), Ordering::SeqCst);
        // Readable edge: a host thread that waited on the empty instance
        // sleeps on a host object EL1 cannot signal, so the wake is owed.
        if was_empty && !queue.is_empty() && self.host_observed.load(Ordering::SeqCst) != 0 {
            self.wake_owed.store(1, Ordering::Release);
        }
        result
    }

    /// Whether an enqueue owes a host waiter a wake (without clearing it).
    #[inline]
    pub fn wake_is_owed(&self) -> bool {
        self.wake_owed.load(Ordering::Acquire) != 0
    }

    /// Take the owed wake, if any.
    #[inline]
    pub fn take_wake_owed(&self) -> bool {
        self.wake_owed.swap(0, Ordering::AcqRel) != 0
    }

    /// Move whole records into `dest` (read(2) semantics). The caller holds
    /// the instance lock.
    pub fn drain_into(&self, dest: &mut [u8]) -> Result<usize, LinuxErrno> {
        // SAFETY: the queue is only touched under the instance lock.
        let queue = unsafe { &mut *self.queue.get() };
        let result = queue.drain_into(dest);
        self.queued_bytes
            .store(queue.queued_bytes(), Ordering::Release);
        result
    }

    /// Whether any record is queued. The caller holds the instance lock.
    pub fn has_records(&self) -> bool {
        // SAFETY: the queue is only touched under the instance lock.
        !unsafe { &*self.queue.get() }.is_empty()
    }

    /// Reset the queue for a new incarnation. The caller holds the lock.
    pub fn reset_queue(&self) {
        // SAFETY: the queue is only touched under the instance lock.
        unsafe { *self.queue.get() = InotifyEventQueue::new() };
        self.queued_bytes.store(0, Ordering::Release);
        self.spilled.store(0, Ordering::Release);
        self.host_observed.store(0, Ordering::Release);
        self.wake_owed.store(0, Ordering::Release);
    }
}

impl Default for DelegatedInotify {
    fn default() -> Self {
        Self::new()
    }
}

/// Number of entries in the in-guest inotify name cache.
pub const NAME_CACHE_ENTRIES: usize = 32;

/// Maximum pathname length cached in an inotify name cache entry.
pub const MAX_NAME_CACHE_PATH_LEN: usize = 256;

/// Number of 64-bit atomic words in an inotify name cache path buffer.
pub const NAME_CACHE_PATH_WORDS: usize = MAX_NAME_CACHE_PATH_LEN / core::mem::size_of::<u64>();

/// Torn reads (a writer began or held the entry) a lookup retries per entry
/// before treating that entry as a miss. A miss forwards to the host, which
/// resolves the path itself, so the bound costs a forward, never a result.
pub const NAME_CACHE_READ_RETRIES: u32 = 4;

/// Atomic 64-bit word operations used by [`InotifyNameCache`].
pub trait NameCacheAtomic: SeqLockAtomic {
    fn fetch_add(&self, val: u64, order: Ordering) -> u64;
}

impl NameCacheAtomic for AtomicU64 {
    #[inline]
    fn fetch_add(&self, val: u64, order: Ordering) -> u64 {
        AtomicU64::fetch_add(self, val, order)
    }
}

/// Fast, non-cryptographic FNV-1a hash for path byte slices.
#[inline]
pub fn hash_path(path: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in path {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// One published mapping, as a reader or writer compares it.
#[derive(::core::clone::Clone, ::core::marker::Copy)]
struct NameKey<'p> {
    file_table: u64,
    path: &'p [u8],
    path_hash: u64,
}

/// What one sequence-validated read of an entry found.
enum EntryRead {
    /// The entry published this key with this nonzero handle.
    Hit(u32),
    /// The entry published some other key (or none).
    Miss,
    /// A writer held or took the entry during the read; retry.
    Torn,
}

/// A single cache entry mapping `(file_table, cwd_gen, path_bytes)` ->
/// `delegated_file_handle`.
///
/// `seq` is both the writer lock and the publication sequence
/// ([`ExclusiveSeq`]): every field is private, the only mutators live on
/// the private `NameEntryWriter` (which exists only while `seq` is held
/// odd), and the only reader is the private `read`, which validates `seq`
/// around its atomic word loads. Host writers and lock-free guest readers
/// therefore never share a non-atomic byte, and an invalidate-then-refill
/// between a reader's ticket and its validation always advances `seq`.
#[repr(C)]
pub struct InotifyNameCacheEntry<A = AtomicU64, const WORDS: usize = NAME_CACHE_PATH_WORDS> {
    seq: ExclusiveSeq<A>,
    file_table: A,
    cwd_generation: A,
    path_len: A,
    /// Zero while the entry is empty.
    delegated_file_handle: A,
    path_hash: A,
    path_bytes: SeqByteBuf<WORDS, A>,
}

/// Exclusive write access to one entry; publishes on drop.
struct NameEntryWriter<'a, A: NameCacheAtomic, const WORDS: usize> {
    entry: &'a InotifyNameCacheEntry<A, WORDS>,
    _seq: SeqWriteGuard<'a, A>,
}

impl<A: NameCacheAtomic, const WORDS: usize> NameEntryWriter<'_, A, WORDS> {
    /// Under exclusion no other writer runs, so relaxed loads see the last
    /// publication (the claim's acquire synchronized with it).
    #[inline]
    fn handle(&self) -> u64 {
        self.entry.delegated_file_handle.load(Ordering::Relaxed)
    }

    #[inline]
    fn holds(&self, key: NameKey<'_>) -> bool {
        let e = self.entry;
        self.handle() != 0
            && e.file_table.load(Ordering::Relaxed) == key.file_table
            && e.path_hash.load(Ordering::Relaxed) == key.path_hash
            && e.path_len.load(Ordering::Relaxed) == key.path.len() as u64
            && e.path_bytes.eq_slice(key.path)
    }

    #[inline]
    fn publish(&self, key: NameKey<'_>, cwd_gen: u64, delegated_file_handle: u32) {
        let e = self.entry;
        e.file_table.store(key.file_table, Ordering::Relaxed);
        e.cwd_generation.store(cwd_gen, Ordering::Relaxed);
        e.path_len.store(key.path.len() as u64, Ordering::Relaxed);
        e.path_hash.store(key.path_hash, Ordering::Relaxed);
        if e.path_bytes.write_slice(key.path) {
            e.delegated_file_handle
                .store(u64::from(delegated_file_handle), Ordering::Relaxed);
        } else {
            // Callers bound the length first; an oversized path leaves the
            // entry empty rather than half-written.
            e.delegated_file_handle.store(0, Ordering::Relaxed);
        }
    }

    #[inline]
    fn clear(&self) {
        self.entry.delegated_file_handle.store(0, Ordering::Relaxed);
        self.entry.path_len.store(0, Ordering::Relaxed);
    }
}

impl InotifyNameCacheEntry {
    pub const fn new() -> Self {
        Self {
            seq: ExclusiveSeq::new(),
            file_table: AtomicU64::new(0),
            cwd_generation: AtomicU64::new(0),
            path_len: AtomicU64::new(0),
            delegated_file_handle: AtomicU64::new(0),
            path_hash: AtomicU64::new(0),
            path_bytes: SeqByteBuf::new(),
        }
    }
}

impl<A: NameCacheAtomic, const WORDS: usize> InotifyNameCacheEntry<A, WORDS> {
    #[inline]
    fn try_writer(&self) -> Option<NameEntryWriter<'_, A, WORDS>> {
        Some(NameEntryWriter {
            entry: self,
            _seq: self.seq.try_write()?,
        })
    }

    /// Host writers' peers are other short host critical sections, so
    /// waiting for one cannot depend on guest progress.
    #[inline]
    fn writer(&self) -> NameEntryWriter<'_, A, WORDS> {
        NameEntryWriter {
            entry: self,
            _seq: self.seq.write(),
        }
    }

    /// One sequence-validated read. Every word is an atomic load into a
    /// reader-owned value; nothing is trusted until `validate` passes.
    #[inline]
    fn read(&self, key: NameKey<'_>, cwd_gen: u64) -> EntryRead {
        let Some(ticket) = self.seq.read_begin() else {
            return EntryRead::Torn;
        };
        let handle = self.delegated_file_handle.load(Ordering::Relaxed);
        let matches = handle != 0
            && self.file_table.load(Ordering::Relaxed) == key.file_table
            && self.cwd_generation.load(Ordering::Relaxed) == cwd_gen
            && self.path_hash.load(Ordering::Relaxed) == key.path_hash
            && self.path_len.load(Ordering::Relaxed) == key.path.len() as u64
            && self.path_bytes.eq_slice(key.path);
        if !self.seq.validate(ticket) {
            return EntryRead::Torn;
        }
        match (matches, u32::try_from(handle)) {
            (true, Ok(handle)) => EntryRead::Hit(handle),
            _ => EntryRead::Miss,
        }
    }

    /// Unvalidated pre-check so invalidation skips entries that cannot
    /// need it without claiming them (claiming makes readers retry).
    #[inline]
    fn may_need(&self, wanted: impl Fn(u64) -> bool) -> bool {
        let Some(ticket) = self.seq.read_begin() else {
            return true;
        };
        let handle = self.delegated_file_handle.load(Ordering::Relaxed);
        !self.seq.validate(ticket) || wanted(handle)
    }
}

impl<A: Default, const WORDS: usize> Default for InotifyNameCacheEntry<A, WORDS> {
    fn default() -> Self {
        Self {
            seq: ExclusiveSeq::default(),
            file_table: A::default(),
            cwd_generation: A::default(),
            path_len: A::default(),
            delegated_file_handle: A::default(),
            path_hash: A::default(),
            path_bytes: SeqByteBuf::default(),
        }
    }
}

/// Per-process inotify path name cache at EL1 for exit-free `inotify_add_watch`.
///
/// The host writes ([`Self::insert`], [`Self::invalidate_all`],
/// [`Self::invalidate_file`]); guest vCPUs read lock-free ([`Self::lookup`]).
#[repr(C)]
#[repr(align(64))]
pub struct InotifyNameCache<
    A = AtomicU64,
    const N: usize = NAME_CACHE_ENTRIES,
    const WORDS: usize = NAME_CACHE_PATH_WORDS,
> {
    global_cwd_generation: A,
    entries: [InotifyNameCacheEntry<A, WORDS>; N],
}

impl InotifyNameCache {
    pub const fn new() -> Self {
        Self {
            global_cwd_generation: AtomicU64::new(1),
            entries: [const { InotifyNameCacheEntry::new() }; NAME_CACHE_ENTRIES],
        }
    }
}

impl<A: NameCacheAtomic, const N: usize, const WORDS: usize> InotifyNameCache<A, N, WORDS> {
    /// A cache over non-const atomics (Loom models); `new` for production.
    pub fn with_default_entries() -> Self {
        let global_cwd_generation = A::default();
        global_cwd_generation.store(1, Ordering::Relaxed);
        Self {
            global_cwd_generation,
            entries: core::array::from_fn(|_| InotifyNameCacheEntry::default()),
        }
    }

    #[inline]
    pub fn bump_cwd_generation(&self) -> u64 {
        self.global_cwd_generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    #[inline]
    pub fn cwd_generation(&self) -> u64 {
        self.global_cwd_generation.load(Ordering::Acquire)
    }

    #[inline]
    fn key<'p>(file_table: u64, path: &'p [u8], path_hash: u64) -> Option<NameKey<'p>> {
        (!path.is_empty() && path.len() <= SeqByteBuf::<WORDS, A>::capacity_bytes()).then_some(
            NameKey {
                file_table,
                path,
                path_hash,
            },
        )
    }

    /// The handle published for `path` in `file_table` at the current cwd
    /// generation, read without any lock. Returns only a handle that one
    /// complete publication paired with exactly this key.
    pub fn lookup(&self, file_table: u64, path: &[u8], path_hash: u64) -> Option<u32> {
        let key = Self::key(file_table, path, path_hash)?;
        let cur_cwd_gen = self.cwd_generation();
        for entry in self.entries.iter() {
            for _ in 0..NAME_CACHE_READ_RETRIES {
                match entry.read(key, cur_cwd_gen) {
                    EntryRead::Hit(handle) => return Some(handle),
                    EntryRead::Miss => break,
                    EntryRead::Torn => A::spin_loop(),
                }
            }
        }
        None
    }

    pub fn insert(
        &self,
        file_table: u64,
        cwd_gen: u64,
        path: &[u8],
        path_hash: u64,
        delegated_file_handle: u32,
    ) {
        if delegated_file_handle == 0 {
            return;
        }
        let Some(key) = Self::key(file_table, path, path_hash) else {
            return;
        };

        for entry in self.entries.iter() {
            // A busy entry belongs to another host writer; the cache is
            // optional, so try the next one.
            let Some(writer) = entry.try_writer() else {
                continue;
            };
            if writer.handle() == 0 || writer.holds(key) {
                writer.publish(key, cwd_gen, delegated_file_handle);
                return;
            }
        }

        if let Some(entry) = self.entries.first()
            && let Some(writer) = entry.try_writer()
        {
            writer.publish(key, cwd_gen, delegated_file_handle);
        }
    }

    /// Empty every entry. Each claim waits out a concurrent host writer, so
    /// no invalidation is lost to contention.
    pub fn invalidate_all(&self) {
        for entry in self.entries.iter() {
            if entry.may_need(|handle| handle != 0) {
                let writer = entry.writer();
                if writer.handle() != 0 {
                    writer.clear();
                }
            }
        }
    }

    /// Empty every entry that maps to `file_handle` (a closed handle may be
    /// reused for another file, so this must never be lost).
    pub fn invalidate_file(&self, file_handle: u32) {
        if file_handle == 0 {
            return;
        }
        let target = u64::from(file_handle);
        for entry in self.entries.iter() {
            if entry.may_need(|handle| handle == target) {
                let writer = entry.writer();
                if writer.handle() == target {
                    writer.clear();
                }
            }
        }
    }
}

impl Default for InotifyNameCache {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = {
    assert!(MAX_NAME_CACHE_PATH_LEN == NAME_CACHE_PATH_WORDS * core::mem::size_of::<u64>());
    assert!(core::mem::size_of::<ApertureControl>() == 64);
    assert!(core::mem::align_of::<ApertureControl>() == 64);
    assert!(core::mem::offset_of!(DelegatedOpenFile, lifetime) == 40);
    assert!(core::mem::size_of::<OpenLifetime>() == 8);
    assert!(
        EL1_APERTURE_CONTROL_OFFSET.is_multiple_of(core::mem::align_of::<ApertureControl>() as u64)
    );
    assert!(
        EL1_APERTURE_CONTROL_OFFSET + core::mem::size_of::<ApertureControl>() as u64
            <= EL1_MM_PORTAL_OFFSET
    );
};

#[cfg(all(test, not(feature = "loom")))]
mod tests {
    /// rev3022c P0-4: the table-supply protocol (#3017, #3030) is a boot ABI
    /// fact. A host and an image that disagree on the grant slot's
    /// pool-wait and refused reply states, on the space-retired crossing or
    /// on the table-reserve license refuse each other at boot, instead of a
    /// reply one side cannot decode, an unexpected port, or a reserve-backed
    /// table the image refuses mid-run.
    #[test]
    fn the_layout_hash_carries_the_table_supply_protocol() {
        let tail = &super::EL1_ABI_BOUNDARY_FACTS[super::EL1_ABI_BOUNDARY_FACTS.len() - 4..];
        assert_eq!(
            tail,
            [
                super::PortalGrantSlot::REFUSED_SELECTION_STATE,
                super::PortalGrantSlot::POOL_WAIT_STATE,
                u64::from(super::NATIVE_SPACE_RETIRED_PORT),
                carrick_core_abi::X86TableReserve::LICENSE_PROTOCOL,
            ]
        );
    }

    #[test]
    fn layout_hash_changes_when_any_fact_changes() {
        let facts = [0, 1, u64::MAX, EL1_ABI_LAYOUT_HASH];
        let original = hash_layout_facts(&[&facts]);
        for i in 0..facts.len() {
            for bit in 0..64 {
                let mut changed = facts;
                changed[i] ^= 1 << bit;
                assert_ne!(original, hash_layout_facts(&[&changed]));
            }
        }
        assert_eq!(original, hash_layout_facts(&[&facts[..2], &facts[2..]]));
    }

    #[test]
    fn fd_map_waiter_does_no_rmw_while_lock_is_observed_held() {
        let word = super::AtomicU32::new(1);
        let (mut observations, mut held_rmw, mut held_reads, mut attempts) = (0, 0, 0, 0);
        let guard = super::acquire_fd_map(&word, |operation| {
            let held = word.load(super::Ordering::Relaxed) != 0;
            match operation {
                super::FdMapLockOp::Read => held_reads += usize::from(held),
                super::FdMapLockOp::Wait => {
                    assert!(held, "a waiter relaxes only after reading the lock held");
                    return;
                }
                super::FdMapLockOp::CompareExchange => {
                    held_rmw += usize::from(held);
                    attempts += 1;
                }
            }
            observations += 1;
            // Release the real atomic after bounded work, without timing or
            // scheduler dependence. A CAS spinner also completes, then fails.
            if observations == 3 {
                word.store(0, super::Ordering::Release);
            }
        });
        assert_eq!(held_rmw, 0, "waiting must not contend for write ownership");
        assert!(held_reads >= 2);
        assert_eq!(attempts, 1);
        assert_eq!(word.load(super::Ordering::Relaxed), 1);
        drop(guard);
        assert_eq!(word.load(super::Ordering::Relaxed), 0);
    }

    /// #3860: a waiter on the descriptor lock runs its relax step after
    /// every read that found the lock held, before it reads again, and
    /// never once the lock is free. The holder here releases only from the
    /// waiter's third relax, as an exec waiting for the waiter's shootdown
    /// acknowledgement does. A waiter that read the lock held twice with no
    /// relax between would wait on that holder for ever: the observer
    /// refuses the second read instead.
    #[test]
    fn fd_map_waiter_relaxes_after_every_held_read_until_the_holder_releases() {
        use core::cell::Cell;
        let map = [super::FdMapSlot::new(), super::FdMapSlot::new()];
        let held = super::lock_fd_map(&map).unwrap();
        let word = &map[0].mutation_lock;
        core::mem::forget(held);
        let (reads, relaxed) = (Cell::new(0_u32), Cell::new(0_u32));
        let mut waiter = super::relax_on_wait(|| {
            assert_eq!(word.load(super::Ordering::Relaxed), 1);
            relaxed.set(relaxed.get() + 1);
            // The holder releases once this waiter has done its owed work
            // three times.
            if relaxed.get() == 3 {
                word.store(0, super::Ordering::Release);
            }
        });
        let guard = super::acquire_fd_map(word, |operation| {
            if matches!(operation, super::FdMapLockOp::Read) {
                reads.set(reads.get() + 1);
                assert_eq!(
                    reads.get(),
                    relaxed.get() + 1,
                    "a read of the held lock was not followed by the relax step"
                );
            }
            waiter(operation);
        });
        assert_eq!((reads.get(), relaxed.get()), (4, 3));
        assert!(map[0].mutation_active());
        drop(guard);
        assert!(!map[0].mutation_active());
        // An uncontended acquisition owes nothing.
        let mut idle = 0_u32;
        drop(super::lock_fd_map_relaxing(&map, || idle += 1).unwrap());
        assert_eq!(idle, 0);
        assert!(super::lock_fd_map_relaxing(&[], || {}).is_none());
    }

    #[test]
    fn aperture_control_is_disjoint_from_service_copy_descriptors() {
        let aperture_end =
            EL1_APERTURE_CONTROL_OFFSET + core::mem::size_of::<ApertureControl>() as u64;
        let service_end =
            EL1_SERVICE_COPY_TABLE_OFFSET + core::mem::size_of::<ServiceCopyTable>() as u64;
        assert!(
            aperture_end <= EL1_SERVICE_COPY_TABLE_OFFSET
                || service_end <= EL1_APERTURE_CONTROL_OFFSET,
            "strict control aliases the service-copy L3 descriptors"
        );
    }

    #[test]
    fn host_aperture_address_checks_region_bounds_alignment_and_overflow() {
        let offset = EL1_APERTURE_CONTROL_OFFSET as usize;
        let size = core::mem::size_of::<ApertureControl>();
        assert_eq!(
            checked_aperture_host_address(0x1000, offset + size),
            Some(0x1000 + offset)
        );
        assert_eq!(
            checked_aperture_host_address(0x1000, offset + size - 1),
            None
        );
        assert_eq!(checked_aperture_host_address(0x1001, offset + size), None);
        assert_eq!(
            checked_aperture_host_address(usize::MAX - 63, EL1_REGION_SIZE as usize),
            None
        );
        assert_eq!(
            checked_aperture_host_address(0, EL1_REGION_SIZE as usize),
            None
        );
    }

    #[test]
    fn test_aperture_control_strict_flag() {
        let aperture = ApertureControl::new();
        assert!(
            aperture.is_strict(),
            "zero control must enforce strict admission"
        );
        aperture.set_strict(true);
        assert!(aperture.is_strict());
        assert_eq!(
            aperture.control.load(Ordering::Relaxed) & APERTURE_CONTROL_ARM_RING_FIRST_OPT_OUT,
            0
        );
        aperture.set_strict(false);
        assert!(!aperture.is_strict());
    }

    #[test]
    fn readiness_timeout_rejects_noncanonical_wire_words() {
        use super::HostReadinessTimeout;
        assert_eq!(
            HostReadinessTimeout::from_wire(u64::MAX).unwrap().millis(),
            -1
        );
        assert_eq!(HostReadinessTimeout::from_wire(7).unwrap().millis(), 7);
        assert_eq!(HostReadinessTimeout::from_wire(0x1_0000_0000), None);
    }

    #[test]
    fn host_binding_does_not_survive_description_reuse() {
        let description = super::DelegatedOpenFile::new();
        description.bind_host_fd(super::HostBoundFd::new(0).unwrap());
        assert_eq!(description.host_fd().map(super::HostBoundFd::raw), Some(0));
        description.clear_host_fd();
        assert_eq!(description.host_fd(), None);
    }
    #[test]
    fn lifecycle_mapping_binding_is_revoked_on_task_clear() {
        let task = CurrentTask::new();
        task.publish_lifecycle(0x10000, 0x20000);
        assert_eq!(
            task.metadata.lifecycle_page.load(Ordering::Acquire),
            0x10000
        );
        assert_eq!(task.metadata.control_slot.load(Ordering::Acquire), 0x20000);
        task.clear();
        assert_eq!(task.metadata.lifecycle_page.load(Ordering::Acquire), 0);
        assert_eq!(task.metadata.control_slot.load(Ordering::Acquire), 0);
    }
    #[test]
    fn only_a_commit_owed_call_replays_and_a_drain_never_downgrades_it() {
        let task = CurrentTask::new();
        // A plain served call that left because a drain blocked: complete,
        // whatever its stale `orig_arg0` and syscall number.
        task.linux.orig_arg0.store(0, Ordering::Relaxed);
        task.linux.record_completed_with_work();
        assert_eq!(task.linux.served_word(), SERVED_WAKES_OWED);
        // A call owing its commit replays with the preserved argument ...
        task.linux.record_commit_owed(0x6000);
        assert_eq!(task.linux.served_word(), SERVED_COMMIT_OWED);
        assert_eq!(task.linux.orig_arg0.load(Ordering::Relaxed), 0x6000);
        // ... and a later blocked drain (`record_completed_with_work`) keeps it.
        task.linux.record_completed_with_work();
        assert_eq!(task.linux.served_word(), SERVED_COMMIT_OWED);
    }

    use super::*;

    #[test]
    fn test_region_layout() {
        assert_eq!(EL1_REGION_BASE, 0x2D_0400_0000);
        assert_eq!(EL1_REGION_SIZE, 0x0800_0000);
        assert_eq!(EL1_IPC_BASE, 0x2D_1000_0000);
        const {
            assert!(EL1_NAME_CACHE_OFFSET + EL1_NAME_CACHE_SIZE <= EL1_ZONE_OFFSET);
        }
        assert_eq!(EL1_ZONE_OFFSET + EL1_ZONE_SIZE, EL1_REGION_SIZE);
    }

    #[test]
    fn test_trap_frame_layout() {
        assert_eq!(core::mem::size_of::<TrapFrame>(), 296);
        assert_eq!(core::mem::align_of::<TrapFrame>(), 8);
        assert_eq!(core::mem::offset_of!(TrapFrame, x), 0);
        assert_eq!(core::mem::offset_of!(TrapFrame, elr), 31 * 8);
        assert_eq!(core::mem::offset_of!(TrapFrame, spsr), 32 * 8);
        assert_eq!(core::mem::offset_of!(TrapFrame, esr), 33 * 8);
        assert_eq!(core::mem::offset_of!(TrapFrame, slot), 34 * 8);
        assert_eq!(core::mem::offset_of!(TrapFrame, far), 35 * 8);
        assert_eq!(core::mem::offset_of!(TrapFrame, syscall_position), 36 * 8);
    }

    #[test]
    fn test_action_discriminants() {
        assert_eq!(Action::Served as u64, 0);
        assert_eq!(Action::Forward as u64, 1);
        assert_eq!(Action::ServedWithWork as u64, 2);
    }

    #[test]
    fn futex_only_view_excludes_non_futex_frames() {
        extern crate std;
        let counters = Counters::new();
        counters.publish_syscall_frame([
            SyscallFrameSource::HostIpcReplay as u64,
            22,
            0x400004,
            1,
            0,
            0,
            0,
            0,
            9,
            0x2000,
            1024,
            u64::MAX,
            0,
            8,
            8,
        ]);
        counters.record_futex_error(
            [0x1000, 393, 7, 0, 0, u32::MAX as u64],
            -14,
            0x400008,
            2,
            None,
        );
        let mut output = std::string::String::new();
        counters
            .copy_snapshot()
            .write_futex_errors(&mut output)
            .unwrap();
        assert!(output.contains("address=0x1000 op=393"));
        assert!(output.contains("result=-14 errno=14"));
        assert!(output.contains("futex-error samples=1 shared-slots=2/32"));
        assert!(!output.contains("host-ipc"));
        assert!(!output.contains("nr=22"));
    }

    #[test]
    fn futex_error_samples_keep_arguments_numeric_errno_and_snapshot() {
        extern crate std;
        let counters = Counters::new();
        let binding = ExecutionBinding {
            mm: carrick_core_abi::EntryMmKey::from_raw(11),
            generation: carrick_core_abi::SnapshotGeneration::from_raw(12),
            task: carrick_core_abi::EntryTaskKey::from_raw(13),
            thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(14),
        };
        let args = [0x1001, 393, 7, 0, 0, 0xffff_ffff];
        for result in [0, -4, -11, -110] {
            counters.record_futex_error(args, result, 0x400004, 2, Some(binding));
        }
        let mut wake = args;
        wake[1] = 129;
        counters.record_futex_error(wake, 1, 0x400004, 2, Some(binding));
        assert_eq!(counters.syscall_frame_slots.load(Ordering::Relaxed), 0);
        counters.record_futex_error(args, 7, 0x400004, 2, Some(binding));
        assert_eq!(
            counters.syscall_frame_slots.load(Ordering::Relaxed),
            1,
            "a positive wait return is a protocol error, not a wake count"
        );
        for _ in 0..40 {
            counters.record_futex_error(args, -22, 0x400004, 2, Some(binding));
        }
        assert_eq!(counters.syscall_frame_slots.load(Ordering::Relaxed), 32);
        let snapshot = counters.copy_snapshot();
        let mut output = std::string::String::new();
        snapshot.write_syscall_frames(&mut output).unwrap();
        assert_eq!(output.matches("futex-error sample=").count(), 32);
        assert!(output.contains("task=13 thread=14 address=0x1001 op=393 value=7 timeout=0x0 uaddr2=0x0 mask=0xffffffff result=-22 errno=22"));
        assert!(output.contains("result=7 errno=0"));
        assert!(output.contains("samples=32/32 (bounded prefix; not a census)"));
    }

    #[test]
    fn copy_refusals_keep_first_records_and_snapshot_committed_rows() {
        let counters = Counters::new();
        for n in 0..20 {
            counters.publish_copy_refusal([
                73, n, 16, 2, 0, 3, 0, 11, 12, 13, 14, 21, 22, 23, 24, 0, 0, 0, 0, 0, 0, 0,
            ]);
        }
        assert_eq!(counters.copy_refusal_slots.load(Ordering::Relaxed), 16);
        let snapshot = counters.copy_snapshot();
        for (n, row) in snapshot.copy_refusals.iter().enumerate() {
            assert_eq!(row[0].load(Ordering::Acquire), 1);
            assert_eq!(row[2].load(Ordering::Relaxed), n as u64);
            assert_eq!(row[8].load(Ordering::Relaxed), 11);
            assert_eq!(row[15].load(Ordering::Relaxed), 24);
        }
    }

    #[test]
    fn copy_refusal_format_includes_both_owner_identities() {
        extern crate std;
        let counters = Counters::new();
        counters.publish_copy_refusal([
            73, 0x4000, 16, 2, 0, 6, 1, 11, 12, 13, 14, 21, 22, 23, 24, 0, 0, 0, 0, 0, 0, 0,
        ]);
        // An unpublished row must not be printed.
        counters.copy_refusals[1][1].store(99, Ordering::Relaxed);
        let mut output = std::string::String::new();
        counters.write_copy_refusals(&mut output).unwrap();
        assert_eq!(
            output,
            "copy-refusal nr=73 va=0x4000 len=16 argument=2 direction=in reason=owner-mismatch owner=1 presented[mm=11,generation=12,task=13,thread=14] expected[mm=21,generation=22,task=23,thread=24] source=decoded-dispatch pc=0x0 args=[0x0,0x0,0x0,0x0,0x0,0x0]\n"
        );
    }

    #[test]
    fn syscall_frame_samples_preserve_sources_arguments_and_committed_prefix() {
        extern crate std;
        let counters = Counters::new();
        let mut frame = TrapFrame {
            elr: 0x1234,
            slot: 2,
            esr: 0x54000000,
            ..TrapFrame::default()
        };
        frame.x[..6].copy_from_slice(&[0x1000, 1, 0x2000, 4999, 8, 0]);
        let binding = ExecutionBinding {
            mm: carrick_core_abi::EntryMmKey::from_raw(11),
            generation: carrick_core_abi::SnapshotGeneration::from_raw(12),
            task: carrick_core_abi::EntryTaskKey::from_raw(13),
            thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(14),
        };
        // Other ordinals cannot consume the bounded ppoll diagnostic.
        counters.record_syscall_frame(SyscallFrameSource::FreshTrap, &frame, binding);
        assert_eq!(counters.syscall_frame_slots.load(Ordering::Relaxed), 0);
        frame.x[8] = 73;
        for source in [
            SyscallFrameSource::FreshTrap,
            SyscallFrameSource::DecodedDispatch,
            SyscallFrameSource::OwnerInputRedispatch,
            SyscallFrameSource::SchedulerSavedReturn,
            SyscallFrameSource::SchedulerObjectReplay,
            SyscallFrameSource::SchedulerOwnerReplay,
            SyscallFrameSource::SchedulerSavedReplay,
            SyscallFrameSource::HostIpcReplay,
        ] {
            counters.record_syscall_frame(source, &frame, binding);
        }
        let mut output = std::string::String::new();
        counters
            .copy_snapshot()
            .write_syscall_frames(&mut output)
            .unwrap();
        assert!(output.starts_with("syscall-frame sample=0 source=fresh-trap nr=73 pc=0x1234 slot=2 binding[mm=11,generation=12,task=13,thread=14] args=[0x1000,0x1,0x2000,0x1387,0x8,0x0] esr=0x54000000\n"));
        for source in 1..=8 {
            assert!(output.contains(SyscallFrameSource::from_code(source).unwrap().label()));
        }
        // An interrupted writer's incomplete row is not copied or rendered.
        counters.syscall_frames[8][1].store(99, Ordering::Relaxed);
        let mut incomplete = std::string::String::new();
        counters
            .copy_snapshot()
            .write_syscall_frames(&mut incomplete)
            .unwrap();
        assert!(!incomplete.contains("sample=8"));
        for _ in 0..40 {
            counters.record_syscall_frame(SyscallFrameSource::FreshTrap, &frame, binding);
        }
        assert_eq!(counters.syscall_frame_slots.load(Ordering::Relaxed), 32);
        assert_eq!(counters.syscall_frames[0][12].load(Ordering::Relaxed), 4999);
        let mut output = std::string::String::new();
        counters
            .copy_snapshot()
            .write_syscall_frames(&mut output)
            .unwrap();
        assert_eq!(output.lines().count(), 33);
        assert!(output.ends_with("samples=32/32 (bounded prefix; not a census)\n"));
    }

    #[test]
    fn ipc_leave_table_matches_ordinals_and_names_are_unique() {
        for (index, leave) in IpcLeave::ALL.iter().enumerate() {
            assert_eq!(*leave as usize, index);
            for other in &IpcLeave::ALL[index + 1..] {
                assert_ne!(leave.name(), other.name());
            }
        }
    }

    #[test]
    fn test_counters_layout() {
        assert_eq!(
            core::mem::size_of::<Counters>(),
            (1024
                + 32
                + 1
                + El1ExitReason::COUNT
                + IpcLeave::COUNT
                + LifecycleDecline::COUNT
                + AnonymousLeave::COUNT
                + 4 * 513
                + 16 * 23
                + 1
                + 32 * 16
                + 1
                + 1
                + ProcessEntrySite::COUNT
                + IpcWait::COUNT)
                * 8
                + core::mem::size_of::<CapacityCensus>()
        );
        // The capacity census closes the page, after every word counter.
        assert_eq!(
            core::mem::offset_of!(Counters, capacity),
            core::mem::size_of::<Counters>() - core::mem::size_of::<CapacityCensus>()
        );
        assert_eq!(core::mem::offset_of!(Counters, served), 0);
        assert_eq!(core::mem::offset_of!(Counters, forwarded), 512 * 8);
        // The vector page's IRQ hook addresses this array directly.
        assert_eq!(core::mem::offset_of!(Counters, irq_taken), 1024 * 8);
        assert_eq!(
            core::mem::offset_of!(Counters, fault_taken),
            (1024 + 32) * 8
        );
        assert_eq!(
            core::mem::offset_of!(Counters, exit_reasons),
            (1024 + 32 + 1) * 8
        );
        assert_eq!(
            core::mem::offset_of!(Counters, refused),
            (1024
                + 32
                + 1
                + El1ExitReason::COUNT
                + IpcLeave::COUNT
                + LifecycleDecline::COUNT
                + AnonymousLeave::COUNT)
                * 8
        );
    }

    #[test]
    fn test_counters_snapshot_and_initialization() {
        let counters = Counters::new();
        assert_eq!(counters.fault_taken.load(Ordering::Relaxed), 0);
        assert_eq!(counters.served[0].load(Ordering::Relaxed), 0);
        assert_eq!(counters.forwarded[0].load(Ordering::Relaxed), 0);
        assert_eq!(counters.irq_taken[0].load(Ordering::Relaxed), 0);

        counters.fault_taken.store(5, Ordering::Relaxed);
        counters.served[10].store(20, Ordering::Relaxed);
        counters.forwarded[30].store(40, Ordering::Relaxed);
        counters.irq_taken[2].store(8, Ordering::Relaxed);
        counters.exit_reasons[El1ExitReason::Service as usize].store(3, Ordering::Relaxed);
        counters.record_lifecycle_decline(LifecycleDecline::ExitHome);

        let snap = counters.copy_snapshot();
        assert_eq!(
            snap.lifecycle_declines[LifecycleDecline::ExitHome as usize].load(Ordering::Relaxed),
            1
        );
        assert_eq!(snap.fault_taken.load(Ordering::Relaxed), 5);
        assert_eq!(snap.served[10].load(Ordering::Relaxed), 20);
        assert_eq!(snap.forwarded[30].load(Ordering::Relaxed), 40);
        assert_eq!(snap.irq_taken[2].load(Ordering::Relaxed), 8);
        assert_eq!(
            snap.exit_reasons[El1ExitReason::Service as usize].load(Ordering::Relaxed),
            3
        );

        // Modifying original doesn't affect snapshot
        counters.fault_taken.store(100, Ordering::Relaxed);
        assert_eq!(snap.fault_taken.load(Ordering::Relaxed), 5);
    }

    #[test]
    fn host_exit_classes_keep_hvf_and_el1_reasons_distinct() {
        use HostExitClass::*;
        let hvc = |imm| (0x16_u64 << 26) | imm;
        assert_eq!(HostExitClass::from_hvf(true, false, 0), Canceled);
        assert_eq!(HostExitClass::from_hvf(false, true, hvc(5)), Idle);
        assert_eq!(HostExitClass::from_hvf(false, true, hvc(4)), Kick);
        assert_eq!(HostExitClass::from_hvf(false, true, hvc(2)), Syscall);
        assert_eq!(HostExitClass::from_hvf(false, true, hvc(6)), Metadata);
        assert_eq!(HostExitClass::from_hvf(false, true, hvc(1)), Maintenance);
        assert_eq!(HostExitClass::from_hvf(false, true, hvc(7)), Service);
        assert_eq!(HostExitClass::from_hvf(false, true, 0x24_u64 << 26), Fault);
        assert_eq!(HostExitClass::from_hvf(false, false, 0), Other);
    }

    #[test]
    fn host_exit_class_ordinals_round_trip_and_index_the_counters() {
        for (index, class) in HostExitClass::ALL.into_iter().enumerate() {
            assert_eq!(class as usize, index);
            assert_eq!(class.ordinal() as usize, index);
            assert_eq!(HostExitClass::from_ordinal(class.ordinal()), Some(class));
        }
        assert_eq!(
            HostExitClass::from_ordinal(HostExitClass::COUNT as u32),
            None
        );
        assert_eq!(HostExitClass::from_ordinal(u32::MAX), None);
    }

    #[test]
    fn hvc_not_svc_reason_keeps_el0_syndrome_and_fault_status() {
        let data_abort = HvcNotSvcReason::from_esr((0x24_u64 << 26) | 0x45);
        assert_eq!(data_abort.ec, 0x24);
        assert_eq!(data_abort.fault_status, Some(0x05));
        let sys64 = HvcNotSvcReason::from_esr(0x18_u64 << 26);
        assert_eq!(sys64.ec, 0x18);
        assert_eq!(sys64.fault_status, None);
        assert_eq!(
            sys64_sysreg_kind(
                (0x18_u64 << 26) | (3 << 20) | (2 << 17) | (3 << 14) | (14 << 10) | 1
            ),
            HvcSysregKind::Cntvct
        );
        assert_eq!(sys64_sysreg_kind(0x6232c021), HvcSysregKind::Ctr);
    }

    #[test]
    fn test_image_header_layout() {
        assert_eq!(core::mem::size_of::<ImageHeader>(), 32);
        assert_eq!(core::mem::offset_of!(ImageHeader, abi_hash_offset), 24);
        assert_eq!(core::mem::offset_of!(ImageHeader, magic), 0);
        assert_eq!(core::mem::offset_of!(ImageHeader, version), 4);
        assert_eq!(core::mem::offset_of!(ImageHeader, entry_offset), 8);
        assert_eq!(core::mem::offset_of!(ImageHeader, image_size), 16);
    }

    #[test]
    fn test_current_task_layout() {
        assert_eq!(core::mem::size_of::<CurrentTask>(), 256);
        assert_eq!(core::mem::align_of::<CurrentTask>(), 8);
        assert_eq!(core::mem::offset_of!(CurrentTask, execution.generation), 0);
        assert_eq!(core::mem::offset_of!(CurrentTask, execution.task), 8);
        assert_eq!(core::mem::offset_of!(CurrentTask, linux.file_table), 16);
        assert_eq!(core::mem::offset_of!(CurrentTask, linux.fixup_pc), 24);
        assert_eq!(core::mem::offset_of!(CurrentTask, linux.orig_arg0), 32);
        assert_eq!(
            core::mem::offset_of!(CurrentTask, linux) + LinuxTaskState::PENDING_HOST_WORK_OFFSET,
            40
        );
        assert_eq!(
            core::mem::offset_of!(CurrentTask, linux) + LinuxTaskState::SERVED_WITH_WORK_OFFSET,
            44
        );
    }

    #[test]
    fn test_delegated_file_layout() {
        assert_eq!(core::mem::size_of::<DelegatedFile>(), 256);
        assert_eq!(core::mem::align_of::<DelegatedFile>(), 64);
    }

    #[test]
    fn test_delegated_inotify_layout() {
        assert!(core::mem::size_of::<DelegatedInotify>() <= 300 * 1024);
        assert_eq!(core::mem::align_of::<DelegatedInotify>(), 64);
        assert!(
            MAX_DELEGATED_INOTIFY * core::mem::size_of::<DelegatedInotify>()
                <= EL1_INOTIFY_TABLE_SIZE as usize
        );
        assert!(core::mem::size_of::<InotifyNameCache>() <= EL1_NAME_CACHE_SIZE as usize);
    }

    #[test]
    fn test_fd_map_slot_layout() {
        assert_eq!(core::mem::size_of::<FdMapSlot>(), 32);
        assert_eq!(core::mem::align_of::<FdMapSlot>(), 8);
        assert_eq!(FD_MAP_MUTATION_LOCK_OFFSET, 28);
        assert_eq!(core::mem::offset_of!(FdMapSlot, file_table), 0);
        assert_eq!(core::mem::offset_of!(FdMapSlot, fd), 8);
        assert_eq!(core::mem::offset_of!(FdMapSlot, handle), 12);
        assert_eq!(core::mem::offset_of!(FdMapSlot, incarnation), 16);
    }

    #[test]
    fn el1_task_id_zero_extends_and_never_matches_none() {
        assert_eq!(El1TaskId::NONE.raw(), 0);
        assert_eq!(El1TaskId::from_linux_tid(7).raw(), 7);
        // A bare `tid as u64` would sign-extend a negative i32; the typed
        // constructor zero-extends so the word is always a 32-bit value.
        assert_eq!(El1TaskId::from_linux_tid(-1).raw(), 0xffff_ffff);
        assert_ne!(El1TaskId::from_linux_tid(-1).raw(), (-1i32) as u64);
    }

    #[test]
    fn test_current_task_operations() {
        let task = CurrentTask::new();
        assert_eq!(task.execution.task.load(Ordering::Relaxed), 0);
        assert_eq!(task.execution.generation.load(Ordering::Relaxed).raw(), 0);
        assert_eq!(task.linux.file_table.load(Ordering::Relaxed), 0);
        assert_eq!(task.root_generation(), None);

        task.set(
            El1TaskId::from_linux_tid(7),
            crate::SnapshotGeneration::from_raw(42),
            100,
        );
        assert_eq!(task.execution.task.load(Ordering::Relaxed), 7);
        assert_eq!(task.execution.generation.load(Ordering::Relaxed).raw(), 42);
        assert_eq!(task.linux.file_table.load(Ordering::Relaxed), 100);
        let root = ContextGeneration::new(core::num::NonZeroU64::new(101).unwrap());
        task.publish_root_generation(root);
        assert_eq!(task.root_generation(), Some(root));

        task.clear();
        assert_eq!(task.execution.task.load(Ordering::Relaxed), 0);
        assert_eq!(task.execution.generation.load(Ordering::Relaxed).raw(), 0);
        assert_eq!(task.linux.file_table.load(Ordering::Relaxed), 0);
        assert_eq!(task.root_generation(), None);
    }

    #[test]
    fn current_task_set_keeps_doorbell_and_clears_served_work_across_switch() {
        let task = CurrentTask::new();
        task.set(
            El1TaskId::from_linux_tid(42),
            crate::SnapshotGeneration::from_raw(11),
            200,
        );
        task.linux.fixup_pc.store(0x401000, Ordering::Relaxed);
        task.linux.orig_arg0.store(0xdead_beef, Ordering::Relaxed);
        task.linux.mark_pending_host_work();
        task.linux.record_completed_with_work();
        assert!(task.linux.has_pending_host_work());

        // Rebinding drops the previous task's served-syscall boundary, but
        // never the host-work doorbell: it announces owed work (wakes,
        // deferred zone completions) that only a settling boundary may take
        // (#641).
        task.set(
            El1TaskId::from_linux_tid(41),
            crate::SnapshotGeneration::from_raw(12),
            100,
        );
        assert_eq!(task.execution.task.load(Ordering::Relaxed), 41);
        assert_eq!(task.execution.generation.load(Ordering::Relaxed).raw(), 12);
        assert_eq!(task.linux.file_table.load(Ordering::Relaxed), 100);
        assert_eq!(task.linux.fixup_pc.load(Ordering::Relaxed), 0x401000);
        assert_eq!(task.linux.orig_arg0.load(Ordering::Relaxed), 0xdead_beef);
        assert!(task.linux.has_pending_host_work());
        assert_eq!(task.linux.take_served_boundary(), None);
        task.linux
            .take_host_work_doorbell()
            .expect("doorbell survives rebinding")
            .settled();
        assert!(!task.linux.has_pending_host_work());
    }

    #[test]
    fn test_delegated_file_locking() {
        let file = DelegatedFile::new();
        assert!(!file.is_locked());
        assert!(file.try_lock());
        assert!(file.is_locked());
        assert!(!file.try_lock());
        file.unlock();
        assert!(!file.is_locked());
        assert!(file.try_lock());
        file.unlock();
    }

    #[test]
    fn test_fd_map_operations() {
        let slots = [const { FdMapSlot::new() }; FD_MAP_CAPACITY];
        assert_eq!(fd_map_lookup(&slots, 10, 3), None);

        slots[0].set(10, 3, 1, 101);
        slots[1].set(10, 4, 2, 102);
        slots[2].set(20, 3, 3, 103);

        assert_eq!(fd_map_lookup(&slots, 10, 3), Some((1, 0)));
        assert_eq!(fd_map_lookup(&slots, 10, 4), Some((2, 1)));
        assert_eq!(fd_map_lookup(&slots, 20, 3), Some((3, 2)));
        assert_eq!(fd_map_lookup(&slots, 10, 5), None);
        assert_eq!(fd_map_lookup(&slots, 30, 3), None);

        slots[0].clear();
        assert_eq!(fd_map_lookup(&slots, 10, 3), None);
    }

    #[test]
    fn test_delegated_file_cache_va() {
        let va1 = delegated_file_cache_va(1);
        let va2 = delegated_file_cache_va(2);
        assert_eq!(va1, EL1_CACHE_BASE);
        assert_eq!(va2, EL1_CACHE_BASE + DELEGATED_FILE_MAX_SIZE);
    }

    #[test]
    fn test_pending_host_work_helpers() {
        extern crate std;
        let mut arena = std::vec![0u8; EL1_CURRENT_TASKS_OFFSET as usize + 256 * core::mem::size_of::<CurrentTask>()];
        let ptr = arena.as_mut_ptr() as usize;
        record_el1_region_host_ptr(ptr);
        assert_eq!(get_el1_region_host_ptr(), ptr);

        let publications_before = host_work_publication_counts();
        mark_pending_host_work(5);
        let publications_after = host_work_publication_counts();
        assert_eq!(
            publications_after[HostWorkPublishReason::DirectSlot as usize],
            publications_before[HostWorkPublishReason::DirectSlot as usize] + 1
        );
        let task_5 = unsafe {
            &*((ptr + EL1_CURRENT_TASKS_OFFSET as usize + 5 * core::mem::size_of::<CurrentTask>())
                as *const CurrentTask)
        };
        assert!(task_5.linux.has_pending_host_work());

        if let Some(doorbell) = take_host_work_doorbell(5) {
            doorbell.settled();
        }
        assert!(!task_5.linux.has_pending_host_work());

        mark_pending_host_kick(5);
        assert!(task_5.linux.has_pending_host_work());
        assert!(!task_5.linux.has_owed_return_work());
        if let Some(doorbell) = take_host_work_doorbell(5) {
            doorbell.settled();
        }
        assert!(!task_5.linux.has_pending_host_work());

        let task_6 = unsafe {
            &*((ptr + EL1_CURRENT_TASKS_OFFSET as usize + 6 * core::mem::size_of::<CurrentTask>())
                as *const CurrentTask)
        };
        task_6.execution.task.store(43, Ordering::Relaxed);

        task_5.execution.task.store(42, Ordering::Relaxed);
        mark_pending_host_work_for_task(El1TaskId::from_linux_tid(42));
        assert!(task_5.linux.has_pending_host_work());
        assert!(!task_6.linux.has_pending_host_work()); // sibling task remains untouched

        task_5.linux.file_table.store(100, Ordering::Relaxed);
        update_current_task_file_table_for_task(El1TaskId::from_linux_tid(42), 200);
        assert_eq!(task_5.linux.file_table.load(Ordering::Acquire), 200);
        assert_eq!(task_6.linux.file_table.load(Ordering::Acquire), 0);

        task_5.linux.record_completed_with_work();
        assert!(take_served_with_work(5));
        assert!(!take_served_with_work(5));

        if let Some(doorbell) = task_5.linux.take_host_work_doorbell() {
            doorbell.settled();
        }
        if let Some(doorbell) = task_6.linux.take_host_work_doorbell() {
            doorbell.settled();
        }
        let task_7 = unsafe {
            &*((ptr + EL1_CURRENT_TASKS_OFFSET as usize + 7 * core::mem::size_of::<CurrentTask>())
                as *const CurrentTask)
        };
        task_7.linux.file_table.store(200, Ordering::Relaxed);
        // task_7 has task_id = 0 (no task running)
        assert_eq!(task_7.execution.task.load(Ordering::Relaxed), 0);

        mark_pending_host_work_for_file_tables(&[200]);
        // task_5 has task_id = 42 and file_table = 200, so it must be marked
        assert!(task_5.linux.has_pending_host_work());
        // task_6 has task_id = 43 and file_table = 0, so it must NOT be marked
        assert!(!task_6.linux.has_pending_host_work());
        // task_7 has no task (task_id = 0), so it must NEVER be marked
        assert!(!task_7.linux.has_pending_host_work()); // cleared after take

        record_el1_region_host_ptr(0);
        assert_eq!(get_el1_region_host_ptr(), 0);
    }

    #[test]
    fn test_delegated_inotify_operations() {
        let inotify = DelegatedInotify::new();
        assert!(!inotify.is_locked());
        assert!(inotify.try_lock());
        assert!(inotify.is_locked());
        inotify.unlock();

        let wd1 = inotify.alloc_wd().unwrap();
        assert_eq!(wd1, 1);
        let wd2 = inotify.alloc_wd().unwrap();
        assert_eq!(wd2, 2);

        assert!(inotify.add_watch(wd1, 10, 0x2)); // IN_MODIFY
        assert!(inotify.add_watch(wd2, 11, 0x2));
        assert_eq!(inotify.find_watch(wd1).unwrap().1.file_handle, 10);
        assert_eq!(inotify.find_watch(wd2).unwrap().1.file_handle, 11);

        // Test push & coalesce
        assert_eq!(
            inotify.push_record(wd1, 0x2, 0, None),
            QueuePush::Appended { was_empty: true }
        );
        assert_eq!(inotify.push_record(wd1, 0x2, 0, None), QueuePush::Coalesced);
        assert_eq!(
            inotify.push_record(wd2, 0x2, 0, None),
            QueuePush::Appended { was_empty: false }
        );
        // IN_IGNORED (0x8000) does not coalesce
        assert_eq!(
            inotify.push_record(wd1, 0x8000, 0, None),
            QueuePush::Appended { was_empty: false }
        );

        let mut buf = [0u8; 64];
        let n = inotify.drain_into(&mut buf).unwrap();
        assert_eq!(n, 48); // 3 events * 16 bytes

        // Check removed watch
        assert_eq!(inotify.remove_watch(wd1), Some(10));
        assert_eq!(inotify.find_watch(wd1), None);
    }

    #[test]
    fn test_inotify_name_cache() {
        let cache = InotifyNameCache::new();
        let path = b"test_file.txt";
        let hash = hash_path(path);
        let file_table = 42;

        assert_eq!(cache.lookup(file_table, path, hash), None);

        let cwd_gen = cache.cwd_generation();
        cache.insert(file_table, cwd_gen, path, hash, 7);
        assert_eq!(cache.lookup(file_table, path, hash), Some(7));
        assert_eq!(cache.lookup(99, path, hash), None);
        assert_eq!(
            cache.lookup(file_table, b"other.txt", hash_path(b"other.txt")),
            None
        );

        // Bump cwd_gen invalidates entries from old cwd_gen
        cache.bump_cwd_generation();
        assert_eq!(cache.lookup(file_table, path, hash), None);

        // Re-insert under new cwd_gen
        let new_gen = cache.cwd_generation();
        cache.insert(file_table, new_gen, path, hash, 8);
        assert_eq!(cache.lookup(file_table, path, hash), Some(8));

        // Invalidate file
        cache.invalidate_file(8);
        assert_eq!(cache.lookup(file_table, path, hash), None);

        // Invalidate all
        cache.insert(file_table, new_gen, path, hash, 9);
        assert_eq!(cache.lookup(file_table, path, hash), Some(9));
        cache.invalidate_all();
        assert_eq!(cache.lookup(file_table, path, hash), None);

        // Zero handle and oversized paths are ignored.
        cache.insert(file_table, new_gen, path, hash, 0);
        assert_eq!(cache.lookup(file_table, path, hash), None);
        let max_path = [b'z'; MAX_NAME_CACHE_PATH_LEN];
        let max_hash = hash_path(&max_path);
        cache.insert(file_table, new_gen, &max_path, max_hash, 12);
        assert_eq!(cache.lookup(file_table, &max_path, max_hash), Some(12));
        let over_path = [b'z'; MAX_NAME_CACHE_PATH_LEN + 1];
        cache.insert(file_table, new_gen, &over_path, hash_path(&over_path), 13);
        assert_eq!(
            cache.lookup(file_table, &over_path, hash_path(&over_path)),
            None
        );

        // Filling all 32 entries then inserting a 33rd evicts slot 0 cleanly.
        cache.invalidate_all();
        for idx in 0..=NAME_CACHE_ENTRIES {
            let p = [b'0'.wrapping_add(idx as u8); 12];
            cache.insert(file_table, new_gen, &p, hash_path(&p), (idx + 100) as u32);
        }
        let first_path = [b'0'; 12];
        let last_path = [b'0'.wrapping_add(NAME_CACHE_ENTRIES as u8); 12];
        assert_eq!(
            cache.lookup(file_table, &first_path, hash_path(&first_path)),
            None
        );
        assert_eq!(
            cache.lookup(file_table, &last_path, hash_path(&last_path)),
            Some((NAME_CACHE_ENTRIES + 100) as u32)
        );
    }

    /// #1153 witness: one host writer flips a single cache slot between
    /// two same-hash, same-length paths (invalidate, then refill) while
    /// oversubscribed guest-side readers look one of them up through the
    /// production `lookup`. Oversubscription makes the OS preempt readers at
    /// arbitrary instructions, including between the old reader's path
    /// comparison and its handle load; a reader resumed there after the
    /// slot was refilled used to return the other path's handle with
    /// `valid` set on both sides of the check. The sequence-validated read
    /// refuses every such mix by construction.
    #[test]
    fn name_cache_concurrent_invalidate_and_refill_never_returns_other_paths_handle() {
        extern crate std;
        use core::sync::atomic::AtomicBool;
        use std::time::{Duration, Instant};

        let cache = std::boxed::Box::new(InotifyNameCache::new());
        let file_table = 42_u64;
        let cwd_gen = cache.cwd_generation();
        // Same hash and length: only the bytes tell the two paths apart, and
        // they differ only in the first byte, which a reader checks first.
        let forced_hash = 0xdead_beef_cafe_babe_u64;
        let mut path_a = [b'x'; MAX_NAME_CACHE_PATH_LEN];
        path_a[0] = b'a';
        let mut path_b = [b'x'; MAX_NAME_CACHE_PATH_LEN];
        path_b[0] = b'b';
        let handle_a = 11_u32;
        let handle_b = 22_u32;
        let readers = std::thread::available_parallelism()
            .map_or(4, |n| n.get())
            .saturating_mul(4)
            .clamp(8, 64);
        let budget = Duration::from_millis(2000);
        let stop = AtomicBool::new(false);
        let wrong = AtomicU32::new(0);

        std::thread::scope(|scope| {
            scope.spawn(|| {
                let started = Instant::now();
                let mut round = 0_u32;
                while !stop.load(Ordering::Relaxed) && started.elapsed() < budget {
                    for _ in 0..1024 {
                        if round & 1 == 0 {
                            cache.invalidate_file(handle_b);
                            cache.insert(file_table, cwd_gen, &path_a, forced_hash, handle_a);
                            cache.invalidate_file(handle_a);
                            cache.insert(file_table, cwd_gen, &path_b, forced_hash, handle_b);
                        } else {
                            cache.invalidate_all();
                            cache.insert(file_table, cwd_gen, &path_a, forced_hash, handle_a);
                            cache.invalidate_all();
                            cache.insert(file_table, cwd_gen, &path_b, forced_hash, handle_b);
                        }
                    }
                    round = round.wrapping_add(1);
                }
                stop.store(true, Ordering::Relaxed);
            });
            for _ in 0..readers {
                scope.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        if let Some(got) = cache.lookup(file_table, &path_a, forced_hash)
                            && got != handle_a
                        {
                            wrong.store(got, Ordering::Relaxed);
                            stop.store(true, Ordering::Relaxed);
                        }
                    }
                });
            }
        });

        assert_eq!(
            wrong.load(Ordering::Relaxed),
            0,
            "lookup for path_a returned another path's delegated_file_handle across invalidate+refill"
        );
    }

    #[test]
    fn an_enqueue_owes_a_wake_only_on_the_readable_edge_of_an_observed_instance() {
        extern crate std;
        let instance = std::boxed::Box::new(DelegatedInotify::new());
        // Unobserved: nobody waits on a host object, nothing is owed.
        let _ = instance.push_record(1, 0x2, 0, None);
        assert!(!instance.wake_is_owed());
        let mut out = [0u8; 64];
        assert!(instance.drain_into(&mut out).is_ok());
        // Observed and empty: the first record owes the waiter a wake.
        instance.host_observed.store(1, Ordering::SeqCst);
        let _ = instance.push_record(1, 0x2, 0, None);
        assert!(instance.take_wake_owed());
        // Already readable: a second record owes nothing new.
        let _ = instance.push_record(2, 0x2, 0, None);
        assert!(!instance.wake_is_owed());
        // A new incarnation forgets its waiters.
        instance.reset_queue();
        assert_eq!(instance.host_observed.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn an_image_built_against_another_layout_is_refused() {
        extern crate std;
        let mut image = std::vec![0u8; 64];
        image[0..4].copy_from_slice(&IMAGE_MAGIC);
        image[4..8].copy_from_slice(&IMAGE_VERSION.to_le_bytes());
        image[24..32].copy_from_slice(&40u64.to_le_bytes());
        image[40..48].copy_from_slice(&EL1_ABI_LAYOUT_HASH.to_le_bytes());
        assert!(check_image_abi(&image).is_ok());
        image[40] ^= 1;
        assert!(matches!(
            check_image_abi(&image),
            Err(ImageAbiError::LayoutMismatch { .. })
        ));
        image[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            check_image_abi(&image),
            Err(ImageAbiError::Version { found: 1 })
        );
        image[24..32].copy_from_slice(&60u64.to_le_bytes());
        image[4..8].copy_from_slice(&IMAGE_VERSION.to_le_bytes());
        assert_eq!(check_image_abi(&image), Err(ImageAbiError::HashOutOfBounds));
    }

    #[test]
    fn image_with_size_only_epoll_item_fingerprint_is_refused() {
        let old_hash = image_layout_hash(ipc::IPC_LAYOUT_HASH_WITHOUT_EPOLL_FIELDS);
        let mut image = [0u8; 64];
        image[0..4].copy_from_slice(&IMAGE_MAGIC);
        image[4..8].copy_from_slice(&IMAGE_VERSION.to_le_bytes());
        image[24..32].copy_from_slice(&40u64.to_le_bytes());
        image[40..48].copy_from_slice(&old_hash.to_le_bytes());
        assert!(matches!(
            check_image_abi(&image),
            Err(ImageAbiError::LayoutMismatch { expected, found })
                if expected == EL1_ABI_LAYOUT_HASH && found == old_hash
        ));
    }

    #[test]
    fn metadata_mailbox_admits_wait_identity_before_host_claim() {
        let mailbox = MetadataGrantMailbox::new();
        let request = MetadataGrantRequest {
            op: METADATA_GRANT_OP_ALLOC,
            arg1: 4096,
            arg2: 0,
            arg3: 0,
            cookie: 0,
        };
        assert!(!mailbox.try_publish_request_prepared(request, |_| false));
        assert_eq!(mailbox.request_generation(), 0);
        assert!(mailbox.claim_request().is_none());
        for expected in [1, 2] {
            assert!(mailbox.try_publish_request_prepared(request, |generation| {
                assert_eq!(generation, expected);
                assert!(
                    mailbox.claim_request().is_none(),
                    "host claim before queue admission"
                );
                true
            }));
            assert_eq!(mailbox.request_generation(), expected);
            assert_eq!(mailbox.claim_request(), Some(request));
            assert!(!mailbox.try_publish_request_prepared(request, |_| panic!(
                "occupied request was prepared twice"
            )));
            mailbox.publish_response(METADATA_GRANT_SUCCESS, 1, 4096, expected);
            assert!(mailbox.claim_response().is_some());
            mailbox.finish_response();
        }
        mailbox
            .request_generation
            .store(u64::MAX, Ordering::Relaxed);
        assert!(!mailbox.try_publish_request(request));
        assert_eq!(mailbox.request_generation(), u64::MAX);
        assert!(
            mailbox.claim_request().is_none(),
            "request incarnation must never wrap"
        );
    }

    #[test]
    fn metadata_mailbox_transfers_one_request_and_response_without_overwrite() {
        let mailbox = MetadataGrantMailbox::new();
        let request = MetadataGrantRequest {
            op: METADATA_GRANT_OP_ALLOC,
            arg1: 0x20_0000,
            arg2: 0,
            arg3: 0,
            cookie: 17,
        };
        assert!(mailbox.try_publish_request(request));
        assert!(!mailbox.try_publish_request(request));
        assert_eq!(mailbox.claim_request(), Some(request));
        assert_eq!(mailbox.claim_request(), None);
        mailbox.publish_response(METADATA_GRANT_SUCCESS, 0x002d_0800_0000, 0x20_0000, 9);
        assert_eq!(
            mailbox.claim_response(),
            Some(MetadataGrantResponse {
                op: METADATA_GRANT_OP_ALLOC,
                status: METADATA_GRANT_SUCCESS,
                arg1: 0x002d_0800_0000,
                arg2: 0x20_0000,
                arg3: 9,
                cookie: 17,
            })
        );
        assert!(!mailbox.try_publish_request(request));
        mailbox.finish_response();
        assert!(mailbox.try_publish_request(request));
    }

    #[test]
    fn frame_grant_commit_interleaving_never_exposes_unpublished_residency() {
        use core::cell::Cell;
        let mailbox = FrameGrantMailbox::new();
        let request = FrameGrantRequest {
            mm_key: 41,
            reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
            request_generation: 7,
            fault_va: 0x4000_3000,
            requested_len: EL1_FRAME_GRANT_TARGET_SIZE,
            access: 2,
        };
        let ready = FrameGrantReady {
            mm_key: 41,
            request_generation: 7,
            semantic_base: 0x4000_0000,
            physical_ipa: 0x9000_0000,
            len: EL1_FRAME_GRANT_TARGET_SIZE,
            permissions: 3,
            frame_id: 1,
            mapping_id: 2,
            owner_generation: 3,
            inventory_revision: 4,
        };
        assert!(mailbox.try_publish_request(request));
        assert_eq!(mailbox.claim_request(), Some(request));
        let published = Cell::new(false);
        let committed = Cell::new(false);
        let result = mailbox.complete_grant(
            ready,
            |_| {
                published.set(true);
                Ok::<_, ()>(true)
            },
            || {
                committed.set(true);
                // Pause slot A after claiming the old Ready, before publishing
                // leaves. Slot B's covering fault now has no claimable response.
                let _slot_a = mailbox.claim_response(41, 7);
                assert!(
                    mailbox
                        .response_covering_fault(41, 0x4000_5000, 2)
                        .is_none()
                );
                assert!(
                    published.get(),
                    "slot B would signal: plan committed, no response, no live leaf"
                );
            },
        );
        assert_eq!(result, Ok(true));
        assert!(committed.get());
    }

    #[test]
    fn transfer_pin_blocks_retirement_and_generation_reuse() {
        let table = FrameGrantResidencyTable::new();
        let identity = FrameGrantResidencyIdentity {
            mm_key: 41,
            semantic_base: 0x4000_0000,
            physical_ipa: 0x9000_0000,
            len: 4096,
            mapping_id: 17,
            frame_id: 19,
            owner_generation: 23,
            inventory_revision: 29,
        };
        let slot = table.publish(identity).unwrap();
        let page = table.lookup(41, identity.semantic_base).unwrap();
        let pin = table.pin_transfer(page).unwrap();
        assert!(!table.retire(slot, identity));
        assert_eq!(table.lookup(41, identity.semantic_base), Some(page));
        assert!(table.publish(identity).is_none());
        let second_pin = table.pin_transfer(page).unwrap();
        drop(pin);
        assert!(!table.retire(slot, identity));
        drop(second_pin);
        assert!(table.retire(slot, identity));
        assert!(table.pin_transfer(page).is_none());
        let successor = FrameGrantResidencyIdentity {
            owner_generation: 31,
            ..identity
        };
        let successor_slot = table.publish(successor).unwrap();
        assert!(table.pin_transfer(page).is_none());
        assert!(table.retire(successor_slot, successor));
    }

    /// A refused adoption must leave this row and every unvisited row dirty.
    #[test]
    fn grant_residency_dirty_walk_stops_without_acknowledging() {
        use core::ops::ControlFlow;
        let table = FrameGrantResidencyTable::new();
        let grant = FrameGrantResidencyIdentity {
            mm_key: 41,
            semantic_base: 0x4000_0000,
            physical_ipa: 0x9000_0000,
            len: 4096,
            mapping_id: 17,
            frame_id: 19,
            owner_generation: 23,
            inventory_revision: 29,
        };
        let second = FrameGrantResidencyIdentity {
            semantic_base: grant.semantic_base + 4096,
            physical_ipa: grant.physical_ipa + 4096,
            ..grant
        };
        let first_slot = table.publish(grant).unwrap();
        let second_slot = table.publish(second).unwrap();
        for identity in [grant, second] {
            assert!(table.record_commit(table.lookup(41, identity.semantic_base).unwrap()));
        }
        let mut visits = 0;
        let stopped = table.for_each_dirty_mm(41, |slot, _, _| {
            assert!(slot == first_slot || slot == second_slot);
            visits += 1;
            ControlFlow::Break("busy")
        });
        assert_eq!(stopped, ControlFlow::Break("busy"));
        assert_eq!(visits, 1);
        visits = 0;
        let mut seen = 0;
        let completed: ControlFlow<()> = table.for_each_dirty_mm(41, |slot, identity, bits| {
            assert_eq!(bits[0], 1);
            let bit = if slot == first_slot {
                1
            } else {
                assert_eq!(slot, second_slot);
                2
            };
            assert_eq!(seen & bit, 0, "each dirty row is visited once");
            seen |= bit;
            visits += 1;
            assert!(table.ack_dirty(slot, identity));
            ControlFlow::Continue(())
        });
        assert_eq!(completed, ControlFlow::Continue(()));
        assert_eq!(visits, 2);
        assert_eq!(seen, 3);
        let _: ControlFlow<()> =
            table.for_each_dirty_mm(41, |_, _, _| panic!("all rows acknowledged"));
    }

    #[test]
    fn grant_residency_rejects_retired_and_reused_identity() {
        let table = FrameGrantResidencyTable::new();
        let first = FrameGrantResidencyIdentity {
            mm_key: 41,
            semantic_base: 0x4000_0000,
            physical_ipa: 0x9000_0000,
            len: 3 * 4096,
            mapping_id: 17,
            frame_id: 19,
            owner_generation: 23,
            inventory_revision: 29,
        };
        let slot = table.publish(first).expect("first grant");
        let page = table
            .lookup(41, first.semantic_base + 4096)
            .expect("prepared page");
        assert_eq!(page.expected_ipa, first.physical_ipa + 4096);
        assert!(table.record_commit(page));
        assert_eq!(table.committed_words(slot, first).unwrap()[0], 0b10);
        let mut dirty = 0;
        let _: core::ops::ControlFlow<()> = table.for_each_dirty_mm(41, |seen, identity, bits| {
            assert_eq!((seen, identity, bits[0]), (slot, first, 0b10));
            dirty += 1;
            assert!(table.ack_dirty(seen, identity));
            core::ops::ControlFlow::Continue(())
        });
        assert_eq!(dirty, 1);
        let _: core::ops::ControlFlow<()> =
            table.for_each_dirty_mm(41, |_, _, _| panic!("dirty bit was acknowledged"));
        assert!(table.retire(slot, first));
        assert!(table.lookup(41, first.semantic_base + 4096).is_none());
        assert!(!table.record_commit(page));
        let second = FrameGrantResidencyIdentity {
            owner_generation: 31,
            ..first
        };
        let reused = table.publish(second).expect("reused grant");
        assert!(table.committed_words(reused, first).is_none());
        assert_eq!(table.committed_words(reused, second).unwrap()[0], 0);
        assert!(!table.record_commit(page));
        assert!(table.record_commit(table.lookup(41, first.semantic_base).unwrap()));
        assert_eq!(table.committed_words(reused, second).unwrap()[0], 1);
        table.retire_overlapping(41, second.semantic_base, 4096);
        assert!(table.lookup(41, first.semantic_base).is_none());
        assert!(table.lookup(41, first.semantic_base + 4096).is_some());
        // Even a byte-for-byte recycled identity cannot reuse a captured
        // page token from a retired publication.
        let stale = table.lookup(41, second.semantic_base);
        assert!(stale.is_none());
        table.retire_overlapping(41, second.semantic_base, second.len);
        let fresh_slot = table.publish(second).unwrap();
        let stale_page = table.lookup(41, second.semantic_base).unwrap();
        assert!(table.retire(fresh_slot, second));
        table.publish(second).unwrap();
        assert!(!table.record_commit(stale_page));
    }

    #[test]
    fn one_page_file_grants_do_not_fill_one_bulk_window_probe_chain() {
        let base = 0x4000_0000;
        let pages = EL1_FRAME_GRANT_TARGET_SIZE / GRANT_PAGE_SIZE;
        for scattered in [false, true] {
            let table = FrameGrantResidencyTable::new();
            for ordinal in 0..pages {
                // 73 is coprime to 512: every page is reached once, with
                // non-contiguous insertion across the entire window.
                let index = if scattered {
                    (ordinal * 73) % pages
                } else {
                    ordinal
                };
                let identity = FrameGrantResidencyIdentity {
                    mm_key: 41,
                    semantic_base: base + index * GRANT_PAGE_SIZE,
                    physical_ipa: 0x9000_0000 + index * GRANT_PAGE_SIZE,
                    len: GRANT_PAGE_SIZE,
                    mapping_id: index + 1,
                    frame_id: index + 1,
                    owner_generation: 23,
                    inventory_revision: 29,
                };
                assert!(
                    table.publish(identity).is_some(),
                    "file page {index} rejected inside one 2 MiB window, scattered={scattered}"
                );
                assert_eq!(
                    table.lookup(41, identity.semantic_base).unwrap().identity,
                    identity
                );
            }
        }
    }

    #[test]
    fn disjoint_bulk_grants_share_a_window_without_losing_residency() {
        let table = FrameGrantResidencyTable::new();
        assert!(table.lookup(41, 0).is_none());
        let base = 0x4000_0000;
        for ordinal in 0..160_u64 {
            let identity = FrameGrantResidencyIdentity {
                mm_key: 41,
                semantic_base: base + ordinal * 3 * GRANT_PAGE_SIZE,
                physical_ipa: 0x9000_0000 + ordinal * 3 * GRANT_PAGE_SIZE,
                len: 2 * GRANT_PAGE_SIZE,
                mapping_id: ordinal + 1,
                frame_id: ordinal + 1,
                owner_generation: 23,
                inventory_revision: 29,
            };
            assert!(
                table.publish(identity).is_some(),
                "bulk grant {ordinal} lost residency with free table slots"
            );
            assert_eq!(
                table
                    .lookup(41, identity.semantic_base + GRANT_PAGE_SIZE)
                    .unwrap()
                    .identity,
                identity
            );
        }
        for ordinal in 0..160_u64 {
            let start = base + ordinal * 3 * GRANT_PAGE_SIZE;
            assert_eq!(
                table
                    .lookup(41, start + GRANT_PAGE_SIZE)
                    .expect("earlier grant remains indexed")
                    .identity
                    .semantic_base,
                start
            );
        }
        let crossing = FrameGrantResidencyIdentity {
            mm_key: 41,
            semantic_base: base + 483 * GRANT_PAGE_SIZE,
            physical_ipa: 0xa000_0000,
            len: 3 * GRANT_PAGE_SIZE,
            mapping_id: 500,
            frame_id: 500,
            owner_generation: 23,
            inventory_revision: 29,
        };
        table.publish(crossing).expect("cross-bucket grant");
        assert_eq!(
            table
                .lookup(41, crossing.semantic_base + 2 * GRANT_PAGE_SIZE)
                .expect("next bucket finds grant")
                .identity,
            crossing
        );
    }

    #[test]
    fn page_and_bulk_grants_reject_overlaps_across_hash_classes() {
        let table = FrameGrantResidencyTable::new();
        let bulk = FrameGrantResidencyIdentity {
            mm_key: 41,
            semantic_base: 0x4000_0000,
            physical_ipa: 0x9000_0000,
            len: 4 * 4096,
            mapping_id: 17,
            frame_id: 19,
            owner_generation: 23,
            inventory_revision: 29,
        };
        let page = FrameGrantResidencyIdentity {
            semantic_base: bulk.semantic_base + 2 * 4096,
            physical_ipa: bulk.physical_ipa + 2 * 4096,
            len: 4096,
            ..bulk
        };
        let bulk_slot = table.publish(bulk).unwrap();
        assert_eq!(
            table
                .lookup(bulk.mm_key, page.semantic_base)
                .unwrap()
                .identity,
            bulk
        );
        assert!(table.publish(page).is_none());
        assert!(table.retire(bulk_slot, bulk));
        let page_slot = table.publish(page).unwrap();
        assert!(table.publish(bulk).is_none());
        assert!(table.retire(page_slot, page));
    }

    #[test]
    fn grant_residency_partial_replacement_preserves_outside_commits() {
        let table = FrameGrantResidencyTable::new();
        let identity = FrameGrantResidencyIdentity {
            mm_key: 41,
            semantic_base: 0x4000_0000,
            physical_ipa: 0x9000_0000,
            len: 5 * 4096,
            mapping_id: 17,
            frame_id: 19,
            owner_generation: 23,
            inventory_revision: 29,
        };
        table.publish(identity).unwrap();
        let base = identity.semantic_base;
        let old_middle = table.lookup(41, base + 2 * 4096).unwrap();
        let old_last = table.lookup(41, base + 4 * 4096).unwrap();
        assert!(table.record_commit(table.lookup(41, base).unwrap()));
        assert!(table.record_commit(old_middle));
        assert!(table.record_commit(old_last));
        table.retire_overlapping(41, base + 2 * 4096, 4096);
        assert!(table.lookup(41, base + 2 * 4096).is_none());
        assert!(!table.record_commit(old_middle));
        assert!(!table.record_commit(old_last));
        assert!(table.is_guest_committed(41, base));
        assert!(table.is_guest_committed(41, base + 4 * 4096));
        let surviving = table.lookup(41, base + 3 * 4096).unwrap();
        assert_eq!(surviving.expected_ipa, identity.physical_ipa + 3 * 4096);
        assert!(table.record_commit(surviving));
        assert!(table.lookup(42, base).is_none());
        let replacement = FrameGrantResidencyIdentity {
            semantic_base: base + 2 * 4096,
            physical_ipa: 0xa000_0000,
            len: 4096,
            owner_generation: 31,
            ..identity
        };
        table.publish(replacement).unwrap();
        assert!(!table.is_guest_committed(41, replacement.semantic_base));
        assert!(!table.record_commit(old_middle));
        let mut spans = 0;
        table.live_spans_overlapping(41, base, identity.len, |_, _| spans += 1);
        assert_eq!(spans, 3);
    }

    #[test]
    fn grant_residency_reports_only_live_spans_of_the_exact_mm() {
        extern crate std;
        use std::{boxed::Box, vec, vec::Vec};
        let table = Box::new(FrameGrantResidencyTable::new());
        let grant = |mm_key, semantic_base, owner_generation| FrameGrantResidencyIdentity {
            mm_key,
            semantic_base,
            physical_ipa: 0x9000_0000 + semantic_base,
            len: 4 * 4096,
            mapping_id: 17,
            frame_id: 19,
            owner_generation,
            inventory_revision: 29,
        };
        let spans = |table: &FrameGrantResidencyTable, mm_key, start, len| {
            let mut seen = Vec::new();
            table.live_spans_overlapping(mm_key, start, len, |base, end| seen.push((base, end)));
            seen.sort_unstable();
            seen
        };
        let near = grant(41, 0x4000_0000, 23);
        let far = grant(41, 0x4020_0000, 24);
        let other_mm = grant(42, 0x4000_0000, 25);
        let near_slot = table.publish(near).unwrap();
        table.publish(far).unwrap();
        table.publish(other_mm).unwrap();
        assert_eq!(
            spans(&table, 41, 0x4000_2000, 0x20_0000),
            vec![(0x4000_0000, 0x4000_4000), (0x4020_0000, 0x4020_4000)]
        );
        assert_eq!(spans(&table, 41, 0x4000_4000, 0x1000), vec![]);
        assert!(table.retire(near_slot, near));
        assert_eq!(spans(&table, 41, 0x4000_0000, 0x1000), vec![]);
        assert_eq!(
            spans(&table, 42, 0x4000_0000, 0x1000),
            vec![(0x4000_0000, 0x4000_4000)]
        );
    }

    #[test]
    fn frame_grant_publication_failure_keeps_arming_and_refuses_without_commit() {
        use core::cell::Cell;
        for publication in [Ok(false), Err(())] {
            let frame_grant_arena = {
                extern crate std;
                std::boxed::Box::new(FrameGrantMailboxes::new())
            };
            let mailbox = frame_grant_arena.housed(0).unwrap();
            let request = FrameGrantRequest {
                mm_key: 41,
                reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
                request_generation: 7,
                fault_va: 0x4000_3000,
                requested_len: EL1_FRAME_GRANT_TARGET_SIZE,
                access: 2,
            };
            assert!(mailbox.try_publish_request(request));
            assert_eq!(mailbox.claim_request(), Some(request));
            let committed = Cell::new(false);
            assert_eq!(
                mailbox.complete_grant(
                    FrameGrantReady {
                        mm_key: 41,
                        request_generation: 7,
                        semantic_base: 0x4000_0000,
                        physical_ipa: 0x9000_0000,
                        len: EL1_FRAME_GRANT_TARGET_SIZE,
                        permissions: 3,
                        frame_id: 1,
                        mapping_id: 2,
                        owner_generation: 3,
                        inventory_revision: 4,
                    },
                    |_| publication,
                    || committed.set(true)
                ),
                publication
            );
            assert!(!committed.get());
            assert_eq!(
                mailbox.state.load(Ordering::Acquire),
                FRAME_GRANT_MAILBOX_HOST_WORKING
            );
            assert!(!mailbox.try_publish_request(request));
            assert!(mailbox.publish_refusal(FRAME_GRANT_ERR_DENIED));
            let response = mailbox.claim_response(41, 7).unwrap();
            assert_eq!(response.status, FRAME_GRANT_ERR_DENIED);
            assert!(mailbox.finish_response(41, 7));
            assert!(!mailbox.has_guest_work());
        }
    }

    #[test]
    fn frame_grant_mailbox_binds_ready_data_to_exact_request_and_mm() {
        let mailbox = FrameGrantMailbox::new();
        let request = FrameGrantRequest {
            mm_key: 41,
            reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
            request_generation: 7,
            fault_va: 0x4000_3000,
            requested_len: EL1_FRAME_GRANT_TARGET_SIZE,
            access: 2,
        };
        assert!(mailbox.try_publish_request(request));
        assert!(!mailbox.try_publish_request(request));
        assert_eq!(mailbox.claim_request(), Some(request));

        let ready = FrameGrantReady {
            mm_key: request.mm_key,
            request_generation: request.request_generation,
            semantic_base: 0x4000_0000,
            physical_ipa: 0x9000_0000,
            len: EL1_FRAME_GRANT_TARGET_SIZE,
            permissions: 3,
            frame_id: 101,
            mapping_id: 102,
            owner_generation: 103,
            inventory_revision: 104,
        };
        assert_eq!(
            mailbox.complete_grant(ready, |_| Ok::<_, ()>(true), || {}),
            Ok(true)
        );
        assert_eq!(mailbox.claim_response(41, 7), None);
        assert!(!mailbox.has_guest_work());
        assert!(mailbox.try_publish_request(request));
    }

    #[test]
    fn resolved_owner_file_page_releases_mailbox_for_the_next_page() {
        let mailbox = FrameGrantMailbox::new();
        let first = FrameGrantRequest {
            mm_key: 41,
            reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
            request_generation: 7,
            fault_va: 0x4000_3000,
            requested_len: 4096,
            access: 1,
        };
        let second = FrameGrantRequest {
            request_generation: 8,
            fault_va: first.fault_va + 4096,
            ..first
        };
        assert!(mailbox.try_publish_request(first));
        assert_eq!(
            mailbox.claim_request_for_fault(41, first.fault_va, 1),
            Some(first)
        );
        assert!(!mailbox.complete_resolved_owner_fault(second));
        assert!(mailbox.complete_resolved_owner_fault(first));
        assert!(
            mailbox.try_publish_request(second),
            "a resolved file page must release its slot before the next page faults"
        );
    }

    #[test]
    fn frame_grant_mailboxes_are_single_flight_per_vcpu_slot() {
        let mailboxes = FrameGrantMailboxes::new();
        let first = FrameGrantRequest {
            mm_key: 61,
            reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
            request_generation: 17,
            fault_va: 0x6100_1000,
            requested_len: EL1_FRAME_GRANT_TARGET_SIZE,
            access: 2,
        };
        let second = FrameGrantRequest {
            mm_key: 62,
            reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
            request_generation: 18,
            fault_va: 0x6200_1000,
            requested_len: EL1_FRAME_GRANT_TARGET_SIZE,
            access: 2,
        };

        assert!(mailboxes.slot(3).unwrap().try_publish_request(first));
        assert!(
            mailboxes.slot(7).unwrap().try_publish_request(second),
            "an unrelated vCPU slot must not fall back while another slot has an in-flight grant",
        );
        assert!(!mailboxes.slot(3).unwrap().try_publish_request(second));
        assert_eq!(mailboxes.slot(3).unwrap().claim_request(), Some(first));
        assert_eq!(mailboxes.slot(7).unwrap().claim_request(), Some(second));
        assert!(mailboxes.slot(EL1_STACK_SLOTS as usize).is_none());
    }

    /// A retiring MM leaves no request or refusal behind: its threads will
    /// never fault again to claim them, and a mailbox left busy refuses every
    /// later request on that vCPU slot, whichever MM it next runs.
    #[test]
    fn a_retiring_mm_withdraws_exactly_its_own_mailbox_work() {
        let request = |mm_key, request_generation| FrameGrantRequest {
            mm_key,
            reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
            request_generation,
            fault_va: 0x4000_3000,
            requested_len: EL1_FRAME_GRANT_TARGET_SIZE,
            access: 2,
        };
        let frame_grant_arena = {
            extern crate std;
            std::boxed::Box::new(FrameGrantMailboxes::new())
        };
        let refused = frame_grant_arena.housed(0).unwrap();
        assert!(refused.try_publish_request(request(71, 1)));
        assert!(refused.claim_request().is_some());
        assert!(refused.publish_refusal(FRAME_GRANT_ERR_DENIED));
        let requested = frame_grant_arena.housed(1).unwrap();
        assert!(requested.try_publish_request(request(71, 2)));
        let other = frame_grant_arena.housed(2).unwrap();
        assert!(other.try_publish_request(request(72, 3)));
        assert!(other.claim_request().is_some());
        assert!(other.publish_refusal(FRAME_GRANT_ERR_DENIED));
        let working = frame_grant_arena.housed(3).unwrap();
        assert!(working.try_publish_request(request(71, 4)));
        assert!(working.claim_request().is_some());

        for mailbox in [&refused, &requested, &other, &working] {
            let _ = mailbox.withdraw_mm(71);
        }
        assert!(!refused.has_guest_work(), "a retired MM's refusal stayed");
        assert!(!requested.has_guest_work(), "a retired MM's request stayed");
        assert!(other.has_guest_work(), "another MM's refusal was withdrawn");
        assert!(other.claim_response(72, 3).is_some());
        assert!(
            working.has_guest_work(),
            "a request the host is serving belongs to that boundary"
        );
        assert!(refused.try_publish_request(request(73, 5)));
        assert!(requested.try_publish_request(request(73, 6)));
    }

    /// DONTNEED retires residency without replacing the root node. A refusal
    /// from before the discard must not answer the next first touch of it.
    #[test]
    fn discard_withdraws_only_covering_refusals_from_the_same_mm() {
        let request = |mm_key, fault_va, generation| FrameGrantRequest {
            mm_key,
            reservation_incarnation: ReservationIncarnation::new(7).unwrap(),
            request_generation: generation,
            fault_va,
            requested_len: 4096,
            access: 2,
        };
        let frame_grant_arena = {
            extern crate std;
            std::boxed::Box::new(FrameGrantMailboxes::new())
        };
        let stale = frame_grant_arena.housed(0).unwrap();
        let neighbor = frame_grant_arena.housed(1).unwrap();
        let other_mm = frame_grant_arena.housed(2).unwrap();
        for (mailbox, value) in [
            (&stale, request(71, 0x4000_3000, 1)),
            (&neighbor, request(71, 0x4000_4000, 2)),
            (&other_mm, request(72, 0x4000_3000, 3)),
        ] {
            assert!(mailbox.try_publish_request(value));
            assert_eq!(mailbox.claim_request(), Some(value));
            assert!(mailbox.publish_refusal(FRAME_GRANT_ERR_DENIED));
        }
        for mailbox in [&stale, &neighbor, &other_mm] {
            mailbox.withdraw_response_covering(71, 0x4000_3000, 4096);
        }
        assert!(!stale.has_guest_work());
        assert!(neighbor.has_guest_work());
        assert!(other_mm.has_guest_work());
        assert!(stale.try_publish_request(request(71, 0x4000_3000, 4)));
    }

    #[test]
    fn frame_grant_host_claim_leaves_another_faults_request_pending() {
        let mailbox = FrameGrantMailbox::new();
        let request = FrameGrantRequest {
            mm_key: 41,
            reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
            request_generation: 8,
            fault_va: 0x4000_3000,
            requested_len: EL1_FRAME_GRANT_TARGET_SIZE,
            access: 2,
        };
        assert!(mailbox.try_publish_request(request));

        assert_eq!(
            mailbox.claim_request_for_fault(
                request.mm_key,
                request.fault_va + 4096,
                request.access,
            ),
            None,
            "an unrelated carrier fault must not consume the single-flight request",
        );
        assert_eq!(
            mailbox.claim_request_for_fault(request.mm_key, request.fault_va, request.access),
            Some(request),
            "the host boundary for the requesting fault must still be able to claim it",
        );

        let mailbox = FrameGrantMailbox::new();
        assert!(mailbox.try_publish_request(request));
        assert!(!mailbox.cancel_request_for_fault(
            request.mm_key,
            request.fault_va + 4096,
            request.access,
        ));
        assert!(
            mailbox.cancel_request_for_fault(request.mm_key, request.fault_va, request.access,)
        );
        assert!(
            mailbox.try_publish_request(request),
            "a host-resolved fault must release its exact unused request",
        );
    }

    #[test]
    fn frame_grant_mailbox_rejects_mismatched_or_unauthenticated_ready_data() {
        let frame_grant_arena = {
            extern crate std;
            std::boxed::Box::new(FrameGrantMailboxes::new())
        };
        let mailbox = frame_grant_arena.housed(0).unwrap();
        let request = FrameGrantRequest {
            mm_key: 51,
            reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
            request_generation: 11,
            fault_va: 0x5000_1000,
            requested_len: EL1_FRAME_GRANT_TARGET_SIZE,
            access: 1,
        };
        assert!(mailbox.try_publish_request(request));
        assert_eq!(mailbox.claim_request(), Some(request));

        let mut ready = FrameGrantReady {
            mm_key: request.mm_key,
            request_generation: request.request_generation,
            semantic_base: 0x5000_0000,
            physical_ipa: 0xa000_0000,
            len: EL1_FRAME_GRANT_TARGET_SIZE,
            permissions: 1,
            frame_id: 201,
            mapping_id: 202,
            owner_generation: 203,
            inventory_revision: 204,
        };
        ready.mm_key += 1;
        assert_eq!(
            mailbox.complete_grant(ready, |_| Ok::<_, ()>(true), || {}),
            Ok(false)
        );
        ready.mm_key = request.mm_key;
        ready.owner_generation = 0;
        assert_eq!(
            mailbox.complete_grant(ready, |_| Ok::<_, ()>(true), || {}),
            Ok(false)
        );
        ready.owner_generation = 203;
        ready.semantic_base = request.fault_va + 0x1000;
        assert_eq!(
            mailbox.complete_grant(ready, |_| Ok::<_, ()>(true), || {}),
            Ok(false)
        );

        assert!(mailbox.publish_refusal(FRAME_GRANT_ERR_DENIED));
        assert_eq!(
            mailbox.claim_response(request.mm_key, request.request_generation),
            Some(FrameGrantResponse {
                status: FRAME_GRANT_ERR_DENIED,
                request,
            })
        );
        assert!(mailbox.finish_response(request.mm_key, request.request_generation));
    }

    #[test]
    fn frame_grant_read_accepts_every_accessible_linux_vma_permission() {
        for permissions in [1, 2, 4] {
            let mailbox = FrameGrantMailbox::new();
            let request = FrameGrantRequest {
                mm_key: 301,
                reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
                request_generation: permissions,
                fault_va: 0x6000_1000,
                requested_len: 4096,
                access: 1,
            };
            assert!(mailbox.try_publish_request(request));
            assert_eq!(mailbox.claim_request(), Some(request));
            assert_eq!(
                mailbox.complete_grant(
                    FrameGrantReady {
                        mm_key: request.mm_key,
                        request_generation: request.request_generation,
                        semantic_base: 0x6000_1000,
                        physical_ipa: 0xb000_1000,
                        len: 4096,
                        permissions,
                        frame_id: 401,
                        mapping_id: 402,
                        owner_generation: 403,
                        inventory_revision: 404,
                    },
                    |_| Ok::<_, ()>(true),
                    || {}
                ),
                Ok(true)
            );
        }
    }

    #[test]
    fn frame_grant_guest_claims_only_the_exact_fault_response() {
        let frame_grant_arena = {
            extern crate std;
            std::boxed::Box::new(FrameGrantMailboxes::new())
        };
        let mailbox = frame_grant_arena.housed(0).unwrap();
        let request = FrameGrantRequest {
            mm_key: 501,
            reservation_incarnation: ReservationIncarnation::new(1).unwrap(),
            request_generation: 502,
            fault_va: 0x7000_2123,
            requested_len: 4096,
            access: 2,
        };
        assert!(mailbox.try_publish_request(request));
        assert_eq!(mailbox.claim_request(), Some(request));
        assert!(mailbox.publish_refusal(FRAME_GRANT_ERR_DENIED));

        assert_eq!(
            mailbox.claim_response_for_fault(request.mm_key + 1, request.fault_va, request.access),
            None
        );
        assert_eq!(
            mailbox.claim_response_for_fault(
                request.mm_key,
                request.fault_va + 4096,
                request.access
            ),
            None
        );
        assert_eq!(
            mailbox.claim_response_for_fault(request.mm_key, request.fault_va, 1),
            None
        );
        assert_eq!(
            mailbox.claim_response_for_fault(request.mm_key, request.fault_va, request.access),
            Some(FrameGrantResponse {
                status: FRAME_GRANT_ERR_DENIED,
                request,
            })
        );
    }
    #[test]
    fn metadata_free_response_retains_the_exact_return_request() {
        let mailbox = MetadataGrantMailbox::new();
        let request = MetadataGrantRequest {
            op: METADATA_GRANT_OP_FREE,
            arg1: 0x100000,
            arg2: 0x80000,
            arg3: 41,
            cookie: 7,
        };
        assert!(mailbox.try_publish_request(request));
        assert_eq!(mailbox.claim_request(), Some(request));
        mailbox.publish_response(METADATA_GRANT_SUCCESS, 0, 0, 0);
        let response = mailbox.claim_response().unwrap();
        assert_eq!(
            (response.arg1, response.arg2, response.arg3, response.cookie),
            (request.arg1, request.arg2, request.arg3, request.cookie)
        );
    }
}

// Literal wire layout captured from 3fd7862be on a 64-bit host.
// Keep these values fixed when moving the shared kernel implementation.
#[cfg(test)]
mod layout_manifest {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    macro_rules! field {
        ($record:ty, $field:ident, $ty:ty, $offset:literal, $size:literal, $align:literal) => {
            // Type-check the manifest's field type without constructing a record.
            let _ = |record: &$record| {
                let _: &$ty = &record.$field;
            };
            assert_eq!(
                (
                    offset_of!($record, $field),
                    size_of::<$ty>(),
                    align_of::<$ty>()
                ),
                ($offset, $size, $align),
                concat!(stringify!($record), "::", stringify!($field))
            );
        };
    }

    #[test]
    fn trap_frame() {
        assert_eq!((size_of::<TrapFrame>(), align_of::<TrapFrame>()), (296, 8));
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |TrapFrame {
                     x: _,
                     elr: _,
                     spsr: _,
                     esr: _,
                     slot: _,
                     far: _,
                     syscall_position: _,
                 }: TrapFrame| {};
        field!(TrapFrame, x, [u64; 31], 0, 248, 8);
        field!(TrapFrame, elr, u64, 248, 8, 8);
        field!(TrapFrame, spsr, u64, 256, 8, 8);
        field!(TrapFrame, esr, u64, 264, 8, 8);
        field!(TrapFrame, slot, u64, 272, 8, 8);
        field!(TrapFrame, far, u64, 280, 8, 8);
        field!(
            TrapFrame,
            syscall_position,
            carrick_guest_arch::SavedSyscallPcWord,
            288,
            8,
            8
        );
    }

    #[test]
    fn current_task() {
        assert_eq!(
            (size_of::<CurrentTask>(), align_of::<CurrentTask>()),
            (256, 8)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |CurrentTask {
                     execution: _,
                     linux: _,
                     mm: _,
                     metadata: _,
                     root_generation: _,
                     service_notice: _,
                     host_loaded: _,
                     forwarded_interrupted_ordinal: _,
                     _reserved: _,
                 }: CurrentTask| {};
        field!(CurrentTask, execution, ExecutionIdentity, 0, 16, 8);
        field!(CurrentTask, linux, LinuxTaskState, 16, 32, 8);
        field!(CurrentTask, mm, ExecutionMm, 48, 16, 8);
        field!(CurrentTask, metadata, LinuxTaskMetadata, 64, 24, 8);
        field!(CurrentTask, root_generation, AtomicU64, 88, 8, 8);
        field!(
            CurrentTask,
            service_notice,
            carrick_core_abi::service::ServiceNotice,
            96,
            32,
            8
        );
        field!(CurrentTask, host_loaded, HostLoadedBinding, 128, 16, 8);
        field!(
            CurrentTask,
            forwarded_interrupted_ordinal,
            ForwardedInterruptedOrdinal,
            144,
            8,
            8
        );
        field!(CurrentTask, _reserved, [u64; 13], 152, 104, 8);
    }

    #[test]
    fn metadata_grant_mailbox() {
        assert_eq!(
            (
                size_of::<MetadataGrantMailbox>(),
                align_of::<MetadataGrantMailbox>()
            ),
            (64, 64)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |MetadataGrantMailbox {
                     state: _,
                     op: _,
                     status: _,
                     arg1: _,
                     arg2: _,
                     arg3: _,
                     cookie: _,
                     request_generation: _,
                 }: MetadataGrantMailbox| {};
        field!(MetadataGrantMailbox, state, AtomicU32, 0, 4, 4);
        field!(MetadataGrantMailbox, op, AtomicU32, 4, 4, 4);
        field!(MetadataGrantMailbox, status, AtomicU64, 8, 8, 8);
        field!(MetadataGrantMailbox, arg1, AtomicU64, 16, 8, 8);
        field!(MetadataGrantMailbox, arg2, AtomicU64, 24, 8, 8);
        field!(MetadataGrantMailbox, arg3, AtomicU64, 32, 8, 8);
        field!(MetadataGrantMailbox, cookie, AtomicU64, 40, 8, 8);
        field!(
            MetadataGrantMailbox,
            request_generation,
            AtomicU64,
            48,
            8,
            8
        );
    }

    #[test]
    fn carrier_capabilities_and_root_identity() {
        use carrick_core_abi::carrier_capabilities::{
            CARRIER_CAPABILITIES_LAYOUT_FACTS, CarrierCapabilities, ROOT_IDENTITY_LAYOUT_FACTS,
            RootIdentity,
        };
        assert_eq!(
            (
                size_of::<CarrierCapabilities>(),
                align_of::<CarrierCapabilities>()
            ),
            (24, 8)
        );
        assert_eq!(
            CARRIER_CAPABILITIES_LAYOUT_FACTS,
            [
                2, 24, 8, 0, 1, 4, 8, 16, 17, 18, 19, 20, 21, 22, 23, 1, 2, 3, 1, 2, 1, 2, 1, 2, 1,
                2, 1, 2, 1, 2, 1, 2, 1, 2
            ]
        );
        assert_eq!(
            (size_of::<RootIdentity>(), align_of::<RootIdentity>()),
            (8, 4)
        );
        assert_eq!(ROOT_IDENTITY_LAYOUT_FACTS, [1, 8, 4, 0, 4]);
    }

    #[cfg(not(feature = "loom"))]
    #[test]
    fn carrier_capabilities_slot() {
        assert_eq!(
            carrick_sched_core::CARRIER_CAPABILITIES_SLOT_LAYOUT_FACTS,
            [2, 32, 8, 0, 8, 16, 24]
        );
    }

    #[cfg(not(feature = "loom"))]
    #[test]
    fn arm_el1_image_abi_pins_carrier_and_identity_layouts() {
        extern crate std;
        assert_eq!(
            carrick_core_abi::carrier_capabilities::CARRIER_CAPABILITIES_LAYOUT_FACTS,
            [
                2, 24, 8, 0, 1, 4, 8, 16, 17, 18, 19, 20, 21, 22, 23, 1, 2, 3, 1, 2, 1, 2, 1, 2, 1,
                2, 1, 2, 1, 2, 1, 2, 1, 2
            ]
        );
        assert_eq!(
            carrick_sched_core::CARRIER_CAPABILITIES_SLOT_LAYOUT_FACTS,
            [2, 32, 8, 0, 8, 16, 24]
        );
        assert_eq!(
            carrick_sched_core::PROCESS_ALARM_WORD_LAYOUT_FACTS,
            [16, 8, 0, 8]
        );
        assert_eq!(
            ZoneTables::process_alarm_offset(),
            ZoneTables::carrier_capabilities_offset() + 32
        );
        assert_eq!(
            carrick_core_abi::carrier_capabilities::ROOT_IDENTITY_LAYOUT_FACTS,
            [1, 8, 4, 0, 4]
        );

        let mut image = std::vec![0u8; 64];
        image[0..4].copy_from_slice(&IMAGE_MAGIC);
        image[4..8].copy_from_slice(&IMAGE_VERSION.to_le_bytes());
        image[24..32].copy_from_slice(&40u64.to_le_bytes());
        image[40..48].copy_from_slice(&EL1_ABI_LAYOUT_HASH.to_le_bytes());
        assert!(check_image_abi(&image).is_ok());

        let offset = [ZoneTables::process_alarm_offset() as u64];
        let baseline = hash_layout_facts(&[
            &carrick_core_abi::carrier_capabilities::CARRIER_CAPABILITIES_LAYOUT_FACTS,
            &carrick_sched_core::CARRIER_CAPABILITIES_SLOT_LAYOUT_FACTS,
            &carrick_sched_core::PROCESS_ALARM_WORD_LAYOUT_FACTS,
            &offset,
            &carrick_core_abi::carrier_capabilities::ROOT_IDENTITY_LAYOUT_FACTS,
        ]);
        let mut reordered_slot = carrick_sched_core::CARRIER_CAPABILITIES_SLOT_LAYOUT_FACTS;
        reordered_slot.swap(3, 4);
        assert_ne!(
            baseline,
            hash_layout_facts(&[
                &carrick_core_abi::carrier_capabilities::CARRIER_CAPABILITIES_LAYOUT_FACTS,
                &reordered_slot,
                &carrick_sched_core::PROCESS_ALARM_WORD_LAYOUT_FACTS,
                &offset,
                &carrick_core_abi::carrier_capabilities::ROOT_IDENTITY_LAYOUT_FACTS,
            ])
        );
        let mut reordered_alarm = carrick_sched_core::PROCESS_ALARM_WORD_LAYOUT_FACTS;
        reordered_alarm.swap(2, 3);
        assert_ne!(
            EL1_ABI_LAYOUT_HASH,
            image_layout_hash_with(
                ipc::IPC_LAYOUT_HASH,
                ZoneTables::process_alarm_offset() as u64,
                &reordered_alarm,
                &FRAME_GRANT_RESIDENCY_INDEX_LAYOUT_FACTS,
            )
        );
        assert_ne!(
            EL1_ABI_LAYOUT_HASH,
            image_layout_hash_with(
                ipc::IPC_LAYOUT_HASH,
                ZoneTables::process_alarm_offset() as u64 + 8,
                &carrick_sched_core::PROCESS_ALARM_WORD_LAYOUT_FACTS,
                &FRAME_GRANT_RESIDENCY_INDEX_LAYOUT_FACTS,
            )
        );
        // #3855: the residency segment index fits in the record's former
        // tail padding, so no size moves. Each of its facts is pinned and
        // moves the identity: an image that disagrees on any is refused.
        assert_eq!(
            FRAME_GRANT_RESIDENCY_INDEX_LAYOUT_FACTS,
            [
                144,
                152,
                4,
                65_536,
                15,
                10,
                0xd6e8_feb8_6659_fd93,
                0xa076_1d64_78bd_642f,
                0xe703_7ed1_a0b4_28db,
                0x9e37_79b9_7f4a_7c15,
                32,
                29,
            ]
        );
        assert_eq!(FRAME_GRANT_PROTOCOL_VERSION, 6);
        assert_eq!(
            image_layout_hash_with(
                ipc::IPC_LAYOUT_HASH,
                ZoneTables::process_alarm_offset() as u64,
                &carrick_sched_core::PROCESS_ALARM_WORD_LAYOUT_FACTS,
                &FRAME_GRANT_RESIDENCY_INDEX_LAYOUT_FACTS,
            ),
            EL1_ABI_LAYOUT_HASH
        );
        for fact in 0..FRAME_GRANT_RESIDENCY_INDEX_LAYOUT_FACTS.len() {
            let mut perturbed = FRAME_GRANT_RESIDENCY_INDEX_LAYOUT_FACTS;
            perturbed[fact] ^= 8;
            let perturbed_hash = image_layout_hash_with(
                ipc::IPC_LAYOUT_HASH,
                ZoneTables::process_alarm_offset() as u64,
                &carrick_sched_core::PROCESS_ALARM_WORD_LAYOUT_FACTS,
                &perturbed,
            );
            assert_ne!(EL1_ABI_LAYOUT_HASH, perturbed_hash, "index fact {fact}");
            image[40..48].copy_from_slice(&perturbed_hash.to_le_bytes());
            assert!(matches!(
                check_image_abi(&image),
                Err(ImageAbiError::LayoutMismatch { expected, found })
                    if expected == EL1_ABI_LAYOUT_HASH && found == perturbed_hash
            ));
        }
        let stale_hash = EL1_ABI_LAYOUT_HASH ^ 1;
        image[40..48].copy_from_slice(&stale_hash.to_le_bytes());
        assert!(matches!(
            check_image_abi(&image),
            Err(ImageAbiError::LayoutMismatch {
                expected,
                found,
            }) if expected == EL1_ABI_LAYOUT_HASH && found == stale_hash
        ));
    }
}

/// First failing stage of a native fork attempt. Zero means no error.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
#[repr(u64)]
pub enum NativeForkFailureStage {
    /// The carrier refused a fork child's retirement because the record was stale.
    ChildRetireRefusedStale = 62,
    /// The carrier refused a fork child's retirement because the record was invalid.
    ChildRetireRefusedInvalid = 63,
}

#[cfg(target_os = "none")]
pub fn record_native_fork_failure(_stage: NativeForkFailureStage) {}

#[cfg(test)]
mod x86_table_alias_tests {
    #![allow(clippy::expect_used)]
    use super::*;
    use carrick_guest_arch::FrameGpa;

    /// The KVM carrier's real boot layout: initial table grants (and so the
    /// maintenance root, the first unused grant) are page frames staged in
    /// the initial extent after the boot records, reached through the
    /// initial-extent alias, not the short direct window.
    #[test]
    fn real_boot_layout_maintenance_root_is_reachable() {
        let frame_offset = 0x3000; // records staged before the frames
        let first_unused_grant = 5;
        let maintenance = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA
            + frame_offset
            + first_unused_grant * 4096;
        assert_eq!(
            x86_cpl0_table_alias(FrameGpa::new(maintenance)).map(|va| va.raw()),
            Some(
                carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA
                    + frame_offset
                    + first_unused_grant * 4096
            )
        );
        // The production metadata-backed roots below the extent use the
        // direct window.
        assert_eq!(
            x86_cpl0_table_alias(FrameGpa::new(0x60_0000)).map(|va| va.raw()),
            Some(X86_CPL0_DIRECT_VA + 0x60_0000)
        );
    }

    #[test]
    fn unreachable_or_partial_table_pages_are_refused() {
        // Unaligned.
        assert!(
            x86_cpl0_table_alias(FrameGpa::new(
                carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA + 8
            ))
            .is_none()
        );
        // Past the initial extent's maximum.
        assert!(
            x86_cpl0_table_alias(FrameGpa::new(
                carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA
                    + carrick_core_abi::X86_CPL0_INITIAL_EXTENT_MAX_SIZE
            ))
            .is_none()
        );
        // Below the extent but beyond the mapped direct window.
        assert!(x86_cpl0_table_alias(FrameGpa::new(X86_CPL0_DIRECT_WINDOW_BYTES)).is_none());
    }
}

#[cfg(test)]
mod el1_stack_layout_tests {
    use super::*;

    /// #369: every slot's usable stack sits directly above its own guard,
    /// the guard is the whole low half of the slot's stride, and the slot
    /// rule refuses a guard address instead of naming the slot below.
    #[test]
    fn el1_stack_slots_are_separated_by_guards() {
        assert_eq!(EL1_STACK_SIZE, 0x4000, "the usable stack keeps its 16 KiB");
        assert_eq!(EL1_STACK_STRIDE, EL1_STACK_GUARD_SIZE + EL1_STACK_SIZE);
        assert_eq!(EL1_STACKS_SIZE, EL1_STACK_SLOTS * EL1_STACK_STRIDE);
        assert_eq!(el1_stack_guards().count(), EL1_STACK_SLOTS as usize);
        for slot in 0..EL1_STACK_SLOTS as usize {
            let guard = stack_slot_guard_base(slot);
            let base = stack_slot_usable_base(slot);
            let top = stack_slot_top(slot);
            assert_eq!(base - guard, EL1_STACK_GUARD_SIZE);
            assert_eq!(top - base, EL1_STACK_SIZE);
            for address in [guard, guard + EL1_STACK_GUARD_SIZE - 1] {
                assert!(is_el1_stack_guard(address));
                assert_eq!(el1_stack_guard_slot(address), Some(slot));
                assert_eq!(el1_stack_slot(address), None, "{address:#x} is a guard");
                // The vector page's one-bit test agrees.
                assert_eq!(address >> EL1_STACK_USABLE_BIT & 1, 0);
            }
            for address in [base, top - 1] {
                assert!(!is_el1_stack_guard(address));
                assert_eq!(el1_stack_guard_slot(address), None);
                assert_eq!(el1_stack_slot(address), Some(slot));
                assert_eq!(address >> EL1_STACK_USABLE_BIT & 1, 1);
            }
            if slot + 1 < EL1_STACK_SLOTS as usize {
                assert_eq!(top, stack_slot_guard_base(slot + 1));
            }
            assert_eq!(el1_slot_frame_va(slot), top - TRAP_FRAME_ALLOCATION);
        }
        assert_eq!(el1_stack_slot(EL1_STACKS_BASE - 1), None);
        assert_eq!(el1_stack_slot(EL1_STACKS_BASE + EL1_STACKS_SIZE), None);
        assert!(!is_el1_stack_guard(EL1_STACKS_BASE - 1));
        assert!(!is_el1_stack_guard(EL1_STACKS_BASE + EL1_STACKS_SIZE));
    }

    /// Every stack guard, and the rest of the EL1 kernel window, is refused
    /// as a user range; ordinary user addresses and empty ranges are not.
    #[test]
    fn el1_kernel_window_is_refused_as_a_user_range() {
        for (base, len) in el1_stack_guards() {
            assert!(user_range_overlaps_el1_kernel(base, 1));
            assert!(user_range_overlaps_el1_kernel(base + len - 1, 1));
        }
        assert!(user_range_overlaps_el1_kernel(EL1_REGION_BASE - 1, 2));
        assert!(user_range_overlaps_el1_kernel(EL1_KERNEL_WINDOW_END - 1, 1));
        assert!(user_range_overlaps_el1_kernel(u64::MAX, 2));
        assert!(!user_range_overlaps_el1_kernel(EL1_REGION_BASE - 1, 1));
        assert!(!user_range_overlaps_el1_kernel(EL1_KERNEL_WINDOW_END, 4096));
        assert!(!user_range_overlaps_el1_kernel(0x40_0000, 4096));
        assert!(!user_range_overlaps_el1_kernel(EL1_STACKS_BASE, 0));
    }

    /// The stack arena's level-3 tables cover exactly the 2 MiB blocks the
    /// arena touches, and the guards took their 4 MiB from the zone
    /// reservation's unused tail: the zone still holds `ZoneTables`.
    #[test]
    fn stack_tables_cover_the_arena_and_the_zone_keeps_its_tables() {
        let first = EL1_STACK_TABLES_FIRST_OFFSET;
        let end = first + EL1_STACK_TABLE_PAGES as u64 * EL1_STACK_TABLE_SPAN;
        assert!(first <= EL1_STACKS_OFFSET);
        assert!(EL1_STACKS_OFFSET - first < EL1_STACK_TABLE_SPAN);
        assert!(EL1_STACKS_OFFSET + EL1_STACKS_SIZE <= end);
        assert!(end - (EL1_STACKS_OFFSET + EL1_STACKS_SIZE) < EL1_STACK_TABLE_SPAN);
        assert!(core::mem::size_of::<ZoneTables>() as u64 <= EL1_ZONE_SIZE);
        assert_eq!(EL1_ZONE_OFFSET + EL1_ZONE_SIZE, EL1_REGION_SIZE);
        assert_eq!(
            EL1_BOOTSTRAP_METADATA_SIZE, 0x90_0000,
            "metadata is not shrunk"
        );
    }

    /// Witness 10 (#3633): `EL1_ABI_LAYOUT_HASH` folds the packed
    /// `SpaceEntry::active_editor` offset, layout version, and field hash, so
    /// any image/host ABI skew on the fork-intent encoding is rejected at load.
    #[test]
    fn el1_abi_layout_hash_includes_editor_word_layout() {
        assert_eq!(carrick_sched_core::SPACE_ENTRY_ACTIVE_EDITOR_OFFSET, 48);
        assert_eq!(carrick_sched_core::EDITOR_WORD_LAYOUT_VERSION, 1);
        assert_ne!(carrick_sched_core::EDITOR_WORD_LAYOUT_HASH, 0);
        // The image layout hash must change if the editor-word layout hash or
        // version were altered.
        let mut h = EL1_ABI_LAYOUT_HASH;
        let perturbed = {
            h ^= carrick_sched_core::EDITOR_WORD_LAYOUT_HASH;
            h
        };
        assert_ne!(EL1_ABI_LAYOUT_HASH, perturbed);
        assert_eq!(
            EL1_ABI_LAYOUT_HASH,
            image_layout_hash(ipc::IPC_LAYOUT_HASH),
            "EL1_ABI_LAYOUT_HASH must match image_layout_hash(ipc::IPC_LAYOUT_HASH)"
        );
    }
}

#[cfg(test)]
mod refusal_census_tests;

#[cfg(all(test, not(feature = "loom")))]
mod current_task_census_tests;
