use carrick_guest_arch::host_shared_abi::{
    HostSharedAbiLayout, HostSharedAbiSink, describe_field_via,
};

use super::{DeferredSlot, ReservationGeometry, ReservationPolicy, Root, SharedReservations};

impl HostSharedAbiLayout for Root {
    fn describe_host_shared_abi<S: HostSharedAbiSink + ?Sized>(base_offset: u64, sink: &mut S) {
        let _exhaustive = |value: &Self| {
            let Self {
                key: _,
                locked: _,
                epoch: _,
                state: _,
            } = value;
        };
        describe_field_via(
            |value: &Self| &value.key,
            base_offset + ::core::mem::offset_of!(Self, key) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.locked,
            base_offset + ::core::mem::offset_of!(Self, locked) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.epoch,
            base_offset + ::core::mem::offset_of!(Self, epoch) as u64,
            sink,
        );
    }
}

impl HostSharedAbiLayout for DeferredSlot {
    fn describe_host_shared_abi<S: HostSharedAbiSink + ?Sized>(base_offset: u64, sink: &mut S) {
        let _exhaustive = |value: &Self| {
            let Self {
                mm: _,
                start: _,
                end: _,
                sequence: _,
                epoch: _,
                admitted: _,
            } = value;
        };
        describe_field_via(
            |value: &Self| &value.mm,
            base_offset + ::core::mem::offset_of!(Self, mm) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.start,
            base_offset + ::core::mem::offset_of!(Self, start) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.end,
            base_offset + ::core::mem::offset_of!(Self, end) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.sequence,
            base_offset + ::core::mem::offset_of!(Self, sequence) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.epoch,
            base_offset + ::core::mem::offset_of!(Self, epoch) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.admitted,
            base_offset + ::core::mem::offset_of!(Self, admitted) as u64,
            sink,
        );
    }
}

impl<Policy: ReservationPolicy, Geometry: ReservationGeometry> HostSharedAbiLayout
    for SharedReservations<Policy, Geometry>
{
    fn describe_host_shared_abi<S: HostSharedAbiSink + ?Sized>(base_offset: u64, sink: &mut S) {
        let _exhaustive = |value: &Self| {
            let Self {
                layout_hash: _,
                prepared_sequence: _,
                roots: _,
                admitted: _,
                deferred: _,
                owed_return_clock: _,
                settlement_claims: _,
                allocated: _,
                free: _,
                nodes: _,
                storage: _,
                marker: _,
            } = value;
        };
        describe_field_via(
            |value: &Self| &value.layout_hash,
            base_offset + ::core::mem::offset_of!(Self, layout_hash) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.prepared_sequence,
            base_offset + ::core::mem::offset_of!(Self, prepared_sequence) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.roots,
            base_offset + ::core::mem::offset_of!(Self, roots) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.admitted,
            base_offset + ::core::mem::offset_of!(Self, admitted) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.deferred,
            base_offset + ::core::mem::offset_of!(Self, deferred) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.owed_return_clock,
            base_offset + ::core::mem::offset_of!(Self, owed_return_clock) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.settlement_claims,
            base_offset + ::core::mem::offset_of!(Self, settlement_claims) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.allocated,
            base_offset + ::core::mem::offset_of!(Self, allocated) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.free,
            base_offset + ::core::mem::offset_of!(Self, free) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.nodes,
            base_offset + ::core::mem::offset_of!(Self, nodes) as u64,
            sink,
        );
        describe_field_via(
            |value: &Self| &value.storage,
            base_offset + ::core::mem::offset_of!(Self, storage) as u64,
            sink,
        );
    }
}
