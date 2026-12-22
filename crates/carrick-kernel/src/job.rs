//! A program that the host started, until the host has heard how it ended.
use crate::{Channel, MembersGot, MembersWant, Members, OwnedSlot, Process};
use carrick_mem::{Pooled, Ref, Sys};
use carrick_sync::{At, Drain, MembersL, Node, ObjectL, Observer, State};
use carrick_wire::JobId;

/// Every step is a grant: it has loaded, it has ended, its bytes are taken, the report slot is free.
pub(crate) struct Job<S: Sys> {
    id: JobId,
    process: Ref<Process<S>>,
    streams: [Option<Ref<Channel<S>>>; 3],
    member: Node<Members<S>, MembersL, S>,
    taken: [Node<crate::Outgoing<S>, ObjectL, S>; 3],
    report: Node<ReportSlot, ObjectL, S>,
}
/// One slot for all jobs, first come, first served.
pub(crate) struct ReportSlot(Option<OwnedSlot>);
impl State for ReportSlot {
    type Want = ();
    type Got = OwnedSlot;
    const NAME: &'static str = "the slot for reports";
    const FIFO: bool = true;
    fn ready(&self, _: &()) -> bool {
        self.0.is_some()
    }
    fn take(&mut self, _: &()) -> OwnedSlot {
        carrick_wire::must(self.0.take(), "`ready` said so")
    }
}
impl<S: Sys> Pooled for Job<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Observer<Members<S>> for Job<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, got: MembersGot) {
        todo!()
    }
}
impl<S: Sys> Observer<ReportSlot> for Job<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, slot: OwnedSlot) {
        todo!()
    }
}
impl<S: Sys> Observer<crate::Outgoing<S>> for Job<S> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, _: crate::OutGot) {
        todo!()
    }
}
