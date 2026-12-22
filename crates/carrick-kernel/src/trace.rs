//! Notes what each CPU did last, for whoever reads the wreckage.
use carrick_arch::Arch;
use carrick_mem::Sys;
use carrick_wire::Event;

/// Into this CPU's [`TraceRing`](carrick_wire::TraceRing). Takes no lock, and makes no exit. An
/// interrupt handler mustn't call it.
pub(crate) fn trace<S: Sys>(event: Event, a: u64, b: u64) {
    let time = S::A::now();
    todo!()
}
