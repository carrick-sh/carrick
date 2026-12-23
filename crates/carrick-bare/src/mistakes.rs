//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The runner is content as long as any CPU goes on, so one that is stuck hides behind the others.
    AnyCpuWillDo => ["carrick-bare host::tests::a_stuck_cpu_cannot_hide_behind_another"
        says "nobody is stuck"];
}
