//! What can go wrong in `trace.rs`, and who notices.
carrick_wire::mistakes! {
    /// All CPUs write into the first one's trace, over each other. The counts still add up.
    AllTraceIntoOneRing => ["carrick-ladder each_cpu_ran_a_thread"
        says ", and its trace has nothing of that"];
    /// Two CPUs write into each other's trace. Each is whole, and a crash report shows the wrong CPU's.
    TraceIntoTheNextRing => ["carrick-ladder each_cpu_ran_a_thread"
        says ", and its trace has nothing of that"];
}
