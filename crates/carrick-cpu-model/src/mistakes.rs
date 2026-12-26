//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A host doesn't promise that its counter is steady, and no machine starts there. Many virtual machines are such hosts.
    AnUnsteadyHostIsRefused => ["carrick-cpu-model a_host_that_promises_no_steady_counter"
        says "a machine runs there too"];
    /// A host doesn't promise that its counter is steady, and the guest hears that it does.
    EveryCounterIsSteady => ["carrick-cpu-model a_host_that_promises_no_steady_counter"
        says "the guest hears what the host says"];
    /// The CPU has AVX, and says that its state is no longer than without. A program makes too little room for it, and so for a handler.
    NobodySaysWhatAvxAdds => ["carrick-ladder handlers::x86_cpuid_xsave_size_matches_frame_and_minsigstksz"
        says "guest CPUID pins AVX XSAVE"];
}
