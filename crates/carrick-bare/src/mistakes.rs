//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The runner is content as long as any CPU goes on, so one that is stuck hides behind the others.
    AnyCpuWillDo => ["carrick-bare host::tests::a_stuck_cpu_cannot_hide_behind_another"
        says "nobody is stuck"];
    /// Our own arm64 CPU has no longer than a real one before a test counts as hanging.
    OurOwnCpuIsAsFast => ["carrick-bare host::tests::only_our_own_arm64_cpu_has_longer" says "how much longer"];
    /// A test that never ends doesn't say how far it got.
    NobodyCountsSteps => ["carrick-bare host::tests::whoever_never_ends_says_how_far_it_got"
        says "nobody hears how far it got"];
    /// Nor what its machine was doing.
    NobodyAsksTheMachine => ["carrick-bare host::tests::whoever_never_ends_says_what_its_machine_does"
        says "nobody hears what it does"];
}
