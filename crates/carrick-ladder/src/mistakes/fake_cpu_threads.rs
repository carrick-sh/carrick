//! What can go wrong in `fake_cpu_threads`, and who notices.
carrick_wire::mistakes! {
    /// A thread that another CPU runs next still has the last one's data.
    AThreadKeepsItsCpu => ["carrick-ladder two_cpus_switch_threads"
        says "a thread has another CPU than the one that switched to it"];
    /// A stack that is prepared again goes on with whoever was there before.
    TheOldLifeGoesOn => ["carrick-ladder a_stack_lives_twice"
        says "somebody came back from the dead"];
    /// What a CPU was told before it began is wiped out when it begins. That takes a quick waker, so the mistake
    /// waits there until one has come.
    AnEarlyWakeIsLost => ["carrick-ladder a_crash_after_a_halt_counts" says "passes, and should stop"];
    /// One CPU says that all is well, and nobody looks at what the others said.
    OneDoneIsEnough => ["carrick-ladder whatever_isnt_done_is_the_result"
        says "one CPU hid what another said"];
}
