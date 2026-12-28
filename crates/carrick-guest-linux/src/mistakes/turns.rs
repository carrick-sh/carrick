//! What can go wrong in `turns.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program asks for a thread that there isn't, and has too little room for the CPUs. It hears of the thread.
    NobodyComesBeforeTheRoom => ["carrick-ladder programs_from_the_manuals" says "sched_getaffinity: not as on Linux"];
    /// A program hears of one CPU fewer than the machine has. With only one CPU it hears of none.
    TheFirstCpuIsForgotten => [
        "carrick-ladder a_program_hears_of_each_cpu" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "sched_getaffinity: not as on Linux"];
    /// A process has ended, or its first thread has, and its number has every CPU again.
    TheDeadMayRunAnywhere => [
        "carrick-ladder threads::whoever_has_ended_keeps_its_cpus" says "it has other CPUs than before",
        "carrick-ladder threads::a_first_thread_that_has_gone_keeps_its_cpus"
            says "the first thread has other CPUs than before"];
    /// Whoever chooses the CPUs of somebody else gets the same ones itself.
    WhoeverMovesOneGoesToo => [
        "carrick-ladder threads::whoever_has_ended_keeps_its_cpus" says "it has other CPUs than before",
        "carrick-ladder threads::a_first_thread_that_has_gone_keeps_its_cpus"
            says "the first thread has other CPUs than before"];
    /// `sched_getaffinity` for another thread ignores its affinity and answers with all CPUs.
    GetAffinityIgnoresTarget => ["carrick-ladder threads::a_childs_affinity_is_read_by_its_parent"
        says "how the parent ended"];
}
