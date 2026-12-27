//! What can go wrong in `turns.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program asks for a thread that there isn't, and has too little room for the CPUs. It hears of the thread.
    NobodyComesBeforeTheRoom => ["carrick-ladder programs_from_the_manuals" says "sched_getaffinity: not as on Linux"];
    /// A program hears of one CPU fewer than the machine has. With only one CPU it hears of none.
    TheFirstCpuIsForgotten => [
        "carrick-ladder a_program_hears_of_each_cpu" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "sched_getaffinity: not as on Linux"];
    /// `sched_getaffinity` for another thread ignores its affinity and answers with all CPUs.
    GetAffinityIgnoresTarget => ["carrick-ladder threads::a_childs_affinity_is_read_by_its_parent"
        says "how the parent ended"];
}
