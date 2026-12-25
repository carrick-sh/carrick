//! What can go wrong in `machine.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program asks for a thread that there isn't, and has too little room for the CPUs. It hears of the thread.
    NobodyComesBeforeTheRoom => ["carrick-ladder programs_from_the_manuals" says "sched_getaffinity: not as on Linux"];
    /// A program hears of one CPU fewer than the machine has. With only one CPU it hears of none.
    TheFirstCpuIsForgotten => [
        "carrick-ladder a_program_hears_of_each_cpu" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "sched_getaffinity: not as on Linux"];
    /// A program that looks how much memory it may take hears of all that there is.
    AllMemoryIsFree => ["carrick-ladder a_program_hears_what_its_machine_has" says "what is free"];
    /// A machine has one process, whoever else runs there.
    OnlyWhoeverAsksCounts => ["carrick-ladder a_program_hears_what_its_machine_has" says "how many processes"];
}
