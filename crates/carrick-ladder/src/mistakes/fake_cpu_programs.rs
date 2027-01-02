//! What can go wrong in `fake_cpu_programs`, and who notices.
carrick_wire::mistakes! {
    /// A program never finds what the last one left in the CPU's registers.
    EveryProgramStartsClean => ["carrick-ladder a_register_stays_until_the_kernel_loads_another"
        says "is gone by itself"];
    /// A CPU faults at an entry that another one is about to publish, and somebody counts how often. Then a slow host makes a test red.
    WhatIsOnItsWayCounts => ["carrick-ladder a_fault_may_come_back_until_the_entry_is_published"
        says "a fault that never ends"];
    /// Nobody will publish an entry any more, and nobody notices.
    ItIsOnItsWayForEver => [
        "carrick-ladder an_entry_that_a_program_left_behind_never_comes" says "nobody notices",
        "carrick-ladder an_entry_that_a_sleeper_left_behind_never_comes" says "nobody notices",
        "carrick-ladder an_entry_that_a_halted_cpu_left_behind_never_comes" says "nobody notices"];
    /// Somebody notes where the other CPUs are, and only then looks for the entry. One of them has come from a program and written it in between.
    ThePlacesAreOld => ["carrick-ladder an_entry_may_come_while_a_cpu_looks_for_it"
        says "a fault that never ends"];
    /// The program has gone on since, and the same entry is on its way there once more.
    ANoteOutlivesItsFault => ["carrick-ladder the_same_entry_may_be_on_its_way_twice"
        says "a fault that never ends"];
    /// Whoever writes another entry at each fault, and publishes none, gets away with it.
    ANewEntryIsFree => ["carrick-ladder another_entry_at_each_fault_never_comes"
        says "nobody notices"];
    /// A program comes back only if there is something in `pending`.
    NobodyComesBackForNothing => ["carrick-ladder a_program_may_come_back_for_nothing"
        says "never came back for nothing"];
}
