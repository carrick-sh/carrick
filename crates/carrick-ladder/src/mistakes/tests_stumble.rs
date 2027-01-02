//! What can go wrong in `tests_stumble`, and who notices.
carrick_wire::mistakes! {
    /// The list names the place, and the test goes wherever chance wants all the same.
    ChanceFindsThePlace => ["carrick-ladder a_named_place_is_the_only_one" says "it went elsewhere"];
    /// The budget of a program ends before all of its places have had their turn, and chance decides which ones have.
    APlaceIsLeftToChance => ["carrick-ladder whoever_misses_a_place_of_threads_is_wrong" says "chance decides about"];
    /// A run doesn't get to its place, and nobody finds that odd.
    AnyRunMayMiss => ["carrick-ladder whoever_misses_a_place_of_threads_is_wrong" says "nobody minds that no run got there"];
    /// A run has missed its place, and the slices that ended are told as other losses of a CPU.
    TheLossesAreSwapped => ["carrick-ladder a_miss_says_how_a_cpu_was_lost" says "5 times as its slice ended, and 3 times otherwise"];
    /// It says 0 and 0 each time, and whoever reads that looks for another cause.
    ARunNotesNoLoss => ["carrick-ladder a_run_notes_how_it_lost_its_cpu" says "a run has lost its CPU and doesn't note it"];
    /// The facts of a program don't say any more that it has places of threads, so chance decides about these again.
    AProgramLosesItsMark => [
        "carrick-ladder each_place_of_threads_may_lack_memory" says "execve_threads-fails-in-turns doesn't go to each place",
        "carrick-ladder each_wait_of_threads_may_take_a_while" says "execve_threads-fails-in-turns doesn't go to each place"];
    /// One of the machines beside each other has found it, and doesn't tell the others.
    ItKeepsItToItself => ["carrick-ladder nobody_waits_beside_a_mistake"
        says "it still ran for 30s without a call or a fault"] only_waits 1;
    /// A case has more places than the kernel can list. Each part tries a few by chance, and passes.
    APartNeedsNoList => ["carrick-ladder a_part_without_a_list_is_wrong" says "a part passes without its places"];
    /// A case has more places than the kernel can list. A run of this case alone goes to none of them by itself, and passes.
    NoKindIsAMust => ["carrick-ladder a_program_alone_stumbles_at_each_kind_of_place" says "it has tried the first place of each kind"];
    /// How many places a case has differs from run to run, and only if they are few enough this time, a run alone has to go to all of them.
    LuckSaysWhatIsAMust => ["carrick-ladder luck_does_not_say_what_is_a_must" says "with a few places less it would have to go to all of them"];
    /// The same, and a run that got to none of them passes too.
    NobodyCountsTheKinds => ["carrick-ladder a_run_alone_gets_to_some_kinds" says "a run passes that got to no kind of place"];
    /// A run alone has more to do than it has time for, and goes on until something else ends it.
    ARunAloneIgnoresItsTime => ["carrick-ladder a_run_alone_says_that_its_time_is_over" says "it goes on past its time"];
    /// Nearly all runs of a part never get to their places, and the part passes.
    APartMayMissNearlyAll => ["carrick-ladder a_part_gets_to_some_of_its_places" says "a part passes that has missed nearly all"];
    /// A run is told its part of the places, and leaves some of it out. All parts together lack them.
    APartLeavesPlacesOut => ["carrick-ladder the_parts_of_a_case_are_all_its_places" says "nobody has tried these"];
    /// Runs on one CPU always get to their place. If none does on two, half of all have got there, and that looks well.
    AllCpusAreOneCount => ["carrick-ladder a_program_alone_may_miss_many_places" says "one CPU hides it"];
    /// The first program has names from a rare run, and all others don't get to say how they went (#5284).
    TheFirstSpeaksForAll => ["carrick-ladder the_first_program_does_not_speak_for_all" says "only the first one missed any"];
    /// The threads of a program that runs alone come in a rare order just when somebody asks for its places. Then it counts as wrong.
    OneAloneIsLikeAll => ["carrick-ladder a_program_alone_may_miss_many_places" says "its threads came in a rare order"];
    /// Without a planted mistake, a test over many programs stops at the first one that fails instead of naming all of them.
    ItStopsAtTheFirst => ["carrick-ladder a_failing_program_does_not_stop_the_others" says "after one program fails, the others still run"];
}
