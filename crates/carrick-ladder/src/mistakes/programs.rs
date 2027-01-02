//! What can go wrong in `programs`, and who notices.
carrick_wire::mistakes! {
    /// A line that ends badly is timed all the same. If it fails at once on both sides, carrick is as fast as Docker.
    ABadRoundIsTimed => ["carrick-ladder a_timed_line_that_fails_ends_the_shell" says "a line that fails"];
    /// A program of slice 2 isn't on our list, so nobody ever runs it.
    ListForgetsOne => ["carrick-ladder the_list_is_the_query" says "ours, and the page's"];
    /// A case lacks nothing any more, and still stands on the list of those that nobody compares.
    AFinishedOneStaysListed => ["carrick-ladder every_form_of_every_program::as_process_1" says "have all that they ask for"];
    /// A run of all programs says only the first thing that is wrong.
    OneFindingHidesTheOthers => ["carrick-ladder programs::tests::no_finding_hides_another" says "somebody isn't named"];
    /// A name on that list has no case. No test could ever take it off, so the slice would never close.
    ANameWithoutACase => ["carrick-ladder programs::tests::whoever_is_unfinished_is_a_case" says "no case has these names"];
    /// Nobody asks real Linux what a program says after an `execve`. The test that asks stays green, because all others agree.
    NobodyAsksAfterAnExec => ["carrick-ladder programs::tests::linux_is_asked_about_each_case"
        says "nobody asks Linux about these, Execed"];
    /// A case that lacks something in one form counts as unfinished in the other one too.
    OnePlaceIsEverywhere => ["carrick-ladder programs::tests::a_case_may_lack_something_in_one_place"
        says "assertion `left == right` failed"];
    /// A program of ours is built and compared with its source, but no case runs it.
    AProgramHasNoCase => ["carrick-ladder early::every_program_of_ours_has_a_case"
        says "nobody runs these"];
    /// `against-docker` should time a fork with 64 MiB in use, and tells the program nothing of that. It does so on both sides, so
    /// they agree.
    NobodyAsksForTheMemory => ["carrick-ladder programs::tests::a_timed_fork_is_told_all" says "what forks is told"];
    /// The time without a round has one. So a fork is taken for a part of the memory's first touch.
    TheFirstTouchForksToo => ["carrick-ladder programs::tests::a_timed_fork_is_told_all" says "what forks is told"];
    /// The first touch is timed once in a turn. That is over in a few milliseconds, and Linux counts what others had in tens of them.
    OneStartIsATurn => ["carrick-ladder programs::tests::a_timed_fork_is_told_all" says "what forks is told"];
    /// Nobody tells `rewrite` how much memory to take, so it counts as a small one, and runs without huge pages.
    NobodyKnowsWhatItTakes => ["carrick-ladder times::tests::whoever_has_much_in_use_needs_huge_pages"
        says "who needs huge pages"];
    /// Both sides are told of half as many pages, so a page seems to cost half of what it does. The first test asks real Linux, so a Mac
    /// can't run it.
    HalfOfThePagesWillDo => ["carrick-ladder each_measured_program_does_its_share" says "not what touches-1 asks for",
        "carrick-ladder each_measured_program_runs" says "touches-1"] only_on "x86_64";
    /// Processes have no list of mappings in common. So four threads seem to be as fast as four processes, and nobody hears that they
    /// stand in line.
    ThreadsAreTimedAsProcesses => ["carrick-ladder programs::tests::whoever_touches_is_told_all"
        says "what they are told"];
    /// A `vfork` beside a busy thread is what the old carrick was so slow at, and a `fork` is timed in its place.
    AVforkIsTimedAsAFork => ["carrick-ladder programs::tests::whoever_has_a_busy_thread_is_told_all"
        says "what they are told"];
    /// The children are timed in place of the thread's rounds. So a thread that hardly comes to its work beside forks seems fast.
    OnlyTheChildrenAreTimed => ["carrick-ladder programs::tests::whoever_has_a_busy_thread_is_told_all"
        says "what they are told"];
    /// Nobody is in the way of a single thread, and what it writes is right all the same. So a lock that is slow seems fast.
    OneThreadHasTheLock => ["carrick-ladder programs::tests::whoever_stands_in_the_way_is_told_all"
        says "what the threads are told"];
    /// Nobody computes beside the one that sleeps, and what it writes is right all the same. So a sleep that is late seems fast.
    ASleepIsTimedAlone => ["carrick-ladder programs::tests::whoever_waits_for_events_is_told_which" says "what they are told to wait for"];
    /// Both are numbers, and the program takes them in any order. Only real Linux is asked here, so a Mac can't run it.
    ThreadsAreTakenForRounds => ["carrick-ladder each_timed_thread_does_its_share" says "not what contended asks for"]
        only_on "x86_64";
    /// The tree that each thread keeps is forgotten, so what is right looks wrong.
    TheKeptTreeIsForgotten => ["carrick-ladder trees_writes_what_its_record_says" says "not what trees asks for",
        "carrick-ladder each_timed_program_runs" says "trees"];
    /// Somebody starts one of our programs on their own machine's Linux, maybe as root, and nobody asks whether it may run there.
    AnybodyStartsAProgram => ["carrick-ladder directly::tests::away_from_github_nobody_gets_a_program_to_start"
        says "somebody may start"];
    /// A check that needs a program on this machine's Linux is left out, and its test is green without a word.
    NobodyHearsWhatIsLeftOut => ["carrick-ladder directly::tests::away_from_github_nobody_gets_a_program_to_start"
        says "nobody hears what is left out"];
    /// A program is asked for by the name of a case. So one that may never start does, if its case has a name of its own.
    ACaseHidesItsProgram => ["carrick-ladder directly::tests::away_from_github_nobody_gets_a_program_to_start"
        says "a case's name hides its program"];
    /// A case's program wants a file of the image, its facts give it none, and nobody says so before a machine runs it.
    NobodyLooksForAnImage => ["carrick-ladder early::whoever_wants_a_file_has_an_image" says "its facts could take the image away"];
}
