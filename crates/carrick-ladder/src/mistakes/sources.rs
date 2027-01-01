//! What can go wrong in `sources`, and who notices.
carrick_wire::mistakes! {
    /// A list says `only_waits` of a test without a machine, and nobody hears of it before a whole run ends red.
    AnyoneMayOnlyWait => ["carrick-ladder whoever_only_waits_has_a_machine" says "nobody hears of it"];
    /// A list says `only_builds` of a test that may start a machine, and nobody hears of it before a whole run ends red.
    AnyoneMayOnlyBuild => ["carrick-ladder whoever_only_builds_has_no_machine" says "nobody hears of it"];
    /// A crate borrows the tests of another one, and we have their file as `a/../b`. Git says `b`, and a change of it reaches nobody.
    ABorrowedFileHasAnotherName => ["carrick-ladder reach::tests::every_file_is_known_or_reaches_whoever_could_use_it"
        says "git has no such files"];
    /// Most tests of the kernel have it from a module that they share. None of them would run with the one that ships.
    ASharedModuleIsNobodys => ["carrick-ladder ships::tests::whoever_asks_for_a_kernel_is_found"
        says "it has the kernel from the module `machine`"];
    /// An ignored test counts as one that runs. So nobody misses one that only a planted build runs, and that no mistake names.
    AnIgnoredTestRuns => ["carrick-ladder a_test_that_nobody_runs_is_named" says "nobody misses it"];
    /// A step of CI counts as one that runs a test, though its build ignores it.
    AnyStepWillDo => ["carrick-ladder a_test_that_nobody_runs_is_named" says "that step doesn't run it"];
    /// A brace in a string of several lines ends the module around it, so all tests behind that have wrong names.
    WordsAreCode => ["carrick-ladder what_a_string_says_is_no_test" says "a string is code"];
    /// A file of tests says at its top that it's only for Linux, and nobody reads that. So a mistake may need one of them on a Mac.
    AWholeFileIsEverywhere => ["carrick-ladder a_test_that_a_mac_lacks_is_named" says "nobody misses it"];
    /// A test in a module is read as one beside it. So no list names it as we do, and whatever is wrong with it stays unseen.
    AModuleHasNoName => ["carrick-ladder whoever_reads_finds_what_the_compiler_finds" says "the compiler has other tests"];
    /// Every program of a package starts under Miri, for a single test. That takes minutes.
    EveryProgramStarts => ["carrick-ladder only_the_program_with_the_test_starts" says "they all start"];
}
