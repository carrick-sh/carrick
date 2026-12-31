//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The runner is content as long as any CPU goes on, so one that is stuck hides behind the others.
    AnyCpuWillDo => ["carrick-bare host::tests::a_stuck_cpu_cannot_hide_behind_another"
        says "nobody is stuck"];
    /// Some of the instructions that a program runs are for the host to do, because there is no RAM where they write. That
    /// stops the machine.
    AnInstructionLeaves => ["carrick-bare every_instruction_ends_in_the_kernel" says "broken(the guest"];
    /// A program's call reaches the host's bell. The host answers it, and the guest goes on as if nothing had happened.
    AProgramRings => ["carrick-bare every_instruction_ends_in_the_kernel" says "a program rang the host's bell"];
    /// A reader ends its copies and begins the next while somebody asks about it. What it gets then counts for the old ones, so
    /// nobody waits until it has noticed that its pages have gone (#4979).
    AnOldNumberWillDo => ["carrick-bare flush_waits_for_readers"
        says "a reader has gone on, and its old copies count"];
    /// Our own arm64 CPU has no longer than a real one before a test counts as hanging.
    OurOwnCpuIsAsFast => ["carrick-bare host::tests::only_our_own_arm64_cpu_has_longer" says "how much longer"];
    /// Somebody asks for tests of the kernel that ships, and they run with the one that checks itself. All are green.
    NobodyBootsWhatShips => ["carrick-bare host::tests::one_switch_says_which_kernel_a_test_boots"
        says "it isn't the one that ships"];
    /// The kernel file that ships has the tables for tools on the host in it, which no machine loads.
    TheTablesShipToo => ["carrick-ladder only_a_file_with_names_has_the_tables"
        says "the file that ships has the tables"] only_builds 4;
    /// A test that never ends doesn't say how far it got.
    NobodyCountsSteps => ["carrick-bare host::tests::whoever_never_ends_says_how_far_it_got"
        says "nobody hears how far it got"];
    /// It says how many tests have passed before it, and counts those that never had to wait for it.
    OthersCountToo => ["carrick-bare host::tests::whoever_never_ends_says_how_far_it_got"
        says "Tests that passed before it: "];
    /// Nor what its machine was doing.
    NobodyAsksTheMachine => ["carrick-bare host::tests::whoever_never_ends_says_what_its_machine_does"
        says "nobody hears what it does"];
    /// The machine hangs while somebody asks it, and what it had said until then goes with it.
    WhatWasSaidIsLost => ["carrick-bare host::tests::whoever_is_asked_may_hang_too"
        says "what was said before is lost"];
    /// A test takes nearly all of its time. Nobody hears of that before a slower machine needs more, and then it's red.
    NobodyIsClose => ["carrick-bare host::tests::whoever_comes_close_to_its_limit_says_so" says "nobody hears who is close",
        "carrick-ladder whoever_comes_close_to_a_limit_says_so" says "a run close to its limit",
        "carrick-ladder alone::tests::a_test_close_to_its_limit_is_named" says "who is close",
        "carrick-ladder alone::tests::a_test_that_passes_can_warn" says "nobody hears who is close"];
    /// `build_kernel_as` treats an empty `CARRICK_MISTAKES_PREBUILT_READ` as set, taking a stale kernel without cargo or lock.
    BareEmptyEnvCountsAsSet => ["carrick-bare host::tests::empty_env_counts_as_unset"
        says "empty env var must count as unset"];
    /// `build_kernel` does not notice when called inside `alone`'s time limit (#5592).
    BuildKernelInsideAlone => ["carrick-bare host::tests::build_kernel_inside_alone_is_refused"
        says "build_kernel called inside alone()"];
}
