//! What can go wrong in `sleep.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program sleeps by the clock of its own work, or by a coarse one. Linux refuses that, and here it sleeps by another clock.
    AnyClockWakesSomebody => [
        "carrick-ladder sleeping::a_bad_sleep_is_refused_in_linuxs_order" says "how the parent ended"];
    /// A program sleeps until a time, and a handler ends that. It hears how much was left of so many seconds since the clock began.
    AnAbsoluteSleepSaysWhatIsLeft => [
        "carrick-ladder sleeping::a_handler_ends_a_sleep_and_says_what_is_left" says "until, with SA_RESTART: how the parent ended",
        "carrick-ladder sleeping::a_stop_says_what_is_left_of_a_sleep" says "how the parent ended"];
    /// A sleep is over at once, and the program goes on too early.
    ASleepEndsEarly => ["carrick-ladder cases_that_run_already_n_z" says "short_sleeps: not as on Linux"];
    /// A time that there isn't is no time at all, and nobody hears that it's wrong.
    ABadTimeSleeps => [
        "carrick-ladder sleeping::a_bad_sleep_is_refused_in_linuxs_order" says "how the parent ended"];
    /// A process stops in the middle of a sleep and goes on, and the program doesn't hear what was left as the stop came.
    AStopSaysNothingIsLeft => ["carrick-ladder sleeping::a_stop_says_what_is_left_of_a_sleep" says "how the parent ended"];
    /// A process stops twice in the middle of a sleep. The program hears what was left as the first stop came.
    ASleepKeepsItsFirstRest => ["carrick-ladder sleeping::a_stop_says_what_is_left_of_a_sleep" says "how the parent ended"];
    /// A sleep says what is left of it only once the process goes on, and not as it was when the stop came.
    ASleepCountsItsStop => ["carrick-ladder sleeping::a_stop_says_what_is_left_of_a_sleep" says "how the parent ended"];
    /// A handler ends a sleep, and the program hears that all of it is left. So whoever goes on sleeping sleeps too long.
    WhatIsLeftIsWhatWasAsked => [
        "carrick-ladder sleeping::a_handler_ends_a_sleep_and_says_what_is_left" says "nanosleep, with SA_RESTART: how the parent ended"];
    /// The wall clock was set back while a program slept until a wall-clock time, and it wakes at the old tick without looking again.
    AWallSleepNeverLooksAgain => [
        "carrick-ladder sleeping::a_wall_sleep_looks_at_the_clock_again" says "woke before the wall clock reached it"];
}
