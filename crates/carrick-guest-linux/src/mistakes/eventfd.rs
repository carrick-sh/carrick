//! What can go wrong in `eventfd.rs`, and who notices.
carrick_wire::mistakes! {
    /// The number is full, and a `poll` that waits for room is told that nobody can wait for that.
    NobodyHearsOfRoom => ["carrick-ladder eventfds::whoever_sleeps_at_an_eventfd_goes_on" says "a poll, until there is room"];
    /// 9 bytes or more are written, and the first 8 of them are added.
    ALongerWriteIsTaken => ["carrick-ladder cases_that_run_already" says "eventfd2: not as on Linux"];
    /// The first piece of a `writev` is added, and a later one isn't. The program hears of the later one alone.
    WhatWasAddedIsForgotten => ["carrick-ladder cases_that_run_already" says "eventfd2: not as on Linux",
        "carrick-ladder eventfds::a_handler_ends_a_writev" says "the first piece is there"];
}
