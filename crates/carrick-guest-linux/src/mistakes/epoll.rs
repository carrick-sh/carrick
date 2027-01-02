//! What can go wrong in `epoll.rs`, and who notices.
carrick_wire::mistakes! {
    /// An open file has both ends of a pipe with a name, and its set waits only where bytes come.
    OnlyOneEndIsWatched => ["carrick-guest-linux open::tests::a_pipe_with_a_name_has_the_ends_that_it_was_opened_for" says "there is some"];
    /// A file is closed, and its entries stay in their sets.
    AClosedFileIsStillWatched => ["carrick-ladder cases_that_run_already_a_e" says "epoll_numbers: not as on Linux"];
    /// `EPOLL_CTL_MOD` changes an entry that was added with `EPOLLEXCLUSIVE`.
    WhatIsExclusiveChanges => ["carrick-ladder epolls::a_set_refuses_what_linux_refuses" says "what a set refuses"];
    /// A call has room for many events, and it takes several turns. In each of them it also tells of what has come into line behind it, so it finds
    /// its own entries again.
    EachRoundHasItsOwnEnd => ["carrick-ladder epolls::a_long_call_tells_each_entry_once" says "one call tells each entry once"];
    /// The program has no memory where an event should go, and nobody hears of that event any more.
    AnEventIsLostByABadAddress => ["carrick-ladder cases_that_run_already_a_e" says "epoll_line-hole: not as on Linux"];
    /// Some events are there already, and then comes a place without memory. The program hears EFAULT, and not of those.
    AHoleHidesWhatWasTold => ["carrick-ladder cases_that_run_already_a_e" says "epoll_line-hole: not as on Linux"];
    /// An entry asks only for something to read, and it hears of news about room too.
    WhatNobodyAskedForIsLookedAt => ["carrick-ladder epolls::each_call_of_an_eventfd_is_news" says "what counts: 1"];
    /// A process stops while its thread waits for a set, and once it goes on the call waits on, as `poll` does.
    AStopEndsNoWaitForASet => ["carrick-ladder epolls::a_stop_ends_a_wait_for_a_set" says "and a byte comes meanwhile: false"];
    /// `epoll_pwait` with no time to wait runs a handler that only its set of signals lets through, as `ppoll` does.
    ALookAtASetHearsASignal => ["carrick-ladder cases_that_run_already_a_e" says "epoll-signals: not as on Linux"];
}
