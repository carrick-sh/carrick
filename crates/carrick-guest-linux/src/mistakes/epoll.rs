//! What can go wrong in `epoll.rs`, and who notices.
carrick_wire::mistakes! {
    /// A file is closed, and its entries stay in their sets.
    AClosedFileIsStillWatched => ["carrick-ladder cases_that_run_already" says "epoll_numbers: not as on Linux"];
    /// `EPOLL_CTL_MOD` changes an entry that was added with `EPOLLEXCLUSIVE`.
    WhatIsExclusiveChanges => ["carrick-ladder epolls::a_set_refuses_what_linux_refuses" says "what a set refuses"];
    /// A call has room for many events, and it takes several turns. In each of them it also tells of what has come into line behind it, so it finds
    /// its own entries again.
    EachRoundHasItsOwnEnd => ["carrick-ladder epolls::a_long_call_tells_each_entry_once" says "one call tells each entry once"];
    /// The program has no memory where an event should go, and nobody hears of that event any more.
    AnEventIsLostByABadAddress => ["carrick-ladder cases_that_run_already" says "epoll_line-hole: not as on Linux"];
    /// Some events are there already, and then comes a place without memory. The program hears EFAULT, and not of those.
    AHoleHidesWhatWasTold => ["carrick-ladder cases_that_run_already" says "epoll_line-hole: not as on Linux"];
    /// `epoll_pwait` with no time to wait runs a handler that only its set of signals lets through, as `ppoll` does.
    ALookAtASetHearsASignal => ["carrick-ladder cases_that_run_already" says "epoll-signals: not as on Linux"];
    /// `epoll_pwait2` takes a time that there isn't, such as -1 second, for one that never comes.
    AWrongTimeIsForEver => ["carrick-ladder cases_that_run_already" says "epoll-nanoseconds: not as on Linux"];
}
