//! What can go wrong in `counter.rs`, and who notices.
carrick_wire::mistakes! {
    /// A write that has no room adds what it can and doesn't wait.
    NobodyWaitsForRoom => [
        "carrick-guest-linux counters::ships::a_poller_beside_a_writer" says "a thread sleeps for ever",
        "carrick-ladder eventfds::whoever_sleeps_at_an_eventfd_goes_on" says "a write, until there is room for all of it"];
    /// A read of a full `EFD_SEMAPHORE` leaves something there, and a `poll` for room sleeps on until nothing is left.
    OnlyAnEmptyOneHasRoom => ["carrick-ladder eventfds::whoever_sleeps_at_an_eventfd_goes_on" says "a poll, until a semaphore has room"];
    /// A `poll` in front of a read takes the number for itself. It says that something is there, and the read sleeps on.
    WhoeverPollsTakesIt => [
        "carrick-guest-linux counters::ships::a_poller_beside_a_reader" says "a thread sleeps for ever",
        "carrick-ladder eventfds::whoever_sleeps_at_an_eventfd_goes_on" says "a poll, until there is something"];
    /// A read of an `EFD_SEMAPHORE` gets the whole number, and nobody else gets anything.
    ASemaphoreGivesAll => ["carrick-guest-linux counters::ships::two_readers_get_one_each" says "has read"];
}
