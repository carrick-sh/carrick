//! What can go wrong in `counter.rs`, and who notices.
carrick_wire::mistakes! {
    /// A write that has no room adds what it can and doesn't wait.
    NobodyWaitsForRoom => [
        "carrick-guest-linux counters::ships::a_poller_beside_a_writer" says "a thread sleeps for ever",
        "carrick-ladder eventfds::whoever_sleeps_at_an_eventfd_goes_on" says "a write, until there is room for all of it"];
    /// A read of a full `EFD_SEMAPHORE` leaves something there, and a `poll` for room sleeps on until nothing is left.
    OnlyAnEmptyOneHasRoom => ["carrick-ladder eventfds::whoever_sleeps_at_an_eventfd_goes_on" says "a poll, until a semaphore has room"];
    /// A read of an `EFD_SEMAPHORE` gets the whole number, and nobody else gets anything.
    ASemaphoreGivesAll => ["carrick-guest-linux counters::ships::two_readers_get_one_each" says "has read"];
    /// Something is there, and more comes. Whoever has heard of the first and waits for news never hears of the rest.
    AWriteBehindAnotherIsNoNews => ["carrick-guest-linux counters::ships::a_write_behind_another_is_news" says "a thread sleeps for ever"];
    /// There is room, and somebody reads. Whoever waits for news of room never hears of it.
    ARoomThatWasThereIsNoNews => ["carrick-guest-linux counters::ships::a_read_that_leaves_something_is_news" says "a thread sleeps for ever"];
    /// The number changes, and those who only watch hear nothing of it.
    NobodyShowsANumber => ["carrick-guest-linux counters::ships::a_poller_beside_a_reader" says "a thread sleeps for ever",
        "carrick-ladder eventfds::whoever_sleeps_at_an_eventfd_goes_on" says "a poll, until there is something"];
    /// Somebody has read the number, and hasn't shown that yet. A `poll` finds nothing, sleeps where it still says that there is something, and
    /// is woken again and again.
    APollLeavesTheOldNumber => ["carrick-guest-linux counters::ships::a_poller_beside_a_reader" says "Model leaves outcomes out"];
}
