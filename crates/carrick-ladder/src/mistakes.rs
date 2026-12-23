//! What can go wrong in what tests stand on, and who notices.
carrick_wire::mistakes! {
    /// `queue` looks for the thread's CPU after it has let the thread run.
    QueueLooksAtAGoneSeat => ["carrick-ladder a_seat_may_go_before_queue_returns"
        says "there is no CPU 4294967295"];
    /// A wake for a CPU that is awake is forgotten, although it may be about to fall asleep.
    OnlySleepersAreWoken => ["carrick-ladder idle_returns_for_a_wake_that_came_first"
        says "every CPU is idle, and nothing will wake one"];
}
