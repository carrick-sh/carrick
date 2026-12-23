//! What can go wrong in what tests stand on, and who notices.
carrick_wire::mistakes! {
    /// A drain list that belongs to the host thread. Whoever has the CPU next finds nothing on it.
    TheListIsTheThreads => ["carrick-ladder the_drain_list_follows_the_cpu"
        says "the list stayed with the thread"];
    /// A CPU that has an alarm keeps it, whatever it is told.
    TheOldAlarmStays => ["carrick-ladder an_alarm_comes_in_time_and_once"
        says "the old alarm came"];
    /// A thread that another CPU runs next still has the last one's data.
    AThreadKeepsItsCpu => ["carrick-ladder two_cpus_switch_threads"
        says "a thread has another CPU than the one that switched to it"];
    /// A stack that is prepared again goes on with whoever was there before.
    TheOldLifeGoesOn => ["carrick-ladder a_stack_lives_twice"
        says "somebody came back from the dead"];
    /// `queue` looks for the thread's CPU after it has let the thread run.
    QueueLooksAtAGoneSeat => ["carrick-ladder a_seat_may_go_before_queue_returns"
        says "there is no CPU 4294967295"];
    /// A wake for a CPU that is awake is forgotten, although it may be about to fall asleep.
    OnlySleepersAreWoken => ["carrick-ladder idle_returns_for_a_wake_that_came_first"
        says "every CPU is idle, and nothing will wake one"];
}
