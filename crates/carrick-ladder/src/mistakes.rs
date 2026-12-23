//! What can go wrong in what tests stand on, and who notices.
carrick_wire::mistakes! {
    /// A drain list that belongs to the host thread. Whoever has the CPU next finds nothing on it.
    TheListIsTheThreads => ["carrick-ladder the_drain_list_follows_the_cpu"
        says "the list stayed with the thread"];
    /// A CPU that has an alarm keeps it, whatever it is told.
    TheOldAlarmStays => ["carrick-ladder an_alarm_comes_in_time_and_once"
        says "the old alarm came"];
    /// A flush for this CPU only.
    FlushForgetsTheOthers => ["carrick-ladder a_stale_translation_is_used_until_the_flush"
        says "CPU 1 still has the old page"];
    /// A CPU that looks into the tables each time. A flush that is missing never shows.
    NothingIsRemembered => ["carrick-ladder a_stale_translation_is_used_until_the_flush"
        says "forgot the old page by itself"];
    EveryPageMayBeWritten => ["carrick-ladder a_write_needs_the_right_to_write"
        says "wrote to a page that may only be read"];
    EveryPageMayRun => ["carrick-ladder a_page_that_may_not_run_faults"
        says "ran what may not run"];
    ACopyJumpsOverAHole => ["carrick-ladder a_copy_stops_at_a_hole"
        says "went on behind the hole"];
    /// `queue` looks for the thread's CPU after it has let the thread run.
    QueueLooksAtAGoneSeat => ["carrick-ladder a_seat_may_go_before_queue_returns"
        says "there is no CPU 4294967295"];
    /// A wake for a CPU that is awake is forgotten, although it may be about to fall asleep.
    OnlySleepersAreWoken => ["carrick-ladder idle_returns_for_a_wake_that_came_first"
        says "every CPU is idle, and nothing will wake one"];
}
