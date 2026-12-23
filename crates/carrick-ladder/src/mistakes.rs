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
    /// A flush for this CPU only.
    FlushForgetsTheOthers => ["carrick-ladder a_stale_translation_is_used_until_the_flush"
        says "CPU 1 still has the old page"];
    /// A CPU that looks into the tables each time. A flush that is missing never shows.
    NothingIsRemembered => ["carrick-ladder a_stale_translation_is_used_until_the_flush"
        says "forgot the old page by itself"];
    /// A CPU that finds a new page at once, although nobody has published it.
    AnEmptyEntryIsReadAgain => ["carrick-ladder a_new_page_is_there_once_it_is_published"
        says "found what nobody has published"];
    /// A CPU that runs what is in the frame now.
    NewCodeRunsAtOnce => ["carrick-ladder code_runs_as_it_was_published"
        says "ran code that nobody has published"];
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
    /// A CPU looks at `pending` and falls asleep in two steps. The wake comes in between, and nobody hears it.
    /// That is a few nanoseconds, so the mistake waits there until one has come.
    AWakeFallsInTheGap => ["carrick-ladder no_wake_falls_between_the_last_look_and_the_sleep"
        says "a wake got lost"];
    /// Every CPU sets CPU 0's alarm.
    OneAlarmForAll => ["carrick-ladder each_cpu_has_an_alarm_of_its_own"
        says "it has another's alarm"];
    /// A machine is over once its CPUs have finished, whatever they still have to do for each other.
    TheLastErrandIsLost => ["carrick-ladder the_last_errand_counts" says "passes, and should stop"];
    /// The same if an alarm is due, and the clock hasn't said so yet.
    ADueAlarmIsLost => ["carrick-ladder an_alarm_that_is_due_counts" says "passes, and should stop"];
}
