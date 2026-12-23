//! What can go wrong in what tests stand on, and who notices.
carrick_wire::mistakes! {
    /// A drain list that belongs to the host thread. Whoever has the CPU next finds nothing on it.
    TheListIsTheThreads => ["carrick-ladder the_drain_list_follows_the_cpu"
        says "the list stayed with the thread"];
    /// A CPU that has an alarm keeps it, whatever it is told.
    TheOldAlarmStays => ["carrick-ladder an_alarm_comes_in_time_and_once"
        says "the old alarm came"];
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
