//! What can go wrong in `fake_cpu_mod`, and who notices.
carrick_wire::mistakes! {
    /// A CPU that has an alarm keeps it, whatever it is told.
    TheOldAlarmStays => ["carrick-ladder an_alarm_comes_in_time_and_once"
        says "the old alarm came"];
    /// An alarm that is set just as the old one rings is never lost.
    ANewAlarmAlwaysStays => ["carrick-ladder an_alarm_that_rings_takes_the_next_one_along"
        says "passes, and should stop"];
    /// A CPU gives back every page table that it gets for a stack.
    NoStackKeepsATable => ["carrick-ladder one_table_is_for_64_stacks" says "nobody needed a table"];
    /// A kernel that frees the frames of a stack, and gives them to another one, never finds out.
    AFrameIsInTwoStacks => ["carrick-ladder a_frame_is_in_one_stack"
        says "passes, and should stop"];
    /// A machine is over at the first halt, whatever the other CPUs still do.
    TheFirstHaltEndsIt => ["carrick-ladder a_crash_after_a_halt_counts" says "passes, and should stop"];
    /// A CPU has found that something is wrong and halts, and the machine waits for one that waits for that CPU.
    AFindingWaitsForTheOthers => ["carrick-ladder a_finding_waits_for_nobody"
        says "the machine goes on, and a CPU has failed"];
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
    /// Two CPUs start the clock at once, and the first looks at `stands` and `clock` outside the lock in two steps.
    /// It waits in between until the other has started the clock, so it mistakes a running clock for a stopped one.
    AClockStartsInTwoSteps => ["carrick-ladder two_cpus_start_the_clock_together"
        says "a clock that was stopped cannot run again"];
    /// A machine is over once its CPUs have finished, whatever they still have to do for each other.
    TheLastErrandIsLost => ["carrick-ladder the_last_errand_counts" says "passes, and should stop"];
    /// The same if an alarm is due, and the clock hasn't said so yet.
    ADueAlarmIsLost => ["carrick-ladder an_alarm_that_is_due_counts" says "passes, and should stop"];
}
