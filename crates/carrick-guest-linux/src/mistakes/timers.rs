//! What can go wrong with a time that a process is told of, and who notices.
carrick_wire::mistakes! {
    /// A handler has heard of an alarm that comes again and again, and nobody sets the next one.
    ATakenAlarmIsTheLast => [
        "carrick-ladder alarms::a_late_handler_keeps_the_beat" says "after a late handler",
        "carrick-guest-linux timers::many::a_late_handler_keeps_the_beat" says "it has lost its beat",
        "carrick-guest-linux timers::many::a_late_ring_beside_a_new_time" says "its signal is still to come, and it looks as if it were off"];
    /// An alarm that comes again and again ends a sleep, and nobody sets the next one.
    AnAlarmThatWakesIsTheLast => ["carrick-ladder alarms::an_alarm_wakes_a_sleeper_again_and_again" says "each second it wakes"];
    /// The signal of a timer that comes again was ignored, and only waited because it was held back. Once it's let through, nobody sets the next one.
    AnIgnoredAlarmIsTheLast => ["carrick-ladder alarms::an_ignored_alarm_that_waited_sets_the_next" says "it's let through"];
    /// rt_sigtimedwait takes the signal, and nobody sets the next one.
    AnAlarmForACallIsTheLast => ["carrick-ladder alarms::a_call_that_takes_an_alarm_sets_the_next" says "a call takes it"];
    /// A read of a signalfd takes the signal, and nobody sets the next one.
    AnAlarmForAReadIsTheLast => ["carrick-ladder alarms::a_read_that_takes_an_alarm_sets_the_next" says "a read takes it"];
    /// An ignored SIGALRM came to a call that waits for it, and the call has answered with another signal. The alarm goes by, and nobody sets the next one.
    AnAlarmBesideAnAnswerIsTheLast => ["carrick-guest-linux signal::state::tests::an_alarm_beside_another_answer_sets_the_next" says "whether the timer goes on"];
    /// The timer stands still, and any other signal of the process's sets it going.
    AnySignalSetsTheTimer => ["carrick-ladder alarms::an_ignored_alarm_doesnt_ring" says "it rings on"];
    /// An interval may be longer than Linux can count, and comes back like that.
    AnIntervalMayBeLonger => ["carrick-ladder alarms::a_call_that_takes_an_alarm_sets_the_next" says "a call takes it"];
    /// A clock rings for a time that a program has changed meanwhile, and the signal comes all the same.
    AnOldTimeRings => ["carrick-guest-linux timers::many::a_ring_beside_a_later_time" says "it rang for a time that was gone"];
    /// A process ends, and its alarm goes on waiting for its time. Until then nobody can use the process's memory again.
    ATimerOutlivesItsProcess => [
        "carrick-ladder alarms::an_alarm_goes_with_its_process" says "objects wait that nobody shows",
        "carrick-guest-linux timers::many::an_end_long_before_its_alarm" says "what is out"];
    /// An alarm's time has just come, and its signal hasn't. `getitimer` says that nothing is left, as if there were none.
    AnAlarmThatComesIsOff => ["carrick-guest-linux timers::many::a_ring_beside_a_later_time" says "it looks as if it were off"];
    /// A process becomes another program, and its alarm is gone.
    AnExecEndsTheAlarm => ["carrick-ladder alarms::an_alarm_goes_on_through_an_exec" says "how the new program ended"];
    /// An alarm waits by itself, and no thread does. The check of an idle machine doesn't hear whose it is.
    NobodyShowsAnAlarm => ["carrick-ladder alarms::a_machine_with_only_an_alarm_isnt_stuck" says "objects wait that nobody shows"];
    /// A timer goes on although nobody has taken its signal. With an interval of a microsecond a CPU does nothing else.
    AnIgnoredTimerRingsOn => ["carrick-ladder alarms::an_ignored_alarm_doesnt_ring" says "it rings on"];
    /// A process has used so much, and that was enough for a time that a program has changed meanwhile.
    AnOldWorkTimeRings => ["carrick-guest-linux timers::many::enough_work_beside_a_later_time" says "it rang for a time that was gone"];
    /// What a process has used is read, and only then comes the hold that looks at its timer. It may have rung in between.
    WhatIsUsedIsReadBeforeTheHold => [
        "carrick-guest-linux timers::many::whoever_asks_beside_enough_work"
            says "more is left than there ever was",
        "carrick-guest-linux timers::ships::whoever_asks_beside_enough_work"
            says "more is left than there ever was",
        "carrick-guest-linux timers::many::a_new_time_beside_enough_work"
            says "more is left than there ever was",
        "carrick-guest-linux timers::ships::a_new_time_beside_enough_work"
            says "more is left than there ever was"];
    /// With no time until the first signal it's off, and forgets the time between two.
    AWorkTimerThatIsOffForgetsAll => ["carrick-ladder work::one_that_is_off_keeps_the_time_between" says "how it ended"];
    /// `ITIMER_PROF` waits for a handler before it goes on, as `ITIMER_REAL` does, and nobody hears it any more.
    AWorkTimerRingsOnce => ["carrick-ladder work::it_keeps_its_beat" says "how often it rings"];
    /// The next signal of `ITIMER_PROF` comes as soon as its interval is over, however short that is. Each one uses CPU time, so another is due when it
    /// has come, and the program does nothing else any more.
    AWorkTimerRingsWithoutABreak => ["carrick-ladder work::a_short_interval_leaves_time_to_work" says "it rings without a break"];
    /// A process ends, and its timers stay at its gates.
    AWorkTimerOutlivesItsProcess => [
        "carrick-ladder work::a_timer_by_work_goes_with_its_process" says "O4: a gate went away while something waited for it",
        "carrick-guest-linux timers::many::enough_work_beside_the_end" says "O4: a gate went away while something waited for it"];
}
