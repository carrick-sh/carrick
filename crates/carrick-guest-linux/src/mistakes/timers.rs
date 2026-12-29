//! What can go wrong with a time that a process is told of, and who notices.
carrick_wire::mistakes! {
    /// A handler has heard of an alarm that comes again and again, and nobody sets the next one.
    ATakenAlarmIsTheLast => [
        "carrick-ladder alarms::a_late_handler_keeps_the_beat" says "after a late handler",
        "carrick-guest-linux timers::many::a_late_handler_keeps_the_beat" says "it has lost its beat",
        "carrick-guest-linux timers::many::a_late_ring_beside_a_new_time" says "its signal is still to come, and it looks as if it were off"];
    /// A clock rings for a time that a program has changed meanwhile, and the signal comes all the same.
    AnOldTimeRings => ["carrick-guest-linux timers::many::a_ring_beside_a_later_time" says "it rang for a time that was gone"];
    /// A process ends, and its alarm goes on waiting for its time. Until then nobody can use the process's memory again.
    ATimerOutlivesItsProcess => [
        "carrick-ladder alarms::an_alarm_goes_with_its_process" says "objects wait that nobody shows",
        "carrick-guest-linux timers::many::an_end_long_before_its_alarm" says "what is out"];
    /// An alarm's time has just come, and its signal hasn't. `getitimer` says that nothing is left, as if there were none.
    AnAlarmThatComesIsOff => ["carrick-guest-linux timers::many::a_ring_beside_a_later_time" says "it looks as if it were off"];
    /// An alarm waits by itself, and no thread does. The check of an idle machine doesn't hear whose it is.
    NobodyShowsAnAlarm => ["carrick-ladder alarms::a_machine_with_only_an_alarm_isnt_stuck" says "objects wait that nobody shows"];
    /// A timer goes on although nobody has taken its signal. With an interval of a microsecond a CPU does nothing else.
    AnIgnoredTimerRingsOn => ["carrick-ladder alarms::an_ignored_alarm_doesnt_ring" says "it rings on"];
}
