//! What can go wrong in `wall.rs`, and who notices.
carrick_wire::mistakes! {
    /// Somebody comes with an earlier time than all others, and the alarm stays where it is.
    AnEarlierSleeperMovesNothing => ["carrick-kernel model::wall_gate::many::an_earlier_one_comes" says "a thread sleeps for ever"];
    /// The end of a hold does something only if somebody else is first now. So nothing moves when the clock is set.
    TheRuleRunsOnlyForANewFirst => ["carrick-kernel model::wall_gate::many::the_clock_goes_ahead" says "a thread sleeps for ever"];
    /// The host sets its clock, and doesn't know yet that somebody sleeps by the setting that is gone.
    TheSettingIsReadBeforeTheCount => ["carrick-kernel model::wall_gate::many::the_clock_goes_ahead_as_the_first_comes" says "a thread sleeps for ever"];
    /// The alarm has rung, and nobody notes that. So all find that it's set early enough.
    ARungAlarmCountsAsSet => ["carrick-kernel model::wall_gate::many::the_clock_goes_back" says "it sleeps on although its time has come"];
    /// Whoever is there as the alarm rings goes, whatever the clock shows.
    TheAlarmIsBelieved => ["carrick-kernel model::wall_gate::many::the_clock_goes_back" says "it wakes before the clock shows its time"];
    /// Somebody comes long after the last ring, and is measured by the time that the clock showed then.
    TheTimeOfTheLastRingIsBelieved => ["carrick-kernel model::wall_gate::many::one_comes_after_the_clock_went_back" says "it wakes before the clock shows its time"];
    /// It rings at one CPU as another one sets it anew. The gate notes that none is set, and it still stands there.
    ARingForgetsTheNewAlarm => ["carrick-kernel model::wall_gate::many::the_last_goes_with_a_late_ring" says "an alarm is set, and nobody sleeps"];
    /// The last one has gone, and the alarm rings for nobody.
    TheAlarmStaysForNobody => ["carrick-kernel model::wall_gate::many::the_last_one_leaves" says "an alarm is set, and nobody sleeps"];
    /// One hold lets only a few go. The next begins at once, and no thread runs in between.
    TheRestIsDueAtOnce => ["carrick-kernel model::wall_gate::many::more_are_due_than_a_hold_looks_at" says "one ring lets 5 go"];
    /// The wait of some has ended already, and they still stand in the queue. A hold passes any number of those.
    ThoseWhoHaveGoneCostNothing => ["carrick-kernel model::wall_gate::many::one_who_has_gone_costs_a_look" says "one hold looks at two"];
    /// A hold that takes no time at all makes no pause.
    ThePauseIsAsLongAsTheHoldAlone => ["carrick-kernel model::wall_gate::many::more_are_due_than_a_hold_looks_at" says "one ring lets 5 go"];
}
