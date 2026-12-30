//! What can go wrong in `wall.rs`, and who notices.
carrick_wire::mistakes! {
    /// Somebody comes with an earlier time than all others, and the alarm stays where it is.
    AnEarlierSleeperMovesNothing => ["carrick-kernel model::wall_gate::many::an_earlier_one_comes" says "X"];
    /// The end of a hold does something only if somebody else is first now. So nothing moves when the clock is set.
    TheRuleRunsOnlyForANewFirst => ["carrick-kernel model::wall_gate::many::the_clock_goes_ahead" says "X"];
    /// The host sets its clock, and doesn't know yet that somebody sleeps by the setting that is gone.
    TheSettingIsReadBeforeTheCount => ["carrick-kernel model::wall_gate::many::the_clock_goes_ahead_as_the_first_comes" says "X"];
    /// The alarm has rung, and nobody notes that. So all find that it's set early enough.
    ARungAlarmCountsAsSet => ["carrick-kernel model::wall_gate::many::the_clock_goes_back" says "X"];
    /// Whoever is there as the alarm rings goes, whatever the clock shows.
    TheAlarmIsBelieved => ["carrick-kernel model::wall_gate::many::the_clock_goes_back" says "X"];
    /// Somebody comes long after the last ring, and is measured by the time that the clock showed then.
    TheTimeOfTheLastRingIsBelieved => ["carrick-kernel model::wall_gate::many::one_comes_after_the_clock_went_back" says "X"];
    /// It rings at one CPU as another one sets it anew. The gate notes that none is set, and it still stands there.
    ARingForgetsTheNewAlarm => ["carrick-kernel model::wall_gate::many::the_last_leaves_beside_a_late_ring" says "X"];
    /// The last one has gone, and the alarm rings for nobody.
    TheAlarmStaysForNobody => ["carrick-kernel model::wall_gate::many::the_last_one_leaves" says "X"];
    /// One hold lets only a few go. The next begins at once, and no thread runs in between.
    TheRestIsDueAtOnce => ["carrick-kernel model::wall_gate::many::more_are_due_than_a_hold_looks_at" says "X"];
    /// A hold that takes no time at all makes no pause.
    ThePauseIsAsLongAsTheHoldAlone => ["carrick-kernel model::wall_gate::many::more_are_due_than_a_hold_looks_at" says "X"];
}
