//! What can go wrong in `meetings`, and who notices.
carrick_wire::mistakes! {
    /// A new child has to get its first page before it can go on where its parent has forked. That looks like a fork of its own.
    ANewChildForks => ["carrick-ladder meetings::tests::a_new_childs_first_fault_is_no_fork"
        says "it has only begun"];
    /// Whoever waits in a call and sleeps has no CPU, and what the next one does there is still that call.
    SleepersAreStillAtIt => ["carrick-ladder meetings::tests::a_call_ends_where_its_caller_falls_asleep"
        says "it slept"];
    /// A CPU has had the lock after a call was over, and that call has met somebody all the same.
    WhoeverHasTheLockIsInACall => ["carrick-ladder meetings::tests::two_calls_meet_if_one_has_what_the_other_wants"
        says "after 3 notes"];
    /// A storm that is too small has the meetings of the one before it.
    AStormBeginsWithTheLastOne => ["carrick-ladder meetings::tests::what_was_before_doesnt_count"
        says "that was before"];
}
