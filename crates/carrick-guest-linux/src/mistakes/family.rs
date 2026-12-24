//! What can go wrong in `family.rs`, and who notices.
carrick_wire::mistakes! {
    /// A process without children waits for one, for ever.
    NobodyIsForgotten => ["carrick-ladder a_wait_without_children" says "it is still waiting for the kernel"]
        only_waits 0;
    /// A parent waits for a child that still runs, and hears that it has none.
    LivingIsNobody => ["carrick-ladder a_wait_that_comes_first" says "carrick's answers to"];
    /// A parent waits for one child, and gets the end of another one that ended first.
    AnyChildWillDo => ["carrick-ladder a_child_that_ends_first" says "carrick's answers to"];
    /// Two children have ended, and the first wait gets one of them with the other one's end.
    TwoSwapTheirEnds => ["carrick-ladder storm" says "not how this one ended"];
    /// A child ends, and its parent doesn't wake. Once another one ends it does, and then it sees both.
    AnEndIsntSeen => ["carrick-ladder storm" says "somebody waits for what is there"];
    /// Several children have ended, and a wait for any of them takes the one that ended first. Linux takes the one that came
    /// to this parent first.
    WhoeverEndsFirstIsFirst => [
        "carrick-guest-linux family::tests::a_row_keeps_its_order" says "whom a wait takes",
        "carrick-ladder a_wait_takes_whoever_came_first" says "in the order in which they came"];
    /// Several children have ended, and a wait for any of them takes the one with the lowest number. An orphan with a low
    /// number may have come last.
    ARowGoesByTheNumbers => [
        "carrick-guest-linux family::tests::a_row_keeps_its_order" says "whom a wait takes",
        "carrick-ladder orphans_come_after_the_others" says "in the order in which they came"];
    /// A parent ends before its child, and nobody ever waits for that one. Process 1 should.
    OrphansAreNobodys => ["carrick-ladder programs_that_only_need_children"
        says "subshell: not as on Linux"];
    /// A process ends while the first one sleeps in a wait. Its children move to that one, one of them is over, and that ends the
    /// wait, although their parent hasn't gone yet and stands before them.
    OrphansComeBeforeTheirParentGoes => [
        "carrick-ladder a_sleeper_gets_the_parent_before_its_orphans"
            says "in the order in which they came",
        "carrick-ladder storm" says "two children have one turn"];
    /// A process sees that it has no child left, and leaves in the next hold of the lock. In between it gets an orphan, whose
    /// number nobody gets back.
    LeavesAfterItsLastLook => ["carrick-guest-linux family::tests::two_that_leave_at_once"
        says "whose number is taken"];
    /// A parent leaves process 1 more children than go in one hold of the lock. Process 1 forks in between, and its new child
    /// stands in the middle of them.
    OrphansStandApart => ["carrick-guest-linux family::tests::a_fork_beside_many_orphans"
        says "whom a wait takes"];
    /// A parent has waited for its child, and nobody gets the child's number again.
    NumberStaysTaken => [
        "carrick-ladder the_first_child" says "a number is still taken",
        "carrick-ladder nothing_is_left_after_two_thousand_children"
            says "what a process has after 1000 children, on 1 CPUs"];
    /// A launch fails before its first process begins, and nobody expects that one's number to be there still. The whole
    /// machine ends (#4758).
    WhoNeverBeganStays => [
        "carrick-guest-linux family::tests::a_family_that_never_begins_just_goes"
            says "a number is still taken",
        "carrick-ladder a_launch_without_memory_is_refused" says "a number is still taken"];
    /// A family goes, and its first process lives. Nobody hears of it.
    ALivingFirstJustGoes => ["carrick-guest-linux family::tests::nobody_goes_before_the_first"
        says "and should stop with"];
    /// A family goes, and a child was still to come. Nobody hears of it.
    AnyNumberJustGoes => ["carrick-guest-linux family::tests::nobody_goes_before_a_child"
        says "and should stop with"];
    /// After the highest number they begin again, and nobody looks whether a number is still taken.
    TwoHaveOneNumber => ["carrick-guest-linux family::tests::after_the_highest_number"
        says "the next ones that are free"];
    /// A fork has got its child's number, and then there is no memory. Nobody else gets that number again.
    NoMemoryKeepsTheNumber => ["carrick-guest-linux family::tests::no_memory_for_a_child"
        says "a child that never was has a number"];
    /// A process is killed in the middle of a fork, just before its child would be there. Nobody else gets that one's number
    /// again.
    KilledForkKeepsTheNumber => ["carrick-ladder a_kill_beside_a_fork"
        says "a number is still taken"];
}
