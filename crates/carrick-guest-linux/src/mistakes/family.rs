//! What can go wrong in `family.rs`, and who notices.
carrick_wire::mistakes! {
    /// A process without children waits for one, for ever.
    NobodyIsForgotten => ["carrick-ladder a_wait_without_children" says "it is still waiting for the kernel"]
        only_waits 0;
    /// A parent waits for a child that still runs, and hears that it has none.
    LivingIsNobody => ["carrick-ladder a_wait_that_comes_first" says "carrick's answers to"];
    /// A parent waits for one child, and gets the end of another one that ended first.
    AnyChildWillDo => ["carrick-ladder a_child_that_ends_first" says "carrick's answers to"];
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
        says "in the order in which they came"];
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
    /// `kill` says ESRCH for a process that has ended and that nobody has waited for. Linux still finds it.
    WhoeverIsOverIsNobody => [
        "carrick-guest-linux family::tests::whom_a_call_means" says "one by its number",
        "carrick-ladder a_signal_reaches_whom_it_means" says "not as on Linux"];
    /// `kill(-1)` reaches process 1, and with SIGKILL from outside that would end the container.
    EverybodyIsTheFirstToo => [
        "carrick-guest-linux family::tests::whom_a_call_means" says "everybody",
        "carrick-ladder a_signal_reaches_whom_it_means" says "not as on Linux"];
    /// `kill(-1)` reaches whoever has called it.
    EverybodyIsMeToo => [
        "carrick-guest-linux family::tests::whom_a_call_means" says "everybody",
        "carrick-ladder a_signal_reaches_whom_it_means" says "not as on Linux"];
    /// A process is in a group of its own, and waits for its group, or kills it. It gets the first process's group.
    EverybodyIsInTheFirstGroup => ["carrick-guest-linux family::tests::groups_and_sessions" says "who is in group"];
    /// A child moves to another group, and its parent waits for that one and hears that nobody is in it.
    AParentKnowsTheOldGroup => ["carrick-guest-linux family::tests::groups_and_sessions" says "has a child in group"];
    /// A child moves to another group and stands at the end there, although it came to this parent before the others.
    WhoeverMovesComesLast => ["carrick-guest-linux family::tests::what_each_wait_hears" says "whom it gets"];
    /// Whoever made a group has ended, and a new process gets its number while others are still in that group.
    AGroupLosesItsNumber => ["carrick-guest-linux family::tests::groups_and_sessions" says "whose number is taken"];
    /// The same with a session.
    ASessionLosesItsNumber => ["carrick-guest-linux family::tests::groups_and_sessions" says "whose number is taken"];
    /// `setpgid` moves a process that isn't a child of the caller.
    AnybodyMovesAnybody => ["carrick-guest-linux family::tests::groups_and_sessions"
        says "a child moves that isn't its parent's"];
    /// A child has begun a session, and its parent still moves it.
    AChildIsFetchedFromItsSession => ["carrick-guest-linux family::tests::groups_and_sessions" says "what setpgid says"];
    /// Whoever leads a session goes to another group.
    ALeaderLeavesItsGroup => ["carrick-guest-linux family::tests::groups_and_sessions" says "what setpgid says"];
    /// `setpgid` puts somebody into a group of another session.
    AGroupOfAnySessionWillDo => ["carrick-guest-linux family::tests::groups_and_sessions" says "what setpgid says"];
    /// Whoever leads a group begins a session, and the rest of the group is in another one.
    ALeaderBeginsASession => ["carrick-guest-linux family::tests::groups_and_sessions" says "what setsid says"];
    /// `kill` with a group that nobody is in reaches all processes.
    AnyGroupIsOurs => [
        "carrick-guest-linux family::tests::whom_a_call_means" says "a group that nobody is in",
        "carrick-ladder a_signal_reaches_whom_it_means" says "not as on Linux"];
    /// A process that ignores SIGCHLD still has a child that has ended, and so its number is never free again: nobody waits.
    IgnoredChildStays => ["carrick-guest-linux family::tests::ignored_children_leave_nothing" says "a number after an ignored end"];
    /// Process 1 ignores SIGCHLD and gets an orphan that has ended already. Nobody waits for that one either.
    IgnoredOrphanStays => ["carrick-guest-linux family::tests::ignored_children_leave_nothing" says "an orphan that had ended"];
    /// Process 1 gets an orphan that has ended already, and no SIGCHLD for it. A program that waits only once that signal has come
    /// never waits for this one.
    NobodyHearsOfADeadOrphan => ["carrick-ladder an_orphan_that_had_ended_is_heard" says "how the parent ended"];
    /// SIGCHLD is ignored, and a child leaves nothing behind that sends another signal or none.
    AnySignalIsIgnored => ["carrick-guest-linux family::tests::ignored_children_leave_nothing" says "one that sends no SIGCHLD"];
    /// A process has made a child with `clone` that sends no signal, and ends. Process 1's plain wait never sees that child.
    AnOrphanKeepsItsSignal => ["carrick-guest-linux family::tests::an_orphan_is_an_ordinary_child" says "nobody is there"];
    /// `WNOHANG` waits until a child ends.
    AtOnceWaits => ["carrick-guest-linux family::tests::what_each_wait_hears" says "it goes on waiting"];
    /// A process has left some of its children to process 1 and not yet all. There a wait with `WNOHANG` hears "not yet", or that
    /// nobody is there.
    NotYetInTheMiddle => ["carrick-guest-linux family::tests::a_fork_beside_many_orphans" says "whoever doesn't want to wait"];
    /// After a wait with `WNOWAIT` nobody can wait for that child any more.
    ALookTakes => ["carrick-guest-linux family::tests::what_each_wait_hears" says "a child has ended, and it doesn't hear of that"];
    /// `__WCLONE` also finds children that send SIGCHLD.
    ClonesAreAll => ["carrick-guest-linux family::tests::what_each_wait_hears" says "it goes on waiting"];
    /// `waitid` waits for a child that stops, and gets one that has ended.
    AnEndIsAStop => ["carrick-guest-linux family::tests::what_each_wait_hears" says "it gets"];
    /// SIGQUIT comes to a whole group while one of them forks. The process takes it, and its new child never hears of it.
    GroupMissesTheNewChild => [
        "carrick-ladder a_signal_to_everybody_beside_a_fork" says "there is a new child",
        "carrick-ladder a_signal_at_any_moment" says "strikes: not as on Linux"];
}
