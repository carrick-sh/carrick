//! What can go wrong in `family.rs`, and who notices.
carrick_wire::mistakes! {
    /// A child has ended, and its parent looks at its clock. That shows the time of the child's children, too.
    AClockHasTheChildrenToo => [
        "carrick-guest-linux family::tests::whom_a_parent_has_waited_for_counts" says "its clock is only its own",
        "carrick-ladder cases_that_run_already_a_e" says "cpuclocks-ended: not as on Linux"];
    /// A program looks at the clock of a thread that belongs to another process.
    AnybodysThreadHasAClock => ["carrick-ladder cases_that_run_already_a_e" says "cpuclocks: not as on Linux"];
    /// The number of a process's second thread stands for the process, whoever asks for its clock.
    AnyThreadIsItsProcess => ["carrick-ladder cases_that_run_already_a_e" says "cpuclocks: not as on Linux"];
    /// A second thread asks how fine the clock of its own process is, and says 0 for that one. It hears that there is no such clock.
    NobodysNumberIsMine => ["carrick-ladder cases_that_run_already_a_e" says "cpuclocks: not as on Linux"];
    /// A second thread asks by its own number how fine its process's clock is. It gets an answer, and Linux knows no such process.
    ItsOwnNumberIsAlwaysItsProcess => ["carrick-ladder cases_that_run_already_a_e" says "cpuclocks: not as on Linux"];
    /// A child has waited for its own children. Its parent hears only what the child has used itself.
    GrandchildrenAreForgotten => ["carrick-guest-linux family::tests::whom_a_parent_has_waited_for_counts" says "a child and its own"];
    /// A parent looks at a child that has ended, and leaves it there. What the child has used counts for the parent already.
    ALookAddsToo => ["carrick-guest-linux family::tests::whom_a_parent_has_waited_for_counts" says "a look adds nothing"];
    /// A parent ignores its children, so it never waits for one. What they have used counts all the same.
    AnIgnoredChildCounts => ["carrick-guest-linux family::tests::whom_a_parent_has_waited_for_counts" says "nobody has waited for this one"];
    /// A process ends beside one that is still leaving, and helps that one. Then its parent hears what the helper has used.
    AHelperTellsItsOwnUse => ["carrick-guest-linux family::tests::whoever_ends_while_its_parent_leaves_comes_after_it" says "has used itself"];
    /// A thread has gone, and its place in the container goes only once the kernel has done the rest of its end. So a program that sees that the thread has
    /// gone hears that there is no room for a new one.
    AThreadsPlaceOutlivesItsNumber => [
        "carrick-guest-linux family::tests::a_threads_place_goes_with_its_number" says "its place is still taken",
        "carrick-guest-linux names::many::a_number_goes_with_its_thread" says "its number has gone, and its place is taken"];
    /// The same, and only for a thread one of whose children wants a signal. Another thread has sent that one meanwhile.
    AThreadThatTellsKeepsItsPlace => ["carrick-guest-linux names::many::a_number_goes_after_the_signals"
        says "its number has gone, and its place is taken"];
    /// A thread can't leave yet, because somebody else's children are still being sorted. Its place is given to another one already.
    AThreadWithoutAPlaceIsStillThere => ["carrick-guest-linux names::many::a_number_goes_with_its_thread"
        says "a thread is still there, and has no place"];
    /// A process without children waits for one, for ever.
    NobodyIsForgotten => ["carrick-ladder a_wait_without_children" says "it is still waiting for the kernel"]
        only_waits 0;
    /// A process ends, and whoever has a descriptor of it sleeps on.
    NobodySeesAnEnd => [
        "carrick-guest-linux family::tests::each_way_in_which_a_process_is_gone" says "somebody has a descriptor of it",
        "carrick-kernel model::exits::many::whoever_sees_an_end_can_wait" says "a thread sleeps for ever",
        "carrick-kernel model::exits::ships::whoever_sees_an_end_can_wait" says "a thread sleeps for ever"];
    /// Whoever has a descriptor of a process sees its end in a hold of its own, before its parent can wait for it.
    AnEndIsSeenTooEarly => [
        "carrick-kernel model::exits::many::whoever_sees_an_end_can_wait" says "it has seen the end",
        "carrick-kernel model::exits::ships::whoever_sees_an_end_can_wait" says "it has seen the end"];
    /// A process ends as somebody gets the first descriptor of it. The place where they'd wait says that it lives, and nobody comes to change that.
    WhoeverComesLateSeesTheOldStage => [
        "carrick-kernel model::exits::many::whoever_opens_it_as_it_ends" says "what whoever waits goes by",
        "carrick-kernel model::exits::ships::whoever_opens_it_as_it_ends" says "what whoever waits goes by"];
    /// Two threads get the first descriptor of a process at once. One of them has a place of its own, and nobody ever says there that it has ended.
    TheSlowerOneWaitsAlone => [
        "carrick-kernel model::exits::many::two_open_it_at_once" says "each of the two hears of the end",
        "carrick-kernel model::exits::ships::two_open_it_at_once" says "each of the two hears of the end"];
    /// A wait for a descriptor goes by the number. That is another child's by now, and the wait gets that one.
    APidfdIsANumber => ["carrick-guest-linux family::tests::a_pidfd_is_no_number" says "the old one has gone"];
    /// A signal by a descriptor goes by the number too.
    APidfdReachesWhoeverHasTheNumber => ["carrick-guest-linux family::tests::a_pidfd_is_no_number"
        says "a signal goes to the one it's for"];
    /// A thread that isn't the first has gone, and whoever has a descriptor of it never hears that.
    NobodySeesThatAThreadHasGone => ["carrick-guest-linux family::tests::all_descriptors_of_a_thread_see_its_end"
        says "each descriptor says that it has gone"];
    /// Somebody gets another descriptor of a thread that isn't the first. Whoever has the one before never hears that the thread has gone.
    TheNextDescriptorTakesAThreadsEnd => ["carrick-guest-linux family::tests::all_descriptors_of_a_thread_see_its_end"
        says "each descriptor says that it has gone"];
    /// Any thread's number will do for a descriptor of a process.
    AThreadIsItsProcess => ["carrick-ladder cases_that_run_already_n_r" says "pidfd_wakes: not as on Linux"];
    /// Somebody has waited for a process, and whoever has a descriptor of it never hears that.
    NobodySeesThatItHasGone => [
        "carrick-kernel model::exits::many::whoever_sees_that_it_has_gone" says "a thread sleeps for ever",
        "carrick-kernel model::exits::ships::whoever_sees_that_it_has_gone" says "a thread sleeps for ever",
        "carrick-guest-linux family::tests::each_way_in_which_a_process_is_gone" says "somebody has a descriptor of it"];
    /// A process is gone for whoever has a descriptor of it, and its number still names it.
    ItHasGoneTooEarly => [
        "carrick-kernel model::exits::many::whoever_sees_that_it_has_gone" says "its number still names it",
        "carrick-kernel model::exits::ships::whoever_sees_that_it_has_gone" says "its number still names it"];
    /// A parent waits for a child that still runs, and hears that it has none.
    LivingIsNobody => [
        "carrick-guest-linux family::tests::what_each_wait_hears" says "what a wait hears",
        "carrick-ladder a_wait_that_comes_first" says "carrick's answers to"];
    /// A parent waits for one child, and gets the end of another one that ended first.
    AnyChildWillDo => [
        "carrick-guest-linux family::tests::a_wait_for_one_of_two_that_have_ended" says "a new wait gets the one that it asks for",
        "carrick-ladder a_child_that_ends_first" says "carrick's answers to"];
    /// Two children have ended, and the first wait gets one of them with the other one's end.
    TwoSwapTheirEnds => [
        "carrick-guest-linux family::tests::what_each_wait_hears" says "whose end it is",
        "carrick-ladder a_storm_on_one_cpu_and_on_many" says "not how this one ended"];
    /// A child ends, and its parent doesn't wake. Once another one ends it does, and then it sees both.
    AnEndIsntSeen => [
        "carrick-guest-linux family::tests::what_a_sleeper_hears" says "I2: somebody waits for what is there",
        "carrick-ladder a_storm_on_one_cpu_and_on_many" says "somebody waits for what is there"];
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
    OrphansAreNobodys => [
        "carrick-ladder programs_that_only_need_children" says "subshell: not as on Linux",
        "carrick-kernel model::exits::many::a_wait_for_a_parent_and_then_its_child"
            says "a wait for just one",
        "carrick-kernel model::exits::ships::a_wait_for_a_parent_and_then_its_child"
            says "a wait for just one"];
    /// Orphans come to process 1, although one above them has said that it wants them.
    NobodyElseWantsOrphans => [
        "carrick-guest-linux family::tests::orphans_go_to_the_nearest_that_wants_them" says "whose child",
        "carrick-ladder programs_from_the_manuals" says "heirs: not as on Linux"];
    /// Orphans come to whoever is right above them, although that one hasn't asked for any.
    OrphansGoOneUp => [
        "carrick-guest-linux family::tests::orphans_go_to_the_nearest_that_wants_them" says "whose child",
        "carrick-ladder programs_from_the_manuals" says "nested: not as on Linux"];
    /// Somebody gets orphans and then leaves them to the next one, and there they stand among its own children, as if none had come before
    /// another.
    AllOrphansAreOneBatch => [
        "carrick-guest-linux family::tests::orphans_go_to_the_nearest_that_wants_them" says "two children have one turn",
        "carrick-ladder programs_from_the_manuals" says "two children have one turn"];
    /// A process ends, and while its children are on their way to process 1, one in between says that it wants orphans. Nobody asks for whom
    /// they are any more, so it hears that they are its own, and never gets them.
    WantsOrphansHalfway => [
        "carrick-guest-linux family::tests::orphans_go_to_the_nearest_that_wants_them" says "whose child",
        "carrick-kernel model::exits::many::one_begins_to_want_orphans" says "2 wants orphans, and gets no 4",
        "carrick-kernel model::exits::ships::one_begins_to_want_orphans" says "2 wants orphans, and gets no 4"];
    /// The way up to whoever wants orphans is one hold of the lock. With some hundred processes one below the other, all other CPUs wait too
    /// long.
    TheWholeWayInOneHold => [
        "carrick-guest-linux family::tests::what_happens_while_somebody_looks_for_an_heir" says "one hold finds the heir",
        "carrick-ladder an_orphan_goes_a_long_way_up" says "LOCK: too many steps in one hold"];
    /// One hold hasn't found anybody who wants orphans, and process 1 gets them, although one further up does.
    FarAwayIsNobody => [
        "carrick-guest-linux family::tests::what_happens_while_somebody_looks_for_an_heir" says "one hold finds the heir",
        "carrick-ladder an_orphan_goes_a_long_way_up" says "whose child an orphan is: not as on Linux, on 1 CPUs"];
    /// Nobody in the family wants orphans, and whoever ends asks everybody above it all the same.
    AllAreAskedForNothing => [
        "carrick-guest-linux family::tests::nobody_looks_for_an_heir_that_there_isnt" says "how many holds an end takes"];
    /// Somebody says twice that it wants orphans, and counts as two. Once it has gone, one of these is still there.
    AWishCountsTwice => [
        "carrick-guest-linux family::tests::nobody_looks_for_an_heir_that_there_isnt" says "how many holds an end takes"];
    /// Somebody who wants orphans has left, and still counts.
    WhoHasLeftStillWants => [
        "carrick-guest-linux family::tests::nobody_looks_for_an_heir_that_there_isnt" says "how many holds an end takes"];
    /// A process has ended and looks for its heir. One that it has passed wants orphans now, and then the one further up doesn't any more. So its
    /// children go past both of them, although one of the two wanted them at every moment.
    AWishBesideALook => [
        "carrick-guest-linux family::tests::what_happens_while_somebody_looks_for_an_heir" says "what process 1 sees of",
        "carrick-kernel model::exits::many::one_wishes_and_another_one_no_more" says "and somebody wanted it",
        "carrick-kernel model::exits::ships::one_wishes_and_another_one_no_more" says "and somebody wanted it"];
    /// A child has asked for a signal when its parent ends, and hears nothing.
    ADeathIsNoSignal => [
        "carrick-guest-linux family::tests::leaving_is_one_step" says "has heard of its parents",
        "carrick-guest-linux family::tests::whoever_has_its_signal_has_another_parent" says "how many have it after one hold",
        "carrick-kernel model::exits::many::a_child_that_asks_for_a_signal" says "it never comes",
        "carrick-kernel model::exits::ships::a_child_that_asks_for_a_signal" says "it never comes",
        "carrick-ladder programs_from_the_manuals" says "heirs: not as on Linux"];
    /// All children of a process change their parent in one hold of the lock. With some hundred of them, all other CPUs wait too long.
    AllOrphansInOneHold => [
        "carrick-guest-linux family::tests::whoever_has_its_signal_has_another_parent" says "all of them go in one hold",
        "carrick-ladder three_thousand_hear_of_one_end" says "LOCK: too many steps in one hold"];
    /// A child has the signal that it wanted at its parent's end, asks for its parent, and that is still the old one. Then it takes the
    /// signal for somebody else's.
    ItHasTheSignalAndTheParent => [
        "carrick-guest-linux family::tests::whoever_has_its_signal_has_another_parent" says "whose child has its signal",
        "carrick-kernel model::exits::many::whoever_has_its_signal_asks_for_its_parent" says "its parent, and it has its signal",
        "carrick-kernel model::exits::ships::whoever_has_its_signal_asks_for_its_parent" says "its parent, and it has its signal"];
    /// Whoever has no children leaves at once, also while its parent is still leaving. One child has its signal already, and kills another
    /// one. If the parent ignores SIGCHLD, that one is gone for good, and its new parent never hears of it.
    AnEndOvertakesAnother => [
        "carrick-guest-linux family::tests::whoever_ends_while_its_parent_leaves_comes_after_it" says "and that one is there",
        "carrick-guest-linux family::tests::leaving_is_one_step" says "knows that its parent has ended, and",
        "carrick-kernel model::exits::many::a_child_kills_another_at_their_parents_end" says "whom it hears of, once a child knows",
        "carrick-kernel model::exits::ships::a_child_kills_another_at_their_parents_end" says "whom it hears of, once a child knows"];
    /// A child says that it wants no signal at its parent's end, while that one is just leaving. Others have theirs already, and it gets
    /// none.
    WantsASignalHalfway => [
        "carrick-guest-linux family::tests::whoever_has_its_signal_has_another_parent" says "the signal of child 16"];
    /// A child has said that it wants a signal at its parent's end, and its parent's children don't know that one of them does.
    ItsParentIsntToldOfAWish => [
        "carrick-kernel model::exits::many::a_wish_beside_a_thread_that_leaves" says "a child wants a signal, and nobody knows of it",
        "carrick-kernel model::exits::ships::a_wish_beside_a_thread_that_leaves" says "a child wants a signal, and nobody knows of it"];
    /// A child wants no signal at its parent's end any more, and gets it all the same.
    AWishIsForGood => [
        "carrick-kernel model::exits::many::a_child_that_wants_no_signal_any_more" says "a signal comes that nobody wants",
        "carrick-kernel model::exits::ships::a_child_that_wants_no_signal_any_more" says "a signal comes that nobody wants"];
    /// A child has died of the signal at its parent's end. Whoever knows that waits for the parent, which hasn't ended, or for the child, and
    /// that isn't there.
    AWaitSeesHalfAnEnd => [
        "carrick-kernel model::exits::many::whoever_knows_of_a_signal_waits_for_the_parent" says "has ended for its parent",
        "carrick-kernel model::exits::ships::whoever_knows_of_a_signal_waits_for_the_parent" says "has ended for its parent",
        "carrick-kernel model::exits::many::whoever_knows_of_a_signal_waits_for_the_orphan" says "is its new parent's",
        "carrick-kernel model::exits::ships::whoever_knows_of_a_signal_waits_for_the_orphan" says "is its new parent's"];
    /// The same, but whoever gets the child helps, and the parent of the one that has ended doesn't.
    OnlyTheHeirHelps => [
        "carrick-kernel model::exits::many::the_parent_and_the_heir_are_two_and_the_parent_waits" says "has ended for its parent",
        "carrick-kernel model::exits::ships::the_parent_and_the_heir_are_two_and_the_parent_waits" says "has ended for its parent"];
    /// And the other way round.
    OnlyTheParentHelps => [
        "carrick-kernel model::exits::many::the_parent_and_the_heir_are_two_and_the_heir_waits" says "is its new parent's",
        "carrick-kernel model::exits::ships::the_parent_and_the_heir_are_two_and_the_heir_waits" says "is its new parent's"];
    /// Whoever waits helps for one hold, and there are more children than go in one.
    AWaitHelpsOnce => [
        "carrick-kernel model::exits::many::the_parent_and_the_heir_are_two_and_the_parent_waits" says "has ended for its parent",
        "carrick-kernel model::exits::ships::the_parent_and_the_heir_are_two_and_the_parent_waits" says "has ended for its parent"];
    /// Whoever helps a process with thousands of children to its end keeps its CPU for all of them.
    AHelperNeverPauses => [
        "carrick-guest-linux family::tests::whoever_helps_gives_its_cpu_away" says "how often a helper gives its CPU away"];
    /// A process ends while the first one sleeps in a wait. Its children move to that one, one of them is over, and that ends the
    /// wait, although their parent hasn't gone yet and stands before them.
    OrphansComeBeforeTheirParentGoes => [
        "carrick-ladder a_sleeper_gets_the_parent_before_its_orphans"
            says "in the order in which they came",
        "carrick-kernel model::exits::many::a_wait_beside_a_parent_and_its_child"
            says "whom it hears of first",
        "carrick-kernel model::exits::ships::a_wait_beside_a_parent_and_its_child"
            says "whom it hears of first"];
    /// A wait that finds nobody to take asks "not yet, or nobody?" without the family's lock. Process 1 has seen a process's child
    /// already, and the parent of that process hears that it's still there. Only a lock for each gate can show it.
    AnswersBesideTheFamily => ["carrick-kernel model::exits::many::what_one_has_seen_is_so_for_all"
        says "what its parent hears"];
    /// Two processes end at one moment, and the second begins to leave its children to process 1 before the first is done.
    TwoLeaveAtOnce => [
        "carrick-ladder two_parents_end_at_the_same_moment" says "two children have one turn",
        "carrick-guest-linux family::tests::leaving_is_one_step" says "two children have one turn",
        "carrick-kernel model::exits::many::a_wait_beside_two_parents" says "two children have one turn",
        "carrick-kernel model::exits::ships::a_wait_beside_two_parents" says "two children have one turn"];
    /// A process leaves while nobody would wait for its dead children, because process 1 has gone or is just going. They keep their
    /// numbers for ever.
    TheDeadStayBehind => [
        "carrick-ladder a_run_ends_with_its_first_process" says "a number is still taken",
        "carrick-kernel model::exits::many::process_1_ends_beside_a_parent"
            says "a number is still taken",
        "carrick-kernel model::exits::ships::process_1_ends_beside_a_parent"
            says "a number is still taken"];
    /// A parent leaves process 1 more children than go in one hold of the lock. Process 1 forks in between, when it can still see that
    /// the parent hasn't ended, and its new child stands behind the orphans.
    AForkMeanwhileComesLast => [
        "carrick-guest-linux family::tests::leaving_is_one_step" says "what a wait hears",
        "carrick-kernel model::exits::many::a_fork_beside_orphans"
            says "a fork before the parent's end, and a wait gets [2, 3, 4]",
        "carrick-kernel model::exits::ships::a_fork_beside_orphans"
            says "a fork before the parent's end, and a wait gets [2, 3, 4]"];
    /// A signal comes to a whole group while a parent leaves process 1 its children. Those that are on their way don't get it.
    OrphansOnTheirWayAreMissed => [
        "carrick-guest-linux family::tests::a_signal_to_a_group_while_a_parent_leaves" says "who is in the group"];
    /// A process has ended and waits until its parent has left. It hears of its parent's end, and keeps that signal waiting.
    TheDeadStillHear => ["carrick-guest-linux family::tests::whoever_leaves_hears_nothing" says "the one that ended heard nothing"];
    /// Somebody else has done the last step for a process that ends. Its parent waits for it, and a new process gets its number. The first
    /// one then takes that one for itself, and out of the family.
    ANumberIsEnough => ["carrick-guest-linux family::tests::leaving_is_one_step" says "and it hasn't ended"];
    /// Somebody waits for a process that isn't its child, and gets the child with the next number.
    ANumberThatIsntThereIsTheNext => [
        "carrick-guest-linux family::tests::leaving_is_one_step" says "sees of One(",
        "carrick-guest-linux family::tests::what_happens_while_somebody_looks_for_an_heir" says "sees of One("];
    /// While any parent leaves process 1 its children, no wait of that one finds anybody. If one parent ends after the other, it never
    /// gets its own child (#4722). No program can see that any more, because whoever finds nobody first helps the parent to its end.
    WaitsStandStillMeanwhile => [
        "carrick-guest-linux family::tests::leaving_is_one_step" says "what process 1 sees"];
    /// A process leaves an orphan to the first one, and a piece of the heap stays for each that has done so.
    WhoeverLeavesAnOrphanStays => ["carrick-ladder nothing_is_left_after_two_thousand_children"
        says "what a process has after 1000 children, on 1 CPUs (orphan)"];
    /// A signal ends a process, and a piece of the heap stays for each that ends like that.
    WhoeverIsKilledStays => [
        "carrick-ladder nothing_is_left_after_two_thousand_children"
            says "what a process has after 1000 children, on 1 CPUs (kill)",
        "carrick-ladder threads_leave_nothing::two_thousand_are_killed"
            says "what a process has after 1000 threads, and after 2000, on 1 CPUs (kill)"];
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
    /// A fork has got its child's number, and then there is no memory. The next child gets a later one, and on Linux it gets this one.
    AFailedForkUsesUpItsNumber => [
        "carrick-ladder a_promise_is_for_one_mapping"
            says "how a program that asks for much memory ended",
        "carrick-guest-linux family::tests::each_number_is_the_next_that_is_free"
            says "the next one after"];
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
    AParentKnowsTheOldGroup => [
        "carrick-guest-linux family::tests::groups_and_sessions" says "has a child in group",
        "carrick-ladder threads::a_child_that_has_ended_comes_into_a_group" says "whom the sleeper hears of"];
    /// A child moves to another group and stands at the end there, although it came to this parent before the others.
    WhoeverMovesComesLast => ["carrick-guest-linux family::tests::what_each_wait_hears" says "what a wait hears"];
    /// Whoever made a group has ended, and a new process gets its number while others are still in that group.
    AGroupLosesItsNumber => ["carrick-guest-linux family::tests::groups_and_sessions" says "whose number is taken"];
    /// The same with a session.
    ASessionLosesItsNumber => ["carrick-guest-linux family::tests::groups_and_sessions" says "whose number is taken"];
    /// `setpgid` moves a process that isn't a child of the caller.
    AnybodyMovesAnybody => ["carrick-guest-linux family::tests::groups_and_sessions"
        says "what setpgid says"];
    /// One thread moves a child that has ended to another group, and finds it. Before it moves the child, another thread waits for it and takes it.
    AMoveLooksInAHoldOfItsOwn => [
        "carrick-kernel model::exits::many::a_move_beside_a_wait" says "a child moves that isn't its parent's",
        "carrick-kernel model::exits::ships::a_move_beside_a_wait" says "a child moves that isn't its parent's"];
    /// A child has begun a session, and its parent still moves it.
    AChildIsFetchedFromItsSession => ["carrick-guest-linux family::tests::groups_and_sessions" says "what setpgid says"];
    /// A child has become another program, and its parent still moves it to another group.
    AnotherProgramIsMoved => [
        "carrick-guest-linux family::tests::groups_and_sessions" says "what setpgid says",
        "carrick-ladder what_an_exec_is_to_the_parent" says "that has become one 0"];
    /// Such a child has begun a session too. Its parent hears EACCES, and Linux says EPERM.
    TheProgramBeforeItsSession => [
        "carrick-guest-linux family::tests::groups_and_sessions" says "what setpgid says",
        "carrick-ladder what_an_exec_is_to_the_parent" says "that has become another program -13"];
    /// Its parent wants to move it to a group that isn't there, and hears EPERM. Linux says EACCES.
    TheGroupBeforeTheProgram => [
        "carrick-guest-linux family::tests::groups_and_sessions" says "what setpgid says",
        "carrick-ladder what_an_exec_is_to_the_parent" says "another: not as on Linux"];
    /// A child becomes another program, and then its parent ends. Process 1 can move it.
    AnOrphanIsTheOldProgram => [
        "carrick-guest-linux family::tests::groups_and_sessions" says "what setpgid says",
        "carrick-ladder what_an_exec_is_to_the_parent"
            says "which has become another program, and whose parent has ended 0"];
    /// A child looks for its parent and tells it about its `execve` in the next hold. In between that parent has left it to process 1.
    AnExecTellsItsOldParent => [
        "carrick-kernel model::exits::many::an_exec_beside_the_parents_end"
            says "a child becomes another program that isn't its parent's",
        "carrick-kernel model::exits::ships::an_exec_beside_the_parents_end"
            says "a child becomes another program that isn't its parent's"];
    /// A child whose parent asked for no signal becomes another program, and a plain wait still doesn't see it.
    AnotherProgramSendsTheSame => [
        "carrick-guest-linux family::tests::another_program_is_an_ordinary_child" says "of another program",
        "carrick-ladder programs_from_the_manuals" says "wait4-after-exec: not as on Linux"];
    /// A process has a "clone" child and becomes another program. That child still sends nothing when it ends.
    TheOldOnesSendTheSame => [
        "carrick-guest-linux family::tests::its_parent_is_another_program" says "an old one",
        "carrick-guest-linux family::tests::groups_and_sessions" says "whether SIGCHLD has come",
        "carrick-ladder what_an_exec_is_to_the_parent" says "another: not as on Linux",
        "carrick-ladder programs_from_the_manuals" says "wait4-after-exec: not as on Linux"];
    /// The same, and a child that comes later sends SIGCHLD too.
    EveryChildIsAnOldOne => [
        "carrick-guest-linux family::tests::its_parent_is_another_program" says "one that ended before that",
        "carrick-ladder what_an_exec_is_to_the_parent" says "another: not as on Linux"];
    /// The same, and a plain wait sees the old ones from then on.
    APlainWaitSeesTheOldOnes => [
        "carrick-guest-linux family::tests::its_parent_is_another_program" says "while all live",
        "carrick-ladder what_an_exec_is_to_the_parent" says "another: not as on Linux"];
    /// The same, and SIGCHLD is ignored. An old one still leaves its status.
    TheOldOnesArentIgnored => [
        "carrick-guest-linux family::tests::its_parent_is_another_program" says "an old one, and ignored",
        "carrick-ladder what_an_exec_is_to_the_parent" says "another: not as on Linux"];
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
    IgnoredChildStays => ["carrick-guest-linux family::tests::ignored_children_leave_nothing" says "a number after an ignored end",
        "carrick-ladder s1_ends_as_on_linux" says "the last wait says"];
    /// Process 1 ignores SIGCHLD and gets an orphan that has ended already. Nobody waits for that one either.
    IgnoredOrphanStays => ["carrick-guest-linux family::tests::ignored_children_leave_nothing" says "an orphan that had ended"];
    /// Process 1 gets an orphan that has ended already, and no SIGCHLD for it. A program that waits only once that signal has come
    /// never waits for this one.
    NobodyHearsOfADeadOrphan => [
        "carrick-guest-linux family::tests::leaving_is_one_step" says "whether SIGCHLD has come",
        "carrick-ladder an_orphan_that_had_ended_is_heard" says "how the parent ended"];
    /// Process 1 has `SA_NOCLDWAIT`, and a parent leaves it children that have ended. No SIGCHLD comes for them, though it comes on Linux.
    TheRestAreNeverHeard => [
        "carrick-guest-linux family::tests::leaving_is_one_step" says "whether SIGCHLD has come",
        "carrick-ladder programs_from_the_manuals" says "after_echild: not as on Linux"];
    /// The same, and each of them sends its own SIGCHLD as it goes, also after a wait has said that nobody is left. A program that has
    /// waited for all of its children, and then waits for a signal, hears one that means nothing.
    EachOfTheRestIsHeard => ["carrick-guest-linux family::tests::leaving_is_one_step" says "whether SIGCHLD has come after []"];
    /// Process 1 begins to ignore SIGCHLD while a parent is leaving it children that have ended. Those that it had by then stay.
    IgnoredHalfwayStays => ["carrick-guest-linux family::tests::leaving_is_one_step" says "whose number is taken"];
    /// Process 1 gets an orphan and SIGCHLD for it while its first parent is still leaving. There is nobody yet for whom it could wait.
    ADeadOrphanIsHeardTooEarly => ["carrick-guest-linux family::tests::leaving_is_one_step" says "whether SIGCHLD has come after []"];
    /// SIGCHLD is ignored, and a child leaves nothing behind that sends another signal or none.
    AnySignalIsIgnored => ["carrick-guest-linux family::tests::ignored_children_leave_nothing" says "one that sends no SIGCHLD"];
    /// A process has made a child with `clone` that sends no signal, and ends. Process 1's plain wait never sees that child.
    AnOrphanKeepsItsSignal => ["carrick-guest-linux family::tests::an_orphan_is_an_ordinary_child" says "a wait for just one"];
    /// `WNOHANG` waits until a child ends.
    AtOnceWaits => ["carrick-guest-linux family::tests::what_each_wait_hears" says "what a wait hears"];
    /// A process has left some of its children to process 1 and not yet all. One of them asks for its parent's number, and hears 1.
    AnOrphanKnowsTooEarly => ["carrick-guest-linux family::tests::leaving_is_one_step" says "whose child"];
    /// A process sleeps in a wait for a group, and the last child in there goes to another group. It hears that nobody is there.
    WhoeverLeavesIsGone => [
        "carrick-guest-linux family::tests::what_a_sleeper_hears" says "it hears of",
        "carrick-ladder a_wait_sleeps_on_when_a_child_leaves_its_group" says "regroup: not as on Linux"];
    /// The same, and then a child ends in yet another group. It hears that nobody is there.
    AnyEndWillDo => [
        "carrick-guest-linux family::tests::what_a_sleeper_hears" says "it hears of",
        "carrick-ladder a_wait_sleeps_on_when_a_child_leaves_its_group" says "regroup: not as on Linux"];
    /// A child ends, and each thread that sleeps in a wait looks through all children again.
    ASleeperLooksAtAll => ["carrick-guest-linux family::tests::strangers_hear_in_a_short_hold" says "steps in one hold"];
    /// The oldest thread leaves while the next one sleeps in a wait with `__WNOTHREAD`. What the first one had is that one's now, and one of
    /// these has ended. It sleeps on.
    TheNextOldestIsntTold => [
        "carrick-guest-linux family::tests::each_thread_has_its_own_children" says "I2: somebody waits for what is there",
        "carrick-kernel model::exits::many::a_thread_waits_beside_anothers_end" says "I2: somebody waits for what is there",
        "carrick-kernel model::exits::ships::a_thread_waits_beside_anothers_end" says "I2: somebody waits for what is there"];
    /// A thread sleeps in a wait with `__WNOTHREAD` for a group that its child has left. Another thread's child of that group ends, and it
    /// hears that nobody is there.
    ASleeperHearsOfAnyThreads => [
        "carrick-guest-linux family::tests::each_thread_has_its_own_children" says "a sleeper hears",
        "carrick-ladder cases_that_run_already_t_z" says "wait4_threads-group: not as on Linux"];
    /// A process ignores SIGCHLD and sleeps in a wait. The last child that it means ends, and it sleeps for ever.
    AnIgnoredEndIsUnheard => ["carrick-guest-linux family::tests::what_a_sleeper_hears" says "it sleeps on"];
    /// Process 1 does the same. Another parent leaves it a child that has ended already and that it means.
    ADeadOrphanGoesUnheard => ["carrick-guest-linux family::tests::what_a_sleeper_hears" says "it sleeps on"];
    /// Process 1 sleeps in a wait with `__WCLONE` for a group that its last such child has left. An orphan that has ended comes into
    /// that group. It isn't one that this wait sees, but Linux says then that nobody is there. Here it sleeps for ever.
    ADeadOrphanComesUnheard => ["carrick-guest-linux family::tests::what_a_sleeper_hears" says "it sleeps on"];
    /// After a wait with `WNOWAIT` nobody can wait for that child any more.
    ALookTakes => ["carrick-guest-linux family::tests::what_each_wait_hears" says "what a wait hears"];
    /// A wait gets a child and leaves it there. So a second wait gets it too, and what it has used counts twice.
    TwoWaitsGetOneChild => [
        "carrick-kernel model::exits::many::two_wait_for_one" says "nobody is called so, and somebody is forgotten",
        "carrick-kernel model::exits::ships::two_wait_for_one" says "nobody is called so, and somebody is forgotten"];
    /// Whichever thread makes a child, it's the oldest one's. So that one finds it with `__WNOTHREAD`, and the other one doesn't.
    EveryChildIsTheFirstThreads => [
        "carrick-guest-linux family::tests::each_thread_has_its_own_children" says "whom",
        "carrick-ladder cases_that_run_already_t_z" says "wait4_threads-whose: not as on Linux"];
    /// Whichever thread waits, it looks as the oldest one does.
    EveryWaitIsTheFirstThreads => [
        "carrick-guest-linux family::tests::each_thread_has_its_own_children" says "whom",
        "carrick-ladder cases_that_run_already_t_z" says "wait4_threads-order: not as on Linux"];
    /// With `__WNOTHREAD` and a number, a wait also finds another thread's child.
    ANumberFindsAnyThreads => [
        "carrick-guest-linux family::tests::each_thread_has_its_own_children" says "whom",
        "carrick-ladder cases_that_run_already_t_z" says "wait4_threads-whose: not as on Linux"];
    /// A thread goes, and its children stay its own. No wait with `__WNOTHREAD` ever finds them.
    AThreadKeepsItsChildren => ["carrick-guest-linux family::tests::a_threads_end_is_short" says "whose they are then"];
    /// A thread has left, and its children are still being sorted. A wait looks everywhere but there.
    ALookForgetsWhoeverHasLeft => [
        "carrick-guest-linux family::tests::a_look_beside_two_threads_that_leave" says "it lives, and two threads leave",
        "carrick-guest-linux family::tests::threads_leave_side_by_side" says "whom",
        "carrick-kernel model::exits::many::a_thread_waits_beside_two_that_leave" says "whom the thread hears of",
        "carrick-kernel model::exits::ships::a_thread_waits_beside_two_that_leave" says "whom the thread hears of"];
    /// The same, and a wait with `__WNOTHREAD` still takes them for the children of the one that has left.
    WhoeverLeftKeepsThem => ["carrick-guest-linux family::tests::threads_leave_side_by_side" says "whom"];
    /// The same, and a wait finds them where those of the younger threads stand, before the oldest one's own.
    WhoeverHasLeftIsStillYounger => ["carrick-guest-linux family::tests::threads_leave_side_by_side" says "whom"];
    /// A thread leaves while another one's row is still being sorted. Nobody sorts the rest of that one.
    ARowIsntDoneFirst => ["carrick-guest-linux family::tests::whoever_leaves_finishes_the_row_before" says "another row is there"];
    /// A thread has sorted a row to its end, and goes on with the next one's. So it may never be done.
    WhoeverSortsGoesOn => ["carrick-guest-linux family::tests::whoever_leaves_finishes_the_row_before" says "whoever sorts the first row stops here"];
    /// A thread leaves, and the oldest one makes another child before all of that thread's are sorted. The new one comes between them.
    ARowGetsItsPlaceLate => ["carrick-guest-linux family::tests::threads_leave_side_by_side" says "whom"];
    /// Two threads sleep. Their only child ends, and leaves an orphan that has ended before. The first one gets the child, and the second one hears
    /// that nobody is there.
    NobodyIsLeftBeforeTheOrphansCount => [
        "carrick-guest-linux family::tests::each_sleeper_gets_one_of_those_that_come_together" says "what three sleepers hear"];
    /// Two threads sleep in a wait for a group that their last child has left. A dead orphan of that group comes in. The first one gets it, and the
    /// second one sleeps on.
    WhoeverIsTakenNeverCame => ["carrick-guest-linux family::tests::an_orphan_concerns_its_group" says "what each of the three hears"];
    /// The oldest thread goes, and nobody takes its place.
    NobodyIsTheOldestAfterwards => ["carrick-guest-linux family::tests::each_thread_has_its_own_children" says "whom"];
    /// The oldest thread goes. The next one gets what it had from others first, and then what it made itself.
    TheOldestOnesOwnComeLast => [
        "carrick-guest-linux family::tests::each_thread_has_its_own_children" says "whom",
        "carrick-ladder cases_that_run_already_t_z" says "wait4_threads-order: not as on Linux"];
    /// A thread makes a child that sends no SIGCHLD, and calls execve. Then the thread goes that has the child by now, and the child sends
    /// what it did at first.
    WhoeverGetsAnotherThreadIsNew => [
        "carrick-guest-linux family::tests::each_thread_has_its_own_children" says "what",
        "carrick-ladder cases_that_run_already_t_z" says "wait4_threads-older: not as on Linux"];
    /// A thread goes, and all of its children go to another one in one hold.
    AThreadsChildrenGoInOneHold => ["carrick-guest-linux family::tests::a_threads_end_is_short" says "steps in one hold"];
    /// A thread with very many children goes, and nobody else gets its CPU before all of them have.
    AThreadsEndKeepsItsCpu => ["carrick-ladder threads::a_thread_with_many_children_gives_way" says "how the other thread ended"];
    /// `__WCLONE` also finds children that send SIGCHLD.
    ClonesAreAll => ["carrick-guest-linux family::tests::what_each_wait_hears" says "what a wait hears"];
    /// `waitid` waits for a child that stops, and gets one that has ended.
    AnEndIsAStop => ["carrick-guest-linux family::tests::what_each_wait_hears" says "what a wait hears"];
    /// SIGQUIT comes to a whole group while one of them forks. The process takes it, and its new child never hears of it.
    GroupMissesTheNewChild => [
        "carrick-guest-linux groups::many::a_signal_to_a_group" says "how each of the group has ended",
        "carrick-guest-linux groups::ships::a_signal_to_a_group" says "how each of the group has ended",
        "carrick-ladder a_signal_to_everybody_beside_a_fork" says "there is a new child",
        "carrick-ladder a_signal_at_any_moment" says "strikes: not as on Linux"];
    /// A child is there, and its family hears of it only in the next hold of its lock.
    FamilyHearsLater => [
        "carrick-guest-linux groups::many::a_kill_of_everybody"
            says "1 children, and so many made a step",
        "carrick-guest-linux groups::ships::a_kill_of_everybody"
            says "1 children, and so many made a step"];
    /// A program asks for its child's limits, or sets them, and it's its own that it reads and changes.
    EverybodyIsTheCaller => ["carrick-ladder a_call_about_a_relative_finds_it" says "how the parent ended"];
    /// A child has ended, and its parent hears that nobody has its number. It hasn't waited for it yet.
    TheDeadHaveNoLimits => ["carrick-ladder a_call_about_a_relative_finds_it" says "how the parent ended"];
    /// A child of process 1 sends SIGUSR1 at its end and leaves an orphan that had ended. Process 1 hears only of the first.
    ItsOwnSignalHidesTheOrphans => ["carrick-ladder a_last_signal_waits_beside_the_orphans"
        says "how the parent ended"];
    /// `clone` makes a child that sends nothing when it ends. Every wait takes it for such a child, but its parent gets SIGCHLD.
    NoSignalIsSigchld => [
        "carrick-ladder a_child_with_no_signals_number_sends_nothing" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "wait4-last-signals: not as on Linux"];
    /// Whoever names a second thread of a process hears that nobody has that number.
    NobodyHasASecondThread => [
        "carrick-ladder threads::a_threads_number_goes_last" says "who has the thread's number",
        "carrick-ladder threads::a_threads_number_names_its_process"
            says "nobody has come to place",
        "carrick-ladder threads::a_signal_to_a_second_thread_ends_its_process"
            says "kill to a second thread ends its process",
        "carrick-ladder tgkills::a_signal_right_after_clone"
            says "a handler runs for a thread that is there",
        "carrick-ladder tgkills::a_signal_for_a_busy_thread"
            says "a handler runs for a thread that is there"];
    /// A thread has gone, and its number still stands for its process.
    AThreadsNumberStaysTaken => [
        "carrick-ladder threads::a_threads_number_goes_last"
            says "a number is still taken, and the whole family has gone",
        "carrick-ladder threads_leave_nothing::two_thousand_return"
            says "what a process has after 1000 threads, and after 2000, on 1 CPUs (return)"];
    /// The first thread leaves, and takes the process's own number with it.
    TheProcessesNumberGoesToo => ["carrick-guest-linux family::tests::a_thread_takes_its_number_along"
        says "the process keeps its number"];
    /// A thread goes in one hold of the family's lock, and its number in a later one, once its children are sorted. In between, a signal finds
    /// it, and nobody who asks where it may run does.
    ANumberOutlivesItsThread => [
        "carrick-ladder threads::a_leaving_threads_number_goes_for_all_at_once"
            says "who finds the thread's number",
        "carrick-guest-linux names::many::a_number_goes_with_its_thread"
            says "there is a number, and nobody has it",
        "carrick-guest-linux names::ships::a_number_goes_with_its_thread"
            says "there is a number, and nobody has it"];
    /// A thread and its number go before its children have heard of that. So whoever finds the number gone may have no signal yet.
    TheNumberGoesBeforeTheSignals => [
        "carrick-guest-linux family::tests::a_thread_goes_after_its_childrens_signals"
            says "the number has gone, and a child has no signal yet",
        "carrick-ladder threads::a_leaving_threads_number_goes_for_all_at_once"
            says "who finds the thread's number",
        "carrick-guest-linux names::many::a_number_goes_after_the_signals"
            says "the number has gone, and its child has no signal yet",
        "carrick-guest-linux names::ships::a_number_goes_after_the_signals"
            says "the number has gone, and its child has no signal yet"];
    /// A thread that has given its children away, and is here only until they have heard of it, gets those of the next one that leaves.
    WhoeverHasLeftIsAnHeir => ["carrick-guest-linux family::tests::a_thread_goes_after_its_childrens_signals"
        says "whose they are now"];
    /// `setpgid` accepts a second thread's number as if it named its process, instead of saying EINVAL.
    AThreadsNumberIsAProcess => [
        "carrick-guest-linux family::tests::known_find_and_setpgid_for_a_thread"
            says "setpgid on a second thread",
        "carrick-ladder threads::a_threads_number_goes_last" says "who has the thread's number",
        "carrick-ladder threads::a_threads_number_names_its_process"
            says "nobody has come to place"];
    /// `get_robust_list` looks up a thread's `About` in one hold of the family's lock and checks whether it is this process in a second
    /// hold. A thread that leaves or whose number is reused in between changes the answer.
    AboutIsCheckedTwice => ["carrick-guest-linux family::tests::a_threads_about_is_found_in_one_hold"
        says "own thread became another process after it left"];
    /// `tkill` and `tgkill` resolve a thread's number in one hold of the family's lock and send the signal in a second hold. If the
    /// thread leaves in between, the signal still reaches its process.
    TkillLooksTwice => [
        "carrick-guest-linux family::tests::a_signal_to_a_thread_finds_it_in_one_hold"
            says "a signal reached a thread after it had left",
        "carrick-guest-linux family::tests::tkill_finds_a_thread_in_one_hold"
            says "one hold of the family's lock"];
    /// `kill` looks for a process in one hold of the family's lock, and tells whoever has its number in the next one.
    AKillLooksTwice => ["carrick-guest-linux family::tests::a_kill_never_reaches_whoever_has_the_number_next"
        says "a kill has reached whoever had the number next"];
    /// A child gets a signal at its parent's end that only its parent has asked for.
    AChildGetsItsParentsSignal => [
        "carrick-ladder programs_from_the_manuals" says "itself: not as on Linux"];
    /// A new thread asks for the signal at its parent's end that its creator has asked for.
    AThreadGetsItsCreatorsSignal => [
        "carrick-ladder threads::thread_own_settings_are_per_thread"
            says "every per-thread prctl setting stayed per-thread"];
    /// A thread leaves, and no child hears of that. Each still hears of the process's end.
    AThreadsExitSendsNoSignal => [
        "carrick-guest-linux family::tests::whoever_leaves_tells_the_children_that_it_has"
            says "the second thread leaves",
        "carrick-ladder threads::pdeathsig_fires_when_creator_thread_ends"
            says "child2 must hear SIGUSR1 on creator thread exit while child1 does not"];
    /// The oldest thread leaves, and only those hear of it that it has made itself. Those that it has from others don't.
    OnlyItsOwnHear => [
        "carrick-guest-linux family::tests::whoever_leaves_tells_the_children_that_it_has"
            says "the oldest one leaves",
        "carrick-ladder cases_that_run_already_n_r" says "parent_leaves: not as on Linux"];
    /// A thread leaves, and the oldest one right after it, before anybody has sorted the first one's children. These are the oldest one's by then, and
    /// don't hear that it leaves too.
    ARowIsMissedAtTheNextEnd => [
        "carrick-guest-linux family::tests::an_unsorted_row_hears_of_the_next_end_too"
            says "of how many ends they have all heard"];
    /// The oldest thread leaves, and its children hear of it by their sort: first all that send SIGCHLD, and then the others. One that calls execve in the middle goes
    /// from these to those, and nobody comes back for it.
    FirstOneSortAndThenTheOther => [
        "carrick-guest-linux family::tests::a_child_changes_while_its_parents_thread_leaves"
            says "whether number 17 hears of it after that"];
    /// The same, and a child hears of it that came after the thread had left.
    WhoeverComesLaterHearsToo => [
        "carrick-guest-linux family::tests::a_child_changes_while_its_parents_thread_leaves"
            says "one that came later has another parent"];
    /// A process ends, and its children hear of each of its threads that leaves, and then of the process.
    AProcessEndsTwiceForItsChildren => [
        "carrick-guest-linux family::tests::whoever_leaves_tells_the_children_that_it_has"
            says "the last one leaves, and the process hasn't yet"];
    /// A child has several threads, and only what the first one wants at its parent's end counts.
    OnlyItsFirstThreadIsAsked => [
        "carrick-guest-linux family::tests::each_thread_of_a_child_may_ask_for_a_signal"
            says "what a child gets"];
    /// A child has stopped, and its parent waits for that. Then its number is nobody's, as if it had ended, and no signal finds it.
    WhoeverStopsIsForgotten => [
        "carrick-guest-linux stops::many::one_leaves_as_the_other_stops" says "the child is there",
        "carrick-guest-linux stops::ships::one_leaves_as_the_other_stops" says "the child is there"];
    /// A child stops, and its parent sleeps on.
    NobodyHearsOfAStop => [
        "carrick-guest-linux stops::many::one_leaves_as_the_other_stops" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::one_leaves_as_the_other_stops" says "a thread sleeps for ever"];
    /// SIGTSTP comes to somebody in an orphaned group. It stands, and no shell can make it go on.
    AnOrphanedGroupStops => [
        "carrick-guest-linux family::tests::ties::only_sigstop_stops_an_orphaned_group" says "Signal(20) in an orphaned group",
        "carrick-guest-linux stops::many::a_group_is_orphaned_as_a_member_stops" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::a_group_is_orphaned_as_a_member_stops" says "a thread sleeps for ever"];
    /// A member has ended, and nobody has waited for it. It still ties its group, so the others stop, and nobody lets them go on.
    TheDeadTieTheirGroup => [
        "carrick-guest-linux family::tests::ties::the_dead_tie_nobody" says "the tie has ended",
        "carrick-guest-linux family::tests::ties::the_last_tie_lets_all_go_on" says "what the first one hears, by way 1"];
    /// A process ends, and was the last tie of its group. It finds itself, and so nobody there hears of it.
    WhoeverLeavesStillTies => ["carrick-guest-linux family::tests::ties::the_last_tie_lets_all_go_on" says "what the first one hears, by way 0"];
    /// A process has found a tie, and begins to stand only in the next hold. The tie has gone in between, and its owner found nobody who stands.
    AnOldTieCounts => [
        "carrick-guest-linux stops::many::a_group_is_orphaned_as_a_member_stops" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::a_group_is_orphaned_as_a_member_stops" says "a thread sleeps for ever"];
    /// Somebody looks at a big group in two holds. Its tie goes from one who is still ahead to one who has been looked at, and nobody finds it.
    ALookMissesAMove => ["carrick-guest-linux family::tests::ties::a_tie_that_moves_is_found" says "the group has always had a tie"];
    /// The only tie of a group is older than whoever has made it, and nobody asks that one.
    OnlyWhoComesAfterTheMakerIsAsked => [
        "carrick-guest-linux family::tests::ties::a_tie_that_is_older_than_its_group_counts" says "what the member hears after 1 end"];
    /// A group is let go, SIGCONT first. So a member goes on, and SIGHUP isn't there yet.
    ItGoesOnBeforeItHangsUp => [
        "carrick-guest-linux family::tests::ties::whoever_goes_on_has_hung_up" says "one goes on and hasn't heard SIGHUP"];
    /// A process ends, and has tied the group of a child that stands. The child stands for ever.
    AnEndUntiesNoChild => [
        "carrick-guest-linux family::tests::ties::the_last_tie_lets_all_go_on" says "what the first one hears, by way 2",
        "carrick-guest-linux stops::many::a_group_is_orphaned_as_a_member_stops" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::a_group_is_orphaned_as_a_member_stops" says "a thread sleeps for ever"];
    /// A process without children ends, and was the last tie of its group. Whoever stands there does so for ever.
    AnEndUntiesOnlyChildren => ["carrick-guest-linux family::tests::ties::the_last_tie_lets_all_go_on" says "what the first one hears, by way 0"];
    /// Nobody in a group has to stand as it's orphaned. It gets SIGHUP all the same, and ends.
    EachOrphanedGroupHears => ["carrick-guest-linux family::tests::ties::a_group_hears_nothing_without_need" says "what the member hears, by way 0"];
    /// A group is orphaned, and gets only SIGHUP. Whoever stands there goes on standing, and SIGHUP waits.
    AnOrphanedGroupStandsOn => [
        "carrick-guest-linux family::tests::ties::the_last_tie_lets_all_go_on" says "what the first one hears, by way 0",
        "carrick-guest-linux family::tests::ties::a_big_group_is_let_go_in_short_holds" says "each of them",
        "carrick-guest-linux stops::many::a_group_is_orphaned_as_a_member_stops" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::a_group_is_orphaned_as_a_member_stops" says "a thread sleeps for ever"];
    /// A process stops while its parent is leaving it to somebody else. It finds the parent as its tie, and that one doesn't find it.
    AStopOvertakesAnEnd => ["carrick-guest-linux family::tests::ties::whoever_leaves_is_no_tie" says "its tie is leaving"];
    /// Whoever ties a group is just leaving, and one of its children goes to another group before its own turn comes. Nobody looks at the group.
    AMoveOvertakesAnEnd => [
        "carrick-guest-linux family::tests::ties::a_move_beside_an_end_leaves_nobody_standing" says "what is left of the group hears, by way 0"];
    /// A process is killed while it stands, and its group hears SIGHUP as if it still stood.
    TheKilledStandOn => [
        "carrick-guest-linux family::tests::ties::whoever_was_killed_doesnt_stand" says "what the one that runs hears, by way 0"];
    /// A process stands, and its group doesn't know. So whoever ends doesn't look at the group.
    NobodyCountsWhoStands => [
        "carrick-guest-linux family::tests::ties::the_last_tie_lets_all_go_on" says "what the first one hears, by way 0",
        "carrick-guest-linux stops::many::a_group_is_orphaned_as_a_member_stops" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::a_group_is_orphaned_as_a_member_stops" says "a thread sleeps for ever"];
    /// Whoever stands is moved to another group. That one doesn't know that somebody stands there.
    AMoveForgetsWhoStands => ["carrick-guest-linux family::tests::ties::the_last_tie_lets_all_go_on" says "what the first one hears, by way 4"];
    /// A thread is on its way out as its process has to stand. All others stand, and wait for it for ever.
    WhoeverHasGoneStillCounts => [
        "carrick-guest-linux stops::many::one_is_leaving_as_the_other_stops" says "a thread has gone, and its process's halt still counts it",
        "carrick-guest-linux stops::ships::one_is_leaving_as_the_other_stops" says "a thread has gone, and its process's halt still counts it",
        "carrick-guest-linux stops::many::a_process_ends_thread_by_thread_in_a_stop" says "a thread has gone, and its process's halt still counts it",
        "carrick-guest-linux stops::ships::a_process_ends_thread_by_thread_in_a_stop" says "a thread has gone, and its process's halt still counts it"];
    /// The parent has many threads, and the signal for it isn't finished in one hold. The rest of them never hear of it.
    TheParentsRestIsForgotten => [
        "carrick-guest-linux stops::many::only_the_last_thread_hears_of_the_stop" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::only_the_last_thread_hears_of_the_stop" says "a thread sleeps for ever"];
    /// A child stops as its parent is just leaving it to another one. That one never hears of the stop.
    TheHeirCantSeeItYet => [
        "carrick-guest-linux stops::many::a_child_stops_as_its_parent_leaves" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::a_child_stops_as_its_parent_leaves" says "a thread sleeps for ever"];
    /// A process ends, and still sends SIGCHLD because it stands or goes on. Each of those who make such news is here: a thread that counts itself,
    /// one that leaves, one that hasn't heard of the end yet, and whoever sends SIGCONT.
    ADeadProcessHasStopped => [
        "carrick-guest-linux stops::many::a_process_ends_as_it_stops" says "what SIGCHLD says",
        "carrick-guest-linux stops::ships::a_process_ends_as_it_stops" says "what SIGCHLD says",
        "carrick-guest-linux stops::many::a_process_is_killed_before_all_stand" says "what SIGCHLD says",
        "carrick-guest-linux stops::ships::a_process_is_killed_before_all_stand" says "what SIGCHLD says",
        "carrick-guest-linux stops::many::a_process_is_killed_as_another_one_leaves" says "what SIGCHLD says",
        "carrick-guest-linux stops::ships::a_process_is_killed_as_another_one_leaves" says "what SIGCHLD says",
        "carrick-guest-linux stops::many::a_process_is_killed_and_one_isnt_told" says "what SIGCHLD says",
        "carrick-guest-linux stops::ships::a_process_is_killed_and_one_isnt_told" says "what SIGCHLD says",
        "carrick-guest-linux stops::many::a_process_that_stood_is_killed_and_goes_on" says "what SIGCHLD says",
        "carrick-guest-linux stops::ships::a_process_that_stood_is_killed_and_goes_on" says "what SIGCHLD says",
        "carrick-guest-linux stops::many::a_stop_that_nobody_asked_for_a_kill_and_sigcont" says "what SIGCHLD says",
        "carrick-guest-linux stops::ships::a_stop_that_nobody_asked_for_a_kill_and_sigcont" says "what SIGCHLD says",
        "carrick-guest-linux stops::many::a_wait_for_all_news_behind_a_kill" says "what SIGCHLD says",
        "carrick-guest-linux stops::ships::a_wait_for_all_news_behind_a_kill" says "what SIGCHLD says"];
    /// A plain wait hears of a stop too.
    EveryWaitAsksForStops => [
        "carrick-guest-linux family::tests::a_parent_hears_of_a_stop_once" says "a plain wait, beside a stop"];
    /// Two threads wait for one child that stops, and both hear of it.
    BothWaitersHearIt => [
        "carrick-guest-linux family::tests::a_parent_hears_of_a_stop_once" says "a second wait for one stop"];
    /// A child has stopped, or gone on, and nobody has asked. Then somebody kills it. A wait still tells of the old news.
    OldNewsOutlivesAKill => [
        "carrick-ladder cases_that_run_already_s" says "stop_unread: not as on Linux",
        "carrick-guest-linux family::tests::old_news_goes_with_a_kill" says "old news behind a kill",
        "carrick-guest-linux family::tests::a_wait_passes_old_news_and_gets_an_end" says "one wait, with old news of another child",
        "carrick-guest-linux family::tests::a_sleeping_heir_hears_no_old_news" says "old news of an orphan behind a kill",
        "carrick-guest-linux stops::many::a_process_ends_as_it_stops" says "what the parent hears",
        "carrick-guest-linux stops::ships::a_process_ends_as_it_stops" says "what the parent hears",
        "carrick-guest-linux stops::many::a_stop_that_nobody_asked_for_and_a_kill" says "what the parent hears",
        "carrick-guest-linux stops::ships::a_stop_that_nobody_asked_for_and_a_kill" says "what the parent hears",
        "carrick-guest-linux stops::many::a_wait_for_all_news_behind_a_kill" says "what the parent hears",
        "carrick-guest-linux stops::ships::a_wait_for_all_news_behind_a_kill" says "what the parent hears",
        "carrick-guest-linux stops::many::an_heir_gets_old_news_behind_a_kill" says "what an heir hears",
        "carrick-guest-linux stops::ships::an_heir_gets_old_news_behind_a_kill" says "what an heir hears"];
    /// Two sleep in waits for a stop, and only one of them is woken. It finds another child, and the other one sleeps on.
    OneSleeperLooksForAll => [
        "carrick-guest-linux family::tests::everybody_looks_who_waits_for_a_stop" says "I2: somebody waits for what is there",
        "carrick-guest-linux stops::many::two_threads_wait_for_one_stop" says "I2: somebody waits for what is there",
        "carrick-guest-linux stops::ships::two_threads_wait_for_one_stop" says "I2: somebody waits for what is there"];
    /// A child stops, and many sleep in waits for that. The first few are woken, and whoever sent the news goes away.
    TheOtherSleepersArentWoken => [
        "carrick-guest-linux family::tests::all_who_sleep_look_as_a_child_stops" says "who looks as a child stops"];
    /// A child has ended, and somebody tells its parent only then that it has stopped. The end is lost.
    LateNewsHidesAnEnd => [
        "carrick-guest-linux family::tests::late_news_changes_no_end" says "an end, and then late news"];
    /// Many sleep in waits for a stop, and an orphan comes that has stopped. Each of them looks for it in the same hold.
    EachSleeperLooksForTheNews => [
        "carrick-guest-linux family::tests::many_sleepers_hear_of_orphans_in_a_short_hold" says "steps in one hold"];
    /// Two sleep in waits for a stop, one for all children and one for a group. An orphan of another group has stopped, and both are woken.
    EachGroupHearsNewsOfAll => [
        "carrick-guest-linux family::tests::an_orphans_stop_concerns_its_group" says "what each of the two hears"];
    /// A child has old news, and its process has gone. A wait still tells of that.
    WhoeverIsGoneGoesOn => [
        "carrick-guest-linux family::tests::a_child_without_a_process_has_no_news" says "news of a process that has gone"];
    /// An orphan has stopped before it got this parent, and a wait for that doesn't find it.
    AnOrphansStopIsForgotten => [
        "carrick-guest-linux family::tests::an_heir_finds_that_an_orphan_has_stopped" says "what a wait finds"];
    /// Many sleep in waits as orphans come, or as a child stops. Whoever finds one looks for it twice in the same hold.
    WhoeverGetsOneLooksTwice => [
        "carrick-guest-linux family::tests::many_sleepers_hear_of_orphans_in_a_short_hold" says "steps in one hold",
        "carrick-guest-linux family::tests::a_portion_of_sleepers_is_asked_in_a_short_hold" says "steps in one hold"];
    /// Somebody looks for a sleeper whose wait a signal has just ended, and finds a stop. The next wait that finds an end gets that.
    AWaitGetsWhatAnotherLeft => [
        "carrick-guest-linux family::tests::a_wait_gets_only_what_it_has_found" says "only an end is taken here",
        "carrick-guest-linux stops::many::a_wait_beside_one_that_lost_its_sleep" says "only an end is taken here",
        "carrick-guest-linux stops::ships::a_wait_beside_one_that_lost_its_sleep" says "only an end is taken here"];
    /// A thread sleeps in a wait for a stop. It gets an orphan that has stopped before, and sleeps on.
    ASleepingHeirHearsOnlyOfEnds => [
        "carrick-guest-linux family::tests::an_heir_finds_that_an_orphan_has_stopped" says "I2: somebody waits for what is there",
        "carrick-guest-linux family::tests::a_sleeping_heir_hears_of_a_stop_between_two_holds" says "I2: somebody waits for what is there",
        "carrick-guest-linux stops::many::a_child_stops_as_its_parent_leaves" says "I2: somebody waits for what is there",
        "carrick-guest-linux stops::ships::a_child_stops_as_its_parent_leaves" says "I2: somebody waits for what is there"];
    /// `/proc/.../stat` reads `FamilyL` and `SignalsL` in two separate holds instead of one.
    ProcLooksInTwoHolds => ["carrick-guest-linux family::tests::proc_stat_never_sees_unreaped_child_as_gone" says "must never vanish"];
    /// `/proc/<pid>/task` skips an entry when continuing a listing across portions.
    TaskListSkipsOnPortion => ["carrick-guest-linux family::tests::proc_task_list_portions" says "all threads listed"];
    /// `/proc/<pid>` ignores the process's birth number and speaks of a reused PID.
    ANumberIsSomebody => ["carrick-guest-linux family::tests::proc_birth_rejects_reused_pid" says "reused pid"];
    /// `execve` replaces the process's birth number, breaking open `/proc/<pid>/stat` descriptors.
    ABirthEndsAtExec => ["carrick-ladder programs_from_the_manuals" says "proc_walk: not as on Linux"];
    /// A container's `/proc` / `Family` ring is never broken on exit, leaking objects.
    AProcessKeepsItsProc => ["carrick-ladder proc_containers_leave_nothing_behind" says "objects left"];
    /// Listing `/proc` includes sibling threads instead of only process leaders.
    ProcListsThreadsToo => ["carrick-guest-linux family::tests::proc_root_lists_only_processes" says "sibling thread"];
    /// Listing `/proc/<pid>/task` ignores the process's birth number.
    ATaskListIgnoresBirth => ["carrick-guest-linux family::tests::proc_task_list_checks_birth" says "reused pid"];
    /// Looking up or reading a sibling thread in `/proc` ignores the thread's own birth number.
    AThreadLookIgnoresBirth => ["carrick-guest-linux family::tests::proc_thread_birth_rejects_reused_tid" says "reused tid"];
    /// Listing `/proc/<pid>/task` drops entries that do not fit in one `Portion`.
    TaskListLosesTail => ["carrick-guest-linux family::tests::proc_task_list_across_portions_keeps_all" says "all threads"];
    /// `/proc/self` always points to process 1 instead of the caller's own PID.
    ProcSelfAlwaysLeadsToOne => ["carrick-guest-linux read::tests::proc_child_sees_own_self" says "child pid"];
    /// `/proc/filesystems` leaves `proc` out even though `/proc/self/mounts` names it.
    ProcMissingFromFilesystems => ["carrick-ladder cases_that_run_already_f_m" says "filesystems: not as on Linux"];
    /// `/proc/.../syscall` reports "running" even when another thread is sleeping in a call.
    ProcSyscallAlwaysRunning => ["carrick-ladder cuts::a_woken_thread_says_running_in_proc_syscall"
        says "sleeping child must report its exact 65-byte syscall line"];
    /// Its process has stopped, and its parent has heard so. `/proc/.../syscall` says "running" of a thread that is still on its way to its sleep.
    OnlyWhoeverSleepsShowsWhere => ["carrick-guest-linux stops::ships::a_thread_comes_during_a_stop" says "a child has stopped, and it says"];
    /// Reading `/proc/.../syscall` skips the access check that `get_robust_list` uses.
    ProcSyscallIgnoresMayLook => ["carrick-ladder programs_from_the_manuals" says "proc_syscall: not as on Linux"];
    /// Reading `/proc/<pid>/exe` skips the access check that `get_robust_list` uses.
    ProcExeIgnoresMayLook => ["carrick-ladder programs_from_the_manuals" says "proc_exe: not as on Linux"];
    /// Reading `/proc/<pid>/exe` ignores that the process's first thread has exited while siblings live.
    ProcExeIgnoresExitedLeader => ["carrick-guest-linux family::tests::proc_exe_returns_gone_when_leader_exits_while_sibling_lives" says "exited leader must return Gone"];
    /// `execve` fails with `ENAMETOOLONG` when `/proc/<pid>/exe`'s canonical path exceeds 4,096 bytes.
    ExecFailsOnLongExePath => ["carrick-guest-linux paths::tests::walk_way_records_too_long_without_failing" says "walk_way must succeed on >4096 byte path"];
    /// `execve` keeps the old program's `/proc/<pid>/exe` path instead of replacing it with the new one.
    ExecKeepsOldExe => ["carrick-ladder execve_updates_proc_self_exe" says "execve must update /proc/self/exe"];
}
