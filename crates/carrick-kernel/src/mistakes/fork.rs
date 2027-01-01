//! What can go wrong in `fork.rs`, and who notices.
carrick_wire::mistakes! {
    /// A parent has much memory. A new child asks for the most that it has had, and hears of next to nothing.
    AChildBeginsWithNothing => ["carrick-ladder cases_that_run_already_t_z" says "usages: not as on Linux"];
    /// A parent has had much memory, and has given it back. Its new child hears that it has had as much.
    AChildBeginsWithItsParentsMost => ["carrick-ladder cases_that_run_already_t_z" says "usages: not as on Linux"];
    /// A child should have its parent's space, and gets a copy. Its parent waits all the same, and never sees what the child has written.
    ALentSpaceIsACopy => [
        "carrick-ladder vfork::a_vfork_has_its_parents_memory" says "how the parent ended",
        "carrick-ladder s9_ends_as_on_linux" says "a vfork says another number than its child has",
        "carrick-ladder a_vfork_costs_exactly_this" says "rights came back beside 0, where a child can be first at 0 pages"];
    /// Whoever makes a child with a copy of its memory never waits for it, though it said that it would.
    ACopysMakerGoesOn => [
        "carrick-kernel model::lends::ships::a_copy_leaves" says "a parent goes on, and its child has its space",
        "carrick-kernel model::lends::ships::a_copys_first_thread_leaves"
            says "a parent goes on, and its child's first thread has its space",
        "carrick-ladder vfork::a_parent_waits_for_a_copy" says "who runs beside whom",
        "carrick-ladder vfork::a_waiting_parent_has_the_number_of_a_copy" says "who runs beside whom"];
    /// A child counts as one more program in its parent's space, though it may never be there.
    ABorrowerCountsTooEarly => [
        "carrick-ladder vfork::a_vfork_without_memory_is_refused"
            says "LEAVE: a space goes, and a program still has it",
        "carrick-ladder vfork::a_child_beside_its_parent_without_memory_is_refused"
            says "LEAVE: a space goes, and a program still has it",
        "carrick-ladder a_parent_without_memory_for_the_number_ends_with_its_lender"
            says "LEAVE: a space goes, and a program still has it"];
    /// A child counts as one more program in its space only once whoever made it has let go of all locks. By then it may run, and end.
    ASpaceIsCountedTooLate => ["carrick-kernel model::forks::ships::a_child_runs_at_once"
        says "a program lets go of a space twice"];
    /// With more than one CPU, whoever forks is queued five times for nothing. A fork takes at least one turn there and at most five,
    /// so these are the fewest that always show.
    AForkTakesFiveMore => [
        "carrick-ladder a_fork_costs_exactly_this" says "in the machine's whole life, and 1007 are the most",
        "carrick-ladder a_vfork_costs_exactly_this" says "in the machine's whole life, and 607 are the most"];
    /// Its parent has been killed, and the child is there nevertheless.
    CommitsBesideAKill => [
        "carrick-ladder a_parent_killed_before_the_commit_has_no_child"
            says "it has a child",
        "carrick-ladder a_signal_at_any_moment"
            says "strikes: not as on Linux",
        "carrick-kernel model::forks::many::a_kill_of_the_parent"
            says "a process forks after its end",
        "carrick-kernel model::forks::ships::a_kill_of_the_parent"
            says "a process forks after its end",
        "carrick-kernel model::forks::ships::a_kill_of_everybody"
            says "1 children, and so many made a step",
        "carrick-ladder a_killed_maker_has_no_child" says "a killed maker has a child"];
    /// A container is being ended, and hasn't come to a process yet that forks.
    JoinsWhileEnding => [
        "carrick-ladder a_container_ends_as_a_process_forks"
            says "a process joins a container that has ended",
        "carrick-kernel model::forks::many::a_large_container_ends"
            says "a process joins a container that has ended",
        "carrick-kernel model::forks::ships::a_large_container_ends"
            says "a process joins a container that has ended"];
    /// Only the first process of a container can fork. Any other hears that it has been killed, and nobody has.
    OnlyTheFirstForks => [
        "carrick-kernel model::forks::many::the_first_one_leaves"
            says "a process was ended, and its thread hasn't heard of it",
        "carrick-kernel model::forks::ships::the_first_one_leaves"
            says "a process was ended, and its thread hasn't heard of it"];
    /// Whoever waits until a copy has loaded waits for ever, because it never loads anything.
    CopyNeverLoads => ["carrick-ladder a_container_ends_with_its_first_process"
        says "every thread sleeps, and the row isn't over"];
    /// The personality has news for the whole family, so there can't be a child just now. There is one all the same.
    RefusalIsIgnored => ["carrick-ladder an_abandoned_child_leaves_nothing"
        says "the family refuses"];
    /// A piece of the heap stays for each parent and not for each child. So two parents have the same, unless one of them never
    /// had a child.
    FirstChildLeavesAPiece => [
        "carrick-ladder nothing_is_left_after_two_thousand_children"
        says "what a process has after 1000 children, on 1 CPUs",
        "carrick-ladder inside_launches_leave_nothing" says "what is out after 1,000 and after 2,000"];
    /// There is no memory for a thread's record, and the place that it already had among the threads of its process never goes back.
    AThreadsPlaceStays => [
        "carrick-ladder threads::a_clone_without_memory_is_refused" says "are out after a fork has failed",
        "carrick-ladder memory_may_run_out_anywhere_in_slice_4" says "first_thread at Clone: 3 pieces of the heap are out",
        "carrick-ladder each_place_of_threads_may_lack_memory" says "at Clone: 3 pieces of the heap are out",
        "carrick-ladder a_hidden_thread_without_memory_never_was" says "pieces of the heap never came back"];
    /// There is no memory for a child's record, and the place that it already had in the container never goes back.
    AFailedProcessStaysCounted => ["carrick-ladder whoever_lacks_memory_takes_no_place" says "after Lent has failed"];
    /// The same for a thread.
    AFailedThreadStaysCounted => ["carrick-ladder whoever_lacks_memory_takes_no_place" says "Thread lacks memory and hears something else"];
    /// Whoever counts what comes of missing memory takes a program's second thread for a child of it.
    ASiblingIsAChilds => ["carrick-ladder memory_may_run_out_anywhere_in_slice_4"
        says "two_threads at Fault: Ended, and then the program ends with End { how: OutOfMemory"];
    /// A process that begins empty counts as loaded from the start, so its maker doesn't wait.
    AnInsideLaunchCountsAsLoaded => ["carrick-kernel model::inside::ships::nobody_is_killed" says "it counts as loaded, and so many have loaded"];
    /// It gets a count on its maker's memory, as a child of `vfork` does.
    AnInsideLaunchHasItsMakersMemory => [
        "carrick-ladder an_inside_launch_begins_empty" says "its maker's page is in its memory",
        "carrick-ladder a_child_in_the_same_container_says_how_it_ended" says "it gets another answer than 7",
        "carrick-ladder an_inside_launch_runs" says "how the maker left"];
    /// It gets a container of its own, as a program that the host launches does.
    AnInsideLaunchGetsAContainer => ["carrick-ladder an_inside_launch_begins_empty" says "its container"];
    /// It counts as one that has used as much memory as its maker, which it never had.
    AnInsideLaunchHasItsMakersMost => ["carrick-ladder an_inside_launch_begins_empty" says "the most that it has had"];
    /// Its maker counts as one that has lent its memory, as after `vfork`, and can't make another child until this one has ended.
    AnInsideLaunchBorrows => ["carrick-ladder an_inside_launch_outlives_its_maker"
        says "a thread that waits for a child makes another"];
    /// Its maker keeps to some CPUs, and the child doesn't hear of that.
    AnInsideLaunchRunsAnywhere => ["carrick-ladder an_inside_launch_begins_empty" says "where it may run"];
    /// What a program has copied from another's memory, to be loaded, is nobody's.
    ADescriptionIsntCounted => ["carrick-ladder a_description_counts_for_the_container" says "with a copy of 1 bytes"];
    /// The same for bytes that the kernel had already.
    AReadyDescriptionIsntCounted => ["carrick-ladder a_description_counts_for_the_container" says "with 1 bytes that it had"];
    /// Whoever waits hears that the program has loaded, and what it was loaded from still counts for a moment.
    ADescriptionCountsTooLong => ["carrick-kernel model::inside::ships::nobody_is_killed" says "the description still counts"];
    /// A child's process names the hidden thread of its parent, and has none.
    AChildNamesItsParentsHiddenOne => ["carrick-ladder a_child_has_no_hidden_thread"
        says "LEAVE: a process names a hidden thread that has gone"];
}
