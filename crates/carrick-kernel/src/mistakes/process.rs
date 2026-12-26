//! What can go wrong in `process.rs`, and who notices.
carrick_wire::mistakes! {
    /// What a thread's role has dropped is still there when its process's role ends, and so is the program's memory.
    ThreadsErrandsWait => ["carrick-ladder a_process_ends_in_order" says "left: 13924"];
    /// A process is over, and its space isn't.
    ProcessKeepsItsSpace => ["carrick-ladder a_process_ends_in_order"
        says "LEAVE: a space goes, and a program still has it"];
    /// Somebody sees that a process is closed, and its role hasn't ended.
    ClosedBeforeItsRoleEnds => ["carrick-ladder a_process_ends_in_order" says "it was closed after"];
    /// Somebody sees that a process is closed, and what its role has dropped is still there.
    ClosedBesideErrands => ["carrick-ladder a_process_ends_in_order" says "it was closed after"];
    /// A process is killed, and its thread never hears of it.
    KillTellsNobody => [
        "carrick-ladder a_kill_ends_a_program"
            says "a process ends, and its thread hasn't heard of it",
        "carrick-kernel model::forks::one::the_end_and_a_kill"
            says "a process ends, and its thread goes on",
        "carrick-kernel model::forks::one::the_first_one_leaves_beside_a_kill"
            says "a process ends, and its thread goes on"];
    /// The first process of a container is killed, and nobody ends the others. Its child has yet to make its first step, and
    /// makes it.
    AKilledFirstEndsNobody => [
        "carrick-ladder a_parent_killed_before_the_commit_has_no_child"
            says "every thread sleeps, and the row isn't over",
        "carrick-kernel model::forks::many::a_killed_first_one_goes_before_its_child_begins"
            says "1 children, and so many made a step",
        "carrick-kernel model::forks::one::a_killed_first_one_goes_before_its_child_begins"
            says "1 children, and so many made a step"];
    /// Two want to end a process, and the second one says how it has ended.
    TheSecondEndWins => [
        "carrick-ladder the_first_to_end_a_process_wins"
            says "the first one to end it hasn't won",
        "carrick-ladder a_kill_meets_a_programs_own_end"
            says "the first one to end it hasn't won",
        "carrick-ladder the_first_deadly_signal_counts"
            says "nobody has come to place"];
    /// A load fails, and its process doesn't end.
    FailedLoadStaysOpen => [
        "carrick-ladder a_load_that_fails_ends_the_process"
            says "LEAVE: the last thread left a process that hadn't ended",
        "carrick-ladder a_kill_meets_a_programs_own_end"
            says "LEAVE: the last thread left a process that hadn't ended"];
    /// A program is killed while it loads, and the host hears what the personality has made of that.
    LoadHidesTheKill => ["carrick-ladder a_stuck_load_can_be_killed" says "NotStarted(BadProgram)"];
    /// `Stop` ends the first program, and forgets the others.
    StopEndsOneProgram => ["carrick-ladder stop_ends_everything_and_halts"
        says "LEAVE: the machine is over, and a program isn't"];
    /// `Stop` ends every program first, and one that comes just after that still starts.
    ClosesAfterTheWalk => ["carrick-ladder a_child_comes_while_programs_are_ended"
        says "LEAVE: the machine is over, and a program isn't"];
    /// A program is killed just before it becomes another one, and becomes it all the same.
    NarrowForgetsAKill => ["carrick-kernel model::execs::one::a_kill"
        says "LEAVE: the last thread left a process that hadn't ended"];
    /// A program is killed while it becomes another, after it was asked for the last time. The other one runs.
    ReopenForgetsAKill => [
        "carrick-kernel model::execs::one::the_end_of_the_container" says "LEAVE: the last thread left a process that hadn't ended",
        "carrick-ladder a_kill_beside_a_commit" says "LEAVE: the last thread left a process that hadn't ended"];
    /// The same, and nobody even writes it down.
    AnExecCantBeKilled => [
        "carrick-kernel model::execs::one::a_kill" says "a process was ended, and its thread hasn't heard of it",
        "carrick-ladder a_kill_beside_a_commit" says "the program of a killed exec runs"];
    /// A program is another one now, and the old one's memory stays.
    AnOldSpaceIsKept => [
        "carrick-kernel model::execs::one::a_kill_at_any_time" says "what is out",
        "carrick-ladder a_program_changes_2000_times" says "frames, pieces and stacks that are out",
        "carrick-ladder an_old_space_goes_from_every_cpu" says "the old space stays, and only a CPU has it",
        "carrick-ladder nothing_is_left_after_two_thousand_children"
            says "what a process has after 1000 children, on 1 CPUs (exec)",
        "carrick-ladder nothing_is_left_of_two_thousand_old_programs" says "often: not as on Linux"];
    /// A child ends in its parent's memory, and doesn't give it back. The parent sleeps for ever.
    AnExitKeepsTheLoan => [
        "carrick-kernel model::lends::many::a_child_leaves" says "a thread sleeps for ever",
        "carrick-ladder vfork::a_vfork_has_its_parents_memory" says "how the parent ended"];
    /// The same when it becomes another program.
    AnExecKeepsTheLoan => [
        "carrick-kernel model::lends::one::a_child_becomes_another" says "a thread sleeps for ever",
        "carrick-ladder vfork::an_execve_gives_the_memory_back"
            says "the new program and its parent run beside each other"];
    /// A child that has its parent's space isn't counted as one more program there. So it's the last one as it ends, and then its parent
    /// is one too many.
    ABorrowerIsntCounted => ["carrick-ladder vfork::a_vfork_has_its_parents_memory_on_one_cpu"
        says "a program lets go of a space twice"];
    /// A program becomes another one, and still counts as one that has its old space.
    AnOldSpaceStaysCounted => ["carrick-ladder vfork::an_execve_gives_the_memory_back"
        says "LEAVE: a space goes, and a program still has it"];
    /// A program was refused a page, and lets go of a space that another one still has. Whoever is next in line is refused at once, and a
    /// pipe's pages come back a moment later.
    TheNoteGoesWithTheSpace => [
        "carrick-ladder vfork::a_refused_borrowers_pipe_is_for_the_next" says "left: Some((1, Ended(End { how: Exited, code: 3 })))",
        "carrick-ladder vfork::a_refused_borrowers_stack_is_for_the_next" says "left: Some((1, Ended(End { how: Exited, code: 3 })))"];
    /// The same, but with all that the program had, and only its stack comes back later.
    TheNoteGoesBeforeTheStack => ["carrick-ladder vfork::a_refused_borrowers_stack_is_for_the_next"
        says "left: Some((1, Ended(End { how: Exited, code: 3 })))"];
    /// A program was refused a page, and ends as the last one in its space, but a CPU still has that. Whoever wants a page next is refused,
    /// and all the program's pages come back a moment later.
    TheSpaceGetsNoNote => ["carrick-ladder an_end_waits_for_a_cpu_that_has_the_space"
        says "nobody waits for a CPU that has the space"];
    /// Whoever has an old space drops it without a word, and a parent may wait for that.
    NobodyMissesARelease => ["carrick-ladder an_old_space_has_to_be_released"
        says "LEAVE: a space goes, and a program still has it"];
    /// A program has become another one, and its process could never have a second thread again.
    NobodyMissesAReopen => ["carrick-ladder a_process_has_to_be_reopened"
        says "failed: halt 0 (done="];
    /// A thread changes its process's space with a proof that another process has only one thread.
    AnyonesSoleWillDo => ["carrick-ladder a_sole_is_only_its_own_threads"
        says "failed: halt 0 (done="];
    /// The host hears that a program's outputs are closed, and in a second trip that it has ended.
    ItsOutputsRingAlone => ["carrick-ladder hello_makes_exactly_these_requests" says "trips to the host"];
    /// A thread on its way out leaves the bell to the next one, and that one doesn't know. So the host hears of a closed
    /// output whenever somebody rings for something else.
    NobodyRingsForWhoLeaves => [
        "carrick-guest-linux calls::a_closed_output_is_heard_beside_a_busy_program" says "nobody rings",
        "carrick-guest-linux calls::a_closed_output_is_heard_before_the_cpu_sleeps" says "nobody rings",
        "carrick-ladder a_childs_close_is_heard_while_its_parent_sleeps" says "nobody rings"];
}
