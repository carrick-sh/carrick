//! What can go wrong in `exec.rs`, and who notices.
carrick_wire::mistakes! {
    /// Whoever asks for a file that isn't there hears of its bad list first.
    ListsBeforeTheFile => ["carrick-ladder what_an_exec_refuses" says "no file, and a bad list: -14"];
    /// The arguments are looked at before the environment, so of two bad strings the wrong one is found.
    ArgumentsBeforeTheRest => ["carrick-ladder what_an_exec_refuses"
        says "a bad argument, and an environment that is too long: -14"];
    /// The null pointers at the end of both lists count too, so there may be 16 bytes less.
    NullsCount => ["carrick-ladder what_an_exec_refuses" says "as many bytes as there may be: -7"];
    /// A program without an argument gets an empty one, and it doesn't count.
    AnEmptyOneIsFree => ["carrick-ladder what_an_exec_refuses" says "one more without any argument: -8"];
    /// There may always be as many bytes of strings as with a stack limit of 8 MiB.
    AnExecForgetsTheStackLimit => ["carrick-ladder what_an_exec_refuses" says "one more: -8"];
    /// However small the stack limit is, 128 KiB of strings fit onto the new stack.
    ASmallStackHoldsAll => ["carrick-ladder what_an_exec_refuses" says "one more: -8"];
    /// Each `execve` takes a frame too many, and gives it back at once. Nothing is lost, and no program can tell.
    AnExecTakesASpare => ["carrick-ladder a_start_costs_exactly_this" says "25 rounds of exec on 1 CPUs"];
    /// A program is killed when the next one is all there but for its first step. That one's memory never comes back.
    AKilledExecKeepsItsNewSpace => ["carrick-ladder a_kill_ends_an_exec_at_each_wait" says "frames are out"];
    /// It takes a bit more memory once its siblings have gone. If there is none, the old program hears so, and is left without its threads.
    AloneNeedsMemory => [
        "carrick-ladder execs::an_exec_that_waits_to_be_alone_needs_no_memory"
            says "an execve by TheFirst finds no memory while it waits to be alone, and needs none",
        "carrick-ladder execs::another_ones_exec_that_waits_to_be_alone_needs_no_memory"
            says "an execve by Another finds no memory while it waits to be alone, and needs none"];
    /// The thread is called as its new program before that one is there. If there never is one, the old program has the name.
    ANameComesTooEarly => ["carrick-guest-linux chain::tests::a_new_program_has_a_name_of_its_own" says "what /renamed is called"];
    /// The process is never told that its new program may have more threads.
    AnExecNeverReopens => ["carrick-ladder a_program_becomes_another_one" says "LEAVE: nobody reopened a process"];
    /// Descriptors with close-on-exec are closed before the new program is there. Then there is none, and they are gone.
    ClosesTooEarly => [
        "carrick-guest-linux exec::tests::an_exec_that_fails_changes_nothing" says "[5, -12, -9",
        "carrick-ladder a_pipe_says_that_a_child_is_another_program" says "one CPU should be at"];
    /// There is no memory for the new program, and the old one ends, as if one of its own pages had none.
    TheNewOnesNeedEndsTheOld => [
        "carrick-guest-linux exec::tests::an_exec_that_fails_changes_nothing" says "how: OutOfMemory",
        "carrick-guest-linux exec::tests::whose_page_it_is_decides" says "and not with fewer"];
    /// The new program is all there, but for the few bytes that say whether it may leave a core file. The old one ends for them.
    NoMemoryForItsWordEndsTheOld => ["carrick-ladder memory_may_run_out_anywhere"
        says "becomes at Execve: nobody has said that this may come of it"];
    /// A page of the old program has no memory while its strings are copied, and it hears ENOMEM, as if the new one had none.
    TheOldOnesNeedIsRefused => ["carrick-guest-linux exec::tests::an_argument_goes_while_it_is_copied"
        says "its page is there again, and has no memory"];
    /// The new program finds what the old one had in its vectors, in their control registers and in its thread pointer.
    OldVectorsStay => ["carrick-ladder what_a_new_program_finds" says "everything else is as at a start: no"];
    /// However many strings there are, all of them are counted before anybody else gets a turn or a kill is heard.
    CountingIsOneStretch => ["carrick-guest-linux exec::tests::a_kill_ends_a_long_exec" says "counting: it goes on and on"];
    /// They are measured in one stretch, and only then others get a turn.
    MeasuringIsOneStretch => ["carrick-guest-linux exec::tests::a_kill_ends_a_long_exec" says "measuring: it goes on and on"];
    /// `execve` wakes its `vfork` parent before it closes its close-on-exec descriptors.
    AnExecGivesBackTooEarly => [
        "carrick-ladder vfork::an_execve_closes_its_descriptors_before_its_parent_goes_on"
            says "the parent finds its close-on-exec pipe still open"];
    /// `execve` closes its close-on-exec descriptors, and wakes its `vfork` parent before this CPU drains them.
    AnExecDoesntDrainBeforeItsParent => [
        "carrick-ladder vfork::an_execve_drains_its_closed_pipes_before_its_parent_goes_on"
            says "the closed pipe wasn't drained before the parent went on"];
    /// Another thread than the first becomes the new program, and keeps its own number.
    TheNewProgramHasItsThreadsNumber => ["carrick-ladder execs::an_exec_waits_for_a_sibling_in_each_wait"
        says "and an execve is made by Another"];
    /// It has the process's number, and its old one still leads to it.
    TheOldNumberStays => ["carrick-ladder execs::an_exec_waits_for_a_sibling_in_each_wait"
        says "a number is still taken, and the whole family has gone",
        "carrick-ladder execs::execs_leave_nothing" says "what is out after 1,000 and after 2,000",
        "carrick-ladder nothing_is_left_of_a_crowd_beside_an_exec"
        says "what a process has after 100 times beside a crowd, and after 200, on 1 CPUs"];
    /// Its old number is nobody's before it has the process's. Whoever has found nobody there and then goes by the process's number
    /// means the first thread, which has gone.
    TheNameComesInTwoHolds => ["carrick-kernel model::names::ships::a_name_beside_a_signal_for_it"
        says "the process's own number, and what waits"];
}
