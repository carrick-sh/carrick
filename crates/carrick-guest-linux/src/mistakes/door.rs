//! What can go wrong in `door.rs`, and who notices.
carrick_wire::mistakes! {
    /// Somebody asks for what isn't written yet. That's counted, and nobody hears which call it was.
    NobodySaysWhichCallIsMissing => ["carrick-guest-linux calls::an_unwritten_case_is_counted" says "which calls are missing"];
    /// A program makes a call that we don't have, and nobody hears of that.
    UnknownCallNotCounted => ["carrick-ladder on_carrick::an_unknown_call_is_counted"
        says "unknown calls were counted"];
    /// A call finds no memory, and the program is ended for it. Only one that needs a page of its own can't go on.
    NoMemoryEndsWhoeverAsks => ["carrick-ladder memory_may_run_out_anywhere"
        says "again from Clone on: a process was ended, and no page of it was missing"];
    /// A call lacks memory, and before it can say so, somebody else has ended its process. Nobody notes that.
    NobodySaysThatACallDied => ["carrick-ladder a_fork_without_memory_may_die_before_its_answer"
        says "nobody has said that this may come of it: 0 pages missing, 0 processes ended: Stumbled"];
    /// A call that somebody has written is gone again. It's counted, but who looks?
    ACallGetsLost => ["carrick-ladder every_form_of_every_program::as_process_1" says "unwritten calls, and not on `UNFINISHED`"];
    /// A handler cuts a call short, and the program goes on behind it. It takes the call's own number for its answer.
    ACallIsntMadeAgain => [
        "carrick-ladder a_handler_cuts_a_wait_short" says "how the parent ended",
        "carrick-ladder a_handler_cuts_a_read_of_the_input_short" says "how the parent ended",
        "carrick-ladder a_handler_comes_before_a_fork" says "process 1 has heard of its child"];
    /// A restarted call writes an answer over the syscall register before backing up over the call instruction.
    ACallIsMadeAgainAfterItsAnswer => [
        "carrick-ladder handlers::a_restarted_call_keeps_its_register" says "restarted rax"];
    /// A program without `ptrace` still gets to those calls, and to them alone. Every other call of a feature that is off is
    /// refused.
    PtraceStaysReachable => [
        "carrick-ladder a_call_that_is_off_is_no_gap" says "all of them off",
        "carrick-ladder on_carrick::a_program_without_a_feature" says "gaps without everything"];
}
