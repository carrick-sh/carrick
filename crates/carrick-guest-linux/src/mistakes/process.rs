//! What can go wrong in `process.rs`, and who notices.
carrick_wire::mistakes! {
    /// A child has its number and all else that its family needs, and then the kernel has no memory for it. Nobody else gets that
    /// number again.
    FailedForkKeepsTheNumber => ["carrick-ladder a_fork_without_memory_is_refused"
        says "are out after a fork has failed"];
    /// There is no memory for a child, and whoever wanted it is ended.
    RefusedForkEndsItsCaller => ["carrick-ladder memory_may_run_out_anywhere" says "not as on Linux"];
    /// A program hears that there is no memory for a child, and has one all the same.
    RefusedForkHasAChild => ["carrick-ladder memory_may_run_out_anywhere"
        says "there was no memory for a child, and here is one"];
    /// A wait needs memory of its own, and says so if there is none. No program expects that.
    WaitTakesMemory => ["carrick-ladder memory_may_run_out_anywhere"
        says "nobody has said that this may come of it"];
    /// A parent's place for the status is bad, and the wait says all the same that it has written it.
    ABadPlaceIsForgotten => [
        "carrick-ladder a_status_without_a_place" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "wait4: not as on Linux"];
    /// Whoever has ended, its parent hears that it was process 1.
    EveryWaitSays1 => [
        "carrick-ladder storm" says "not how this one ended: 1",
        "carrick-ladder thousand" says "children that ended with their own code: 0"];
    /// A child asks for its parent's number, and hears that this is outside its container.
    NobodyHasAParent => [
        "carrick-ladder a_process_knows_who_it_is" says "what two processes hear",
        "carrick-ladder programs_from_the_manuals" says "getppid: not as on Linux"];
    /// A program lets others go first, and none of them does.
    AYieldKeepsTheCpu => ["carrick-ladder a_yield_costs_exactly_this" says "100 rounds of yield on 1 CPUs"];
}
