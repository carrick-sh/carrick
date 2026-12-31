//! What can go wrong in `container.rs`, and who notices.
carrick_wire::mistakes! {
    /// Two end a container at once, and each gives its own reason to those that it comes to first.
    EachEndHasItsReason => ["carrick-ladder a_container_ends_for_one_reason"
        says "why everybody has ended"];
    /// The first process of a container goes, and nobody ends the others.
    ContainerOutlivesItsFirst => [
        "carrick-ladder a_container_ends_with_its_first_process"
            says "every thread sleeps, and the row isn't over",
        "carrick-kernel model::forks::ships::the_first_one_leaves"
            says "a process was ended, and its thread hasn't heard of it"];
    /// The first process has gone, and nobody waits for the others.
    EmptyWithTheFirst => [
        "carrick-ladder a_container_ends_with_its_first_process"
            says "how many children had left by then",
        "carrick-kernel model::forks::ships::the_first_one_leaves"
            says "whoever forks is in there, and it is empty"];
    /// Only the first few processes of a container hear that it ends.
    EndsOnePortion => [
        "carrick-ladder a_container_ends_as_a_process_forks"
            says "a container has ended, and a process in it hasn't heard of it",
        "carrick-kernel model::forks::many::a_large_container_ends"
            says "a process was ended, and its thread hasn't heard of it",
        "carrick-kernel model::forks::ships::a_large_container_ends"
            says "a process was ended, and its thread hasn't heard of it"];
    /// A container is ended before anybody is in it, and then its first process comes and never hears of it.
    StartsInWhatHasEnded => ["carrick-ladder a_stop_before_a_child_has_a_thread"
        says "a process joins a container that has ended"];
    /// A launch comes too late for a stop, and says so only to whoever has asked for it. The control thread has found its container, and waits for
    /// somebody to leave it.
    AFailedLaunchSaysNothing => ["carrick-kernel model::launches::ships::a_stop_comes_before_its_number"
        says "a thread sleeps for ever"];
    /// A child is in its container, and nobody gives it to a CPU.
    ChildNeverStarts => ["carrick-ladder a_container_ends_with_its_first_process"
        says "a thread could run, and nobody has queued it"];
    /// A process forks as its container is being ended. It hears of that, but not why.
    TellsNoReason => ["carrick-ladder a_container_ends_as_a_process_forks"
        says "why the one that forks has ended"];
    /// The end of a container tells 16 processes in one hold, however many threads each has.
    AContainerCountsProcesses => ["carrick-ladder a_container_ends_in_small_holds"
        says "LEAVE: the end of a container tells too many threads in one hold"];
}
