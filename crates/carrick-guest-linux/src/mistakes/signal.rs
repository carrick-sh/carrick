//! What can go wrong in `signal.rs`, and who notices.
carrick_wire::mistakes! {
    /// A signal that a process ignores is thrown away although it is held back. Linux keeps it, because the process may want
    /// something else by the time it lets it through.
    IgnoredBeforeHeldBack => [
        "carrick-guest-linux signal::tests::random_steps_do_what_linux_says" says "what waits after",
        "carrick-ladder random_signals_do_what_linux_says" says "not as on Linux"];
    /// A process ignores a signal that waits, and later that one still ends it.
    AnIgnoredOneStillWaits => ["carrick-guest-linux signal::tests::random_steps_do_what_linux_says" says "what waits after"];
    /// A signal waits that its thread no longer holds back, and the thread goes on as if there were none.
    UnblockDoesntLook => [
        "carrick-guest-linux signal::tests::random_steps_do_what_linux_says" says "what waits after",
        "carrick-ladder random_signals_do_what_linux_says" says "not as on Linux"];
    /// A thread takes what waits for its process before what waits for itself.
    ProcessBeforeThread => ["carrick-guest-linux signal::tests::random_steps_do_what_linux_says" says "what has ended it"];
    /// SIGSEGV and SIGHUP wait, and the thread takes SIGHUP first, because its number is lower.
    TheLowestIsAlwaysFirst => ["carrick-guest-linux signal::tests::random_steps_do_what_linux_says" says "what has ended it"];
    /// SIGTSTP comes while SIGCONT waits, and then both wait.
    AStopKeepsTheContinue => ["carrick-guest-linux signal::tests::random_steps_do_what_linux_says" says "what waits after"];
    /// A signal from inside its container ends process 1.
    ProcessOneDies => ["carrick-guest-linux signal::tests::random_steps_do_what_linux_says" says "what waits after"];
    /// What waits for a parent also waits for the child that it makes.
    ChildInheritsWhatWaits => [
        "carrick-guest-linux signal::tests::random_steps_do_what_linux_says" says "what waits after",
        "carrick-ladder random_signals_do_what_linux_says" says "not as on Linux"];
    /// A process ignores SIGCHLD and holds it back, and finds it waiting after its child's end.
    IgnoredSigchldWaits => ["carrick-ladder an_ignored_sigchld_isnt_kept" says "carrick's answers to"];
    /// A signal ends a process, and its parent hears that it was SIGKILL.
    EverySignalIsSigkill => ["carrick-ladder the_first_deadly_signal_counts" says "nobody has come to place"];
    /// Whoever only asks for the mask hears that it should have said how to change it.
    HowIsAlwaysRead => ["carrick-ladder a_mask_is_remembered" says "carrick's answers to"];
    /// A thread takes its other stack away while it's on it.
    TheStackInUseCanChange => ["carrick-ladder another_stack_is_remembered" says "carrick's answers to"];
}
