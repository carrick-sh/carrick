//! What can go wrong in `control.rs`, and who notices.
carrick_wire::mistakes! {
    /// The control thread asks for the next command only once a program has loaded, so a stuck one can't be killed.
    /// Nobody waits for the host then, and that looks like the end of the machine.
    AsksOnlyAfter => ["carrick-ladder a_stuck_load_can_be_killed"
        says "LEAVE: the machine is over, and a program isn't"];
    /// The control thread asks for the next command, and carries out a kill only when that one comes. So the host
    /// takes no more of the program's output, and the program ends because of that.
    AsksBeforeTheKill => ["carrick-ladder a_kill_is_done_once_the_kernel_asks_again"
        says "the kernel wants the next command, and hasn't killed it yet"];
    /// The embedder asks a program to end, and that one hears that it should only stop what it's doing.
    ToFinishIsAnInterrupt => ["carrick-ladder a_program_is_asked" says "what the program says next"];
    /// The host has written less than its command says, and the rest is from an earlier one.
    AnotherLengthPasses => ["carrick-ladder a_command_of_another_length_stops_the_kernel"
        says "passes, and should stop"];
    /// A command names something that its verb has no use for, and the kernel doesn't look at it.
    SaysTooMuchAndPasses => ["carrick-ladder a_command_that_says_too_much_stops_the_kernel"
        says "passes, and should stop"];
    /// A launch says something in the word that nobody uses yet, and the kernel doesn't look at it. Whoever uses that word one day can't rely on it then.
    TheSpareWordPasses => ["carrick-ladder a_launch_with_a_spare_word_stops_the_kernel"
        says "passes, and should stop"];
    /// Standard output and error are the same, and the host is asked to open them twice.
    SameOfferOpensTwice => ["carrick-ladder the_same_offer_twice_is_one_stream" says "which nobody offers"];
    /// A launch fails, and the control thread waits until the host has opened its streams.
    WaitsForTheOpens => ["carrick-ladder a_failed_launch_holds_up_nobody" says "the first launch is stuck"];
    /// Whoever starts a program limits its threads and processes, and the kernel takes no notice.
    TheLimitIsForgotten => ["carrick-ladder a_container_has_as_many_as_its_starter_says" says "how many it has made"];
    /// The kernel has room for a command of 64 KiB, and a program with a C library doesn't fit in.
    OnlyShortCommands => ["carrick-ladder on_carrick::a_launch_as_long_as_a_request" says "TooBig"];
}
