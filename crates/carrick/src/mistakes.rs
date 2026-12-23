//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A reply lies in RAM, and nobody wakes the CPU that waits for it.
    ReplyDoesntInterrupt => ["carrick each_slot_is_answered_once" says "it is still waiting for the kernel"];
    /// Somebody wakes a CPU then, but always the first one.
    ReplyWakesTheFirst => ["carrick a_reply_wakes_the_cpu_that_asked"
        says "it is still waiting for the kernel"];
    /// The kernel hears that there is an answer before that is in its slot.
    AnswerAfterPush => [
        "carrick link::tests::each_answer_comes_once_and_whole" says "not every answer comes once and whole",
        "carrick-ladder the_first_line" says "the host sent a command that makes no sense"];
    /// Two threads answer the same CPU at once.
    TwoSendersNoLock => ["carrick link::tests::each_answer_comes_once_and_whole"
        says "not every answer comes once and whole"];
    /// The kernel has a slot back and sends it again, and the host still has it down as out.
    SlotGivenBackLate => ["carrick link::tests::a_slot_may_come_again_at_once"
        says "the slot isn't back yet"];
    /// A slot that makes no sense gets an error for an answer, and the machine goes on.
    SlotNotChecked => ["carrick a_malformed_slot_stops_the_machine" says "the machine went on"];
    /// The kernel sends a slot whose answer is still to come, and it is taken once more.
    SlotTakenTwice => ["carrick a_malformed_slot_stops_the_machine" says "a slot that is out: the kernel on CPU"];
    /// The host answers after the first piece. The kernel has to ask again for what came meanwhile.
    LooksOnlyOnce => [
        "carrick link::tests::what_comes_meanwhile_needs_no_request" says "one two three",
        "carrick reactor::tests::a_pipe_takes_all_that_waits" says "(1, 3, None)",
        "carrick stdio::tests::a_lent_file_takes_all_that_waits" says "(1, 3, None)",
        "carrick jobs::tests::the_embedder_gets_all_that_waits" says "(1, 3, None)"];
    /// A program writes for ever, and the host answers only when nothing more is there. Another program that waits for
    /// room in the same stream gets none.
    ABatchNeverEnds => ["carrick link::tests::a_batch_ends_after_half_a_ring"
        says "the program never gets any room"];
    /// The kernel sends more and more while the host looks, and the host goes on looking.
    RingNeverEnds => ["carrick a_kernel_that_never_stops_sending" says "it is still waiting for the kernel"];
    /// The host forgets a request, and the kernel hears that all is well.
    DroppedReplyIsGood => ["carrick api::tests::a_dropped_reply_is_an_error" says "a command of another length"];
    /// All CPUs' threads have ended, and nobody asks why there never was a CPU.
    FailureNotLookedAt => ["carrick a_cpu_that_cant_be_made_is_an_error" says "nobody said why"];
    /// A program that prints for ever fills up the host's memory.
    KeepsEverything => ["carrick a_program_that_prints_for_ever" says "a thousand times, and nobody has refused it"];
    /// What a program wrote is cut, and whoever reads it doesn't hear of that.
    CutInSilence => ["carrick a_program_that_prints_for_ever" says "nobody says that it is cut"];
    /// The machine is on its way out, and the host still does all that its kernel has sent.
    FloodGoesOn => ["carrick api::tests::a_flood_ends_with_the_machine" says "so many bytes came after the end"];
    /// One long copy holds up everybody who wants something from the machine.
    CopiesUnderTheLock => ["carrick api::tests::a_long_copy_holds_up_nobody" says "it is still waiting for the kernel"];
    /// A stream is closed while its last bytes are still being copied, and the kernel hears of that first.
    CloseOvertakesSend => ["carrick jobs::tests::a_close_waits_for_the_bytes" says "it was closed before its bytes came"];
    /// The thread for the pipes looks for work first, and empties what wakes it after that. So what came in between
    /// waits for the next one.
    LooksBeforeItEmpties => ["carrick reactor::tests::nothing_is_left_lying" says "nobody answers"];
    /// Our end of a pipe blocks, so one program's slow reader holds up all others.
    FullPipeStopsEverybody => ["carrick output::a_full_pipe_stops_one_program" says "it is still waiting for the kernel"];
    /// The kernel closes a stream with bytes still on their way, and its answer waits for whoever reads them.
    CloseWaitsForAReader => ["carrick reactor::tests::a_close_waits_for_no_reader" says "nobody answers"];
    /// The machine should stop, and still waits for whoever reads a pipe.
    NobodyHurries => ["carrick output::a_stop_waits_for_no_reader" says "it is still waiting for the kernel"];
    /// Whoever reads a pipe waits for ever once the machine has gone.
    ReadersFindNoEnd => ["carrick output::a_reader_hears_that_the_machine_has_gone"
        says "it is still waiting for the kernel"];
    /// Nobody has taken the program's pipe, and we wait for its end before we read it.
    NobodyReadsAndNobodyKnows => ["carrick output::whoever_waits_for_the_output_gets_all_of_it"
        says "it is still waiting for the kernel"];
    /// The thread for the pipes ends only once nobody has the other end of what wakes it. A child that was forked may
    /// have that for as long as it lives.
    AChildHoldsUpTheEnd => ["carrick process::a_forked_child_holds_up_nobody" says "it is still waiting"];
    /// What the kernel sent just before it broke is thrown away, though there is room for it.
    LastWordsAreLost => ["carrick reactor::tests::the_last_words_still_go" says "are lost"];
    /// A write to this process's own output hangs, and the kernel waits for it though the machine should stop.
    CutWaitsForTheWrite => ["carrick process::a_slow_lent_descriptor_stops_nothing_else" says "it is still waiting"];
    /// The machine has gone, and all of its memory stays for as long as a write hangs.
    AHangKeepsTheMemory => ["carrick process::a_slow_lent_descriptor_stops_nothing_else" says "guest memory is still there",
        "carrick stdio::tests::a_write_that_hangs_can_be_cut" says "guest memory is still there"];
    /// A write is cut before its bytes are copied. The kernel uses their place again, and we write what is there now.
    WritesWhatWasCut => ["carrick stdio::tests::a_cut_just_before_the_copy" says "somebody else's bytes"];
    /// Who reads our own output has no time any more once the machine is to stop.
    NoSecondGrace => ["carrick process::a_late_reader_gets_all_of_it" says "a reply too many"];
    /// The kernel hears that it can't close a stream, because the machine is about to stop. It gives up then.
    CutRefusesAClose => ["carrick stdio::tests::a_write_that_hangs_can_be_cut" says "a close always works"];
    /// Standard output and error go to one place in two streams, and overtake each other there.
    OnePlaceTwoStreams => ["carrick process::two_names_of_one_place_are_one_offer" says "somebody offers 2",
        "carrick-ladder on_carrick::stdout_and_stderr_keep_their_order" says "in another order"];
    /// A thread of ours still hangs in a write, and `shutdown` says that all is well.
    StuckInSilence => ["carrick process::a_slow_lent_descriptor_stops_nothing_else" says "nobody hears that a thread hangs"];
    /// One of our threads takes a signal that was sent to this process.
    OurThreadsTakeSignals => ["carrick process::no_signal_comes_to_our_threads" says "a thread of ours took it"];
    /// The embedder gives up on a kernel that says nothing, and then waits for it.
    GivingUpWaitsForTheKernel => ["carrick giving_up_ends_every_wait" says "it is still waiting for the kernel"];
    /// Two give up at once, and the second goes on while threads of the machine are still there.
    SecondDoesntWait => ["carrick api::tests::the_second_to_give_up_waits_too" says "a thread is left"];
    /// A kernel that never asks for a program keeps the embedder for ever.
    StartHasNoEnd => ["carrick api::tests::a_machine_has_until_then_to_start" says "it is still waiting for the kernel"];
    /// Half of a machine's seed is always zero.
    HalfASeed => ["carrick api::tests::every_byte_of_a_seed_is_random" says "of a seed is always 0"];
}
