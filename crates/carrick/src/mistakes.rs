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
    /// A program is over, and so is its machine. To kill it, the host waits for the kernel all the same.
    KillsWhatIsOver => ["carrick-ladder a_kill_for_a_program_that_is_over" says "it's over already"];
    /// The kernel has got the kill, and may not have carried it out yet.
    KillReturnsTooEarly => ["carrick jobs::tests::a_kill_returns_once_it_is_done"
        says "the kernel hasn't carried it out yet"];
    /// The machine is to stop, and its programs may go on for a while. Nobody can end them sooner.
    NoKillInTheGrace => ["carrick-ladder a_kill_ends_the_grace" says "it can still be killed"];
    /// A kernel that never asks for a program keeps the embedder for ever.
    StartHasNoEnd => ["carrick api::tests::a_machine_has_until_then_to_start" says "it is still waiting for the kernel"];
    /// Half of a machine's seed is always zero.
    HalfASeed => ["carrick api::tests::every_byte_of_a_seed_is_random" says "of a seed is always 0"];
}
