//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A reply lies in RAM, and nobody wakes the CPU that waits for it.
    ReplyDoesntInterrupt => ["carrick each_slot_is_answered_once" says "it is still waiting for the kernel"];
    /// Somebody wakes a CPU then, but always the first one.
    ReplyWakesTheFirst => ["carrick a_reply_wakes_the_cpu_that_asked"
        says "it is still waiting for the kernel"];
    /// The embedder's thread and a CPU's own write into the same ring at once.
    TwoSendInOneRing => ["carrick link::tests::two_threads_answer_one_cpu" says "the ring has lost a reply"];
    /// The kernel has a slot back and sends it again, and the host still has it down as out.
    SlotGivenBackLate => ["carrick link::tests::two_threads_answer_one_cpu" says "which is out already"];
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
    /// A kernel that never asks for a program keeps the embedder for ever.
    StartHasNoEnd => ["carrick api::tests::a_machine_has_until_then_to_start" says "it is still waiting for the kernel"];
}
