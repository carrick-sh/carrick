//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A reply lies in RAM, and nobody wakes the CPU that waits for it.
    ReplyDoesntInterrupt => ["carrick each_slot_is_answered_once" says "it is still waiting for the kernel"];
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
}
