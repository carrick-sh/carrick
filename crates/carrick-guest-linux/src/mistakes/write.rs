//! What can go wrong in `write.rs`, and who notices.
carrick_wire::mistakes! {
    /// A write into a pipe goes on for as long as somebody reads, and nobody else gets its CPU.
    ALongWriteNeverBreathes => ["carrick-ladder a_long_write_breathes" says "a wait takes them in the order"];
    /// After a breath a write sends its first bytes again.
    ABreathStartsOver => ["carrick-ladder a_long_write_goes_on_where_it_was" says "the first byte that isn't in its place"];
    /// `write` looks for a buffer before it looks at the descriptor.
    AddressBeforeDescriptor => [
        "carrick-ladder a_call_with_two_mistakes_hears_of_the_first" says "carrick's answers to",
        "carrick-ladder every_listed_program_ran" says "not as on Linux"];
    /// The bytes of a `write` are fetched from the program twice.
    APieceIsFetchedTwice => ["carrick-ladder on_carrick::a_write_copies_each_piece_once"
        says "copies for a write"];
    /// There is no memory for a page that a program writes from, and it hears that its address is bad.
    NoMemoryIsABadPlace => ["carrick-ladder memory_may_run_out_anywhere"
        says "again at Read: nobody has said that this may come of it"];
    /// The first pages of a write are in, there's no room for the next one, and the program hears only of that. So it writes
    /// all of them again.
    WhatWentInIsForgotten => [
        "carrick-guest-linux calls::a_nonblocking_write_doesnt_wait" says "with room for a page",
        "carrick-ladder a_handler_cuts_a_write_short" says "what the host got with flags 0x0"];
    /// The first pages of a write are in, and a handler cuts the call short. It's made again from the start, so they go in twice.
    WhatWentInGoesInTwice => ["carrick-ladder a_handler_cuts_a_write_short" says "what the host got"];
    /// Each piece of `writev`'s is a write of its own, so others' bytes may come in between.
    EachPieceIsAWrite => ["carrick-guest-linux calls::a_nonblocking_write_doesnt_wait"
        says "with a full stream"];
    /// A program can write to what it has opened only for reading.
    AnyFileIsWritten => ["carrick-guest-linux calls::the_first_mistake_counts" says "Linux's order"];
    /// A writer on standard output asks once whether it may wait, and never hears if another process sets `O_NONBLOCK`
    /// while it sleeps.
    AnOutputWriterAsksOnce => ["carrick-ladder a_sleeping_output_writer_hears_of_its_flag"
        says "one CPU should be at"];
    /// `write` checks the buffer address before rejecting writes to a non-writable file (`/proc`, signalfd, epoll set, pidfd).
    WriteChecksAddressBeforeNonWritable => ["carrick-ladder programs_from_the_manuals" says "proc_stat-writev: not as on Linux"];
}
