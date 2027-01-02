//! What can go wrong in `pipe.rs`, and who notices.
carrick_wire::mistakes! {
    /// An open file has both ends of a pipe with a name, and only one of them is looked at.
    OnlyOneEndIsPolled => ["carrick-guest-linux open::tests::a_pipe_with_a_name_has_the_ends_that_it_was_opened_for" says "an empty one: to write"];
    /// With more than one CPU, whoever writes to a pipe is queued four times for nothing. A byte there and back takes at most six turns
    /// there, and maybe none, so seven more always show. It has two writes, so this makes eight.
    AByteTakesFourMore => ["carrick-ladder a_pipe_costs_exactly_this"
        says "in the machine's whole life, and 1210 are the most"];
    /// The program has no memory for its own buffer, and hears a count instead of ending.
    ACountHidesTheEnd => ["carrick-guest-linux pipe::tests::no_memory_for_a_page_of_the_program" says "left: Bytes(4096)"];
    /// Nobody reads a pipe any more, and a writer has some bytes in it already. It hears their count and no SIGPIPE.
    ACountHidesABrokenPipe => ["carrick-ladder a_writer_hears_how_much_went_in" says "it holds SIGPIPE back"];
    /// A long write has breathed and stands in line again, and there it hears no signal.
    WhoGoesOnIsDeaf => ["carrick-ladder a_signal_after_a_breath" says "how the parent ended"];
    /// `pipe2` hears that its ends mustn't wait, and forgets it.
    PipeForgetsItsFlags => [
        "carrick-ladder one_read_fills_many_buffers" says "how one process with both ends of a pipe ended",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github"];
    /// `pipe` marks both ends close-on-exec.
    PipeMarksItsEnds => [
        "carrick-ladder pipe_makes_plain_ends" says "how a program with a plain pipe ended",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github"];
    /// `O_NONBLOCK` goes to the reading end only.
    AWriterForgetsItsFlags => [
        "carrick-ladder one_read_fills_many_buffers" says "how one process with both ends of a pipe ended",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github"];
    /// The reading end of a pipe of packets says `O_DIRECT` too. On Linux only the writing end does.
    BothEndsSayPackets => ["carrick-ladder a_pipe_of_packets" says "how a program with a pipe of packets ended"];
    /// A program wants to write packets into a pipe that it has, and hears that nobody has written that.
    APipeTakesNoPackets => ["carrick-ladder a_pipe_of_packets" says "how a program with a pipe of packets ended"];
    /// A program asks for a pipe of packets, and what it writes is bytes.
    AWriteForgetsItsPackets => ["carrick-ladder a_pipe_of_packets" says "how a program with a pipe of packets ended"];
    /// After a breath a write looks before it lines up, like a new one, and takes the page that somebody in the line needs.
    ABreathGoesPast => ["carrick-ladder who_breathes_goes_behind_the_others" says "a wait takes them in the order"];
    /// A `poll` asks for nothing, so only the end is news for it. It hears of the first byte.
    APollForTheEndHearsOfBytes => ["carrick-guest-linux pipe::tests::what_comes_as_a_poller_falls_asleep"
        says "for which nobody asks"];
    /// `poll` hides readable bytes once the last writer has closed (reports only POLLHUP).
    PollHidesBytesAfterHangUp => ["carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github"]
        only_on "x86_64";
    /// A program makes a pipe, and what is in it counts for no container.
    APipeCountsForNobody => ["carrick-ladder uses::a_pipe_counts_for_its_container" says "two pages are in a pipe"];
}
