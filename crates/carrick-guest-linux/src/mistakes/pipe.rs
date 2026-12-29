//! What can go wrong in `pipe.rs`, and who notices.
carrick_wire::mistakes! {
    /// A short write takes the rest of a pipe's last page, and goes on in the next one.
    SmallWritesSplit => ["carrick-guest-linux pipe::tests::a_short_write_goes_in_whole_or_not_at_all" says "and a write of 6"];
    /// A write takes one page more than it needs, and gives it back.
    AWriteTakesASpare => ["carrick-ladder a_pipe_costs_exactly_this" says "100 rounds of pipe on 1 CPUs"];
    /// With more than one CPU, whoever writes to a pipe is queued four times for nothing. A byte there and back takes at most six turns
    /// there, and maybe none, so seven more always show. It has two writes, so this makes eight.
    AByteTakesFourMore => ["carrick-ladder a_pipe_costs_exactly_this"
        says "in the machine's whole life, and 1207 are the most"];
    /// A short write waits for a free page, although it fits into the last one.
    NobodyGoesPast => ["carrick-guest-linux pipe::tests::a_short_write_goes_past_a_sleeper" says "beside a writer that sleeps"];
    /// Whoever comes to the front of the line sleeps, and doesn't look whether it can go.
    TheNextOneDoesntLook => ["carrick-guest-linux pipe::tests::whoever_comes_to_the_front_looks" says "every CPU is idle"];
    /// A write puts some pages into the pipe and then fails, and nobody hears of those pages.
    AFaultTellsNobody => ["carrick-guest-linux pipe::tests::a_fault_in_the_middle_wakes_the_reader" says "every CPU is idle"];
    /// A write into the last page fails, and readers get what it should have written.
    HalfAWriteShows => ["carrick-guest-linux pipe::tests::a_copy_that_faults_loses_nothing" says "in the pipe after"];
    /// A write into a new page fails, and the page is in the pipe all the same.
    AFailedWriteLeavesAPage => ["carrick-ladder a_write_that_fails_leaves_an_empty_pipe" says "how a program with a failed write ended"];
    /// What a reader couldn't take is gone.
    BytesGoBeforeTheCopy => ["carrick-guest-linux pipe::tests::a_copy_that_faults_loses_nothing" says "bytes that nobody got"];
    /// The program has no memory for its own buffer, and hears a count instead of ending.
    ACountHidesTheEnd => ["carrick-guest-linux pipe::tests::no_memory_for_a_page_of_the_program" says "left: Bytes(4096)"];
    /// Nobody reads a pipe any more, and a writer has some bytes in it already. It hears their count and no SIGPIPE.
    ACountHidesABrokenPipe => ["carrick-ladder a_writer_hears_how_much_went_in" says "it holds SIGPIPE back"];
    /// A long write has breathed and stands in line again, and there it hears no signal.
    WhoGoesOnIsDeaf => ["carrick-ladder a_signal_after_a_breath" says "how the parent ended"];
    /// `pipe2` hears that its ends mustn't wait, and forgets it.
    PipeForgetsItsFlags => [
        "carrick-ladder one_read_fills_many_buffers" says "how one process with both ends of a pipe ended",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "linux"];
    /// `pipe` marks both ends close-on-exec.
    PipeMarksItsEnds => [
        "carrick-ladder pipe_makes_plain_ends" says "how a program with a plain pipe ended",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "linux"];
    /// `O_NONBLOCK` goes to the reading end only.
    AWriterForgetsItsFlags => [
        "carrick-ladder one_read_fills_many_buffers" says "how one process with both ends of a pipe ended",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "linux"];
    /// A program asks for a pipe of packets, gets an ordinary one, and nobody counts it.
    PacketsAreBytes => ["carrick-ladder what_a_pipe_cant_do_is_counted" says "a pipe of packets"];
    /// A writer sleeps on in the middle of its bytes although its end has `O_NONBLOCK` by now.
    AWriterAsksOnce => ["carrick-ladder a_sleeping_writer_hears_of_its_flag" says "a wait takes them in the order"];
    /// After a breath a write looks before it lines up, like a new one, and takes the page that somebody in the line needs.
    ABreathGoesPast => ["carrick-ladder who_breathes_goes_behind_the_others" says "a wait takes them in the order"];
    /// A reader that has waited in vain hears EAGAIN, because its end has `O_NONBLOCK` by now.
    AReaderAsksAgain => ["carrick-ladder a_sleeping_reader_doesnt_hear_of_its_flag" says "a wait takes them in the order"];
    /// A pipe grows, and a writer that waits for room sleeps on.
    ANewSizeTellsNobody => ["carrick-ladder a_pipe_grows_and_its_writer_goes_on" says "a wait takes them in the order"];
    /// A pipe gets smaller than what is in it, and the last pages are gone.
    ASmallPipeLosesPages => [
        "carrick-ladder a_pipe_has_the_size_that_it_is_given" says "how a program that changes a pipe's size ended",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "linux"];
    /// Once the last writer has gone, readers don't get what it has written.
    EndBeforeTheBytes => ["carrick-guest-linux pipe::tests::the_end_comes_after_the_bytes" says "before the end",
        "carrick-ladder a_storm_on_one_cpu_and_on_many" says "lines of children: 0",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "linux",
        "carrick-guest-linux pipe::many::the_last_writer_goes" says "read 1 has 0 bytes: Done",
        "carrick-guest-linux pipe::ships::the_last_writer_goes" says "read 1 has 0 bytes: Done"];
    /// The last writer goes, and no reader hears of it.
    HangUpTellsNoReader => ["carrick-guest-linux pipe::tests::the_last_writer_goes_as_the_readers_fall_asleep" says "every CPU is idle",
        "carrick-guest-linux pipe::tests::the_last_writer_ends_in_a_child" says "every CPU is idle",
        "carrick-guest-linux pipe::many::the_last_writer_goes" says "a thread sleeps for ever",
        "carrick-guest-linux pipe::ships::the_last_writer_goes" says "a thread sleeps for ever"];
    /// The last reader goes, and no writer hears of it.
    HangUpTellsNoWriter => ["carrick-guest-linux pipe::tests::the_last_reader_goes_as_the_writers_fall_asleep" says "every CPU is idle",
        "carrick-guest-linux pipe::many::the_last_reader_goes" says "a thread sleeps for ever",
        "carrick-guest-linux pipe::ships::the_last_reader_goes" says "a thread sleeps for ever"];
    /// A `poll` asks for nothing, so only the end is news for it. It hears of the first byte.
    APollForTheEndHearsOfBytes => [
        "carrick-guest-linux pipe::tests::what_comes_as_a_poller_falls_asleep" says "for which nobody asks",
        "carrick-ladder polls::a_poll_sleeps_until_something_comes" says "nobody asks for bytes, and the last writer goes"];
    /// Whoever polls has a place in the line. Those behind it wait until it goes, though there is something for them.
    APollStandsInLine => ["carrick-ladder polls::whoever_polls_holds_nobody_up" says "nobody has come to place 3",
        "carrick-guest-linux pipe::many::a_watcher_beside_a_reader" says "a thread sleeps for ever",
        "carrick-guest-linux pipe::ships::a_watcher_beside_a_reader" says "a thread sleeps for ever"];
    /// `FIONREAD` counts only what the first page of a pipe has. Whoever makes a buffer as large as that reads too little.
    OnlyTheFirstPageIsReady => [
        "carrick-guest-linux files::tests::ioctl_says_what_linux_said" says "how much there is to read",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "linux"];
    /// After a `write` to a pipe fails with EFAULT, `poll` never reports the pipe readable again, even after bytes are written.
    PollBlindAfterFailedWrite => ["carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch"] only_on "x86_64";
    /// A blocking `read` of an empty pipe answers EAGAIN instead of waiting.
    BlockingReadNeverWaits => ["carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch"] only_on "x86_64";
    /// `poll` hides readable bytes once the last writer has closed (reports only POLLHUP).
    PollHidesBytesAfterHangUp => ["carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch"] only_on "x86_64";
    /// A program makes a pipe, and what is in it counts for no container.
    APipeCountsForNobody => ["carrick-ladder uses::a_pipe_counts_for_its_container" says "two pages are in a pipe"];
    /// A pipe gets another size, and from then on what is in it counts for nobody.
    ANewSizeCountsForNobody => ["carrick-ladder uses::a_pipe_counts_for_its_container" says "a larger pipe holds the same"];
}
