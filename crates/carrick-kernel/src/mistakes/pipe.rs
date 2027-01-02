//! What can go wrong in `pipe.rs` and `half.rs`, and who notices.
carrick_wire::mistakes! {
    /// A short write takes the rest of a pipe's last page, and goes on in the next one.
    SmallWritesSplit => ["carrick-guest-linux pipe::tests::a_short_write_goes_in_whole_or_not_at_all" says "and a write of 6"];
    /// A write takes one page more than it needs, and gives it back.
    AWriteTakesASpare => ["carrick-ladder a_pipe_costs_exactly_this" says "100 rounds of pipe on 1 CPUs"];
    /// A short write waits for a free page, although it fits into the last one.
    NobodyGoesPast => ["carrick-guest-linux pipe::tests::a_short_write_goes_past_a_sleeper" says "beside a writer that sleeps"];
    /// Somebody may wait only so long, and stands behind another one. They hear of their time only once they are the first.
    OnlyTheFirstHearsOfItsTime => ["carrick-ladder whoever_stands_behind_hears_of_its_time" says "every CPU is idle"];
    /// A program sends short pieces over a connection, and comes back for that after a pause. Each piece takes a whole page.
    EachPieceHasItsPage => ["carrick-ladder short_pieces_share_a_page" says "both pieces fit into one page"];
    /// A turn has many to tell, and goes on with that before it's over. Everybody else waits for the turn meanwhile.
    TheRestIsToldInTheTurn => ["carrick-ladder the_rest_is_told_without_the_turn" says "the turn isn't free"];
    /// Whoever comes to the front of the line sleeps, and doesn't look whether it can go.
    TheNextOneDoesntLook => ["carrick-ladder whoever_comes_to_the_front_looks" says "every CPU is idle"];
    /// A write puts some pages into the pipe and then fails, and nobody hears of those pages.
    AFaultTellsNobody => ["carrick-ladder a_fault_in_the_middle_wakes_the_reader" says "every CPU is idle"];
    /// A write into the last page fails, and readers get what it should have written.
    HalfAWriteShows => ["carrick-guest-linux pipe::tests::a_copy_that_faults_loses_nothing" says "in the pipe after"];
    /// A write into a new page fails, and the page is in the pipe all the same.
    AFailedWriteLeavesAPage => ["carrick-ladder a_write_that_fails_leaves_an_empty_pipe" says "how a program with a failed write ended"];
    /// A program only looks at what has come, and the next read doesn't find it.
    ALookTakesThem => ["carrick-ladder a_look_leaves_the_bytes" says "the bytes have gone"];
    /// What a reader couldn't take is gone.
    BytesGoBeforeTheCopy => ["carrick-guest-linux pipe::tests::a_copy_that_faults_loses_nothing" says "bytes that nobody got"];
    /// A writer sleeps on in the middle of its bytes although it mustn't wait by now.
    AWriterAsksOnce => ["carrick-ladder a_sleeping_writer_hears_of_its_flag" says "a wait takes them in the order"];
    /// A reader that has waited in vain hears that it would have to wait, because it mustn't by now.
    AReaderAsksAgain => ["carrick-ladder a_sleeping_reader_doesnt_hear_of_its_flag" says "a wait takes them in the order"];
    /// A pipe grows, and a writer that waits for room sleeps on.
    ANewSizeTellsNobody => ["carrick-ladder a_pipe_grows_and_its_writer_goes_on" says "a wait takes them in the order"];
    /// A pipe gets smaller than what is in it, and the last pages are gone.
    ASmallPipeLosesPages => [
        "carrick-ladder a_pipe_has_the_size_that_it_is_given" says "how a program that changes a pipe's size ended",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github"];
    /// Once the last writer has gone, readers don't get what it has written.
    EndBeforeTheBytes => ["carrick-guest-linux pipe::tests::the_end_comes_after_the_bytes" says "before the end",
        "carrick-ladder a_storm_on_one_cpu_and_on_many" says "lines of children: 0",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github",
        "carrick-kernel model::pipes::many::the_last_writer_goes" says "read 1 has 0 bytes: NobodyWrites",
        "carrick-kernel model::pipes::ships::the_last_writer_goes" says "read 1 has 0 bytes: NobodyWrites"];
    /// The last writer goes, and no reader hears of it.
    HangUpTellsNoReader => ["carrick-guest-linux pipe::tests::the_last_writer_goes_as_the_readers_fall_asleep" says "every CPU is idle",
        "carrick-guest-linux pipe::tests::the_last_writer_ends_in_a_child" says "every CPU is idle",
        "carrick-kernel model::pipes::many::the_last_writer_goes" says "a thread sleeps for ever",
        "carrick-kernel model::pipes::ships::the_last_writer_goes" says "a thread sleeps for ever"];
    /// The last reader goes, and no writer hears of it.
    HangUpTellsNoWriter => ["carrick-guest-linux pipe::tests::the_last_reader_goes_as_the_writers_fall_asleep" says "every CPU is idle",
        "carrick-kernel model::pipes::many::the_last_reader_goes" says "a thread sleeps for ever",
        "carrick-kernel model::pipes::ships::the_last_reader_goes" says "a thread sleeps for ever"];
    /// A pipe says of its bytes only how many the first page has. Whoever makes a buffer as large as that reads too little.
    OnlyTheFirstPageIsReady => [
        "carrick-guest-linux files::tests::ioctl_says_what_linux_said" says "how much there is to read",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github"];
    /// A write into a pipe fails at the program's memory, and from then on nobody who only watches hears of bytes that come.
    AWatcherIsBlindAfterAFailedWrite => ["carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github"]
        only_on "x86_64";
    /// A reader that may wait hears that an empty pipe has nothing, and doesn't sleep.
    BlockingReadNeverWaits => ["carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github"]
        only_on "x86_64";
    /// A pipe gets another size, and from then on what is in it counts for nobody.
    ANewSizeCountsForNobody => ["carrick-ladder uses::a_pipe_counts_for_its_container" says "a larger pipe holds the same"];
    /// Whoever goes on after a pause looks before it lines up, like a new one, and takes what somebody in the line waits for.
    WhoGoesOnLooksFirst => ["carrick-ladder a_writer_that_goes_on_lines_up" says "it never fell asleep",
        "carrick-ladder a_reader_that_goes_on_lines_up" says "whose byte it is"];
    /// The rest of a long write goes into the last page after a pause, as if it were a short one of its own.
    WhoGoesOnFillsAPage => ["carrick-ladder a_writer_that_goes_on_lines_up" says "a page for each",
        "carrick-kernel model::pipes::many::a_pause_beside_the_others" says "a byte of each",
        "carrick-kernel model::pipes::ships::a_pause_beside_the_others" says "a byte of each"];
    /// The list of a connection's pages is full and can't grow, and room shows all the same. Whoever waits for room goes round for ever.
    AListThatCantGrowPromisesRoom => ["carrick-ladder a_list_that_cant_grow_has_less_room" says "it has no more than that"];
    /// A connection has room for many pages, and the list of them counts for nobody.
    ALongListCountsForNobody => ["carrick-ladder what_is_on_its_way_counts_for_whoever_sent_it" says "a long list"];
    /// A writer to a full connection wakes for each page that somebody reads.
    AFreePageIsRoom => ["carrick-ladder room_shows_once_a_third_is_free" says "1 of 30 pages are free"];
    /// A writer to a full connection sleeps until all of it is read. The reader waits for more meanwhile.
    OnlyAnEmptyOneHasRoom => ["carrick-ladder room_shows_once_a_third_is_free" says "10 of 30 pages are free"];
    /// Bytes come to a pipe that has some already. Whoever waits for news hears of none.
    MoreBytesAreNoNews => ["carrick-ladder a_pipe_says_how_often_there_was_news" says "somebody writes once more"];
    /// Somebody reads from a pipe that wasn't full, and writers hear that there is room again.
    AnyTurnIsRoom => ["carrick-ladder a_pipe_says_how_often_there_was_news" says "somebody writes"];
    /// Somebody sets how much room a pipe has. It had some before, so nobody hears of it.
    ANewSizeIsNoNews => ["carrick-ladder a_pipe_says_how_often_there_was_news" says "it's larger, and had room"];
    /// The last writer goes. Whoever has heard of all bytes and waits for news sleeps on.
    ThePipesEndIsNoNews => ["carrick-ladder a_pipe_says_how_often_there_was_news" says "nobody writes any more"];
    /// Whoever hears that bytes have come takes the news along. So whoever only watches leaves a reader behind it asleep.
    WhoeverHearsTakesTheNews => ["carrick-kernel model::pipes::many::a_poller_beside_a_reader" says "a thread sleeps for ever"];
    /// A write fills a pipe, and sleeps for a reader. That one stands behind the first who watch, and nobody has looked at it yet.
    TheRestComesAfterTheCall => ["carrick-ladder poll_lists::a_long_write_reaches_a_reader_behind_many" says "a thread sleeps that should have gone on"];
    /// The last writer goes, and many watch the pipe. Only the first few hear of it.
    APipesEndForgetsTheRest => ["carrick-ladder poll_lists::a_closed_pipe_reaches_all_who_watch" says "a thread sleeps that should have gone on",
        "carrick-ladder poll_lists::a_program_ends_and_reaches_all_who_watch" says "a thread sleeps that should have gone on"];
    /// The same, and it's the last reader who goes. Whoever watches the writers' side for an error sleeps on.
    TheLastReaderForgetsTheRest => ["carrick-ladder poll_lists::the_last_reader_goes_and_reaches_all_who_watch" says "a thread sleeps that should have gone on"];
    /// The end of a pipe tells the first few and then a few more, and that's all.
    AnEndHasTwoPortions => ["carrick-ladder poll_lists::a_closed_pipe_reaches_all_who_watch" says "a thread sleeps that should have gone on",
        "carrick-ladder poll_lists::the_last_reader_goes_and_reaches_all_who_watch" says "a thread sleeps that should have gone on"];
    /// A write has put bytes into a pipe, and then comes to a bad address. Only the first few hear of the bytes.
    AnErrorForgetsTheRest => ["carrick-ladder poll_lists::a_write_with_a_bad_end_reaches_a_reader_behind_many" says "a thread sleeps that should have gone on"];
    /// Somebody sleeps at a full pipe with pages that it has filled from a file. They count for nobody.
    PagesInHandCountForNobody => ["carrick-ladder piped::somebody_is_faster_than_a_files_pages" says "a page in somebody's hand counts"];
    /// The last reader goes while somebody fills pages from a file. They go in all the same, and nobody will ever read them.
    PagesInHandAskNobody => ["carrick-ladder piped::the_last_reader_goes_while_pages_are_filled" says "nobody reads any more"];
    /// A page of a file goes into a pipe that has bytes already. Whoever waits for news hears nothing of it.
    AFilesPageIsNoNews => ["carrick-ladder piped::a_files_page_is_news" says "the second page is news too"];
    /// Somebody writes packets, and a read takes them for bytes.
    PacketsAreBytes => ["carrick-ladder a_read_ends_behind_a_packet" says "nothing goes in behind a packet"];
    /// A read takes a packet, and has room for more. It goes on with the next one.
    AReadTakesTwoPackets => ["carrick-ladder a_read_ends_behind_a_packet" says "one read takes one packet"];
    /// A read has no room for all of a packet, and the next one gets the rest.
    TheRestOfAPacketStays => ["carrick-ladder a_read_ends_behind_a_packet" says "what a read has no room for is lost"];
    /// A short write goes in behind a file's bytes, into their page. On Linux that page is the file's.
    AFilesPageGrows => ["carrick-ladder a_short_write_stays_out_of_a_files_page" says "it has a page of its own"];
    /// Bytes go from one pipe into another, and only the first one shows what that has left.
    TheSecondPipeShowsNothing => [
        "carrick-kernel model::pipes::many::a_splice_sleeps_at_a_full_pipe" says "a thread sleeps for ever",
        "carrick-kernel model::pipes::ships::a_splice_sleeps_at_a_full_pipe" says "a thread sleeps for ever"];
    /// A splice has seen bytes, and a reader takes them before it has both turns. It says 0, and a program takes that for the end.
    WhoeverComesTooLateBringsNothing => [
        "carrick-kernel model::pipes::many::a_reader_is_faster_than_a_splice" says "nothing went",
        "carrick-kernel model::pipes::ships::a_reader_is_faster_than_a_splice" says "nothing went"];
    /// The second pipe is full, and a splice looks there again and again.
    ItLooksAgainWithoutASleep => [
        "carrick-kernel model::pipes::many::a_splice_sleeps_at_a_full_pipe" says "exceeded maximum number of branches",
        "carrick-kernel model::pipes::ships::a_splice_sleeps_at_a_full_pipe" says "exceeded maximum number of branches"];
    /// A splice or a tee cuts a packet in two, and its first part is only bytes in the other pipe.
    APartOfAPacketIsBytes => ["carrick-ladder a_part_of_a_packet_is_one" says "what came"];
    /// A page has as many owners as can be counted, and a tee or a splice should share it once more. It says that nothing was there, and goes round and round.
    APageWithAllItsOwnersIsNoReason => ["carrick-ladder a_page_with_all_its_owners_is_an_end" says "nobody else may have it"];
    /// Two pipes share a page, and a short write goes in behind what both of them have.
    ASharedPageGrows => ["carrick-ladder nobody_writes_into_a_shared_page" says "what stayed"];
    /// Somebody waits in `open` for the other side, and one comes there and goes at once. The open sees only that nobody is there.
    AnOpenSeesOnlyWhoStays => [
        "carrick-kernel model::named_pipes::many::somebody_comes_and_goes" says "its open is done, and nobody has come",
        "carrick-kernel model::named_pipes::ships::somebody_comes_and_goes" says "its open is done, and nobody has come"];
    /// An open says that it's there, and only then looks who is. Somebody has heard of it, come and gone in between.
    AnOpenLooksTooLate => [
        "carrick-kernel model::named_pipes::many::somebody_comes_and_goes" says "a thread sleeps for ever",
        "carrick-kernel model::named_pipes::ships::somebody_comes_and_goes" says "a thread sleeps for ever"];
    /// Nobody has written yet, and a reader takes that for a hang-up. So its open doesn't wait either.
    NotYetIsGone => [
        "carrick-kernel model::named_pipes::many::what_each_end_sees" says "no writer has come yet",
        "carrick-kernel model::named_pipes::ships::what_each_end_sees" says "no writer has come yet"];
    /// Two have a pipe open to write, and one of them closes it. Whoever reads hears that nobody writes.
    TheFirstEndIsTheLast => [
        "carrick-kernel model::named_pipes::many::what_each_end_sees" says "one of the two still writes",
        "carrick-kernel model::named_pipes::ships::what_each_end_sees" says "one of the two still writes"];
    /// Somebody opens a pipe, and whoever waits for news hears of bytes that nobody has written.
    AnOpenIsNews => [
        "carrick-kernel model::named_pipes::many::what_each_end_sees" says "no byte has come",
        "carrick-kernel model::named_pipes::ships::what_each_end_sees" says "no byte has come"];
    /// An open waits, and a kill ends that. The pipe takes it for somebody who reads, for ever.
    WhoeverIsCutShortStaysThere => [
        "carrick-kernel model::named_pipes::many::a_kill_beside_the_other_end" says "somebody reads who has gone",
        "carrick-kernel model::named_pipes::ships::a_kill_beside_the_other_end" says "somebody reads who has gone"];
    /// An open that mustn't wait looks whether somebody reads, and looks again for what its end notes. The last reader goes in between.
    AnOpenLooksTwice => ["carrick-kernel model::named_pipes::many::the_last_reader_goes_beside_an_open" says "it was opened because somebody read",
        "carrick-kernel model::named_pipes::ships::the_last_reader_goes_beside_an_open" says "it was opened because somebody read"];
    /// More wait for the other end than one hold looks at. It comes, and the rest of them never hears of that.
    AnOpenForgetsTheRest => ["carrick-kernel model::named_pipes::many::two_wait_for_one_who_comes" says "a thread sleeps for ever",
        "carrick-kernel model::named_pipes::ships::two_wait_for_one_who_comes" says "a thread sleeps for ever"];
    /// Somebody mustn't wait, and nobody reads. It's refused, and for a moment it was there. So another open goes on for nobody.
    ARefusedOpenWasThere => [
        "carrick-kernel model::named_pipes::many::nobody_reads_and_nobody_hears" says "an open hears of a writer that was refused",
        "carrick-kernel model::named_pipes::ships::nobody_reads_and_nobody_hears" says "an open hears of a writer that was refused"];
}
