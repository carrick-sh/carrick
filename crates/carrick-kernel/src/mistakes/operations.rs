//! What can go wrong in `model/operations.rs`, an operation that goes on after its call has returned, and who notices.
carrick_wire::mistakes! {
    /// A byte comes between the look of the call and the entry. The entry waits for the next one.
    TheEntryDoesntLook => [
        "carrick-kernel model::operations::many::news_before_the_entry" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::news_before_the_entry" says "a thread sleeps for ever"];
    /// Somebody cancels a read that is being done. It has its byte by then, and says that it was cancelled. Or half of a write is in, and nobody hears how much.
    ACancelForgetsTheBytes => [
        "carrick-kernel model::operations::many::a_cancel_beside_the_try" says "a byte is lost, or there twice",
        "carrick-kernel model::operations::ships::a_cancel_beside_the_try" says "a byte is lost, or there twice",
        "carrick-kernel model::operations::many::a_cancel_of_half_a_write" says "how much is in",
        "carrick-kernel model::operations::ships::a_cancel_of_half_a_write" says "how much is in"];
    /// What was cancelled leaves its row, and only the entry is asked anew. The pipe has no news, so the thread sleeps on, and nobody tells the end.
    ACancelIsNoNewsForTheThread => [
        "carrick-kernel model::operations::many::a_cancel_of_half_a_write" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::a_cancel_of_half_a_write" says "a thread sleeps for ever"];
    /// Two reads stand in a row, and the second one gets the first byte.
    TheSecondIsTriedFirst => [
        "carrick-kernel model::operations::many::two_reads_and_bytes_for_one" says "who has the first",
        "carrick-kernel model::operations::ships::two_reads_and_bytes_for_one" says "who has the first"];
    /// The first of two reads is done, and nobody asks for the second.
    NobodyAsksForTheNext => [
        "carrick-kernel model::operations::many::two_reads_and_bytes_for_one" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::two_reads_and_bytes_for_one" says "a thread sleeps for ever"];
    /// The first try of a call is enough. Meanwhile another one has lined up behind it, and nobody asks for that.
    TheCallForgetsTheNext => [
        "carrick-kernel model::operations::many::a_second_one_beside_the_first_try" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::a_second_one_beside_the_first_try" says "a thread sleeps for ever"];
    /// The last handle goes, and the side stays open for as long as an operation is there.
    AnOperationKeepsTheEndOpen => [
        "carrick-kernel model::operations::many::the_last_handle_beside_the_try" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::the_last_handle_beside_the_try" says "a thread sleeps for ever"];
    /// The last handle goes beside a try, and closes the side at once. The bytes of the try come after that.
    TheEndComesBeforeTheLastBytes => [
        "carrick-kernel model::operations::many::the_last_handle_beside_the_try" says "bytes come after the end",
        "carrick-kernel model::operations::ships::the_last_handle_beside_the_try" says "bytes come after the end"];
    /// The last handle goes, and the program keeps its row there. With it stays the pipe, for each one that the program has ever had.
    ARowOutlivesItsSide => [
        "carrick-kernel model::operations::many::two_wait_as_the_last_handle_goes" says "a row stays, and its side has gone",
        "carrick-kernel model::operations::ships::two_wait_as_the_last_handle_goes" says "a row stays, and its side has gone"];
    /// Two operations are over at once. The hidden thread tells the first, and nobody asks for the second.
    TheSecondEndIsForgotten => [
        "carrick-kernel model::operations::many::two_wait_as_the_last_handle_goes" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::two_wait_as_the_last_handle_goes" says "a thread sleeps for ever"];
    /// Two programs try at one side as the last handle goes. Whoever is through first closes it, and looks only at its own row.
    EachProgramClosesForItself => [
        "carrick-kernel model::operations::many::one_side_in_two_programs" says "bytes come after the end",
        "carrick-kernel model::operations::ships::one_side_in_two_programs" says "bytes come after the end"];
    /// The hidden thread counts like any other. So the last thread of the program is never the last one that stays.
    TheThreadIsAmongThoseThatStay => [
        "carrick-kernel model::operations::many::the_program_ends_beside_the_copy" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::the_program_ends_beside_the_copy" says "a thread sleeps for ever",
        "carrick-kernel model::operations::many::the_program_ends_as_a_page_is_awaited" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::the_program_ends_as_a_page_is_awaited" says "a thread sleeps for ever"];
    /// The program goes, and its hidden thread tells the ends of all that is left.
    ItTellsAfterTheEnd => [
        "carrick-kernel model::operations::many::the_program_ends_beside_the_copy" says "a program that has ended hears of an operation",
        "carrick-kernel model::operations::ships::the_program_ends_beside_the_copy" says "a program that has ended hears of an operation",
        "carrick-kernel model::operations::many::the_program_ends_as_a_page_is_awaited" says "a program that has ended hears of an operation",
        "carrick-kernel model::operations::ships::the_program_ends_as_a_page_is_awaited" says "a program that has ended hears of an operation"];
    /// An operation waits, and has no count on the place where its end is told.
    ThePlaceIsLetGoTooSoon => [
        "carrick-kernel model::operations::many::the_place_goes_first" says "so many ends has the place heard",
        "carrick-kernel model::operations::ships::the_place_goes_first" says "so many ends has the place heard"];
    /// Two threads have the first operation at once. Neither looks again in the hold that puts its hidden thread there.
    BothMakeAThread => [
        "carrick-kernel model::operations::many::two_first_ones_at_once" says "so many hidden threads has one program",
        "carrick-kernel model::operations::ships::two_first_ones_at_once" says "so many hidden threads has one program"];
    /// A write goes on after its first page, and gets in the line of the pipe for that. Whoever is first there sleeps for long.
    TheThreadGetsInLine => [
        "carrick-kernel model::operations::many::a_blocked_writer_and_a_second_pipe" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::a_blocked_writer_and_a_second_pipe" says "a thread sleeps for ever"];
    /// A call tries before its operation stands in the row. Half of it is in, and another one of the program comes first.
    TheFirstTryHasNoPlace => [
        "carrick-kernel model::operations::many::a_long_write_and_another_one" says "one write is in the middle of another",
        "carrick-kernel model::operations::ships::a_long_write_and_another_one" says "one write is in the middle of another"];
    /// The last thread of the program goes, and its hidden one sleeps on.
    NobodyTellsTheHiddenOne => [
        "carrick-kernel model::operations::many::the_last_thread_goes_as_it_sleeps" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::the_last_thread_goes_as_it_sleeps" says "a thread sleeps for ever"];
    /// The hidden thread ends the process as it leaves. Its program only becomes another one.
    TheHiddenOneCallsEnd => [
        "carrick-kernel model::operations::many::an_exec_and_a_new_first_one" says "it wants to be alone, and nobody ends it",
        "carrick-kernel model::operations::ships::an_exec_and_a_new_first_one" says "it wants to be alone, and nobody ends it"];
    /// The hidden thread says that it goes, as a thread of the program does.
    TheHiddenOneGoesLikeAnyThread => [
        "carrick-kernel model::operations::many::the_last_thread_goes_as_it_sleeps" says "LEAVE: more threads go than have come",
        "carrick-kernel model::operations::ships::the_last_thread_goes_as_it_sleeps" says "LEAVE: more threads go than have come",
        "carrick-kernel model::operations::many::the_last_thread_goes_and_a_kill_comes" says "LEAVE: more threads go than have come",
        "carrick-kernel model::operations::ships::the_last_thread_goes_and_a_kill_comes" says "LEAVE: more threads go than have come"];
    /// The hidden thread leaves, and its place in the record of the process still names it. The next program finds it there.
    TheOldPlaceStays => [
        "carrick-kernel model::operations::many::an_exec_and_a_new_first_one" says "the place names a thread that has gone",
        "carrick-kernel model::operations::ships::an_exec_and_a_new_first_one" says "the place names a thread that has gone"];
    /// Somebody else has been faster, so the thread has found nothing. It asks for nothing more.
    TheFasterOneIsForgotten => [
        "carrick-kernel model::operations::many::a_blocked_reader_at_the_same_pipe" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::a_blocked_reader_at_the_same_pipe" says "a thread sleeps for ever"];
    /// The hidden thread has let go of everything, and a call that began before that brings one more operation.
    ALateOneIsntRefused => [
        "carrick-kernel model::operations::many::a_call_beside_the_way_out" says "an operation stays, and its program has gone",
        "carrick-kernel model::operations::ships::a_call_beside_the_way_out" says "an operation stays, and its program has gone"];
    /// The program ends beside the first try of a call, and its hidden thread takes that operation away too.
    TheThreadTakesWhatACallTries => [
        "carrick-kernel model::operations::many::the_program_ends_beside_a_first_try" says "whoever is being done stays in the row",
        "carrick-kernel model::operations::ships::the_program_ends_beside_a_first_try" says "whoever is being done stays in the row"];
    /// The program ends beside the first try of a call, and the call tells the end all the same.
    TheCallTellsAfterTheEnd => [
        "carrick-kernel model::operations::many::the_program_ends_beside_a_first_try" says "a program that has ended hears of an operation",
        "carrick-kernel model::operations::ships::the_program_ends_beside_a_first_try" says "a program that has ended hears of an operation"];
    /// The thread takes an entry whose first operation a call is just trying, and tries it too.
    TheThreadTriesWhatACallTries => [
        "carrick-kernel model::operations::many::a_call_tries_and_the_thread_comes" says "whoever is being done stays in the row",
        "carrick-kernel model::operations::ships::a_call_tries_and_the_thread_comes" says "whoever is being done stays in the row"];
    /// A row is in the program's list before its entry is in the lookout. Another thread finds it there, and asks for an entry that nobody knows.
    TheRowIsThereBeforeItsEntry => [
        "carrick-kernel model::operations::many::two_first_reads_at_one_side" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::two_first_reads_at_one_side" says "a thread sleeps for ever"];
}
