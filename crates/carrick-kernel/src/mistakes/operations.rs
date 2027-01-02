//! What can go wrong in `operations.rs`, with an operation that goes on after its call has returned, and who notices.
carrick_wire::mistakes! {
    /// A byte comes between the look of the call and the entry. The entry waits for the next one.
    TheEntryDoesntLook => [
        "carrick-kernel model::operations::many::news_before_the_entry" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::news_before_the_entry" says "a thread sleeps for ever"];
    /// Somebody cancels a read that is being done. It has its byte by then, and says that it was cancelled. Or half of a write is in, and nobody hears how much.
    ACancelForgetsTheBytes => [
        "carrick-kernel model::operations::many::a_cancel_beside_the_try" says "a byte is lost, or there twice",
        "carrick-kernel model::operations::ships::a_cancel_beside_the_try" says "a byte is lost, or there twice",
        "carrick-kernel model::operations::many::a_cancel_at_a_drain" says "a byte is lost, or there twice",
        "carrick-kernel model::operations::ships::a_cancel_at_a_drain" says "a byte is lost, or there twice",
        "carrick-kernel model::operations::many::a_cancel_of_half_a_write" says "how much is in",
        "carrick-kernel model::operations::ships::a_cancel_of_half_a_write" says "how much is in",
        "carrick-ladder a_cancel_beside_the_try" says "the program has heard"];
    /// What was cancelled leaves its row, and only the entry is asked anew. The pipe has no news, so the thread sleeps on, and nobody tells the end.
    ACancelIsNoNewsForTheThread => [
        "carrick-kernel model::operations::many::a_cancel_of_half_a_write" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::a_cancel_of_half_a_write" says "a thread sleeps for ever",
        "carrick-ladder two_wait_as_the_last_handle_goes" says "one waits, and no CPU takes the other"];
    /// Two reads stand in a row, and the second one gets the first byte.
    TheSecondIsTriedFirst => [
        "carrick-kernel model::operations::many::two_reads_and_bytes_for_one" says "who has the first",
        "carrick-kernel model::operations::ships::two_reads_and_bytes_for_one" says "who has the first",
        "carrick-ladder an_operation_goes_on_after_its_call" says "the program has heard"];
    /// The first of two reads is done, and nobody asks for the second.
    NobodyAsksForTheNext => [
        "carrick-kernel model::operations::many::two_reads_and_bytes_for_one" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::two_reads_and_bytes_for_one" says "a thread sleeps for ever",
        "carrick-net operations::many::two_want_to_hear_of_one_byte" says "a thread sleeps for ever",
        "carrick-net operations::ships::two_want_to_hear_of_one_byte" says "a thread sleeps for ever",
        "carrick-ladder an_operation_goes_on_after_its_call" says "every thread sleeps, and the row isn't over"];
    /// The first try of a call is enough. Meanwhile another one has lined up behind it, and nobody asks for that.
    TheCallForgetsTheNext => [
        "carrick-kernel model::operations::many::a_second_one_beside_the_first_try" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::a_second_one_beside_the_first_try" says "a thread sleeps for ever"];
    /// The last handle goes, and the side stays open for as long as an operation is there.
    AnOperationKeepsTheEndOpen => [
        "carrick-kernel model::operations::many::the_last_handle_beside_the_try_once" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::the_last_handle_beside_the_try_once" says "a thread sleeps for ever"];
    /// The last handle goes beside a try, and closes the side at once. The bytes of the try come after that.
    TheEndComesBeforeTheLastBytes => [
        "carrick-kernel model::operations::many::the_last_handle_beside_the_try_once" says "bytes come after the end",
        "carrick-kernel model::operations::ships::the_last_handle_beside_the_try_once" says "bytes come after the end",
        "carrick-ladder the_last_handle_beside_the_try" says "the end comes before the last bytes",
        "carrick-ladder the_last_handle_beside_a_first_try" says "the end comes before the last bytes"];
    /// The last handle goes, and the program keeps its row there. With it stays the pipe, for each one that the program has ever had.
    ARowOutlivesItsSide => [
        "carrick-kernel model::operations::many::two_wait_as_the_last_handle_goes" says "a row stays, and its side has gone",
        "carrick-kernel model::operations::ships::two_wait_as_the_last_handle_goes" says "a row stays, and its side has gone",
        "carrick-kernel model::operations::many::a_call_behind_the_last_handle_once" says "a row stays, and its side has gone",
        "carrick-kernel model::operations::ships::a_call_behind_the_last_handle_once" says "a row stays, and its side has gone",
        "carrick-ladder two_wait_as_the_last_handle_goes" says "a row stays, and its side has gone",
        "carrick-ladder operations_come_and_go_2000_times" says "frames, pieces and stacks that are out"];
    /// Two operations are over at once. The hidden thread tells the first, and nobody asks for the second.
    TheSecondEndIsForgotten => [
        "carrick-kernel model::operations::many::two_wait_as_the_last_handle_goes" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::two_wait_as_the_last_handle_goes" says "a thread sleeps for ever",
        "carrick-ladder two_wait_as_the_last_handle_goes" says "every thread sleeps, and the row isn't over"];
    /// Two programs try at one side as the last handle goes. Whoever is through first closes it, and looks only at its own row.
    EachProgramClosesForItself => [
        "carrick-kernel model::operations::many::one_side_in_two_programs" says "bytes come after the end",
        "carrick-kernel model::operations::ships::one_side_in_two_programs" says "bytes come after the end",
        "carrick-ladder two_programs_at_one_side" says "the end comes before the last bytes"];
    /// The program goes, and its hidden thread tells the ends of all that is left.
    ItTellsAfterTheEnd => [
        "carrick-kernel model::operations::many::the_program_ends_beside_the_copy" says "a program that has ended hears of an operation",
        "carrick-kernel model::operations::ships::the_program_ends_beside_the_copy" says "a program that has ended hears of an operation",
        "carrick-kernel model::operations::many::the_program_ends_as_a_page_is_awaited" says "a program that has ended hears of an operation",
        "carrick-kernel model::operations::ships::the_program_ends_as_a_page_is_awaited" says "a program that has ended hears of an operation",
        "carrick-ladder the_program_ends_beside_the_copy" says "a program that has ended hears of an operation"];
    /// An operation waits, and has no count on the place where its end is told.
    ThePlaceIsLetGoTooSoon => [
        "carrick-kernel model::operations::many::the_place_goes_first_once" says "so many ends has the place heard",
        "carrick-kernel model::operations::ships::the_place_goes_first_once" says "so many ends has the place heard",
        "carrick-ladder an_operation_goes_on_after_its_call" says "every thread sleeps, and the row isn't over"];
    /// A write goes on after its first page, and gets in the line of the pipe for that. Whoever is first there sleeps for long.
    TheThreadGetsInLine => [
        "carrick-kernel model::operations::many::a_blocked_writer_and_a_second_pipe" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::a_blocked_writer_and_a_second_pipe" says "a thread sleeps for ever"];
    /// A call tries before its operation stands in the row. Half of it is in, and another one of the program comes first.
    TheFirstTryHasNoPlace => [
        "carrick-kernel model::operations::many::a_long_write_and_another_one" says "one write is in the middle of another",
        "carrick-kernel model::operations::ships::a_long_write_and_another_one" says "one write is in the middle of another"];
    /// Somebody else has been faster, so the thread has found nothing. It asks for nothing more.
    TheFasterOneIsForgotten => [
        "carrick-kernel model::operations::many::a_blocked_reader_at_the_same_pipe" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::a_blocked_reader_at_the_same_pipe" says "a thread sleeps for ever",
        "carrick-ladder somebody_else_is_faster" says "every thread sleeps, and the row isn't over"];
    /// The hidden thread has let go of everything, and a call that began before that brings one more operation.
    ALateOneIsntRefused => [
        "carrick-kernel model::operations::many::a_call_beside_the_way_out" says "an operation stays, and its program has gone",
        "carrick-kernel model::operations::ships::a_call_beside_the_way_out" says "an operation stays, and its program has gone",
        "carrick-ladder a_call_beside_the_way_out" says "one waits, and no CPU takes the other"];
    /// The program ends beside the first try of a call, and its hidden thread takes that operation away too.
    TheThreadTakesWhatACallTries => [
        "carrick-kernel model::operations::many::the_program_ends_beside_a_first_try" says "whoever is being done stays in the row",
        "carrick-kernel model::operations::ships::the_program_ends_beside_a_first_try" says "whoever is being done stays in the row"];
    /// The program ends beside the first try of a call, and the call tells the end all the same.
    TheCallTellsAfterTheEnd => [
        "carrick-kernel model::operations::many::the_program_ends_beside_a_first_try" says "a program that has ended hears of an operation",
        "carrick-kernel model::operations::ships::the_program_ends_beside_a_first_try" says "a program that has ended hears of an operation",
        "carrick-ladder the_program_ends_beside_a_first_try" says "a program that has ended hears of an operation"];
    /// The thread takes an entry whose first operation a call is just trying, and tries it too.
    TheThreadTriesWhatACallTries => [
        "carrick-kernel model::operations::many::a_call_tries_and_the_thread_comes" says "whoever has tried gives back what the operation asks for",
        "carrick-kernel model::operations::ships::a_call_tries_and_the_thread_comes" says "whoever has tried gives back what the operation asks for"];
    /// A row is in the program's list before its entry is in the lookout. Another thread finds it there, and asks for an entry that nobody knows.
    TheRowIsThereBeforeItsEntry => [
        "carrick-kernel model::operations::many::two_first_reads_at_one_side" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::two_first_reads_at_one_side" says "a thread sleeps for ever"];
    /// A write goes on in the middle of its second piece, and gives the first one again.
    ATryBeginsWithTheFirstPiece => ["carrick-ladder a_write_goes_on_inside_of_a_piece" says "the bytes come in their order"];
    /// An operation may have any number of pieces.
    PiecesWithoutEnd => ["carrick-ladder an_operation_has_so_many_pieces" says "one too many"];
    /// A program brings lists with room for a thousand pieces and one piece in each. They count as if they were as short as that.
    AnEmptyListCountsForNothing => ["carrick-ladder a_list_counts_with_all_its_room" says "a list with one piece in it"];
    /// Operations take the kernel's memory, and the container never pays for it.
    AnOperationCountsForNobody => ["carrick-ladder a_program_has_so_many_operations" says "one counts"];
    /// The last handle goes, and everybody else waits until all that waited there is over.
    TheLastHandleEndsAllAtOnce => ["carrick-ladder a_hold_is_short_with_as_many_as_there_may_be" says "the last handle goes"];
    /// The same as the program ends.
    AllOperationsGoAtOnce => ["carrick-ladder a_hold_is_short_with_as_many_as_there_may_be" says "the program ends"];
    /// A program's operations are made, and there is no memory for the hidden thread. Nobody sees them, and they stay.
    TheOneThatNobodySeesStays => ["carrick-ladder a_first_operation_without_memory_never_was" says "never came back"];
    /// A read of 0 bytes is over before a byte is there. A program that waits so asks again and again.
    AReadOfNothingIsOverAtOnce => [
        "carrick-kernel model::operations::many::a_read_of_nothing" says "a read of nothing is over, and nothing is there",
        "carrick-kernel model::operations::ships::a_read_of_nothing" says "a read of nothing is over, and nothing is there",
        "carrick-ladder a_read_of_nothing_waits_for_a_byte" says "the program has heard"];
    /// The last handle goes, and whoever waited there hears that somebody has cancelled it.
    TheLastHandleSaysCancelled => [
        "carrick-ladder half_a_write_says_what_ended_it" says "what ended half a write",
        "carrick-ladder two_wait_as_the_last_handle_goes" says "the program has heard"];
    /// The last handle goes as an accept is being tried. The program hears that it listens no more, and it has never said so.
    TheLastHandleEndsTheSideFirst => [
        "carrick-net operations::many::the_last_handle_beside_a_try_to_accept" says "how it ended",
        "carrick-net operations::ships::the_last_handle_beside_a_try_to_accept" says "how it ended"];
    /// A program ends while its operation is being tried, and that counts as an address that isn't there. The thread goes on trying others.
    AKilledTryHasFailed => ["carrick-kernel operations::pipes::tests::each_end_of_a_try_keeps_its_meaning" says "TimedOut"];
    /// There is no memory for a page of the pipe, and the program hears that its own address is wrong.
    NoMemoryIsABadAddress => ["carrick-kernel operations::pipes::tests::each_end_of_a_try_keeps_its_meaning" says "NoPage"];
    /// Half of a write is in as it's over, and its program hears that all is done.
    AHalfWriteSaysDone => [
        "carrick-ladder half_a_write_says_what_ended_it" says "what ended half a write",
        "carrick-kernel model::operations::many::a_cancel_of_half_a_write" says "how much is in",
        "carrick-kernel model::operations::ships::a_cancel_of_half_a_write" says "how much is in"];
    /// A program goes beside its own try. That says as it ends that the last handle has gone, and another program still has one.
    AGoingProgramCutsOff => [
        "carrick-net operations::many::a_program_goes_beside_its_try" says "another program had it still",
        "carrick-net operations::ships::a_program_goes_beside_its_try" says "another program had it still"];
    /// Somebody calls off an operation as its program ends. The hidden thread has let go of all ends by then, and one more comes.
    AnEndOutlivesItsProgram => [
        "carrick-kernel model::operations::many::a_cancel_at_a_drain_beside_the_way_out" says "an operation stays, and its program has gone",
        "carrick-kernel model::operations::ships::a_cancel_at_a_drain_beside_the_way_out" says "an operation stays, and its program has gone"];
}
