//! What can go wrong in `model/cuts.rs`, a sketch of a file in memory that gets shorter, and who notices.
carrick_wire::mistakes! {
    /// A write makes the file longer, and then brings the bytes.
    TheLengthComesFirst => [
        "carrick-kernel model::cuts::many::a_read_beside_a_write_at_the_end" says "the file is longer, and what is new isn't there",
        "carrick-kernel model::cuts::ships::a_read_beside_a_write_at_the_end" says "the file is longer, and what is new isn't there"];
    /// A write at the end asks where that is, and then waits for its turn.
    TheEndIsFoundBeforeTheTurn => [
        "carrick-kernel model::cuts::many::two_writes_at_the_end" says "one of the two is lost",
        "carrick-kernel model::cuts::ships::two_writes_at_the_end" says "one of the two is lost"];
    /// A personality hears whether the file is mapped, and the cut comes in a later hold.
    TheLookComesBefore => [
        "carrick-kernel model::cuts::many::a_new_mapping_beside_a_cut_that_may_be_refused" says "it's cut, and somebody has it mapped",
        "carrick-kernel model::cuts::ships::a_new_mapping_beside_a_cut_that_may_be_refused" says "it's cut, and somebody has it mapped"];
    /// A cut takes the pages out of the file, and goes to no memory.
    ACutStaysInTheFile => [
        "carrick-kernel model::cuts::many::a_touch_beside_a_cut" says "somebody uses a page that has gone",
        "carrick-kernel model::cuts::ships::a_touch_beside_a_cut" says "somebody uses a page that has gone",
        "carrick-kernel model::cuts::many::a_move_beside_a_cut" says "a program finds what was cut",
        "carrick-kernel model::cuts::ships::a_move_beside_a_cut" says "a program finds what was cut"];
    /// A cut lets go of the pages, and then goes to the memories that still have entries for them.
    ThePagesGoBeforeTheFlush => [
        "carrick-kernel model::cuts::many::a_touch_beside_a_cut" says "somebody uses a page that has gone",
        "carrick-kernel model::cuts::ships::a_touch_beside_a_cut" says "somebody uses a page that has gone"];
    /// A touch brings the page beside it too, also from behind the end.
    ANeighbourDoesntAsk => [
        "carrick-kernel model::cuts::many::a_neighbour_beside_a_cut" says "somebody uses a page that has gone",
        "carrick-kernel model::cuts::ships::a_neighbour_beside_a_cut" says "somebody uses a page that has gone"];
    /// A cut gives back its turn once the pages are out of the file. Somebody makes the file longer, and an old entry still shows an old page.
    TheTurnGoesBeforeTheFlush => [
        "carrick-kernel model::cuts::many::somebody_makes_it_longer_after_a_cut" says "a program finds what was cut",
        "carrick-kernel model::cuts::ships::somebody_makes_it_longer_after_a_cut" says "a program finds what was cut"];
    /// Whoever takes a mapping away lets go of the file, and then flushes.
    AFileGoesBeforeTheFlush => [
        "carrick-kernel model::cuts::many::the_last_mapping_goes_beside_a_touch" says "somebody uses a page that has gone",
        "carrick-kernel model::cuts::ships::the_last_mapping_goes_beside_a_touch" says "somebody uses a page that has gone",
        "carrick-kernel model::cuts::many::the_last_mapping_goes_beside_a_cut" says "somebody uses a page that has gone",
        "carrick-kernel model::cuts::ships::the_last_mapping_goes_beside_a_cut" says "somebody uses a page that has gone"];
    /// A thread that ends lets go of its memory's files, and another one still runs there.
    AnEndForgetsWhoIsThere => [
        "carrick-kernel model::cuts::many::a_program_ends_beside_a_touch" says "it still runs, and its files have gone",
        "carrick-kernel model::cuts::ships::a_program_ends_beside_a_touch" says "it still runs, and its files have gone"];
    /// A cut goes over a memory without its `change`. A move brings a copy to where it has been already.
    TheWalkLetsAMovePass => [
        "carrick-kernel model::cuts::many::a_move_beside_a_cut" says "a program finds what was cut",
        "carrick-kernel model::cuts::ships::a_move_beside_a_cut" says "a program finds what was cut"];
    /// A touch asks the file, and the entry goes in with the next hold.
    AnEntryGoesInLater => [
        "carrick-kernel model::cuts::many::a_touch_beside_a_cut" says "somebody uses a page that has gone",
        "carrick-kernel model::cuts::ships::a_touch_beside_a_cut" says "somebody uses a page that has gone"];
    /// A fork gives its child the entries too, and nobody but the parent's memory hears of a cut.
    AForkHandsOnEntries => [
        "carrick-kernel model::cuts::many::a_fork_that_shares_beside_a_cut" says "somebody uses a page that has gone",
        "carrick-kernel model::cuts::ships::a_fork_that_shares_beside_a_cut" says "somebody uses a page that has gone"];
    /// A fork hands on a copy that a cut has just missed, and asks nobody for the file's length.
    AForkDoesntAsk => [
        "carrick-kernel model::cuts::many::a_fork_with_a_copy_beside_a_cut" says "a program finds what was cut",
        "carrick-kernel model::cuts::ships::a_fork_with_a_copy_beside_a_cut" says "a program finds what was cut"];
    /// A fork asks for the file's length, and then its child comes into the list of all memories. A cut in between misses the child.
    AChildIsntThereYet => [
        "carrick-kernel model::cuts::many::a_fork_with_a_copy_beside_a_cut" says "a program finds what was cut",
        "carrick-kernel model::cuts::ships::a_fork_with_a_copy_beside_a_cut" says "a program finds what was cut"];
    /// A fork lets go of its parent's `change`, and then asks for the file's length. The cut is over by then, and the file is longer again.
    AForkAsksTooLate => [
        "carrick-kernel model::cuts::many::a_fork_with_a_copy_beside_a_cut" says "a program finds what was cut",
        "carrick-kernel model::cuts::ships::a_fork_with_a_copy_beside_a_cut" says "a program finds what was cut"];
    /// A cut takes out the entry of a copy, and leaves the copy in the list.
    ACopyComesBack => [
        "carrick-kernel model::cuts::many::a_private_write_beside_a_cut" says "a program finds what was cut",
        "carrick-kernel model::cuts::ships::a_private_write_beside_a_cut" says "a program finds what was cut",
        "carrick-kernel model::cuts::many::a_move_beside_a_cut" says "a program finds what was cut",
        "carrick-kernel model::cuts::ships::a_move_beside_a_cut" says "a program finds what was cut"];
    /// Whoever makes a file longer clears nothing. What a program has stored behind the end is in the file.
    TheOldRestStays => [
        "carrick-kernel model::cuts::many::a_program_writes_behind_the_end" says "what lay behind the end is in the file",
        "carrick-kernel model::cuts::ships::a_program_writes_behind_the_end" says "what lay behind the end is in the file"];
    /// A read finds a page, and copies from it when a cut has let go of it.
    AReadKeepsNoPage => [
        "carrick-kernel model::cuts::many::a_read_beside_a_cut" says "somebody uses a page that has gone",
        "carrick-kernel model::cuts::ships::a_read_beside_a_cut" says "somebody uses a page that has gone"];
    /// Whoever takes a mapping away has his memory's `change`, and waits for the file's turn. Somebody who has the turn waits for that `change`. The levels
    /// of the locks refuse it at the build, so this one asks as if he had nothing.
    AChangeWantsTheTurn => [
        "carrick-kernel model::cuts::many::the_last_mapping_goes_beside_a_cut" says "a thread sleeps for ever",
        "carrick-kernel model::cuts::ships::the_last_mapping_goes_beside_a_cut" says "a thread sleeps for ever",
        "carrick-kernel model::cuts::many::a_write_from_a_mapping_beside_a_change" says "a thread sleeps for ever",
        "carrick-kernel model::cuts::ships::a_write_from_a_mapping_beside_a_change" says "a thread sleeps for ever"];
    /// A mapping goes elsewhere, and its old place still has its entry.
    AMoveLeavesTheOldEntry => [
        "carrick-kernel model::cuts::many::a_move_beside_a_cut" says "somebody uses a page that has gone",
        "carrick-kernel model::cuts::ships::a_move_beside_a_cut" says "somebody uses a page that has gone"];
    /// A write to a private mapping makes a copy, and the other threads' CPUs keep the file's page.
    AWriteLeavesTheFilesPage => [
        "carrick-kernel model::cuts::many::a_private_write_beside_another_thread" says "another thread still finds the file's page",
        "carrick-kernel model::cuts::ships::a_private_write_beside_another_thread" says "another thread still finds the file's page"];
    /// A cut into the middle of a page leaves there what was behind the end. Whoever makes the file longer clears it, but until then it shows.
    ACutLeavesTheRest => [
        "carrick-kernel model::cuts::many::a_cut_into_a_page_beside_a_reader" says "what was cut is still behind the end",
        "carrick-kernel model::cuts::ships::a_cut_into_a_page_beside_a_reader" says "what was cut is still behind the end"];
    /// Somebody's write brings a page and finds no bytes. It takes the page out again, although a program has it mapped by then.
    AWriteOfNothingAsksNobody => [
        "carrick-kernel model::cuts::many::a_write_of_nothing_beside_a_touch" says "what the program wrote isn't in the file",
        "carrick-kernel model::cuts::ships::a_write_of_nothing_beside_a_touch" says "what the program wrote isn't in the file",
        "carrick-kernel model::cuts::many::a_write_of_nothing_beside_a_new_mapping" says "what the program wrote isn't in the file",
        "carrick-kernel model::cuts::ships::a_write_of_nothing_beside_a_new_mapping" says "what the program wrote isn't in the file"];
    /// A cut is the last who keeps a memory, and that ends before the cut does. Its open files have their end inside of the turn.
    ACutEndsAMemory => [
        "carrick-kernel model::cuts::many::a_program_ends_beside_a_cut" says "an open file ends inside of its file's turn",
        "carrick-kernel model::cuts::ships::a_program_ends_beside_a_cut" says "an open file ends inside of its file's turn"];
}
