//! What can go wrong in `lookout.rs`, and who notices.
carrick_wire::mistakes! {
    /// An edge comes, and is gone before anybody looks. Whoever watches for something newer is told so at once, looks, and is told again, for ever.
    AnEdgeWithNothingThere => ["carrick-kernel model::lookouts::many::an_edge_is_gone_again" says "Model leaves outcomes out",
        "carrick-kernel model::lookouts::ships::an_edge_is_gone_again" says "Model leaves outcomes out"];
    /// An entry in line waits at both gates of its thing. One of them says nothing already, so its CPU goes round for ever.
    InLineAtTwoGates => ["carrick-kernel model::lookouts::many::one_of_two_gates_says_something" says "Model exceeded maximum number of branches",
        "carrick-kernel model::lookouts::ships::one_of_two_gates_says_something" says "Model exceeded maximum number of branches"];
    /// Somebody has taken an edge, and it's still in line for the next one.
    AnEdgeIsTakenTwice => ["carrick-kernel model::lookouts::many::one_edge_and_two_takers" says "so many have taken one edge",
        "carrick-kernel model::lookouts::ships::one_edge_and_two_takers" says "so many have taken one edge"];
    /// Something newer comes between a look and its report's end. It counts as heard, and nobody has heard of it.
    TheNewsIsTakenAtTheEnd => ["carrick-kernel model::lookouts::many::something_comes_after_the_look" says "news that nobody has heard of",
        "carrick-kernel model::lookouts::ships::something_comes_after_the_look" says "news that nobody has heard of"];
    /// A thing ends that isn't watched any more, and another entry has the key by now. That one goes.
    AnOldEndTakesTheNewOne => ["carrick-kernel model::lookouts::many::a_new_one_with_the_same_key" says "the new one",
        "carrick-kernel model::lookouts::ships::a_new_one_with_the_same_key" says "the new one"];
    /// An entry that wants to be asked anew after each time stays in line.
    OneShotFiresAgain => ["carrick-kernel model::lookouts::many::an_entry_is_asked_for_anew" says "nobody has asked for it",
        "carrick-kernel model::lookouts::ships::an_entry_is_asked_for_anew" says "nobody has asked for it"];
    /// An entry comes into the line, and whoever watches the lookout for news hears of none.
    ComingIntoLineIsNoNews => ["carrick-kernel model::lookouts::many::a_lookout_that_is_watched_for_news" says "to the second one",
        "carrick-kernel model::lookouts::ships::a_lookout_that_is_watched_for_news" says "to the second one"];
    /// Somebody asks anew for what they have heard of already, and that still counts as heard.
    WhoeverAsksAnewHasHeard => ["carrick-kernel model::lookouts::many::somebody_asks_anew_for_an_edge" says "asked anew",
        "carrick-kernel model::lookouts::ships::somebody_asks_anew_for_an_edge" says "asked anew"];
    /// What somebody has taken stays in front, as long as something is there. So a call with little room takes the same few each time.
    WhoeverIsTakenStaysInFront => ["carrick-kernel model::lookouts::many::a_line_and_little_room" says "the second time",
        "carrick-kernel model::lookouts::ships::a_line_and_little_room" says "the second time"];
    /// A thing says something at both of its gates, and whoever takes it hears of one.
    OnlyTheFirstGateIsTold => ["carrick-kernel model::lookouts::many::one_of_two_gates_says_something" says "both",
        "carrick-kernel model::lookouts::ships::one_of_two_gates_says_something" says "both"];
    /// Only the entries of a lookout count. So a program can have as many empty ones as it likes, and they are in no sum.
    AnEmptyLookoutCountsForNobody => ["carrick-kernel model::lookouts::many::what_it_takes_counts" says "an empty one",
        "carrick-kernel model::lookouts::ships::what_it_takes_counts" says "an empty one"];
    /// Nobody pays for what somebody lets a lookout watch.
    AnEntryCountsForNobody => ["carrick-kernel model::lookouts::many::what_it_takes_counts" says "many entries",
        "carrick-kernel model::lookouts::ships::what_it_takes_counts" says "many entries"];
    /// Whoever lets a lookout watch others pays only for the entries, and not for the list of those.
    ANestedOneCountsForNobody => ["carrick-ladder what_a_lookout_of_lookouts_costs" says "they count as others do"];
    /// A lookout is watched by another one, and doesn't know by whom. So nobody finds the way up.
    NobodyKnowsWhoWatchesIt => ["carrick-kernel model::lookouts::many::so_many_of_them_in_a_row" says "one more behind",
        "carrick-kernel model::lookouts::ships::so_many_of_them_in_a_row" says "one more behind"];
    /// A lookout watches another one, and has it only among all its entries. So nobody finds the way down.
    NobodyKnowsWhatIsInIt => ["carrick-kernel model::lookouts::many::so_many_of_them_in_a_row" says "one more in front",
        "carrick-kernel model::lookouts::ships::so_many_of_them_in_a_row" says "one more in front"];
    /// A lookout doesn't watch another one any more, and still has it on the way down.
    WhatHasGoneIsStillInIt => ["carrick-kernel model::lookouts::many::so_many_of_them_in_a_row" says "one was taken out",
        "carrick-kernel model::lookouts::ships::so_many_of_them_in_a_row" says "one was taken out"];
    /// A container may watch so many things, and nobody looks whether it does.
    AContainerWatchesWithoutEnd => ["carrick-ladder a_container_watches_so_many_things" says "one too many"];
    /// Whoever watches too much hears so, and has taken memory for it first.
    WhoeverIsRefusedTakesMemory => ["carrick-ladder a_container_watches_so_many_things" says "it took memory first"];
    /// A call with much room takes until the line is empty. What stays in line is reported again and again, for ever.
    AWayHasNoEnd => ["carrick-kernel model::lookouts::many::one_thing_in_two_of_them" says "Model exceeded maximum number of branches",
        "carrick-kernel model::lookouts::ships::one_thing_in_two_of_them" says "Model exceeded maximum number of branches"];
    /// All that a lookout watches goes in one hold, however much that is.
    AllThatIsWatchedGoesAtOnce => ["carrick-ladder a_hold_is_short_however_many_are_ready" says "steps in one hold"];
    /// An end has short holds, and never pauses between them.
    AnEndIsOnePart => ["carrick-ladder a_part_of_an_end_is_short_however_many_were_watched" says "steps in one part"];
    /// Something is in line, so nobody looks whether it still waits at its thing. It does: for the moment when nothing is there any more.
    WhoeverIsInLineWaitsNowhere => ["carrick-ladder an_entry_goes_in_each_order" says "pieces stayed behind"];
    /// An entry has gone from its lookout. The open file still has it, and so does each one after it, for as long as the file is open.
    AnOldEntryStaysWithItsFile => ["carrick-ladder an_open_file_forgets_who_has_watched_it" says "the open file still knows an old entry"];
    /// There is memory for the entry, and none for its place in line. Whoever asked hears that, and the entry stays for ever.
    AnEntryWithoutRoomStays => ["carrick-ladder whoever_adds_may_find_no_memory" says "pieces stayed behind"];
    /// A lookout ends in parts. After the second one, nobody goes on.
    APartForgetsTheOthers => ["carrick-kernel model::lookouts::many::a_long_sleep_after_an_end" says "what is out",
        "carrick-kernel model::lookouts::ships::a_long_sleep_after_an_end" says "what is out"];
    /// A thread is killed between two parts of an end, and leaves the others. Nobody else has them.
    AKilledThreadLeavesItsRest => ["carrick-kernel model::lookouts::many::killed_between_two_parts" says "what is out",
        "carrick-kernel model::lookouts::ships::killed_between_two_parts" says "what is out"];
    /// A thread leaves its CPU, and what it has to finish stays there.
    ARestStaysOnItsCpu => ["carrick-ladder each_finishes_what_it_has_let_go" says "REST: something ends in parts, and no thread is behind it"];
    /// A call goes back, and its thread has let something go that isn't finished.
    ACallGoesBackWithARest => ["carrick-ladder each_finishes_what_it_has_let_go" says "a call has gone back, and its thread has something to finish"];
    /// A program's last thread leaves for good, and hasn't finished what it has let go at its end.
    AnEndLeavesItsRest => ["carrick-ladder each_finishes_what_it_has_let_go" says "REST: something ends in parts, and no thread is behind it"];
}
