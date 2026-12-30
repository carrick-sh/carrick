//! What can go wrong in `shown.rs`, and who notices.
carrick_wire::mistakes! {
    /// Two CPUs change a thing, and what stands at its gate is from the one that comes last, and not from the last change.
    AnOlderOneIsShown => ["carrick-kernel model::shown::many::two_changes_in_either_order" says "a thread sleeps for ever",
        "carrick-kernel model::shown::ships::two_changes_in_either_order" says "a thread sleeps for ever",
        "carrick-kernel model::lookouts::many::the_last_one_goes_as_another_comes" says "a thread sleeps for ever",
        "carrick-kernel model::lookouts::ships::the_last_one_goes_as_another_comes" says "a thread sleeps for ever"];
    /// The gate counts what comes to it. An older change that comes too late is dropped, and what it brought isn't in the count.
    AnOlderOneLosesItsNews => ["carrick-kernel model::shown::many::two_changes_in_either_order" says "a thread sleeps for ever",
        "carrick-kernel model::shown::ships::two_changes_in_either_order" says "a thread sleeps for ever"];
    /// Somebody has asked the thing, which has nothing, and sleeps where something older still says that there is something. So their wait is over at once, again and again.
    WhoeverLooksLeavesTheOldOne => ["carrick-kernel model::shown::many::somebody_looks_before_it_is_shown" says "Model exceeded maximum number of branches",
        "carrick-kernel model::shown::ships::somebody_looks_before_it_is_shown" says "Model exceeded maximum number of branches",
        "carrick-kernel model::lookouts::many::the_last_one_goes_as_another_comes" says "Model exceeded maximum number of branches",
        "carrick-kernel model::lookouts::ships::the_last_one_goes_as_another_comes" says "Model exceeded maximum number of branches"];
    /// The same, and it's an object that has asked. It hears at once of what has gone, asks, and waits again.
    AnObjectLeavesTheOldOne => ["carrick-kernel model::shown::many::an_object_looks_before_it_is_shown" says "it hears of what has gone",
        "carrick-kernel model::shown::ships::an_object_looks_before_it_is_shown" says "it hears of what has gone"];
    /// Bytes are there, and whoever waits only for the end is told so.
    WhatDoesntCountEndsAWait => ["carrick-kernel model::shown::many::something_that_doesnt_count" says "what counts isn't there",
        "carrick-kernel model::shown::ships::something_that_doesnt_count" says "what counts isn't there"];
    /// Something comes, and the thing doesn't say that it's news. Whoever waits for news never hears of it.
    SomethingNewIsNoNews => ["carrick-kernel model::shown::many::whatever_is_new_is_news" says "it wasn't there before",
        "carrick-kernel model::shown::ships::whatever_is_new_is_news" says "it wasn't there before"];
    /// Only from nothing to something is news. The end comes while bytes are still there, and whoever waits for news never hears of it.
    TheEndBehindBytesIsNoNews => ["carrick-kernel model::shown::many::the_end_behind_bytes" says "a thread sleeps for ever",
        "carrick-kernel model::shown::ships::the_end_behind_bytes" says "a thread sleeps for ever"];
    /// A change at a drain point has a rest, and nobody hears of that.
    TheListIsForgotten => ["carrick-kernel model::shown::many::the_thread_has_the_rest" says "who has heard",
        "carrick-kernel model::shown::ships::the_thread_has_the_rest" says "who has heard"];
    /// A thing changes again while it's in the list, and is put there a second time.
    ItIsInTheListTwice => ["carrick-kernel model::shown::many::it_changes_while_it_is_in_the_list" says "Model exceeded maximum number of branches",
        "carrick-kernel model::shown::ships::it_changes_while_it_is_in_the_list" says "Model exceeded maximum number of branches"];
    /// The kernel's thread stays with one thing until nobody is left there. All others wait for that.
    OneThingAtATime => ["carrick-kernel model::shown::many::each_thing_has_one_turn" says "whose turn it was",
        "carrick-kernel model::shown::ships::each_thing_has_one_turn" says "whose turn it was"];
    /// The list has a count on each thing. A thing that all others have let go waits there for its turn, and so does its memory.
    TheListHasACount => ["carrick-kernel model::shown::many::it_leaves_the_list_as_it_ends" says "the list has kept it",
        "carrick-kernel model::shown::ships::it_leaves_the_list_as_it_ends" says "the list has kept it"];
    /// A thing ends, and is still on the list.
    TheListKeepsWhatHasGone => ["carrick-kernel model::shown::many::it_leaves_the_list_as_it_ends" says "a rest is left behind",
        "carrick-kernel model::shown::ships::it_leaves_the_list_as_it_ends" says "a rest is left behind"];
    /// The kernel's thread wakes a program, and no alarm is set for its CPU. The program gets it only once nothing is left on the list.
    TheRestsHaveNoSlice => ["carrick-ladder whoever_the_rests_wake_gets_the_cpu" says "had heard before the program got the CPU"];
}
