//! What can go wrong as somebody decides who hears of a signal, and who notices. The hooks are in the model `signals` and in its table,
//! `told.rs`, which came before the code (`SLICE5.md` 5.4).
carrick_wire::mistakes! {
    /// A thread waits for a signal that does nothing by default, such as SIGCHLD. Whoever passes one on doesn't tell it.
    WhatDoesNothingIsPassedToNobody => [
        "carrick-guest-linux signals::many::nothing_and_it_waits" says "it sleeps beside a signal that it waits for",
        "carrick-guest-linux signals::ships::nothing_and_it_waits" says "it sleeps beside a signal that it waits for"];
    /// A thread waits for a signal, and lets it through. As it does nothing, it's gone, and the call sleeps on.
    WaitingIsForThoseWhoBlock => [
        "carrick-guest-linux signals::many::nothing_and_it_does_both" says "a row isn't as on Linux",
        "carrick-guest-linux signals::ships::nothing_and_it_does_both" says "a row isn't as on Linux"];
    /// A thread waits for a signal that does nothing, and lets it through. Whoever sends it ends the process.
    WhateverIsWaitedForEnds => [
        "carrick-guest-linux signals::many::nothing_and_it_does_both" says "a signal has ended a process, and it never does that",
        "carrick-guest-linux signals::ships::nothing_and_it_does_both" says "a signal has ended a process, and it never does that"];
    /// A signal that does nothing is gone, though every thread blocks it. Nobody can ask for it later.
    WhatGoesByIsGoneToo => [
        "carrick-guest-linux signals::many::nothing_and_it_blocks" says "a row isn't as on Linux",
        "carrick-guest-linux signals::ships::nothing_and_it_blocks" says "a row isn't as on Linux"];
    /// A signal that does nothing comes to a thread that lets it through, and stays. The next call that waits for it gets an old one.
    WhatNobodyWantsStays => [
        "carrick-guest-linux signals::many::nothing_and_it_lets_through" says "it sleeps beside a signal that it lets through",
        "carrick-guest-linux signals::ships::nothing_and_it_lets_through" says "it sleeps beside a signal that it lets through"];
    /// A thread was told of two signals, takes one, and says nothing of the other one.
    WhoeverGetsOneTellsNobody => [
        "carrick-guest-linux signals::many::a_handler_and_it_waits" says "it sleeps beside a signal that it waits for",
        "carrick-guest-linux signals::ships::a_handler_and_it_waits" says "it sleeps beside a signal that it waits for"];
    /// A call has its answer. A signal with a handler came too, and the alert for both is used up.
    TheAnswerUsesUpTheAlert => [
        "carrick-guest-linux signals::many::an_answer_beside_a_handler" says "it sleeps beside a signal that it lets through",
        "carrick-guest-linux signals::ships::an_answer_beside_a_handler" says "it sleeps beside a signal that it lets through"];
    /// A call has its answer. Its thread also waited for a signal that it lets through and that does nothing, and that one stays.
    ItForgetsWhatItLetsThrough => [
        "carrick-guest-linux signals::many::an_answer_beside_nothing" says "it sleeps beside a signal that it lets through",
        "carrick-guest-linux signals::ships::an_answer_beside_nothing" says "it sleeps beside a signal that it lets through"];
    /// A thread has looked and found nothing, and says only in a later hold what it waits for. A signal in between goes by.
    ItSleepsBeforeItSaysSo => [
        "carrick-guest-linux signals::many::nothing_and_it_waits" says "it sleeps beside a signal that it waits for",
        "carrick-guest-linux signals::ships::nothing_and_it_waits" says "it sleeps beside a signal that it waits for"];
    /// A call's time is over, and only a later hold says that its thread waits no more. A signal in between comes to nobody.
    ItStopsWaitingInALaterHold => [
        "carrick-guest-linux signals::many::a_time_ends_beside_one_that_waits" says "it sleeps beside a signal that it waits for",
        "carrick-guest-linux signals::ships::a_time_ends_beside_one_that_waits" says "it sleeps beside a signal that it waits for"];
    /// A call's time is over, and it doesn't look once more. It was told of a signal, and nobody else is.
    ATimeEndsWithoutALook => [
        "carrick-guest-linux signals::many::a_time_ends_beside_one_that_waits" says "it sleeps beside a signal that it waits for",
        "carrick-guest-linux signals::ships::a_time_ends_beside_one_that_waits" says "it sleeps beside a signal that it waits for"];
    /// A thread is told of a signal, and is killed before it looks. It takes that with it.
    AKilledWaiterTellsNobody => [
        "carrick-guest-linux signals::many::a_kill_beside_one_that_waits" says "it sleeps beside a signal that it waits for",
        "carrick-guest-linux signals::ships::a_kill_beside_one_that_waits" says "it sleeps beside a signal that it waits for"];
}
