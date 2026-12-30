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
    /// A process stops while its thread waits for a signal, and the signal comes too. The call has it, and Linux says EINTR.
    AStoppedWaitTakesASignal => [
        "carrick-guest-linux signal::state::tests::a_stop_comes_before_what_it_waits_for" says "what the call says that a stop has cut short"];
    /// A process has to stop, and a signal waits there too. A thread is only on its way into its call for that one, and the call says EINTR.
    AStopHidesWhatIsThere => [
        "carrick-guest-linux signal::state::tests::a_stop_hides_nothing_from_a_first_look" says "what is there before the call"];
    /// SIGCONT has taken back a stop that waits for a thread, and hasn't been there yet. The thread asks for that stop, and gets it.
    AVoidStopIsAnAnswer => [
        "carrick-guest-linux signal::state::tests::nobody_waits_for_a_void_stop" says "what a call gets that asks for a stop after SIGCONT"];
    /// A thread was told of two signals, takes one, and says nothing of the other one.
    WhoeverGetsOneTellsNobody => [
        "carrick-guest-linux signal::state::tests::whoever_waits_is_told" says "whoever has its answer says nothing of the rest",
        "carrick-guest-linux signals::many::a_handler_and_it_waits" says "it sleeps beside a signal that it waits for",
        "carrick-guest-linux signals::ships::a_handler_and_it_waits" says "it sleeps beside a signal that it waits for"];
    /// A call has its answer. A signal with a handler came too, and the alert for both is used up.
    TheAnswerUsesUpTheAlert => [
        "carrick-guest-linux signal::state::tests::whoever_waits_is_told" says "a handler that came beside the answer isn't heard",
        "carrick-guest-linux signals::many::an_answer_beside_a_handler" says "it sleeps beside a signal that it lets through",
        "carrick-guest-linux signals::ships::an_answer_beside_a_handler" says "it sleeps beside a signal that it lets through"];
    /// A call has its answer. Its thread also waited for a signal that it lets through and that does nothing, and that one stays.
    ItForgetsWhatItLetsThrough => [
        "carrick-guest-linux signal::state::tests::whoever_waits_is_told" says "what does nothing still waits",
        "carrick-guest-linux signals::many::an_answer_beside_nothing" says "it sleeps beside a signal that it lets through",
        "carrick-guest-linux signals::ships::an_answer_beside_nothing" says "it sleeps beside a signal that it lets through"];
    /// A thread has looked and found nothing, and says only in a later hold what it waits for. A signal in between goes by.
    ItSleepsBeforeItSaysSo => [
        "carrick-guest-linux signal::state::tests::whoever_waits_is_told" says "whoever sleeps for a signal isn't told",
        "carrick-guest-linux signals::many::nothing_and_it_waits" says "it sleeps beside a signal that it waits for",
        "carrick-guest-linux signals::ships::nothing_and_it_waits" says "it sleeps beside a signal that it waits for"];
    /// A call's time is over, and only a later hold says that its thread waits no more. A signal in between comes to nobody.
    ItStopsWaitingInALaterHold => [
        "carrick-guest-linux signal::state::tests::whoever_has_no_time_left_waits_no_more" says "who hears of it",
        "carrick-guest-linux signals::many::a_time_ends_beside_one_that_waits" says "it sleeps beside a signal that it waits for",
        "carrick-guest-linux signals::ships::a_time_ends_beside_one_that_waits" says "it sleeps beside a signal that it waits for"];
    /// A call's time is over, and it doesn't look once more. It was told of a signal, and nobody else is.
    ATimeEndsWithoutALook => [
        "carrick-guest-linux signal::queue::tests::an_alert_is_heard_once" says "when it looks",
        "carrick-ladder signal_waits::a_signal_beside_the_end_of_its_time_is_the_answer" says "what the call answers",
        "carrick-guest-linux signals::many::a_time_ends_beside_one_that_waits" says "it sleeps beside a signal that it waits for",
        "carrick-guest-linux signals::ships::a_time_ends_beside_one_that_waits" says "it sleeps beside a signal that it waits for"];
    /// A thread is told of a signal, and is killed before it looks. It takes that with it.
    AKilledWaiterTellsNobody => [
        "carrick-guest-linux signal::state::tests::whoever_waits_is_told" says "whoever is killed in the call says nothing",
        "carrick-guest-linux signals::many::a_kill_beside_one_that_waits" says "it sleeps beside a signal that it waits for",
        "carrick-guest-linux signals::ships::a_kill_beside_one_that_waits" says "it sleeps beside a signal that it waits for"];
    /// A thread is killed in the call, and still counts as one that waits. The next signal goes to it, and nobody hears of that.
    ADeadOneStillWaits => [
        "carrick-guest-linux signal::state::tests::whoever_waits_is_told" says "a dead one is told",
        "carrick-guest-linux signals::many::one_that_waits_behind_a_dead_one" says "it sleeps beside a signal that it waits for",
        "carrick-guest-linux signals::ships::one_that_waits_behind_a_dead_one" says "it sleeps beside a signal that it waits for"];
    /// A call gets a signal, and it still waits. The next thread gets it too.
    ItIsTakenAndStillWaits => [
        "carrick-guest-linux signals::many::a_time_ends_beside_one_that_waits" says "one signal is given to two threads",
        "carrick-guest-linux signals::ships::a_time_ends_beside_one_that_waits" says "one signal is given to two threads",
        "carrick-guest-linux signals::many::nothing_and_it_waits" says "a row isn't as on Linux",
        "carrick-guest-linux signals::ships::nothing_and_it_waits" says "a row isn't as on Linux"];
    /// The first thread lets a signal through that does nothing. It waits all the same, and a thread behind gets it.
    NobodyIsAtTheDoor => [
        "carrick-guest-linux signals::many::nobody_wants_it_at_the_door" says "it was gone at the door",
        "carrick-guest-linux signals::ships::nobody_wants_it_at_the_door" says "it was gone at the door"];
    /// A signal that leaves a core comes to a thread that waits for it and lets it through. The sender ends the process.
    TheSenderLeavesTheCore => [
        "carrick-guest-linux signals::many::a_core_and_it_does_both" says "a row isn't as on Linux",
        "carrick-guest-linux signals::ships::a_core_and_it_does_both" says "a row isn't as on Linux"];
    /// A thread sleeps where no handler can run, and is told of a signal with one. It does nothing about it, and nobody else hears.
    RowFourIsForgotten => ["carrick-guest-linux signal::told::tests::each_row_of_the_table" says "runs no handler: who hears"];
    /// A thread sleeps where no handler can run, and a stop goes by. The next thread stops the process at once, and Linux waits.
    AStopGoesByWhoeverRunsNoHandler => ["carrick-guest-linux signal::told::tests::each_row_of_the_table" says "runs no handler: who hears"];
    /// A signal comes for this thread alone, beside the answer of its call. Its handler runs only when something else wakes the thread.
    ItsOwnBesideItsAnswerIsUnheard => [
        "carrick-guest-linux signal::state::tests::its_own_signal_beside_its_answer_is_heard" says "a handler of its own beside the answer isn't heard"];
    /// A call has its answer, and passes on what it was told of. That ends with the first hold, so nobody tells the threads behind the 64th.
    TheRestOfALookIsLost => [
        "carrick-guest-linux signal::state::tests::whoever_waits_behind_many_is_told" says "whoever waits behind many isn't told"];
    /// A program waits for SIGSTOP, and gets it as an answer. So its process doesn't stop.
    AStopIsAnAnswer => ["carrick-guest-linux signal::state::tests::nobody_waits_for_a_stop_or_a_kill" says "a call gets"];
    /// What a call takes keeps its memory until somebody else gives some back.
    WhatIsTakenKeepsItsMemory => [
        "carrick-guest-linux signal::state::tests::what_a_wait_takes_gives_its_memory_back" says "what still has memory"];
    /// A call is woken, and doesn't clear that. If somebody else has the signal, it never sleeps again.
    TheAlertStays => ["carrick-guest-linux signal::queue::tests::an_alert_is_heard_once" says "it runs in circles"];
    /// It clears that after its look, and not before. A signal in between wakes nobody.
    TheAlertGoesAfterTheLook => ["carrick-guest-linux signal::queue::tests::a_signal_after_the_look_is_heard" says "it sleeps beside a signal"];
    /// A call's time begins anew whenever it's woken. So it can last for ever.
    ItsTimeBeginsAnew => ["carrick-ladder signal_waits::a_wait_ends_with_its_tick_however_often_its_woken" says "a tick too late"];
}
