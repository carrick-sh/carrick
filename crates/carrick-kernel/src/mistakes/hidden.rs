//! What can go wrong in `hidden.rs`, and who notices.
carrick_wire::mistakes! {
    /// The hidden thread ends the process as it leaves. Its program only becomes another one.
    TheHiddenOneCallsEnd => [
        "carrick-kernel model::operations::many::an_exec_and_a_new_first_one" says "it wants to be alone, and nobody ends it",
        "carrick-kernel model::operations::ships::an_exec_and_a_new_first_one" says "it wants to be alone, and nobody ends it",
        "carrick-ladder an_exec_ends_a_hidden_thread" says "nobody ends it"];
    /// The hidden thread says that it goes, as a thread of the program does.
    TheHiddenOneGoesLikeAnyThread => [
        "carrick-kernel model::operations::many::the_last_thread_goes_as_it_sleeps" says "LEAVE: more threads go than have come",
        "carrick-kernel model::operations::ships::the_last_thread_goes_as_it_sleeps" says "LEAVE: more threads go than have come",
        "carrick-kernel model::operations::many::the_last_thread_goes_and_a_kill_comes" says "LEAVE: more threads go than have come",
        "carrick-kernel model::operations::ships::the_last_thread_goes_and_a_kill_comes" says "LEAVE: more threads go than have come",
        "carrick-ladder a_hidden_thread_and_a_kill_after_the_last_farewell" says "LEAVE: more threads go than have come"];
    /// A hidden thread is in the middle of something long, and goes on after its program has been killed.
    TheHiddenOneIsDeaf => ["carrick-ladder a_kill_ends_a_hidden_thread_that_works"
        says "the hidden thread of a killed program goes on"];
}
