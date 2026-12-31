//! What can go wrong with a turn (`turn.rs`), and who notices.
carrick_wire::mistakes! {
    /// Whoever arrives ends the turn of a thread that hasn't got on yet.
    AnArrivalEndsAnyTurn => [
        "carrick-ladder turns::a_turn_isnt_over_before_the_program_has_begun" says "a turn was over before the program had begun",
        "carrick-ladder turns::a_slow_way_out_is_no_turn" says "a turn was over before the program had begun"];
    /// The CPU looks again after the same short time, and on a slow CPU the way out always takes longer.
    ABrakeNeverGrows => ["carrick-ladder turns::a_slow_way_out_is_no_turn" says "a turn was over before the program had begun"];
    /// Each one that comes puts the next look off, so the first one waits for longer.
    WhoeverComesPutsItOff => ["carrick-kernel turn::tests::who_comes_later_puts_nothing_off" says "whoever comes makes the first one wait longer"];
    /// Whatever the way out took counts as time in the program, and nobody looks whether that has done anything.
    TheRegistersSayNothing => ["carrick-ladder turns::a_slow_way_out_is_no_turn" says "a turn was over before the program had begun"];
    /// A thread that is killed waits behind a turn that has just begun, and so does the one that carries out the host's commands.
    APromptOneWaitsToo => [
        "carrick-ladder turns::a_kill_waits_for_nobodys_turn" says "the killed one is still there",
        "carrick-kernel model::turns::a_kill_beside_a_turn_that_has_just_begun" says "a killed thread waits for somebody else's turn"];
    /// A program that waits for a word in its memory changes no register. So it seems never to get on, and whoever would write that word waits for
    /// the end of a slice.
    ACircleIsNoProgram => ["carrick-kernel turn::tests::a_program_in_a_circle_gets_on" says "it seems never to run"];
    /// Somebody has to wait until the thread has got on, and by then nobody remembers.
    WhoWaitsIsForgotten => ["carrick-ladder turns::whoever_waits_has_the_next_turn" says "nobody looks at the clock for the one who waits"];
}
