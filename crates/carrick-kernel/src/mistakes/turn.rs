//! What can go wrong with a turn (`turn.rs`), and who notices.
carrick_wire::mistakes! {
    /// Whoever arrives ends the turn of a thread that hasn't got on yet. The stress's N13 isn't here: it notices this only if the length of a
    /// sleep fits the speed of the CPU, and on some machine none of its lengths does.
    AnArrivalEndsAnyTurn => [
        "carrick-ladder turns::a_turn_isnt_over_before_the_program_has_begun" says "a turn was over before the program had begun",
        "carrick-ladder turns::a_slow_way_out_is_no_turn" says "a turn was over before the program had begun"];
    /// The CPU looks again after the same short time, and on a slow CPU the way out always takes longer.
    ABrakeNeverGrows => ["carrick-ladder turns::a_slow_way_out_is_no_turn" says "a turn was over before the program had begun"];
    /// Each one that comes puts the next look off, so the first one waits for longer.
    WhoeverComesPutsItOff => ["carrick-kernel turn::tests::who_comes_later_puts_nothing_off" says "whoever comes makes the first one wait longer"];
    /// The alarm is set to the end of the slice, and right after that to an earlier time. Each is a trip out of the guest.
    ABrakeIsATripOfItsOwn => ["carrick-ladder turns::a_slow_way_out_is_no_turn" says "an alarm too many"];
    /// The alarm is set to the brake, and somebody's time is earlier.
    ABrakeHidesAnEarlierTime => ["carrick-ladder turns::a_brake_hides_no_earlier_time" says "the brake has taken the earlier one's alarm"];
    /// Any step of the program is enough, however few there were.
    AnyStepIsEnough => ["carrick-kernel turn::tests::it_gets_on_with_what_it_has_run_in_all" says "how it gets on"];
    /// The thread has got on, and its brake is still to come.
    ABrakeOutlivesItsUse => ["carrick-kernel turn::tests::a_brake_ends_as_the_thread_gets_on" says "it's still to ring"];
    /// Whoever waits does so for longer than a slice.
    ASliceEndsNoNewTurn => ["carrick-kernel turn::tests::a_slice_ends_a_turn_that_has_just_begun" says "it goes on after its slice"];
    /// Whatever the way out took counts as time in the program, and nobody looks whether that has done anything.
    TheRegistersSayNothing => ["carrick-ladder turns::a_slow_way_out_is_no_turn" says "a turn was over before the program had begun"];
    /// A thread that is killed waits behind a turn that has just begun, and so does the one that carries out the host's commands.
    APromptOneWaitsToo => [
        "carrick-ladder turns::a_kill_waits_for_nobodys_turn" says "the killed one is still there",
        "carrick-kernel model::turns::a_kill_beside_a_turn_that_has_just_begun" says "a killed thread waits for somebody else's turn"];
    /// A prompt thread may run on this CPU only, and nobody looks into that line.
    OnlyTheCommonLineIsPrompt => ["carrick-kernel sched::tests::who_has_to_wait_for_a_new_turn" says "a prompt one has to wait"];
    /// A program that waits for a word in its memory changes no register. So it seems never to get on, and whoever would write that word waits for
    /// the end of a slice.
    ACircleIsNoProgram => ["carrick-kernel turn::tests::a_program_in_a_circle_gets_on" says "it seems never to run"];
    /// Nothing has moved so far, and the first brake rings too early to say whether the program turns in a circle.
    TheFirstBrakeTellsNothing => ["carrick-kernel turn::tests::whoever_wakes_beside_a_circle_waits_for_one_brake" says "after a sleep of 30"];
    /// Somebody has slept for long beside a thread that turns in a circle, and the brake is four times as long as that.
    ALongSleepMakesALongBrake => ["carrick-kernel turn::tests::whoever_wakes_beside_a_circle_waits_for_one_brake" says "after a sleep of 200"];
    /// The next look after a long stretch comes at once. If that one was a slow way out, the program hasn't begun by then, and the turn is over.
    AShortLookTellsAll => ["carrick-kernel turn::tests::a_way_out_that_is_slow_once_is_no_program" says "it ran, after 200 and then 10"];
    /// The way out takes long, and each brake is made as if it were the first one.
    EachLookIsAShortOne => ["carrick-ladder turns::a_slow_way_out_is_no_turn" says "an alarm too many"];
    /// One long stretch in which nothing moved counts again with each way out after it.
    ALongStretchCountsAgain => ["carrick-kernel turn::tests::a_long_stretch_counts_once" says "it has run for 40 only"];
    /// Somebody waits for a thread that never gets on, and its slice has no end.
    AWaitHasNoSlice => ["carrick-ladder turns::a_slice_ends_a_turn_in_which_nothing_happens" says "nobody ends the turn"];
    /// Only a call counts as getting on, and a page fault or a fault doesn't.
    AFaultIsNoStep => ["carrick-ladder turns::a_page_fault_lets_in_whoever_waits" says "who waited isn't the next one"];
    /// This CPU owes a wake, and somebody has to wait for the thread here. So the CPU doesn't pay.
    WhoeverWaitsPutsTheDebtOff => ["carrick-kernel sched::tests::a_debt_is_paid_though_somebody_waits" says "the owed one waits too"];
    /// Somebody has to wait until the thread has got on, and by then nobody remembers.
    WhoWaitsIsForgotten => ["carrick-ladder turns::whoever_waits_has_the_next_turn" says "who waited isn't the next one"];
}
