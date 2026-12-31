//! What can go wrong in `bells.rs`, and who notices.
carrick_wire::mistakes! {
    /// Somebody asks to hear of a time, and only notes it. The CPU that runs the process has no time to look, and nobody tells it.
    AGoalIsOnlyNoted => [
        "carrick-kernel model::bells::many::somebody_asks_beside_a_turn" says "a CPU works on, and never looks again",
        "carrick-kernel model::bells::ships::somebody_asks_beside_a_turn" says "a CPU works on, and never looks again"];
    /// A CPU rings, and sets the next goal without a word. Another one has looked meanwhile, and found none.
    ARingSetsItsGoalUnsaid => [
        "carrick-kernel model::bells::many::two_work_and_two_times_come" says "a CPU works on, and never looks again",
        "carrick-kernel model::bells::ships::two_work_and_two_times_come" says "a CPU works on, and never looks again"];
    /// A CPU rings and leaves the goal where it is. So every other CPU rings for it too, again and again.
    EachCpuRings => [
        "carrick-kernel model::bells::many::two_work_and_two_times_come" says "the goal stays at a time that is over",
        "carrick-kernel model::bells::ships::two_work_and_two_times_come" says "the goal stays at a time that is over",
        "carrick-kernel model::bells::many::one_asks_again_beside_a_turn" says "the goal stays at a time that is over"];
    /// The goal goes away after the gate was looked at, and with it the one of somebody who has just enrolled.
    TheGoalIsTakenAfterTheLook => [
        "carrick-kernel model::bells::many::somebody_asks_beside_a_ring" says "somebody waits, and there is no goal",
        "carrick-kernel model::bells::ships::somebody_asks_beside_a_ring" says "somebody waits, and there is no goal",
        "carrick-kernel model::bells::many::one_that_rings_asks_again" says "somebody waits, and there is no goal"];
    /// A CPU gets a thread, and doesn't look whether somebody waits for its process. It computes for ever, and nobody rings.
    ACpuTakesAThreadWithoutItsGoal => ["carrick-ladder work::one_that_begins_a_turn_finds_the_goal" says "it never rings"];
    /// Somebody waits until a process has used so much, and the check of an idle machine doesn't hear of it.
    NobodyShowsWhoWaitsForWork => ["carrick-ladder work::a_timer_by_work_is_no_hope" says "objects wait that nobody shows"];
    /// A process waits at both of its gates, and its CPU looks only when the later time comes.
    TheLaterOfTwoGoalsCounts => ["carrick-kernel bells::tests::the_first_of_two_goals_counts" says "goals 100 and 300"];
    /// Two ask at one moment, and the later time is the last word.
    TheLastGoalCounts => [
        "carrick-kernel model::bells::many::two_ask_at_once" says "the goal is later than the first time",
        "carrick-kernel model::bells::ships::two_ask_at_once" says "the goal is later than the first time"];
    /// A CPU reckons with the threads that work now. One that works alone looks late if another one has joined and left meanwhile.
    ALookGoesByWhoRunsNow => ["carrick-kernel bells::tests::one_that_joins_and_leaves_makes_no_look_late" says "is over by"];
    /// Less than 1 ms is left, and a CPU looks after 1 ms. If a program works in shorter turns, it hears at the end of a sleep, and never in its work.
    AShortRestIsRoundedUp => ["carrick-kernel bells::tests::a_short_rest_is_over_in_the_middle_of_a_turn" says "when it looks again"];
}
