//! What can go wrong where threads sleep by a key, and who notices. First come those of `sleepers.rs`. Then come those of
//! `model/sleepers.rs`, a sketch of a wake that looks at a few sleepers in each hold.
carrick_wire::mistakes! {
    /// Whoever wakes some wakes one more.
    WakesOneTooMany => [
        "carrick-kernel model::by_key::many::a_wake_a_time_and_a_kill" says "one was to be woken",
        "carrick-kernel model::by_key::ships::a_wake_a_time_and_a_kill" says "one was to be woken"];
    /// A wake finds fewer sleepers than it may wake. Those who come later don't sleep.
    AWakeLeavesItsMark => [
        "carrick-kernel model::by_key::many::a_wake_is_a_moment" says "were woken",
        "carrick-kernel model::by_key::ships::a_wake_is_a_moment" says "were woken"];
    /// A gate says it isn't over even when nobody waits for the turn. So every new sleeper walks the whole queue.
    AnIdleGateIsNeverOver => ["carrick-kernel sleepers::tests::an_idle_gate_is_over" says "an idle gate is over"];
    /// A wake wakes a sleeper that is about to sleep on, and doesn't count it.
    WakeDoesntCountRearmable => [
        "carrick-kernel model::by_key::many::a_wake_counts_a_rearming_sleeper"
            says "a wake must count a rearming sleeper as woken",
        "carrick-kernel model::by_key::ships::a_wake_counts_a_rearming_sleeper"
            says "a wake must count a rearming sleeper as woken"];
    /// Two turns are taken in the order of the call instead of the gates' addresses, so opposite moves deadlock.
    ATurnPairTakesCallOrder => [
        "carrick-kernel model::by_key::many::two_turns_keep_one_order" says "a thread sleeps for ever",
        "carrick-kernel model::by_key::ships::two_turns_keep_one_order" says "a thread sleeps for ever"];
    /// A sleeper looks at the number before it takes the lock. In between somebody changes it and wakes nobody, and then it sleeps for ever.
    LooksBeforeTheLock => [
        "carrick-kernel model::by_key::many::a_store_then_a_wake" says "a thread sleeps for ever",
        "carrick-kernel model::by_key::ships::a_store_then_a_wake" says "a thread sleeps for ever",
        "carrick-kernel model::by_key::many::one_held_up_sees_the_change" says "a thread sleeps for ever",
        "carrick-kernel model::by_key::ships::one_held_up_sees_the_change" says "a thread sleeps for ever"];
    /// A wake lets go of the lock after each sleeper, so a thread that sleeps again right away can be woken twice by one call.
    AWakeGoesOneByOne => [
        "carrick-kernel model::by_key::many::a_wake_never_wakes_the_same_thread_twice" says "woken",
        "carrick-kernel model::by_key::ships::a_wake_never_wakes_the_same_thread_twice" says "woken"];
    /// A killed waker stops between portions instead of finishing and releasing the turn.
    AKilledWakerStopsBetweenPortions => [
        "carrick-kernel model::by_key::many::a_killed_waker_finishes_and_passes_the_turn" says "killed waker still finishes all or none",
        "carrick-kernel model::by_key::ships::a_killed_waker_finishes_and_passes_the_turn" says "killed waker still finishes all or none"];
    /// Whoever moves sleepers compares the number before it takes the lock. So it also moves those who came after somebody had changed it.
    ComparesOutsideTheLock => [
        "carrick-kernel model::by_key::many::a_move_beside_a_store" says "it has moved one who came later",
        "carrick-kernel model::by_key::ships::a_move_beside_a_store" says "it has moved one who came later"];
    /// Somebody has slept with some bits, and is moved. From then on any bit wakes it.
    AMovedOneLosesItsBits => [
        "carrick-kernel model::by_key::many::a_moved_one_is_woken_there" says "it has other bits",
        "carrick-kernel model::by_key::ships::a_moved_one_is_woken_there" says "it has other bits"];
    /// A move doesn't wait for a gate's turn, so it can steal sleepers between portions of a wake.
    AMoveSkipsTheTurn => [
        "carrick-kernel model::by_key::many::a_wake_all_beside_a_move" says "all or none",
        "carrick-kernel model::by_key::ships::a_wake_all_beside_a_move" says "all or none"];
    /// A move holds the turn of its first gate only and forgets the second gate's turn.
    AMoveSkipsTheSecondTurn => [
        "carrick-kernel model::by_key::many::a_move_holds_the_second_gates_turn" says "all or none there",
        "carrick-kernel model::by_key::ships::a_move_holds_the_second_gates_turn" says "all or none there"];
    /// A wake at two keys has two separate holds, and a move between them can make both miss a sleeper.
    AWakeOpUsesTwoHolds => [
        "carrick-kernel model::by_key::many::a_wake_at_two_beside_a_move" says "it slept before both calls",
        "carrick-kernel model::by_key::ships::a_wake_at_two_beside_a_move" says "it slept before both calls"];
    /// A wake at two keys doesn't wait for a gate's turn, so it can split sleepers beside a move.
    AWakeOpSkipsTheTurn => [
        "carrick-kernel model::by_key::many::a_wake_op_all_beside_a_move" says "all or none",
        "carrick-kernel model::by_key::ships::a_wake_op_all_beside_a_move" says "all or none"];
    /// A store to a copied page skips flushing the sleeper's CPU translation before waking.
    AStoreToANewPageSkipsFlush => [
        "carrick-kernel model::by_key::many::a_store_to_a_new_page" says "a thread sleeps for ever",
        "carrick-kernel model::by_key::ships::a_store_to_a_new_page" says "a thread sleeps for ever"];
    /// A sleeper leaves, and a walk was to go on at its place. Nobody moves the walk on.
    AWalkGoesOnAtOneWhoLeft => ["carrick-kernel model::sleepers::the_place_leaves_where_a_walk_goes_on" says "the walk goes on at one who has left"];
    /// A walk doesn't stop at those who came after it had begun.
    AWalkFollowsWhoComesLater => [
        "carrick-kernel model::sleepers::nobody_is_woken_twice_by_one_walk" says "one thread is woken more than once",
        "carrick-kernel model::sleepers::a_move_to_its_own_key_ends" says "a walk doesn't come to its end"];
    /// A walk of several holds doesn't take the turn.
    AWalkKeepsNoTurn => ["carrick-kernel model::sleepers::a_walk_beside_a_move" says "all or none"];
    /// Whoever has the turn is killed between two holds, and stops there. The turn is lost.
    AKilledWalkStops => ["carrick-kernel model::sleepers::a_walk_is_killed_between_two_holds" says "a killed one hasn't ended its walk"];
    /// Waking some and moving the others are two walks, and somebody comes between them.
    AMoveIsTwoWalks => ["carrick-kernel model::sleepers::a_walk_beside_one_that_wakes_and_moves" says "all or none"];
    /// Somebody else has the turn, and a walk begins all the same.
    AWalkSkipsTheTurn => ["carrick-kernel model::sleepers::two_walks_find_each_their_own" says "a sleeper is missed"];
    /// One hold looks at everybody, as today.
    OneHoldLooksAtAll => ["carrick-kernel model::sleepers::a_store_then_a_long_wake" says "one hold has looked at"];
    /// Whoever waits for the turn stands in the queue behind the sleepers, as today. So whoever lets go of it looks at all of them.
    TheTurnsLineIsTheQueue => ["carrick-kernel model::sleepers::two_walks_find_each_their_own" says "one hold has looked at"];
    /// Each hold begins at the front again, and gets no further than the last one.
    EachHoldBeginsAtTheFront => ["carrick-kernel model::sleepers::a_store_then_a_long_wake" says "a walk doesn't come to its end"];
    /// A sleeper looks at the number before it takes the lock.
    ASketchLooksBeforeTheLock => ["carrick-kernel model::sleepers::a_store_then_a_long_wake" says "a sleeper is missed"];
    /// The time of a sleeper is over, and a wake for one is used up on it.
    AWakeCountsWhoHasGone => ["carrick-kernel model::sleepers::a_wake_of_one_beside_a_time" says "a wake is lost on one who has gone"];
}
