//! What can go wrong where threads sleep by a key, and who notices. What `carrick-sync` can get wrong in a walk is in its own list.
carrick_wire::mistakes! {
    /// Whoever wakes some wakes one more.
    WakesOneTooMany => [
        "carrick-kernel model::by_key::many::a_wake_a_time_and_a_kill" says "one was to be woken",
        "carrick-kernel model::by_key::ships::a_wake_a_time_and_a_kill" says "one was to be woken"];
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
    /// A wake lets go of all after each sleeper, so a thread that sleeps again right away can be woken twice by one call.
    AWakeGoesOneByOne => [
        "carrick-kernel model::by_key::many::a_wake_never_wakes_the_same_thread_twice" says "woken",
        "carrick-kernel model::by_key::ships::a_wake_never_wakes_the_same_thread_twice" says "woken"];
    /// A walk doesn't stop at those who came after it had begun.
    AWalkFollowsWhoComesLater => [
        "carrick-kernel model::by_key::many::a_wake_never_wakes_the_same_thread_twice" says "woken",
        "carrick-kernel model::by_key::ships::a_wake_never_wakes_the_same_thread_twice" says "woken",
        "carrick-kernel model::by_key::many::a_move_to_its_own_key_ends" says "each of the two moves once",
        "carrick-kernel model::by_key::ships::a_move_to_its_own_key_ends" says "each of the two moves once"];
    /// Whoever has the turn is killed between two holds, and stops there. The turn is lost.
    AKilledWakerStopsBetweenPortions => [
        "carrick-kernel model::by_key::many::a_killed_waker_finishes_and_passes_the_turn" says "a thread sleeps for ever",
        "carrick-kernel model::by_key::ships::a_killed_waker_finishes_and_passes_the_turn" says "a thread sleeps for ever"];
    /// Whoever moves sleepers compares the number before it takes the lock. So it also moves those who came after somebody had changed it.
    ComparesOutsideTheLock => [
        "carrick-kernel model::by_key::many::a_move_beside_a_store" says "it has moved one who came later",
        "carrick-kernel model::by_key::ships::a_move_beside_a_store" says "it has moved one who came later"];
    /// Somebody has slept with some bits, and is moved. From then on any bit wakes it.
    AMovedOneLosesItsBits => [
        "carrick-kernel model::by_key::many::a_moved_one_is_woken_there" says "it has other bits",
        "carrick-kernel model::by_key::ships::a_moved_one_is_woken_there" says "it has other bits"];
    /// Somebody else has the turn, and a walk begins all the same.
    AWalkSkipsTheTurn => [
        "carrick-kernel model::by_key::many::a_wake_all_beside_a_move" says "all or none",
        "carrick-kernel model::by_key::ships::a_wake_all_beside_a_move" says "all or none",
        "carrick-kernel model::by_key::many::a_wake_at_two_beside_a_long_move" says "all or none",
        "carrick-kernel model::by_key::ships::a_wake_at_two_beside_a_long_move" says "all or none"];
    /// Whoever waited for the turns finds another number, and moves nobody. It never gives the turns back.
    ARefusedWalkKeepsItsTurns => [
        "carrick-kernel model::by_key::many::a_refused_move_gives_its_turns_back" says "a thread sleeps for ever",
        "carrick-kernel model::by_key::ships::a_refused_move_gives_its_turns_back" says "a thread sleeps for ever"];
    /// A walk gives the turn back after its second hold, and it needs a third one.
    ATurnIsForTwoHolds => [
        "carrick-kernel model::by_key::many::a_walk_keeps_the_turn_to_its_end" says "all or none",
        "carrick-kernel model::by_key::ships::a_walk_keeps_the_turn_to_its_end" says "all or none"];
    /// A walk of several holds doesn't take the turn.
    AWalkKeepsNoTurn => [
        "carrick-kernel model::by_key::many::a_wake_all_beside_a_move" says "all or none",
        "carrick-kernel model::by_key::ships::a_wake_all_beside_a_move" says "all or none"];
    /// A move of several holds takes the turn of its first gate only.
    AMoveSkipsTheSecondTurn => [
        "carrick-kernel model::by_key::many::a_move_holds_the_second_gates_turn" says "all or none there",
        "carrick-kernel model::by_key::ships::a_move_holds_the_second_gates_turn" says "all or none there"];
    /// Waking some and moving the others are two walks, and somebody comes between them.
    AMoveIsTwoWalks => [
        "carrick-kernel model::by_key::many::a_walk_beside_one_that_wakes_and_moves" says "all or none",
        "carrick-kernel model::by_key::ships::a_walk_beside_one_that_wakes_and_moves" says "all or none"];
    /// A wake at two keys has two walks that begin at different times, and a move between them can make both miss a sleeper.
    AWakeAtTwoUsesTwoHolds => [
        "carrick-kernel model::by_key::many::a_wake_at_two_beside_a_move" says "it slept before both calls",
        "carrick-kernel model::by_key::ships::a_wake_at_two_beside_a_move" says "it slept before both calls"];
    /// The second walk of a wake at two keys asks who is there only once it has its turn, after the first one's last hold.
    TheSecondWalkBeginsLater => [
        "carrick-kernel model::by_key::many::a_wake_at_two_begins_once" says "it came after the wake",
        "carrick-kernel model::by_key::ships::a_wake_at_two_begins_once" says "it came after the wake"];
    /// A store to a copied page skips flushing the sleeper's CPU translation before waking.
    AStoreToANewPageSkipsFlush => [
        "carrick-kernel model::by_key::many::a_store_to_a_new_page" says "a thread sleeps for ever",
        "carrick-kernel model::by_key::ships::a_store_to_a_new_page" says "a thread sleeps for ever"];
}
