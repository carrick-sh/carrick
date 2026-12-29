//! What can go wrong in `model/sleepers.rs`, a sketch of a wake that looks at a few sleepers in each hold, and who notices.
carrick_wire::mistakes! {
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
