//! What can go wrong in `futex.rs`, and who notices.
carrick_wire::mistakes! {
    /// Whoever wakes some wakes one more.
    WakesOneTooMany => [
        "carrick-kernel model::futexes::many::a_wake_a_time_and_a_kill" says "one was to be woken",
        "carrick-kernel model::futexes::one::a_wake_a_time_and_a_kill" says "one was to be woken"];
    /// A wake finds fewer sleepers than it may wake. Those who come later don't sleep.
    AWakeLeavesItsMark => [
        "carrick-kernel model::futexes::many::a_wake_is_a_moment" says "were woken",
        "carrick-kernel model::futexes::one::a_wake_is_a_moment" says "were woken"];
    /// A sleeper looks at the number before it takes the lock. In between somebody changes it and wakes nobody, and then it sleeps for ever.
    LooksBeforeTheLock => [
        "carrick-kernel model::futexes::many::a_store_then_a_wake" says "a thread sleeps for ever",
        "carrick-kernel model::futexes::one::a_store_then_a_wake" says "a thread sleeps for ever"];
    /// Whoever moves sleepers compares the number before it takes the lock. So it also moves those who came after somebody had changed it.
    ComparesOutsideTheLock => [
        "carrick-kernel model::futexes::many::a_move_beside_a_store" says "it has moved one who came later",
        "carrick-kernel model::futexes::one::a_move_beside_a_store" says "it has moved one who came later"];
    /// Somebody has slept with some bits, and is moved. From then on any bit wakes it.
    AMovedOneLosesItsBits => [
        "carrick-kernel model::futexes::many::a_moved_one_is_woken_there" says "it has other bits",
        "carrick-kernel model::futexes::one::a_moved_one_is_woken_there" says "it has other bits"];
}
