//! What can go wrong in `halt.rs`, and who notices.
carrick_wire::mistakes! {
    /// A thread has slept from one halt into the next, and thinks that it has counted itself for that one. So nobody hears that all stand.
    ASecondHaltHasTheOldNumber => [
        "carrick-kernel model::halts::ships::two_halts_and_an_end_between" says "a thread sleeps for ever",
        "carrick-kernel halt::tests::whoever_stood_for_the_last_one_counts_anew" says "that was another halt"];
    /// The last thread that ran goes for good. All others stand, and nobody says so.
    AnExitForgetsTheHalt => [
        "carrick-kernel model::halts::ships::the_last_that_ran_leaves" says "a thread sleeps for ever",
        "carrick-kernel halt::tests::whoever_leaves_may_be_the_last_that_ran" says "only one is left, and it stands"];
    /// A thread comes while the others have to stand. It runs, and it's said that all stand.
    ANewThreadIsntCounted => [
        "carrick-kernel model::halts::ships::a_thread_comes_during_a_halt"
            says "a thread still runs, and it's said that all stand",
        "carrick-kernel halt::tests::a_new_one_runs_until_it_stands" says "the new one runs"];
    /// A thread that stood has gone, and still counts for one that runs.
    WhoeverStoodStillCounts => [
        "carrick-kernel model::halts::ships::a_kill_beside_a_halt" says "a thread still runs, and it's said that all stand",
        "carrick-kernel halt::tests::whoever_stood_and_leaves_counts_no_more" says "one still runs"];
    /// All stand, one of them goes, and it's said again. Whoever counts the stops of a child would find two.
    AllStandTwice => ["carrick-kernel halt::tests::all_stand_only_once" says "that was no news any more"];
    /// The only thread goes before it has stood, and it's said that all stand.
    AnEmptyHouseStands => ["carrick-kernel halt::tests::if_nobody_is_left_nobody_stands" says "nobody is left"];
    /// Two tell all threads to look at the same time, and the later one goes on where the earlier one was. Whoever had been told before that
    /// never hears that it may go on.
    ANewWalkBeginsWhereTheOldOneWas => ["carrick-kernel model::halts::ships::a_thread_begins_a_halt_beside_its_end"
        says "a thread sleeps for ever"];
    /// Somebody drops the news that all stand, and no test build stops.
    NobodyMissesTheNews => ["carrick-kernel halt::tests::nobody_drops_the_news" says "test did not panic as expected"];
    /// A thread that stands hears only a kill, and never that it may go on.
    WhoeverStandsIsDeaf => ["carrick-kernel model::halts::ships::two_halts_and_an_end_between"
        says "a thread sleeps for ever"];
    /// A thread counts itself, and writes down where it came in only as it goes to sleep. Whoever hears meanwhile that all stand finds it running.
    WhereItStandsComesWithTheSleep => ["carrick-kernel model::halts::ships::two_halts_and_an_end_between"
        says "a thread stands, and nobody can say where"];
    /// A thread goes on after a halt, and leaves its place written down. Its next sleep shows the call in which it once stood.
    WhereItStoodStays => ["carrick-kernel model::halts::ships::two_halts_and_an_end_between"
        says "a program runs, and it still says where it stood"];
    /// A thread looks, and takes its alert back only then. If the halt has ended in between, that was the alert that said so.
    LooksBeforeItTakes => ["carrick-kernel model::halts::ships::two_halts_and_an_end_between"
        says "a thread sleeps for ever"];
}
