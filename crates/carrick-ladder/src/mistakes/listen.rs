//! What can go wrong in `listen`, and who notices.
carrick_wire::mistakes! {
    /// Whoever listens to a program's calls goes before the program has been ended. Linux refuses it every call from then on, and it goes
    /// on with that.
    TheListenerLetsGoFirst => ["carrick-ladder listen::tests::a_filter_stays_until_the_program_has_been_ended"
        says "the filter went before the program"] only_on "x86_64";
    /// A container never came, and only the listener's error is told, not Docker's.
    TheReasonIsLost => ["carrick-ladder listen::tests::a_container_that_never_comes_says_why"
        says "no such image"] only_on "x86_64";
    /// Nobody tells the listener that the container is gone, so it waits until its time is over.
    NobodyHangsUp => ["carrick-ladder listen::tests::a_container_that_never_comes_says_why"
        says "hasn't called"] only_on "x86_64";
    /// What Docker takes to make a container counts as the program's time. On a busy machine it's over before the program has begun.
    DockersTimeCountsToo => ["carrick-ladder listen::tests::a_programs_time_begins_when_it_comes"
        says "it had all the time it needed to come"] only_on "x86_64";
    /// Whoever listens says that there is no memory, and lets the call through.
    MemoryNeverRunsOut => ["carrick-ladder who_listens_can_take_something_away" says "it had no memory"] only_on "x86_64";
    /// Whoever listens says that a child was killed, and it goes on.
    NobodyIsKilled => ["carrick-ladder who_listens_can_take_something_away" says "it was killed"] only_on "x86_64";
    /// A child is killed, its container ends because of that, and whoever killed it can't say so any more. Then nobody was killed.
    ACutKillTookNothing => ["carrick-ladder a_container_may_end_before_whoever_kills_says_so" says "it was killed"] only_on "x86_64";
    /// Whoever listens lets the call through that he has to refuse.
    NobodyIsRefused => ["carrick-ladder who_listens_can_refuse_a_call" says "it was refused"] only_on "x86_64";
    /// Whoever listens keeps a program's input to himself. It finds the null device, and says something else than its record.
    WhoIsHeardHasNoInput => ["carrick-ladder who_is_heard_says_the_same" says "reads_input"] only_on "x86_64";
}
