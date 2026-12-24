//! What can go wrong in `fork.rs`, and who notices.
carrick_wire::mistakes! {
    /// Its parent has been killed, and the child is there nevertheless.
    CommitsBesideAKill => [
        "carrick-ladder a_parent_killed_before_the_commit_has_no_child"
            says "it has a child",
        "carrick-ladder a_signal_at_any_moment"
            says "strikes: not as on Linux",
        "carrick-kernel model::forks::many::a_kill_of_the_parent"
            says "a process forks after its end",
        "carrick-kernel model::forks::one::a_kill_of_the_parent"
            says "a process forks after its end",
        "carrick-kernel model::forks::one::a_kill_of_everybody"
            says "1 children, and so many made a step"];
    /// A container is being ended, and hasn't come to a process yet that forks.
    JoinsWhileEnding => [
        "carrick-ladder a_container_ends_as_a_process_forks"
            says "a process joins a container that has ended",
        "carrick-kernel model::forks::many::a_large_container_ends"
            says "a process joins a container that has ended",
        "carrick-kernel model::forks::one::a_large_container_ends"
            says "a process joins a container that has ended"];
    /// Only the first process of a container can fork. Any other hears that it has been killed, and nobody has.
    OnlyTheFirstForks => [
        "carrick-kernel model::forks::many::the_first_one_leaves"
            says "a process was ended, and its thread hasn't heard of it",
        "carrick-kernel model::forks::one::the_first_one_leaves"
            says "a process was ended, and its thread hasn't heard of it"];
    /// A child is there, and its family hears of it only in the next hold of its lock. This is planted in the model's own small
    /// family, `model/family.rs`, which ships nowhere. It moves to Linux's `family.rs` once the model runs that one (#4636).
    FamilyHearsLater => [
        "carrick-kernel model::forks::many::a_signal_to_everybody"
            says "how often each of them was told",
        "carrick-kernel model::forks::one::a_signal_to_everybody"
            says "how often each of them was told",
        "carrick-kernel model::forks::many::a_kill_of_everybody"
            says "1 children, and so many made a step",
        "carrick-kernel model::forks::one::a_kill_of_everybody"
            says "1 children, and so many made a step"];
    /// A signal goes to everybody while a process forks, and the fork doesn't look for it. This one is planted in the model's own
    /// family too. In Linux's it's `GroupMissesTheNewChild`.
    ForkMissesASignalToAll => [
        "carrick-kernel model::forks::many::a_signal_to_everybody"
            says "how often each of them was told",
        "carrick-kernel model::forks::one::a_signal_to_everybody"
            says "how often each of them was told"];
    /// Whoever waits until a copy has loaded waits for ever, because it never loads anything.
    CopyNeverLoads => ["carrick-ladder a_container_ends_with_its_first_process"
        says "every thread sleeps, and the row isn't over"];
    /// The personality has news for the whole family, so there can't be a child just now. There is one all the same.
    RefusalIsIgnored => ["carrick-ladder an_abandoned_child_leaves_nothing"
        says "the family refuses"];
    /// A piece of the heap stays for each parent and not for each child. So two parents have the same, unless one of them never
    /// had a child.
    FirstChildLeavesAPiece => ["carrick-ladder nothing_is_left_after_two_thousand_children"
        says "what a process has after 1000 children, on 1 CPUs"];
}
