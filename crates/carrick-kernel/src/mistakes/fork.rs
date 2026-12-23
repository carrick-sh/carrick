//! What can go wrong in `fork.rs`, and who notices.
carrick_wire::mistakes! {
    /// Its parent has been killed, and the child is there nevertheless.
    CommitsBesideAKill => [
        "carrick-ladder a_parent_killed_before_the_commit_has_no_child"
            says "it has a child",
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
    /// A child is there, and its family hears of it only in the next hold of its lock.
    FamilyHearsLater => [
        "carrick-kernel model::forks::many::a_kill_of_everybody"
            says "1 children, and so many made a step",
        "carrick-kernel model::forks::one::a_kill_of_everybody"
            says "1 children, and so many made a step"];
}
