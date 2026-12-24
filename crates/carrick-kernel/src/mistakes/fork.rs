//! What can go wrong in `fork.rs`, and who notices.
carrick_wire::mistakes! {
    /// Its parent has been killed, and the child is there nevertheless.
    CommitsBesideAKill => ["carrick-ladder a_parent_killed_before_the_commit_has_no_child"
        says "it has a child"];
    /// A container is being ended, and hasn't come to a process yet that forks.
    JoinsWhileEnding => ["carrick-ladder a_container_ends_as_a_process_forks"
        says "a process joins a container that has ended"];
}
