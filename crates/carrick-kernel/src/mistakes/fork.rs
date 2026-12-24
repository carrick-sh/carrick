//! What can go wrong in `fork.rs`, and who notices.
carrick_wire::mistakes! {
    /// Its parent has been killed, and the child is there nevertheless.
    CommitsBesideAKill => ["carrick-ladder a_parent_killed_before_the_commit_has_no_child"
        says "it has a child"];
    /// A container is being ended, and hasn't come to a process yet that forks.
    JoinsWhileEnding => ["carrick-ladder a_container_ends_as_a_process_forks"
        says "a process joins a container that has ended"];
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
