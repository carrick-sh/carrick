//! What can go wrong in `shell_session`, and who notices.
carrick_wire::mistakes! {
    /// A line that differs from Docker is left off the missing-items list.
    ShellDiffNotListed => ["carrick-ladder differing_line_is_always_listed" says "differing line must be listed"];
    /// A line that stopped the kernel is printed by name in the public log.
    ShellStopShownInPublicLog => ["carrick-ladder kernel_stop_is_never_shown_in_public_log" says "stopped line id must not appear in public log"];
}
