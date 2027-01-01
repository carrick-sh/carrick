//! What can go wrong in `shell_session`, and who notices.
carrick_wire::mistakes! {
    /// A line that differs from Docker is left off the missing-items list.
    ShellDiffNotListed => ["carrick-ladder differing_line_is_always_listed" says "differing line must be listed"];
    /// A hidden line is printed by name in the public log.
    ShellStopShownInPublicLog => ["carrick-ladder kernel_stop_is_never_shown_in_public_log" says "the log tells which line is left out"];
    /// The public log prints the rest of the list when a line is left out.
    ShellListShownWithHiddenLines => ["carrick-ladder hidden_line_leaves_nothing_else_in_log" says "the log tells which line is left out"];
    /// An unanswered kill is listed as a timeout instead of a hidden line.
    ShellUnansweredKillIsTimeout => ["carrick-ladder unanswered_kill_counts_as_hidden" says "the log tells which line is left out"];
    /// The kept file is still written when a line is left out.
    ShellKeptWrittenWithHiddenLines => ["carrick-ladder kept_file_is_not_written_with_hidden_lines" says "the log tells which line is left out"];
}
