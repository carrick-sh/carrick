//! What can go wrong in `proc.rs`, and who notices.
carrick_wire::mistakes! {
    /// A process name with `)` or a space is cut short in `/proc/.../stat`.
    TheNameEndsTheField => ["carrick-ladder programs_from_the_manuals" says "proc_stat: not as on Linux"];
    /// Listing `/proc` drops the process that didn't fit into a full `Portion`.
    ProcListLosesTail => ["carrick-guest-linux family::tests::proc_root_list_portions" says "all processes listed through Portion"];
}
