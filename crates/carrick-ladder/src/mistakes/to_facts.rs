//! What can go wrong in `to_facts`, and who notices.
carrick_wire::mistakes! {
    /// The tool that takes the lists apart loses a case, and that one is never run again.
    ACaseGetsLost => ["carrick-ladder every_entry_gets_into_a_file" says "no list of cases has"];
    /// It loses the last row of each table of `docs/linux.md`.
    ARowGetsLost => ["carrick-ladder every_row_becomes_an_entry" says "not as in entries.txt"];
}
