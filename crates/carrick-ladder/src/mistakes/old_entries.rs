//! What can go wrong in `old_entries`, and who notices.
carrick_wire::mistakes! {
    /// Any refusal by an old entry is excused, though no right came back. So a flush that a CPU never got passes.
    AnyOldEntryIsFine => ["carrick-ladder old_entries::tests::only_a_right_excuses_an_old_entry" says "old entries are excused by"];
}
