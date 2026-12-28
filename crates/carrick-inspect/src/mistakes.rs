//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The walk through the tables takes a large page for a table, and goes on in what the page has.
    ALargePageIsATable => ["carrick-inspect space::tests::a_walk_finds_pages_of_each_size"
        says "a page of 0x200000 bytes"];
}
