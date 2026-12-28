//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The walk through the tables takes a large page for a table, and goes on in what the page has.
    ALargePageIsATable => ["carrick-inspect space::tests::a_walk_finds_pages_of_each_size"
        says "a page of 0x200000 bytes"];
    /// On arm64 a program's address is looked up in the kernel's table. So it leads to a page of the kernel's.
    BothHalvesHaveOneTable => ["carrick-inspect space::tests::each_half_of_arm64_has_its_own_table"
        says "a program's address in the kernel's table"];
}
