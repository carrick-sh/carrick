//! What can go wrong in `memory.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program maps something at 0, so its null pointers point to something.
    ANullPointerIsAPlace => ["carrick-ladder every_listed_program_ran" says "maps: "];
    /// `mprotect` reaches behind the last page that a program can have, and says that all is well.
    TheEndIsNoHole => ["carrick-guest-linux calls::a_right_reaches_to_the_last_page" says "at a program's last page"];
}
