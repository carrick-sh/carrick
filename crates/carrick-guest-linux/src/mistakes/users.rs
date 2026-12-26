//! What can go wrong in `users.rs`, and who notices.
carrick_wire::mistakes! {
    /// A server gives its rights away and hears that it has, and it goes on as root. Nobody else hears of that either.
    ADifferentUserIsFine => ["carrick-ladder nobody_becomes_somebody_else" says "how the parent ended"];
    /// The same with its group.
    ADifferentGroupIsFine => ["carrick-ladder nobody_becomes_somebody_else" says "how the parent ended"];
    /// A program without any room asks how many groups there are, and hears that its room is too small.
    NoRoomIsTooLittle => ["carrick-ladder programs_from_the_manuals" says "getgroups: not as on Linux"];
}
