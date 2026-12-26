//! What can go wrong in `sockets.rs`, and who notices.
carrick_wire::mistakes! {
    /// `socket` hears of a type that there isn't, and speaks of the family. On Linux that is EINVAL.
    AnyTypeIsOne => ["carrick-ladder programs_from_the_manuals" says "no_sockets: not as on Linux"];
    /// `getpeername` says of a descriptor that is only a place in the tree that it's no socket. Linux says that it isn't open.
    APlaceIsNoSocketEither => ["carrick-ladder programs_from_the_manuals" says "no_sockets: not as on Linux"];
}
