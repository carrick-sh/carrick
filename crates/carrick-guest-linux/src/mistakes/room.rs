//! What can go wrong in `room.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program asks for room for no bytes, and hears that it's there.
    RoomForNothing => ["carrick-guest-linux room::tests::room_comes_before_its_bytes" says "no bytes"];
    /// Whoever has a file only to read makes it longer.
    WhoeverReadsGetsRoom => ["carrick-guest-linux room::tests::room_comes_before_its_bytes" says "only to read"];
    /// `SEEK_DATA` says where the bytes are, and the next `read` begins somewhere else.
    WhoeverFindsStaysThere => ["carrick-guest-linux room::tests::room_comes_before_its_bytes" says "the place is there now"];
}
