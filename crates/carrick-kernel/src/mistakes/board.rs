//! What can go wrong in `board.rs`, and who notices.
carrick_wire::mistakes! {
    /// A board changes at a drain point, and has more who wait than one hold looks at. Nobody tells the others.
    ABoardForgetsTheRest => ["carrick-kernel model::boards::many::a_rest_is_finished_later" says "who has heard",
        "carrick-kernel model::boards::ships::a_rest_is_finished_later" says "who has heard"];
    /// A thread looks at the next ones, and only then says that it's no longer on the way. Another one has changed the board in between, and relies on it.
    ABoardSaysLateThatItLooks => ["carrick-kernel model::boards::many::a_change_as_the_last_part_ends" says "who has heard",
        "carrick-kernel model::boards::ships::a_change_as_the_last_part_ends" says "who has heard"];
}
