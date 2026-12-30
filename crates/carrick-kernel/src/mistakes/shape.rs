//! What can go wrong in `shape.rs`, and who notices.
carrick_wire::mistakes! {
    /// Two threads put things into each other. Each looks for itself, and both are right.
    NobodyHoldsTheShape => ["carrick-kernel model::shape::many::two_close_a_ring" says "a thing holds itself",
        "carrick-kernel model::shape::ships::two_close_a_ring" says "a thing holds itself"];
    /// The lock opens after the look, and before the change.
    TheShapeOpensTooSoon => ["carrick-kernel model::shape::many::two_make_a_row_too_long" says "so many are in a row",
        "carrick-kernel model::shape::ships::two_make_a_row_too_long" says "so many are in a row"];
    /// Three in a row go into the last of three others.
    OnlyTheWayDownCounts => ["carrick-kernel model::shape::many::five_in_a_row" says "so many are in a row",
        "carrick-kernel model::shape::ships::five_in_a_row" says "so many are in a row"];
    /// Two rows are joined, and there is one too many.
    SixInARow => ["carrick-kernel model::shape::many::five_in_a_row" says "so many are in a row",
        "carrick-kernel model::shape::ships::five_in_a_row" says "so many are in a row"];
    /// A thing holds very many others, and whoever puts it somewhere has the lock for as long as that takes.
    TheWayHasNoEnd => ["carrick-kernel model::shape::many::a_look_has_an_end" says "too many below",
        "carrick-kernel model::shape::ships::a_look_has_an_end" says "too many below"];
    /// Many are below, many are above, and each way alone would do.
    EachWayHasStepsOfItsOwn => ["carrick-kernel model::shape::many::a_look_has_an_end" says "too many both ways",
        "carrick-kernel model::shape::ships::a_look_has_an_end" says "too many both ways"];
}
