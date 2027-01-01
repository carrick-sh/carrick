//! What can go wrong in `look_cost`, and who notices.
carrick_wire::mistakes! {
    /// A program was over before anybody asked. The one round after its end passes for one of the program's.
    ARoundAfterItsEndIsLikeAnyOther => ["carrick-ladder look_cost::tests::a_round_after_the_end_is_no_round_of_the_program" says "AsksAfterItsEnd"];
    /// Whoever reads a program's output stops once there is enough of it. Then the program writes into a pipe that nobody has.
    WhoeverReadsHasEnough => ["carrick-ladder look_cost::tests::all_is_read_and_the_end_is_kept" says "all of it is read"];
}
