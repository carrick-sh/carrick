//! What can go wrong in `ask`, and who notices.
carrick_wire::mistakes! {
    /// Somebody mistypes the name of a program that they want a record of. Nobody is asked, and the answer is that all is well.
    AnUnknownNameIsFine => ["carrick-ladder ask::tests::a_name_that_nobody_has_is_an_error"
        says "assertion `left == right` failed"];
    /// The record of a case in a child of process 1 has a name of its own, and no test knows who that is.
    NobodyAsksAboutAChild => ["carrick-ladder ask::tests::somebody_asks_about_each_name"
        says "nobody asks Linux about"];
    /// A pull request has a program without a record, and its checks are green: whoever comes for new records is glad about them, and
    /// here everybody is.
    NobodyMissesARecord => ["carrick-ladder ask::tests::a_new_record_is_fine_only_for_whoever_came_for_it"
        says "These have no record in the tree yet"];
    /// Linux says something else than a record, and the run is green.
    AnotherAnswerIsFine => ["carrick-ladder ask::tests::another_answer_is_a_mistake_in_every_run"
        says "it ended with 3"];
}
