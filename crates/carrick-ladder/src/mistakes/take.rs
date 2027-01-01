//! What can go wrong in `take`, and who notices.
carrick_wire::mistakes! {
    /// A run asked about no case at all, and there is no new record. That looks as if Linux had said what the records say.
    NobodyWasAsked => ["carrick-ladder take::tests::a_log_has_its_records" says "something is wrong"];
    /// Whoever takes records out of a log believes that all of them were made in one image.
    ARecordFitsAnyImage => ["carrick-ladder take::tests::a_record_belongs_to_its_image"
        says "it is of this image"];
    /// Linux says something else than the record that is here, and the new one takes its place without a word.
    AChangedAnswerIsTaken => ["carrick-ladder take::tests::an_answer_that_changed_is_no_new_record"
        says "nobody saw that the answer changed"];
    /// A log has two records of one case, and only the first one says that a call comes sometimes. That is lost.
    TheSecondAnswerIsEnough => ["carrick-ladder take::tests::a_call_that_comes_only_sometimes_is_no_change"
        says "the mark is lost"];
    /// A program makes a call that nobody has heard before, only not each time. Its new record goes into the tree like that.
    ANewCallIsOnlySometimes => ["carrick-ladder take::tests::a_call_that_comes_only_sometimes_is_no_change"
        says "nobody saw the new call"];
}
