//! What can go wrong in `hosted`, and who notices.
carrick_wire::mistakes! {
    /// The tests' slow host answers a report at once. So a test that only passes with such a host fails on a busy machine, and nowhere
    /// else.
    AReportIsAnsweredAtOnce => ["carrick-ladder a_report_is_answered_last" says "the report, and the question for a command"];
}
