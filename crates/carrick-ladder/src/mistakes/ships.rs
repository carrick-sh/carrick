//! What can go wrong in `ships`, and who notices.
carrick_wire::mistakes! {
    /// A test needs a kernel that checks itself no longer, and still nobody runs it with the one that ships.
    AnOldReasonStays => ["carrick-ladder ships::tests::an_old_reason_is_an_error" says "it passes, whatever it says"];
    /// It fails there for a reason that nobody knows, and that is taken for the known one.
    AnyFailureWillDo => ["carrick-ladder ships::tests::an_old_reason_is_an_error" says "it fails for another reason"];
    /// A test says the listed words on its way, and then the kernel crashes. The words are there, and nobody hears of the crash.
    AWordOnTheWayWillDo => ["carrick-ladder ships::tests::an_old_reason_is_an_error" says "it said so on its way"];
}
