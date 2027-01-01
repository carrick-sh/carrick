//! What can go wrong in `crash`, and who notices.
carrick_wire::mistakes! {
    /// A job on GitHub lets each crash start a program, and the machine runs out of memory.
    ACrashMayStartAProgram => ["carrick-ladder crash::tests::a_job_stops_it_first" says "nobody stops it"];
}
