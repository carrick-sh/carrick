//! What can go wrong in `rseq.rs`, and who notices.
carrick_wire::mistakes! {
    /// A thread is on another CPU now, and its record still says the old one.
    AStaleCpu => ["carrick-ladder cases_that_run_already_n_z" says "rseq: not as on Linux"];
    /// A thread loses its CPU in the middle of a sequence, and goes on there as if nothing had happened.
    NobodyIsSentBack => ["carrick-ladder cases_that_run_already_n_z" says "rseq-signal: not as on Linux"];
    /// A thread loses its CPU in a call, and is sent back from there.
    ACallEndsItToo => ["carrick-ladder cases_that_run_already_n_z" says "rseq-sequence: not as on Linux"];
    /// Whoever can write to a sequence sends its thread to any place that he likes.
    AnySignatureWillDo => ["carrick-ladder cases_that_run_already_n_z" says "rseq-wrong: not as on Linux"];
    /// A sequence goes on in the kernel, or behind the last page, and the thread stays where it is.
    AnyPlaceWillDo => ["carrick-ladder cases_that_run_already_n_z" says "rseq-wrong: not as on Linux"];
    /// A thread has left its sequence, and the record still names that.
    TheNameStays => ["carrick-ladder cases_that_run_already_n_z" says "rseq-sequence: not as on Linux"];
    /// A handler runs in the middle of a sequence, and behind it the thread goes on there.
    SignalSkipsRseq => ["carrick-ladder cases_that_run_already_n_z" says "rseq-signal: not as on Linux"];
    /// A sequence can't be left, or can't be read. The program goes on as if it weren't there.
    ABrokenSequenceIsForgotten => ["carrick-ladder cases_that_run_already_n_z" says "rseq-wrong: not as on Linux"];
    /// A program gives up a record that it may only read, hears EFAULT, and still has it. Linux 6.12 does that.
    GoesWithAnAnswer => ["carrick-ladder cases_that_run_already_n_z" says "rseq-wrong: not as on Linux"];
    /// A child of `vfork` writes its CPU into the record of its parent, which isn't there.
    AVforkKeepsTheRecord => ["carrick-ladder cases_that_run_already_n_z" says "rseq-vfork: not as on Linux"];
    /// A child of `vfork` has registered the place of its parent. The parent comes back to its old CPU, and finds the child's there.
    AChildsNumberStays => ["carrick-ladder cases_that_run_already_n_z" says "rseq-vfork: not as on Linux"];
    /// A new program can't register a record: the old one's is still there, in a memory that has gone.
    ANewProgramHasTheOldRecord => ["carrick-ladder cases_that_run_already_n_z" says "rseq: not as on Linux"];
}
