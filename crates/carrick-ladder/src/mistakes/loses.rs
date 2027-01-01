//! What can go wrong in `loses`, and who notices.
carrick_wire::mistakes! {
    /// A case ends in a way that its facts don't have, and nobody says so. Then a batch finds it.
    AnyEndWillDo => ["carrick-ladder early::facts_that_say_too_little_are_named" says "nobody misses `after`"] only_on "x86_64";
    /// A case runs in a container that lacks its files, and what it says there is taken for the end that Linux gives it.
    AnyImageWillDo => ["carrick-ladder early::a_case_of_another_image_is_refused" says "nobody has put its files there"] only_on "x86_64";
    /// The same if it ends early for any other reason.
    AnyWholeRunWillDo => ["carrick-ladder loses::tests::a_whole_run_is_its_record" says "it has ended early"] only_on "x86_64";
    /// A program loses each kind of call only once, when it comes for the first time.
    TheFirstTimeIsEnough => ["carrick-ladder loses::tests::a_small_program_loses_each_of_its_calls" says "it was lost only once"] only_on "x86_64";
    /// A program that burns its CPU gets as many runs as any other, and a pull request waits for eight minutes.
    ASlowProgramGetsThemAll => ["carrick-ladder loses::tests::a_slow_program_gets_fewer_runs" says "it takes many minutes"] only_on "x86_64";
}
