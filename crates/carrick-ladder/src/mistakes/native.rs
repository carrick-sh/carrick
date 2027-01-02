//! What can go wrong in `native`, and who notices.
carrick_wire::mistakes! {
    /// A record from the other CPU is as good as one from this one.
    ARecordFromTheWrongCpu => ["carrick-ladder a_record_for_another_program_is_refused"
        says "RecordError::ArchMismatch"];
    /// A program ends in another way than on real Linux, and nobody says what it wrote before that. So one red run isn't enough to know why.
    OnlyItsEndIsSaid => ["carrick-ladder a_record_for_another_program_is_refused" says "nobody knows why it has stopped"];
    /// A program has ended as it does on real Linux, and nobody looks at what it wrote.
    OnlyTheEndIsCompared => ["carrick-ladder a_program_that_must_fail_fails"
        says "that isn't what it did"];
    /// A record is damaged, and the test says that there is none yet and that somebody should ask Linux.
    AWrongRecordIsMissing => ["carrick-ladder a_missing_record_isnt_a_wrong_one"
        says "this record is wrong, and not missing"];
    /// A program that goes wrong takes the memory of the whole machine, and the ones beside it fail.
    MemoryHasNoLimit => ["carrick-ladder no_program_takes_all_the_memory"
        says "it got them all"] only_on "x86_64";
    /// The memory of a program ran out, Docker says so too late, and the program's end counts as its answer.
    WhoIsKilledHasAnswered => ["carrick-ladder native::tests::who_is_killed_hasnt_answered"
        says "somebody killed it"] only_on "x86_64";
    /// The image or the container has changed, and the old records of the early programs still count.
    AnotherRunnerIsTheSame => ["carrick-ladder early::a_record_of_another_runner_is_refused"
        says "nobody asks Linux again"];
    /// The refused calls of `wait4-groups` are taken for those of `wait4-clones`, because it is the same program.
    ArgumentsDontCount => ["carrick-ladder native::tests::a_list_is_of_one_case" says "it is another case"]
        only_on "x86_64";
    /// A program says something else while somebody listens, and its calls are taken for all that it makes.
    NobodyComparesWhoIsHeard => ["carrick-ladder native::tests::only_who_said_the_same_was_heard"
        says "it said something else"] only_on "x86_64";
    /// Somebody listens to a program only once, and what a thread did in that run is taken for what it always does.
    OneRunSaysAllCalls => ["carrick-ladder native::tests::a_call_that_comes_only_sometimes_is_marked"
        says "somebody listened once"] only_on "x86_64";
    /// A call that a program makes only sometimes isn't among its calls, and nobody waits for carrick to have it.
    SometimesIsNever => ["carrick-ladder native::tests::a_call_that_comes_only_sometimes_is_marked"
        says "all that it makes"] only_on "x86_64";
    /// A program didn't make the call this time that somebody wanted to refuse, and counts as one that ends without it.
    OneRefusalIsEnough => ["carrick-ladder native::tests::a_call_that_comes_only_sometimes_is_really_refused"
        says "it came late"] only_on "x86_64";
    /// Any program may still make calls when its time is over, and nobody sees that its list is too short.
    AnybodyMayGoOn => ["carrick-ladder native::tests::only_who_said_the_same_was_heard"
        says "it went on"] only_on "x86_64";
    /// The refused calls of a record are of an older program, and nobody sees it.
    AnyListWillDo => ["carrick-ladder take::tests::a_record_that_doesnt_fit_itself_is_refused"
        says "something is wrong"];
    /// A record is only a digest, and nobody can read what the program wrote.
    NobodyMissesTheText => ["carrick-ladder take::tests::a_record_that_doesnt_fit_itself_is_refused"
        says "something is wrong"];
    /// A record whose program said "this program can't go on" is accepted as valid.
    ARecordThatCantGoOnIsTaken => ["carrick-ladder take::tests::a_record_that_cant_go_on_is_refused"
        says "cant go on record must be refused"];
    /// An older Linux record is used even when running on Linux 7.0.
    OlderRecordOnAnyLinux => ["carrick-ladder older_linux_records_are_used_only_where_named"
        says "7.0 must use the main record"];
    /// `agrees` (`native::ask_case`) calls `record_of` directly instead of `record_of_on_linux`, ignoring older-Linux records.
    AgreesIgnoresOlderLinux => ["carrick-ladder older_linux_records_are_used_only_where_named"
        says "agrees must use the 6.12 record"];
    /// On a machine that runs programs without a container, a case with trees in memory has none either.
    TreesAreMountedInTheMachine => ["carrick-ladder native::every_case::no_tree_is_ever_mounted_in_the_machine"
        says "has no container, First"];
    /// Docker never hears of a container's limit on threads and processes, so a program finds none.
    ALimitIsNotPassedOn => ["carrick-ladder native::every_case::only_who_asks_for_it_gets_another_container"
        says "the limit of task_limit, First"];
    /// On a machine that runs programs without a container, a case with such a limit has none either, and nothing stops it.
    ALimitIsLeftToTheMachine => ["carrick-ladder native::every_case::nobody_asks_for_a_limit_without_a_container"
        says "task_limit has no container, First"];
    /// Every case finds a tree in memory, so what it says of its files isn't what its record was taken for.
    EveryCaseFindsATree => ["carrick-ladder native::every_case::only_who_asks_for_it_gets_another_container"
        says "gets [\"--tmpfs=/tmp\"]"];
    /// A program with a new record says something else as a child without an `execve`, and nobody minds.
    AChildMaySayAnything => ["carrick-ladder a_new_record_is_for_a_child_too"
        says "as a child it has a parent that is process 1"] only_on "x86_64";
}
