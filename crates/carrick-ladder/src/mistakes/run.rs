//! What can go wrong in `run`, and who notices.
carrick_wire::mistakes! {
    /// A test says of a crash first where it was, in a line of its own. That changes with the code, so no list can name the case and the words.
    ItsPlaceComesFirst => ["carrick-ladder run::tests::a_crash_has_its_case_and_its_words_in_one_line" says "no list can name both"];
    /// Whoever asks for a program in a child gets it as process 1, and most of them say the same there.
    EverybodyIsProcess1 => [
        "carrick-ladder every_form_of_every_program::as_a_child" says "grandchildren that process 1 inherited",
        "carrick-ladder every_form_of_every_program::after_an_exec" says "grandchildren that process 1 inherited"];
    /// A program that another one should become is that one's child from its start. It says the same, without any `execve`.
    NobodyBecomesAProgram => ["carrick-ladder run::tests::a_program_after_an_exec_is_another_ones_child" says "begins as itself"];
    /// One program hangs, and a later one does something else than on Linux. The first one doesn't hide the second.
    OneNeverEnds => ["carrick-ladder every_form_of_every_program::as_process_1"
        says "descriptors: OutputMismatch"] only_waits 2;
    /// A test waits for something that a machine tells nobody. The machine has stopped, and the test sees that only once its time is over.
    NobodyLooksWhetherItRuns => ["carrick-ladder whoever_waits_hears_that_the_machine_has_stopped"
        says "it heard that the machine has stopped only after"];
}
