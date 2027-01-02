//! What can go wrong in `chain.rs`, and who notices.
carrick_wire::mistakes! {
    /// A folder may be run, as its mode seems to say, and is refused only when somebody reads it. By then it's another error.
    AFolderIsRun => ["carrick-guest-linux load::tests::whoever_asks_for_no_program_goes_on" says "failed: /folder"];
    /// A script runs although nobody may run the file that its first line names, or although that is a folder.
    AnyInterpreterWillDo => ["carrick-guest-linux chain::tests::a_mistake_on_the_way_leaves_the_old_program" says "/wants_a_folder, which is"];
    /// A script's arguments may be longer than there is room for, because only those of its caller were counted.
    AScriptsStringsAreFree => ["carrick-guest-linux chain::tests::a_scripts_strings_count_too" says "right: [0, -7, 3, 0, 3]"];
    /// One more script can run another one than on Linux.
    SixScripts => ["carrick-guest-linux chain::tests::a_mistake_on_the_way_leaves_the_old_program" says "/deep/6, which is"];
    /// The sixth script is one too many whatever its first line says, so nobody hears that the file which it names isn't there.
    NobodyLooksBehindTheSixth => ["carrick-guest-linux chain::tests::a_mistake_on_the_way_leaves_the_old_program" says "/deep/lost_6, which is"];
    /// A script or a program names its interpreter without a `/` in front, and that is looked for in the root, wherever the caller is.
    AnInterpreterIsFromTheRoot => ["carrick-guest-linux chain::tests::a_relative_interpreter_is_where_the_caller_is" says "script in /deep"];
    /// An interpreter doesn't run if it has no code where it starts. Linux doesn't look at that, and SIGSEGV ends it.
    AnInterpreterStartsInItsCode => ["carrick-guest-linux chain::tests::an_interpreter_may_start_where_it_has_no_code" says "at its head"];
    /// A script's process is called as the program that runs it: `sh`, and not `configure`.
    AScriptIsCalledAsWhoRunsIt => ["carrick-guest-linux chain::tests::a_new_program_has_a_name_of_its_own" says "what /script is called"];
    /// Whoever runs a script finds the name that its caller gave it among its arguments, behind the script's path.
    AScriptKeepsItsFirstArgument => ["carrick-guest-linux chain::tests::a_script_is_run_by_another_file" says "\"/plain\", \"zero\", \"more\""];
    /// A program starts from a mount, and whoever has mounted that has said that none may.
    AnyMountRunsPrograms => ["carrick-guest-linux mounting::tests::a_mount_says_whether_programs_run" says "execve, and programs may run there: false"];
    /// A file counts as running before anybody has asked whether it may run there. Whoever has it open to write is in the way of a start that is refused anyway.
    ARefusedStartCounts => ["carrick-guest-linux mounting::tests::a_mount_says_whether_programs_run" says "execve of a file that is open to write, and programs may run there: false"];
}
