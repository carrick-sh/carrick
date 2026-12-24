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
    /// Whoever runs a script finds the name that its caller gave it among its arguments, behind the script's path.
    AScriptKeepsItsFirstArgument => ["carrick-guest-linux chain::tests::a_script_is_run_by_another_file" says "\"/plain\", \"zero\", \"more\""];
}
