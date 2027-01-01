//! What can go wrong in `facts`, and who notices.
carrick_wire::mistakes! {
    /// The build script overlooks a program's file, so nobody runs that program.
    AFileIsLeftOut => ["carrick-ladder every_file_is_found_and_formatted" says "the files, and what we know"];
    /// `OlderLinuxVersion::try_new` accepts Linux 7.0 and later, allowing the main record to be shadowed.
    OlderLinuxAllowsSeven => ["carrick-ladder older_linux_records_are_used_only_where_named"
        says "7.0 must be refused"];
    /// A case's tree in memory has no limit, so a program could fill the machine, and what it asks about a full one never comes.
    AMountHasNoLimit => ["carrick-ladder directly::tests::who_has_mounts_has_a_container_in_each_form"
        says "what Docker gets for mount_edges"];
}
