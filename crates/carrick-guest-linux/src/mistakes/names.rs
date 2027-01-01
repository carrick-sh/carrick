//! What can go wrong in `names.rs`, and who notices.
carrick_wire::mistakes! {
    /// A folder gives its group to what is made in it, and the new file has the program's. So nobody of the group can use it.
    AFolderKeepsItsGroup => ["carrick-guest-linux names::tests::what_is_new_has_its_rights" says "the rights, the user and the group"];
    /// `mkdir` of a folder that is there says that it has made it. Two programs that lock with a folder both have the lock.
    AFolderThatIsThereIsNew => ["carrick-guest-linux names::tests::each_takes_only_its_own_kind" says "mkdir of what is there"];
    /// Somebody takes away the name of a folder on which something is mounted, and nobody finds the mount any more.
    AMountsNameCanGo => ["carrick-guest-linux names::tests::a_mount_keeps_its_name" says "rmdir where something is mounted"];
    /// `unlink` removes an empty folder too, where `rm` counts on an error.
    AnUnlinkTakesAnything => ["carrick-guest-linux names::tests::each_takes_only_its_own_kind" says "unlink of a folder"];
    /// What is made anew with mknod(2) has all the rights that it was asked for, and the umask takes none away.
    ANewPipeForgetsTheMask => ["carrick-guest-linux names::tests::mknod_makes_each_kind" says "the kind with its rights, and the device"];
    /// A pipe says that it is a device, because a number came with it.
    APipeHasADevice => ["carrick-guest-linux names::tests::mknod_makes_each_kind" says "the kind with its rights, and the device"];
    /// `rmdir` removes a file.
    ARmdirTakesAnything => ["carrick-guest-linux names::tests::each_takes_only_its_own_kind" says "rmdir of a file"];
    /// A process keeps its folder until nobody can ask about it any more, and by then no thread is there that could finish the folder's end.
    AnEndKeepsItsFolder => [
        "carrick-guest-linux names::tests::what_has_no_name_goes_with_its_last_user" says "REST: something ends in parts, and no thread is behind it",
        "carrick-guest-linux names::tests::a_tree_with_many_names_goes_with_who_stands_in_it" says "REST: something ends in parts, and no thread is behind it",
    ];
}
