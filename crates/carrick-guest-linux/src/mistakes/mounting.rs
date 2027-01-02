//! What can go wrong in `mounting.rs`, and who notices.
carrick_wire::mistakes! {
    /// A launch asks for mounts, and the program finds the image's own folders.
    NoMountIsMade => ["carrick-guest-linux mounting::tests::a_mount_covers_a_folder" says "a mount on /folder"];
    /// Every mount has the same rights, whatever folder it covers.
    AMountHasTheUsualRights => ["carrick-guest-linux mounting::tests::a_mount_goes_into_another_one" says "the mount that a link leads to"];
    /// A container's programs should be able to write to their root, and it's the image as it is.
    EveryRootIsTheImage => ["carrick-guest-linux mounting::tests::root::programs_change_their_root" says "what programs may do in their root"];
    /// What a container writes into its root counts for nobody.
    ARootCountsForNobody => ["carrick-ladder uses::a_root_counts_for_its_container" says "what is in a file of the root"];
    /// The folder where a program begins isn't in the image, and nobody makes it.
    NobodyMakesTheFirstFolder => ["carrick-guest-linux mounting::tests::root::a_launch_makes_its_folders" says "left: NotStarted(NotFound)"];
    /// The folder where a program begins is made with the rights of one for a mount.
    EverybodyWritesInTheFirstFolder => ["carrick-guest-linux mounting::tests::root::a_launch_makes_its_folders" says "where it begins"];
    /// Nobody may write in a mount, whatever its rights say.
    AMountIsOnlyRead => ["carrick-guest-linux mounting::tests::a_mount_covers_a_folder" says "who may write there"];
    /// Only root gets through a folder that was made for a mount.
    AFolderForAMountIsPrivate => ["carrick-guest-linux mounting::tests::a_mount_goes_into_another_one" says "the folder on the way"];
    /// A mount goes where no folder is, and only root may write there.
    OnlyRootWritesInAMadeMount => ["carrick-guest-linux mounting::tests::a_mount_goes_into_another_one" says "the folder that was made for a mount"];
    /// A mount without a place ends the launch as if there were no program.
    AMountThatIsNowhereIsNoProgram => ["carrick-guest-linux mounting::tests::a_mount_needs_a_folder" says "a mount on \"/nowhere\""];
    /// A program can fill `/dev` with files until the machine has no memory left.
    DevicesHaveNoLimit => ["carrick-guest-linux devices::tests::dev_has_a_limit" says "how much fits into /dev"];
    /// There is no `/dev/shm`, so its folder in `/dev` has no end of its own and no device of its own.
    NothingIsSharedInMemory => ["carrick-guest-linux devices::tests::each_is_in_dev" says "/dev/shm is a device of its own"];
}
