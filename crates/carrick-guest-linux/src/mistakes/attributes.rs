//! What can go wrong in `attributes.rs`, and who notices.
carrick_wire::mistakes! {
    /// A damaged image has a device that says it's a folder, and programs believe it.
    ADeviceMayBeAFolder => ["carrick-guest-linux attributes::tests::a_device_of_no_kind_is_damage" says "with the mode 0o40600"];
    /// `lstat` of a link says what it leads to, so nobody who copies a tree ever sees a link.
    LstatFollows => ["carrick-guest-linux attributes::tests::linux_said_it_of_each_file" says "lstat(/link)"];
    /// `test -w /dev/null` says no, and some scripts then throw nothing away.
    ADeviceIsOnTheRoot => ["carrick-guest-linux attributes::tests::linux_said_who_may_what" says "/null"];
    /// Two containers from two images have files with the same device and the same number, so a program that sees both takes two
    /// different files for one.
    AllImagesAreOneDevice => ["carrick-guest-linux attributes::tests::each_image_is_a_device" says "the second image"];
    /// `stat` says that a file was read when it was written last.
    AReadIsAWrite => ["carrick-guest-linux attributes::tests::stat_tells_the_times_apart" says "each time in its place"];
    /// `access` treats a writable mount such as `/proc` as read-only and returns EROFS for `W_OK`.
    AccessIgnoresWritable => ["carrick-guest-linux read::tests::proc_syscalls_on_fake_cpu" says "faccessat2 AT_EMPTY_PATH W_OK on /proc"];
    /// `access` says that one may run a file, and `execve` says that nobody runs anything from its mount.
    AccessIgnoresItsMount => ["carrick-guest-linux mounting::tests::a_mount_says_whether_programs_run" says "access to a file, and programs may run there: false"];
    /// `stat` counts a file's blocks by its length, as if each page of it were there.
    AHoleHasBlocks => ["carrick-guest-linux room::tests::room_comes_before_its_bytes" says "a hole has no blocks"];
}
