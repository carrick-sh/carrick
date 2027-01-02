//! What can go wrong in `links.rs`, and who notices.
carrick_wire::mistakes! {
    /// A link that somebody wants to be a folder is made all the same, as a file's name.
    ASlashMeansNothingToALink => ["carrick-guest-linux links::tests::a_slash_is_for_a_folder" says "symlink and a slash"];
    /// Nobody asks whether the new name is in the file's mount. So whoever wants a name there that is taken hears of the mount first.
    AMountIsNoBorder => ["carrick-guest-linux links::tests::no_file_has_a_name_in_another_mount" says "link, taken in another mount"];
}
