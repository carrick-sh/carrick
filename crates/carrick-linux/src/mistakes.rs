//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A folder's names come in some other order, and whoever looks for one in the middle doesn't find it.
    NamesAreNotSorted => ["carrick-linux names_are_sorted_by_bytes" says "aren't sorted"];
    /// A program that maps a file sees something behind its end.
    TheLastPageHasMore => ["carrick-linux nothing_lies_between_two_files" says "behind the end of a file"];
    /// So does one if the packed file was longer once.
    WhatWasThereStays => ["carrick-linux nothing_lies_between_two_files" says "behind the end of a file"];
    /// Whoever writes to one name of a file doesn't see it under the other.
    AHardLinkIsACopy => ["carrick-linux a_folder_comes_back_as_it_was" says "links: 1"];
    /// The image has a file of the host that isn't in the folder.
    ALinkIsFollowed => ["carrick-linux a_link_out_of_the_folder_isnt_followed" says "somebody followed a link"];
    /// The host's order of names decides what the image looks like.
    AsTheHostListsThem => ["carrick-linux packing_twice_gives_the_same_bytes" says "as the host lists the names"];
    /// `/etc/hosts` has the name that some machine had when somebody made the image.
    TheImagesOwnFilesStay => ["carrick-linux carrick_has_files_of_its_own" says "the image's own files stay"];
    /// An image without an end fills the disk.
    AnyAmountIsPacked => ["carrick-linux pack::tests::an_image_that_no_machine_can_map_is_refused" says "there is no room"];
    /// The head of a packed file is damaged, and the kernel gets it.
    NobodyLooksAtTheHead => ["carrick-linux a_damaged_head_is_refused" says "nobody says so"];
}
