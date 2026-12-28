//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A folder's names come in some other order, and whoever looks for one in the middle doesn't find it.
    NamesAreNotSorted => ["carrick-pack names_are_sorted_by_bytes" says "aren't sorted"];
    /// An archive has a name in some old encoding, and nobody can make an image of it.
    OnlyTextIsAName => ["carrick-pack a_name_needs_no_text" says "a name of any bytes"];
    /// A program that maps a file sees something behind its end.
    TheLastPageHasMore => ["carrick-pack nothing_lies_between_two_files" says "behind the end of a file"];
    /// So does one if the packed file was longer once.
    WhatWasThereStays => ["carrick-pack nothing_lies_between_two_files" says "behind the end of a file"];
    /// Whoever reads files out of an archive has to go through it once for each.
    ContentsComeByName => ["carrick-pack contents_are_asked_for_in_their_order" says "in another order"];
    /// A file's number depends on what was added before it, so two packs of one tree differ.
    WhoCameFirstIsFirst => ["carrick-pack who_was_added_first_shows_nowhere" says "somebody sees which folder came first"];
    /// An image without an end fills the disk.
    AnyAmountIsPacked => ["carrick-pack tests::an_image_that_no_machine_can_map_is_refused" says "with /, the image is too large"];
    /// The room for all texts is as large as the names need, and a file's bytes lie where the links lead. Nobody sees it in a
    /// small image, because the texts are filled up to a page.
    LinksTakeNoRoom => ["carrick-pack long_texts_have_room" says "a long text has lost its room"];
    /// The same with the names.
    NamesTakeNoRoom => ["carrick-pack long_texts_have_room" says "a long text has lost its room"];
    /// Whoever has a file of its own for a place hears that there is one already.
    NobodyForgets => ["carrick-pack what_is_forgotten_makes_room" says "what was forgotten is still there"];
}
