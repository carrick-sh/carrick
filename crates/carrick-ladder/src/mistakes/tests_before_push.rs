//! What can go wrong in `tests_before_push`, and who notices.
carrick_wire::mistakes! {
    /// `scripts/before-push.sh` writes a push receipt even while the working tree is dirty.
    ReceiptOnDirtyTree => ["carrick-ladder dirty_tree_writes_no_receipt" says "must not write a receipt while dirty"];
}
