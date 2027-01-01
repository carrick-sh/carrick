//! What can go wrong in `tests_before_push`, and who notices.
carrick_wire::mistakes! {
    /// `scripts/before-push.sh` writes a receipt even when `HEAD` moved while checks ran.
    ReceiptOnMovedHead => ["carrick-ladder head_changed_during_run_writes_no_receipt" says "must not write a receipt when HEAD moved"];
}
