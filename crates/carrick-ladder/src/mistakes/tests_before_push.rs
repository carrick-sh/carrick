//! What can go wrong in `tests_before_push`, and who notices.
carrick_wire::mistakes! {
    /// `scripts/before-push.sh` writes a receipt even when `HEAD` moved while checks ran.
    ReceiptOnMovedHead => ["carrick-ladder head_changed_during_run_writes_no_receipt" says "must not write a receipt when HEAD moved"];
    /// A new source- or list-only test file is missing from `scripts/before-push.sh` and nobody notices.
    MissingSourceTestGoesUnnoticed => ["carrick-ladder every_source_and_list_test_is_in_before_push" says "source/list test missing from scripts/before-push.sh"];
    /// `scripts/before-push.sh` stays silent when fewer than 40 GB are free on disk.
    LowDiskWarningSilenced => ["carrick-ladder low_disk_space_warns_without_failing" says "expected low-disk warning under 40 GB"];
    /// `scripts/before-push.sh` stays green when fewer `--exact` tests run than it named.
    ShortExactTestCountIgnored => ["carrick-ladder exact_test_running_fewer_than_named_fails_and_writes_no_receipt" says "fewer exact tests than named must fail"];
}
