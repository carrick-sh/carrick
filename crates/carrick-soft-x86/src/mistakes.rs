//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A block goes on with a page that has changed since it began (bug 1 of #4397).
    BlockMixesVersions => ["carrick-soft-x86 first_run"
        says "it ran an instruction that was gone before the page was finished"] only_on "x86_64";
    /// The engine locks an instruction only if it has the prefix. `XCHG` doesn't need one (bug 4).
    XchgIsntLocked => ["carrick-soft-x86 xchg_split" says "nobody got the lock, or two did"] only_on "x86_64";
    /// It asks whether any code has changed, and only then walks to the block's page (bug 7).
    CounterBeforeTheWalk => ["carrick-soft-x86 code_remap" says "it ran a page that had moved"] only_on "x86_64";
    /// `INVLPG` does nothing.
    NoFlush => [
        "carrick-soft-x86 pte_flip" says "it ran the page that was there before the flush",
        "carrick-soft-x86 data_remap" says "it used the old page after the flush",
        "carrick-soft-x86 unmap" says "it reached a page that was gone",
        "carrick-soft-x86 code_remap" says "it ran a page that had moved"] only_on "x86_64";
    KickWaitsForABlock => ["carrick-soft-x86 kick_before_entry" says "it ran a block after a kick"] only_on "x86_64";
    /// `LOCK INC` loses its lock when it is written anew.
    LockPrefixDropped => ["carrick-soft-x86 lock_line" says "a locked add was lost"] only_on "x86_64";
}
