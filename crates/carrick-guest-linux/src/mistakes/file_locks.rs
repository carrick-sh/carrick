//! What can go wrong in `file_locks.rs`, and who notices.
carrick_wire::mistakes! {
    /// Two open files share the lock, and a third one is alone beside them.
    OneIsAloneBesideOthers => ["carrick-guest-linux file_locks::ships::alone_beside_two_who_share" says "LOCK: an open file has what its file knows nothing of"];
    /// Two threads have one open file. One shares the lock with somebody else, and the other one waits to be alone. That somebody lets go, and nobody
    /// says so, because the file isn't free.
    OnlyAFreeFileIsNews => ["carrick-guest-linux file_locks::ships::a_thread_waits_beside_its_own_file" says "a thread sleeps for ever"];
    /// A lock is let go of, and whoever waits for it never hears of that.
    NobodyHearsOfAFreeFile => ["carrick-guest-linux file_locks::ships::two_want_to_be_alone" says "a thread sleeps for ever"];
    /// The last descriptor of an open file is closed, and its lock stays for ever.
    ALockStaysAfterItsFile => ["carrick-guest-linux file_locks::ships::a_file_is_closed_beside_one_who_waits" says "a thread sleeps for ever"];
    /// An open file that has the lock can't have it again, or another kind of it.
    ItsOwnLockIsInItsWay => ["carrick-guest-linux file_locks::ships::two_change_at_once" says "a thread sleeps for ever"];
    /// Two share the lock, and both want to be alone. Each keeps what it has, and waits for the other one.
    AChangeKeepsTheOldOne => ["carrick-guest-linux file_locks::ships::two_change_at_once" says "a thread sleeps for ever",
        "carrick-guest-linux file_locks::ships::from_alone_to_shared" says "a change that was refused has kept the old lock"];
    /// Somebody finds the lock taken. It's let go of, and only then do they read how often that has happened.
    AWaiterReadsTheNewsLate => ["carrick-guest-linux file_locks::ships::two_want_to_be_alone" says "a thread sleeps for ever"];
}
