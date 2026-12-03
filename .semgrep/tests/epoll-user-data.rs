struct BadEpollRecord {
    // ruleid: carrick-no-raw-epoll-user-data-field
    epoll_user_data: u64,
}
struct RawEpollField {
    // ruleid: carrick-no-raw-user-data-in-epoll
    user_data: u64,
}
struct GoodEpollRecord {
    // ok: carrick-no-raw-epoll-user-data-field
    epoll_user_data: EpollUserData,
}
fn bad(raw: u64) -> EpollUserData {
    // ruleid: carrick-no-narrow-epoll-user-data
    EpollUserData::from_guest(raw as u32 as u64)
}
fn good(epoll_bits: u64) -> EpollUserData {
    // ok: carrick-no-narrow-epoll-user-data
    EpollUserData::from_guest(epoll_bits)
}

fn bad_field(report: EpollReport) -> u64 {
    // ruleid: carrick-no-narrow-epoll-field-data
    report.data.raw() as u32 as u64
}

// ruleid: carrick-no-raw-epoll-record-data
struct EpollReport {
    data: u64,
}
// ruleid: carrick-no-raw-epoll-record-data
pub struct LinuxEpollEvent {
    pub data: u64,
}

// ruleid: carrick-no-raw-epoll-record-data
struct RawAtomicEpollItem {
    data: AtomicU64,
}

// ok: carrick-no-raw-epoll-record-data
struct TypedAtomicEpollItem {
    data: AtomicEpollUserData,
}
