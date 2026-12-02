struct BadEpollRecord {
    // ruleid: carrick-no-raw-epoll-user-data-field
    epoll_user_data: u64,
}
struct GoodEpollRecord {
    // ok: carrick-no-raw-epoll-user-data-field
    epoll_user_data: EpollUserData,
}
fn bad(epoll_bits: u64) -> EpollUserData {
    // ruleid: carrick-no-narrow-epoll-user-data
    EpollUserData::from_guest(epoll_bits as u32 as u64)
}
fn good(epoll_bits: u64) -> EpollUserData {
    // ok: carrick-no-narrow-epoll-user-data
    EpollUserData::from_guest(epoll_bits)
}
