//! Pipes with a name, and words that a program shares with its children.
#![allow(dead_code, reason = "no program needs all of it")]

use super::must;
use std::{ffi::CString, sync::atomic::AtomicU32};

#[track_caller]
pub fn make_fifo(path: &CString) {
    unsafe { must(libc::mkfifo(path.as_ptr(), 0o600)) };
}
/// Words that are 0 and stay shared after a fork.
#[track_caller]
pub fn shared<const N: usize>() -> &'static [AtomicU32; N] {
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let kind = libc::MAP_SHARED | libc::MAP_ANONYMOUS;
    unsafe { &*super::slice6::map(-1, 0, super::slice6::page(), both, kind).cast() }
}
#[track_caller]
pub fn epoll() -> i32 {
    unsafe { must(libc::epoll_create1(0)) }
}
#[track_caller]
pub fn listen(epoll: i32, file: i32, to: i32) {
    let mut event = libc::epoll_event {
        events: to as u32,
        u64: 7,
    };
    unsafe {
        must(libc::epoll_ctl(
            epoll,
            libc::EPOLL_CTL_ADD,
            file,
            &mut event,
        ))
    };
}
/// What has happened to the one file there, or 0 if nothing has for so many milliseconds. With -1 it waits for ever.
#[track_caller]
pub fn heard(epoll: i32, at_most: i32) -> u32 {
    let mut event = libc::epoll_event { events: 0, u64: 0 };
    match unsafe { must(libc::epoll_wait(epoll, &mut event, 1, at_most)) } {
        0 => 0,
        _ => event.events,
    }
}
