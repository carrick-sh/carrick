#![no_std]
#![no_main]

//! Asks real Linux what happens when a dying thread's robust list entry has an unreadable `next`
//! pointer while the entry's futex word (`entry + offset`) is still in a writable page.
//!
//! Each case also sets `list_op_pending` to a writable lock owned by the dying thread, so the
//! output shows both whether the entry's word is marked `FUTEX_OWNER_DIED` and whether `pending`
//! is still processed.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};

mod shared;
use shared::*;

const FUTEX_WAITERS: u32 = 1 << 31;
const FUTEX_OWNER_DIED: u32 = 1 << 30;
const TID: u32 = (1 << 30) - 1;
const SHARED_ANONYMOUS: u64 = 0x21;
const PROT_NONE: u64 = 0;
const PROT_READ_WRITE: u64 = 3;

#[repr(C)]
struct List {
    first: AtomicU64,
    offset: AtomicI64,
    pending: AtomicU64,
}

fn say_word(words: &[u8], word: u32) {
    let marks =
        i64::from(word & FUTEX_OWNER_DIED != 0) * 10 + i64::from(word & FUTEX_WAITERS != 0) * 100;
    say(words, marks + i64::from(word & TID != 0));
}

#[track_caller]
fn case(words: &[u8], entry_shift: u64, offset: i64, second_page: SecondPage) {
    title(words);
    let base = must(call(
        MMAP,
        [
            0,
            2 * PAGE as u64,
            PROT_READ_WRITE,
            SHARED_ANONYMOUS,
            u64::MAX,
            0,
        ],
    ));
    let page2 = base + PAGE as u64;
    let list_at = base + 0x40;
    let entry_at = page2 - entry_shift;
    let word_at = (entry_at as i64 + offset) as u64;
    let pending_word_at = base + 0x140;
    let pending_entry_at = (pending_word_at as i64 - offset) as u64;

    // SAFETY: `base..base + 2 * PAGE` was just mapped read-write and stays mapped on page 1.
    let list = unsafe { &*(list_at as *const List) };
    // SAFETY: both word addresses lie inside writable page 1 and are 4-byte aligned.
    let word = unsafe { &*(word_at as *const AtomicU32) };
    let pending_word = unsafe { &*(pending_word_at as *const AtomicU32) };

    if matches!(second_page, SecondPage::Writable) {
        // SAFETY: `entry_at` lies inside writable page 2 and is 8-byte aligned.
        unsafe { (*(entry_at as *const AtomicU64)).store(list_at, Ordering::SeqCst) };
    }

    let owner = fork();
    if owner == 0 {
        let me = must(call(GETTID, [])) as u32;
        word.store(me, Ordering::SeqCst);
        pending_word.store(me, Ordering::SeqCst);
        list.first.store(entry_at, Ordering::SeqCst);
        list.offset.store(offset, Ordering::SeqCst);
        list.pending.store(pending_entry_at, Ordering::SeqCst);
        must(call(SET_ROBUST_LIST, [list_at, size_of::<List>() as u64]));
        match second_page {
            SecondPage::Writable => {}
            SecondPage::ProtNone => {
                must(call(MPROTECT, [page2, PAGE as u64, PROT_NONE]));
            }
            SecondPage::Unmapped => {
                must(call(MUNMAP, [page2, PAGE as u64]));
            }
        }
        exit(7)
    }
    ended(owner, 7);
    say_word(b"  the lock ", word.load(Ordering::SeqCst));
    say_word(b"  the pending lock ", pending_word.load(Ordering::SeqCst));
    if !matches!(second_page, SecondPage::Unmapped) {
        must(call(MUNMAP, [page2, PAGE as u64]));
    }
    must(call(MUNMAP, [base, PAGE as u64]));
}

#[derive(Clone, Copy)]
enum SecondPage {
    Writable,
    ProtNone,
    Unmapped,
}

fn main(_: Start) {
    case(b"next is writable (control)", 0, -8, SecondPage::Writable);
    case(b"next is PROT_NONE", 0, -8, SecondPage::ProtNone);
    case(b"next is unmapped", 0, -8, SecondPage::Unmapped);
    case(
        b"next straddles into an unmapped page",
        4,
        -12,
        SecondPage::Unmapped,
    );
}
