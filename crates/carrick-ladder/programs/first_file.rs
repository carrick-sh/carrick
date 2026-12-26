#![no_std]
#![no_main]

//! The first program that reads a file: open(2), read(2) and close(2). It writes `/greeting` to its output, and says nothing else.

mod shared;
mod shared_files;
use shared::*;
use shared_files::*;

fn main(_: Start) {
    let file = must(open(c"/greeting", 0));
    let mut bytes = [0u8; 64];
    loop {
        let place = bytes.as_mut_ptr() as u64;
        let len = must(call(READ, [file, place, bytes.len() as u64]));
        if len == 0 {
            break;
        }
        must(call(WRITE, [1, place, len]));
    }
    must(call(CLOSE, [file]));
}
