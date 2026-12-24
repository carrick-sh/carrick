#![no_std]
#![no_main]

//! Only to measure (#4811). `waves 32x100`: 100 times, 32 children live at once, and then all end. `waves 32x0` does so for ever.
//! `waves c100` computes 100 times over 2 MiB of its own memory.

mod shared;
use shared::*;

static mut OWN: Memory<{ 2 << 20 }> = Memory([0; 2 << 20]);

fn number_of(digits: &[u8]) -> u64 {
    digits
        .iter()
        .fold(0, |all, digit| 10 * all + u64::from(digit - b'0'))
}
fn wave(size: u64) {
    let gate = Pipe::new();
    for _ in 0..size {
        if fork() == 0 {
            // Until process 1 closes it.
            gate.reader().wait();
            exit(0)
        }
    }
    gate.close();
    for _ in 0..size {
        let mut status = 0u32;
        must(call(WAIT4, [u64::MAX, &raw mut status as u64]));
        if status != 0 {
            exit(9)
        }
    }
}
/// One word of each page, over and over, so what it takes is mostly finding pages.
fn compute(times: u64) {
    let own = &raw mut OWN as *mut u64;
    for _ in 0..times {
        for round in 0..100 {
            for page in 0..512 {
                // SAFETY: it's ours, and it's as large. Each page has its word at another place.
                unsafe {
                    let at = own.add(page * 512 + (page * 8 + round) % 512);
                    at.write_volatile(at.read_volatile() + 1)
                }
            }
        }
    }
}

fn main(start: Start) {
    match start.part {
        [b'c', times @ ..] => compute(number_of(times)),
        part => {
            let x = part.iter().position(|one| *one == b'x').unwrap_or(0);
            let (size, waves) = (number_of(&part[..x]), number_of(&part[x + 1..]));
            let mut done = 0;
            while waves == 0 || done < waves {
                wave(size);
                done += 1
            }
        }
    }
    say(b"done ", 1)
}
