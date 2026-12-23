//! Random bytes for every program, all from the one seed that the machine got.
//!
//! They are ChaCha20's, from RFC 8439. Each request takes one block under the lock. Half of it is the next key,
//! so what is kept here never tells what somebody got before. The other half is a key for this request alone,
//! which makes its bytes outside the lock. So a long request holds up nobody.
#![deny(clippy::todo)]
use carrick_mem::Sys;
use carrick_sync::{At, Law, Level, Locked, ObjectL};
use carrick_wire::{Cursor, bytes_of, must, wrong};

pub(crate) struct Random<S: Sys> {
    next: Locked<Key, ObjectL, S>,
}
impl<S: Sys> Random<S> {
    pub(crate) fn new(seed: [u8; 32]) -> Self {
        let key = must(Cursor::new(&seed).take(), "a key is as long as a seed");
        Random {
            next: Locked::new(Key(key)),
        }
    }
    pub(crate) fn fill<H: Level>(&self, at: &mut At<'_, H>, into: &mut [u8]) {
        let mine = self.next.with(at, |next, _| next.another());
        mine.fill(into)
    }
}

struct Key([u32; 8]);
impl Law for Key {
    /// Nobody waits for a key.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl Key {
    /// Turns into the next key, and gives one away that nobody else gets.
    fn another(&mut self) -> Key {
        let block = self.block(0);
        let mut halves = Cursor::new(bytes_of(&block));
        let mut half = || must(halves.take(), "a block is two keys");
        let (next, other) = (half(), half());
        if !wrong!(EverybodyGetsTheSame) {
            self.0 = next;
        }
        Key(other)
    }
    fn fill(self, into: &mut [u8]) {
        for (piece, n) in into.chunks_mut(size_of::<Block>()).zip(0..) {
            let block = self.block(if wrong!(EveryBlockIsTheFirst) { 0 } else { n });
            let (some, _) = bytes_of(&block).split_at(piece.len());
            piece.copy_from_slice(some);
        }
    }
    /// The block function: RFC 8439, 2.3. The nonce is always 0, because no key makes a block twice.
    fn block(&self, counter: u32) -> Block {
        let [k0, k1, k2, k3, k4, k5, k6, k7] = self.0;
        // "expand 32-byte k"
        let [c0, c1, c2, c3] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
        #[rustfmt::skip]
        let start = [
            c0, c1, c2, c3,
            k0, k1, k2, k3,
            k4, k5, k6, k7,
            counter, 0, 0, 0,
        ];
        let [mut a, mut b, mut c, mut d] = rows(start);
        for _ in 0..10 {
            quarters(&mut a, &mut b, &mut c, &mut d);
            // The same again, along the diagonals.
            b.rotate_left(1);
            c.rotate_left(2);
            d.rotate_left(3);
            quarters(&mut a, &mut b, &mut c, &mut d);
            b.rotate_right(1);
            c.rotate_right(2);
            d.rotate_right(3);
        }
        let mut end = [a, b, c, d];
        let words = end.as_flattened_mut().iter_mut();
        words
            .zip(start)
            .for_each(|(word, start)| *word = word.wrapping_add(start));
        end
    }
}
type Row = [u32; 4];
type Block = [Row; 4];
fn rows(all: [u32; 16]) -> Block {
    let mut rows = [[0; 4]; 4];
    rows.as_flattened_mut().copy_from_slice(&all);
    rows
}
/// The quarter round of each column: RFC 8439, 2.1.
fn quarters(a: &mut Row, b: &mut Row, c: &mut Row, d: &mut Row) {
    step(a, b, d, 16);
    step(c, d, b, 12);
    step(a, b, d, 8);
    step(c, d, b, 7);
}
fn step(to: &mut Row, from: &Row, turned: &mut Row, by: u32) {
    for ((to, from), turned) in to.iter_mut().zip(from).zip(turned) {
        *to = to.wrapping_add(*from);
        *turned = (*turned ^ *to).rotate_left(by);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8439, A.1: a key, the counter, and the state at the end. The nonce of these four is 0.
    #[rustfmt::skip]
    const VECTORS: [([u8; 32], u32, [u32; 16]); 4] = [
        (key([]), 0, [
            0xade0b876, 0x903df1a0, 0xe56a5d40, 0x28bd8653,
            0xb819d2bd, 0x1aed8da0, 0xccef36a8, 0xc70d778b,
            0x7c5941da, 0x8d485751, 0x3fe02477, 0x374ad8b8,
            0xf4b8436a, 0x1ca11815, 0x69b687c3, 0x8665eeb2,
        ]),
        (key([]), 1, [
            0xbee7079f, 0x7a385155, 0x7c97ba98, 0x0d082d73,
            0xa0290fcb, 0x6965e348, 0x3e53c612, 0xed7aee32,
            0x7621b729, 0x434ee69c, 0xb03371d5, 0xd539d874,
            0x281fed31, 0x45fb0a51, 0x1f0ae1ac, 0x6f4d794b,
        ]),
        (key([(31, 1)]), 1, [
            0x2452eb3a, 0x9249f8ec, 0x8d829d9b, 0xddd4ceb1,
            0xe8252083, 0x60818b01, 0xf38422b8, 0x5aaa49c9,
            0xbb00ca8e, 0xda3ba7b4, 0xc4b592d1, 0xfdf2732f,
            0x4436274e, 0x2561b3c8, 0xebdd4aa6, 0xa0136c00,
        ]),
        (key([(1, 0xff)]), 2, [
            0xfb4dd572, 0x4bc42ef1, 0xdf922636, 0x327f1394,
            0xa78dea8f, 0x5e269039, 0xa1bebbc1, 0xcaf09aae,
            0xa25ab213, 0x48a6b46c, 0x1b9d9bcb, 0x092c5be6,
            0x546ca624, 0x1bec45d5, 0x87f47473, 0x96f0992e,
        ]),
    ];
    /// Zeros, but for these bytes.
    const fn key<const N: usize>(bytes: [(usize, u8); N]) -> [u8; 32] {
        let mut key = [0; 32];
        let mut n = 0;
        while n < N {
            key[bytes[n].0] = bytes[n].1;
            n += 1;
        }
        key
    }
    fn read(seed: &[u8; 32]) -> Key {
        Key(Cursor::new(seed).take().unwrap())
    }
    #[test]
    fn a_block_is_what_the_rfc_says() {
        for (seed, counter, want) in VECTORS {
            assert_eq!(read(&seed).block(counter), rows(want));
        }
    }
    /// The first two vectors have the same key, and are one after the other.
    #[test]
    fn a_long_request_gets_one_block_after_the_other() {
        let want = [VECTORS[0].2, VECTORS[1].2];
        let want = bytes_of(&want);
        for len in 0..=want.len() {
            let mut got = [0; 128];
            read(&VECTORS[0].0).fill(&mut got[..len]);
            let wrong = (0..128).find(|&n| got[n] != if n < len { want[n] } else { 0 });
            assert_eq!(wrong, None, "of {len} bytes, this is the first wrong one");
        }
    }
    /// The first request gets the second half of the first block as its key, and the second one that of the
    /// block that the first half makes.
    #[test]
    fn no_two_requests_have_a_key_in_common() {
        let mut keys = read(&VECTORS[0].0);
        let first = VECTORS[0].2;
        let Key(got) = keys.another();
        assert_eq!((&keys.0[..], &got[..]), first.split_at(8));
        let second = keys.block(0);
        let Key(got) = keys.another();
        assert_eq!((&keys.0[..], &got[..]), second.as_flattened().split_at(8));
    }
}
