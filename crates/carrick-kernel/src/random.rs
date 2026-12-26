//! Random bytes for every program, all from the one seed that the machine got.
//!
//! They are ChaCha20's, from RFC 8439. Each request makes one block while the key is its own. Half of it is the next
//! key, so what is kept here never tells what somebody got before. The other half is a key for this request alone,
//! which makes its bytes afterwards. So a long request holds up nobody.
//!
//! Only another request waits for the block. The kernel's lock is open meanwhile: with it closed, every CPU that wanted
//! anything at all waited for the cipher.
//!
//! **An old key is nowhere in memory.** The seed goes straight from its place into the first key, and leaves
//! zeros. Every key and every block stays where it was made, and is wiped when it's done.
#![deny(clippy::todo)]
use carrick_mem::Sys;
use carrick_sync::{At, Current, LayoutL, MaySleep, RwMutex};
use carrick_wire::{Seed, bytes_of, must, wrong};
use core::ptr;

pub(crate) struct Random<S: Sys> {
    next: RwMutex<Key, LayoutL, S>,
}
impl<S: Sys> Random<S> {
    /// It has no key until [`begin`](Self::begin). First it moves to its place for good, and with a key it would
    /// leave a copy behind.
    pub(crate) fn new() -> Self {
        Random {
            next: RwMutex::new(Key([0; 8])),
        }
    }
    pub(crate) fn begin<H: MaySleep>(&self, at: &mut At<'_, H>, seed: &Seed) {
        let begun = self.next.write_now(at, |next, _| seed.take(&mut next.0));
        must(begun, "nobody asks before there is a kernel")
    }
    /// Bare: random bytes, which mean nothing until the caller says so.
    pub(crate) fn fill<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        into: &mut [u8],
    ) {
        let mut mine = Key([0; 8]);
        if wrong!(TheKeyIsLeftToTheNext) {
            let mut copy = Key([0; 8]);
            self.next.read(at, me, |next, _| copy.0 = next.0);
            self.next.write(at, me, |next, at| {
                copy.another(&mut mine, at);
                next.0 = copy.0
            });
        } else {
            self.next
                .write(at, me, |next, at| next.another(&mut mine, at))
        }
        mine.fill(into)
    }
}

struct Key([u32; 8]);
impl Drop for Key {
    fn drop(&mut self) {
        wipe(&mut self.0)
    }
}
impl Key {
    /// Turns into the next key, and makes `other` one that nobody else gets.
    ///
    /// That is a lot of work. So whoever calls it shows a level that may sleep, which nobody has inside of a spinlock.
    fn another<L: MaySleep>(&mut self, other: &mut Key, _: &At<'_, L>) {
        let mut block = Block([[0; 4]; 4]);
        self.block(0, &mut block);
        let mut unused = [0; 8];
        let next = if wrong!(EverybodyGetsTheSame) {
            &mut unused
        } else {
            &mut self.0
        };
        let both = next.iter_mut().chain(&mut other.0);
        both.zip(block.0.as_flattened())
            .for_each(|(to, from)| *to = *from);
    }
    /// Bare: random bytes, which mean nothing until the caller says so.
    fn fill(&self, into: &mut [u8]) {
        let mut left = into.iter_mut();
        for n in 0.. {
            if left.len() == 0 {
                return;
            }
            let mut block = Block([[0; 4]; 4]);
            self.block(if wrong!(EveryBlockIsTheFirst) { 0 } else { n }, &mut block);
            let bytes = bytes_of(&block.0).iter();
            bytes.zip(&mut left).for_each(|(from, to)| *to = *from);
        }
    }
    /// The block function: RFC 8439, 2.3. The nonce is always 0, because no key makes a block twice.
    ///
    /// Bare: the cipher's own counter of blocks.
    fn block(&self, counter: u32, to: &mut Block) {
        // "expand 32-byte k"
        const NAME: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
        let last = [counter, 0, 0, 0];
        let start = || NAME.iter().chain(&self.0).chain(&last);
        let words = to.0.as_flattened_mut().iter_mut();
        words.zip(start()).for_each(|(word, start)| *word = *start);
        let [a, b, c, d] = &mut to.0;
        for _ in 0..10 {
            quarters(a, b, c, d);
            // The same again, along the diagonals.
            b.rotate_left(1);
            c.rotate_left(2);
            d.rotate_left(3);
            quarters(a, b, c, d);
            b.rotate_right(1);
            c.rotate_right(2);
            d.rotate_right(3);
        }
        let words = to.0.as_flattened_mut().iter_mut();
        words
            .zip(start())
            .for_each(|(word, start)| *word = word.wrapping_add(*start));
    }
}
type Row = [u32; 4];
/// It is the next key and somebody's own, or the bytes that somebody gets.
struct Block([Row; 4]);
impl Drop for Block {
    fn drop(&mut self) {
        wipe(self.0.as_flattened_mut())
    }
}
/// Bare: the cipher's own words, which nobody reads any more.
fn wipe(words: &mut [u32]) {
    for word in words {
        // SAFETY: it's a word of ours. As nobody reads it again, the compiler would leave out any other write.
        unsafe { ptr::from_mut(word).write_volatile(0) }
    }
}
/// The quarter round of each column: RFC 8439, 2.1.
///
/// Bare: the cipher's own words.
fn quarters(a: &mut Row, b: &mut Row, c: &mut Row, d: &mut Row) {
    step(a, b, d, 16);
    step(c, d, b, 12);
    step(a, b, d, 8);
    step(c, d, b, 7);
}
/// Bare: the cipher's own words, and by how many bits they turn.
fn step(to: &mut Row, from: &Row, turned: &mut Row, by: u32) {
    for ((to, from), turned) in to.iter_mut().zip(from).zip(turned) {
        *to = to.wrapping_add(*from);
        *turned = (*turned ^ *to).rotate_left(by);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_wire::Cursor;
    use core::{array, mem::ManuallyDrop};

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
    fn block(key: &Key, counter: u32) -> [u32; 16] {
        let mut block = Block([[0; 4]; 4]);
        key.block(counter, &mut block);
        array::from_fn(|n| block.0.as_flattened()[n])
    }
    #[test]
    fn a_block_is_what_the_rfc_says() {
        for (seed, counter, want) in VECTORS {
            assert_eq!(block(&read(&seed), counter), want);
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
        let (mut keys, mut own) = (read(&VECTORS[0].0), read(&VECTORS[2].0));
        // SAFETY: this thread has no other, and holds nothing.
        let at = unsafe { At::enter() };
        for want in [
            VECTORS[0].2,
            block(&Key(VECTORS[0].2[..8].try_into().unwrap()), 0),
        ] {
            keys.another(&mut own, &at);
            assert_eq!((&keys.0[..], &own.0[..]), want.split_at(8));
        }
    }
    #[test]
    fn a_key_is_gone_when_it_is_done() {
        let mut key = ManuallyDrop::new(Key(array::from_fn(|n| n as u32 + 1)));
        let mut block = ManuallyDrop::new(Block([[1, 2, 3, 4]; 4]));
        // SAFETY: once, and zeros are a key and a block too.
        unsafe {
            ManuallyDrop::drop(&mut key);
            ManuallyDrop::drop(&mut block);
        }
        assert_eq!((key.0, block.0), ([0; 8], [[0; 4]; 4]));
    }
}
