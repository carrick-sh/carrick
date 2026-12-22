//! A small random source, so that a run can be repeated from its seed.
pub mod program;
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 { self.next() % n }
    pub fn one_in(&mut self, n: u64) -> bool { self.below(n) == 0 }
    /// Mostly small, near `len`, or near the top.
    pub fn number(&mut self, len: u64) -> u64 {
        match self.below(10) {
            0 => 0,
            1 => self.next(),
            2 => u64::MAX - self.below(80),
            3 => len.wrapping_add(self.below(9)).wrapping_sub(4),
            4 => 1u64 << self.below(64),
            _ => self.below(len + 1),
        }
    }
}
/// Runs `work(seed, until)` on `cpus` threads for `secs` seconds and adds up what they return.
pub fn spread(work: fn(u64, std::time::Instant) -> [u64; 4]) -> [u64; 4] {
    let arg = |i, or| std::env::args().nth(i).map_or(or, |a| a.parse().unwrap());
    let (secs, cpus, seed) = (arg(1, 30u64), arg(2, 2u64), arg(3, 1u64));
    let until = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    let all: Vec<_> = (0..cpus).map(|i| std::thread::spawn(move || work(seed * 1000 + i, until))).collect();
    let mut sum = [0; 4];
    for one in all { for (s, n) in sum.iter_mut().zip(one.join().expect("a thread failed")) { *s += n } }
    sum
}
