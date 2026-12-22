//! Twelve bytes: a word and four bytes, on both sides alike.
fn main() { racy_review::both(|r| r.write(0, &[1u32; 3]).unwrap(), |r| { r.read::<[u32; 3]>(0).unwrap(); }) }
