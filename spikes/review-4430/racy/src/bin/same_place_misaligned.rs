//! At an odd place, but the same one: bytes, then words, on both sides alike.
fn main() { racy_review::both(|r| r.write(3, &[1u8; 21]).unwrap(), |r| { r.read::<[u8; 21]>(3).unwrap(); }) }
