//! One place, one size: a record that is read while it is written.
fn main() { racy_review::both(|r| r.write(0, &[1u64, 2]).unwrap(), |r| { r.read::<[u64; 2]>(0).unwrap(); }) }
