//! One side writes a field, the other reads the whole record.
fn main() { racy_review::both(|r| r.write(4, &7u32).unwrap(), |r| { r.read::<[u32; 2]>(0).unwrap(); }) }
