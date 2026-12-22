fn main() { racy_review::both(|r| { r.read::<u32>(4).unwrap(); }, |r| { r.read::<[u32; 2]>(0).unwrap(); }) }
