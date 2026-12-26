//! Threads that allocate and free all the time. Each builds trees whose nodes are allocated one by one, counts them, and frees them
//! again. musl's allocator has one lock for all threads, so they stand in each other's way there, and its memory goes back to the
//! kernel and comes again. `against-docker` times it.
//!
//! Its argument is one text, such as `4 14 100`: so many threads, so many levels in each tree, and so many trees that each thread
//! builds. Each thread also keeps one tree until its end, so that what is freed lies between what stays.

use std::{env, process, thread};

struct Tree(Option<Box<[Tree; 2]>>);
impl Tree {
    fn with(levels: u32) -> Tree {
        Tree((levels > 1).then(|| Box::new([Tree::with(levels - 1), Tree::with(levels - 1)])))
    }
    fn nodes(&self) -> u64 {
        1 + self
            .0
            .as_ref()
            .map_or(0, |two| two.iter().map(Tree::nodes).sum())
    }
}

fn main() {
    let text = env::args().nth(1).unwrap_or_default();
    let numbers: Option<Vec<u32>> = text.split(' ').map(|word| word.parse().ok()).collect();
    let (threads, levels, trees) = match numbers.as_deref() {
        // More levels than that need more memory than anybody has.
        Some(&[threads @ 1..=64, levels @ 1..=26, trees]) => (threads, levels, trees),
        _ => {
            eprintln!("it needs threads, levels and trees, such as \"4 14 100\"");
            process::exit(2)
        }
    };
    let grows = move || {
        let kept = Tree::with(levels);
        let built: u64 = (0..trees).map(|_| Tree::with(levels).nodes()).sum();
        built + kept.nodes()
    };
    let all: Vec<_> = (0..threads).map(|_| thread::spawn(grows)).collect();
    let nodes: u64 = all
        .into_iter()
        .map(|one| one.join().expect("a thread has ended badly"))
        .sum();
    println!("threads={threads}");
    println!("nodes={nodes}");
    let each = (1u64 << levels) - 1;
    let right = nodes == u64::from(threads) * (u64::from(trees) + 1) * each;
    println!("each_tree_was_whole={right}");
}
