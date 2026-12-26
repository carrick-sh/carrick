#![no_std]
#![no_main]

//! mincore(2): which pages are in memory. The page has the errors, but not which comes first, nor what is written before a mistake
//! shows. Nobody has to say yes to a page that wasn't touched, and nobody promises a no: whoever brings one may bring its neighbours
//! too. So of new memory this asks before anybody has touched any of it, and after that only about what was touched.

mod shared;
use shared::*;

const MINCORE: u64 = number(27, 232);
const MADVISE: u64 = number(28, 233);
/// Where this process is.
const AT_FDCWD: u64 = -100i64 as u64;
const DONTNEED: u64 = 4;

const READ_WRITE: u64 = 3;
const PRIVATE: u64 = 2;
const PRIVATE_ANONYMOUS: u64 = 0x22;
const SHARED_ANONYMOUS: u64 = 0x21;
const ONE: u64 = PAGE as u64;
/// Where the user half may end, the highest first. That is up to the CPU and to how Linux was built. On x86-64 it has 56 bits or 47, less a
/// page. On arm64 it has 52 or 48. On carrick it has 47 on both, less a page.
const ENDS: [u64; 7] = [
    (1 << 56) - ONE,
    1 << 52,
    (1 << 52) - ONE,
    1 << 48,
    (1 << 48) - ONE,
    1 << 47,
    (1 << 47) - ONE,
];
/// A byte that is in the user half on both. Nothing is there.
const FAR_UP: u64 = (1 << 47) - ONE - 1;
/// In the top byte, where arm64 lets a program keep a mark of its own. Not every call then looks away.
const MARK: u64 = 1 << 62;

#[track_caller]
fn map(pages: u64, flags: u64) -> u64 {
    must(call(MMAP, [0, pages * ONE, READ_WRITE, flags, u64::MAX]))
}
fn touch(at: u64) {
    // SAFETY: it's a page of this program's own, and nobody has a reference to it.
    unsafe { (at as *mut u8).write_volatile(1) }
}
fn look(at: u64) -> u8 {
    // SAFETY: it can be read, and nobody has a reference to it.
    unsafe { (at as *const u8).read_volatile() }
}
/// What it answers, and a sign for each page: 1 or 0, `-` if nothing was written for it, and `?` if that is something else.
fn see_which(words: &[u8], at: u64, len: u64) {
    let mut said = [OLD; 16];
    let answer = call(MINCORE, [at, len, said.as_mut_ptr() as u64]);
    let signs = said.map(|one| match one {
        0 => b'0',
        1 => b'1',
        OLD => b'-',
        _ => b'?',
    });
    let mut line = [b' '; 100];
    line[..words.len()].copy_from_slice(words);
    line[words.len()..][..8].copy_from_slice(&signs[..8]);
    say(&line[..words.len() + 9], answer);
    if signs[8..] != [b'-'; 8] {
        say(b"    more than it was asked for ", answer)
    }
}

fn mistakes() {
    let at = map(4, PRIVATE_ANONYMOUS);
    must(call(MUNMAP, [at + 3 * ONE, ONE]));
    let (hole, mut said) = (at + 3 * ONE, [OLD; 16]);
    let to = said.as_mut_ptr() as u64;
    let read_only = READ_ONLY.as_ptr() as u64;
    title(b"what is wrong");
    for (words, from, len, to) in [
        (&b"  an odd address "[..], at + 1, ONE, to),
        (b"  an odd address, and nothing there ", hole + 8, ONE, to),
        (b"  an odd address, and no place ", at + 1, ONE, NOWHERE),
        (b"  an odd address, and no page ", at + 1, 0, to),
        (b"  no page ", at, 0, to),
        (b"  no page in a hole ", hole, 0, to),
        (b"  no page, and no place ", at, 0, NOWHERE),
        (b"  no page, and a place of the kernel ", at, 0, KERNELS),
        (b"  no page of the kernel ", KERNELS, 0, to),
        (b"  an address with a mark ", at | MARK, ONE, to),
        (b"  a place with a mark ", at, ONE, to | MARK),
        (b"  a hole ", hole, ONE, to),
        (b"  a hole, and no place ", hole, ONE, NOWHERE),
        (b"  a hole, and a place of the kernel ", hole, ONE, KERNELS),
        (b"  a hole, and a place far up ", hole, ONE, FAR_UP),
        (b"  no place ", at, ONE, NOWHERE),
        (b"  a place of the kernel ", at, ONE, KERNELS),
        (b"  a place that one may only read ", at, ONE, read_only),
        (b"  an address of the kernel ", KERNELS, ONE, to),
        (
            b"  an address of the kernel, and no place there ",
            KERNELS,
            ONE,
            KERNELS,
        ),
        (b"  the whole of what can be asked ", 0, u64::MAX, to),
        (b"  from here to the end ", at, u64::MAX, to),
        // A byte for each of these has room behind `at`, wherever that is. It wouldn't behind `to`, because the stack may be at the end.
        (b"  up to the end of its half ", at, FAR_UP + 1 - at, at),
    ] {
        say(words, call(MINCORE, [from, len, to]));
    }
    say(
        b"  has anybody written where one may only read ",
        changed_where_one_may_only_read(),
    );
}
/// For no page, a place may be anywhere up to the end of the user half. That is how this finds the end.
fn at_the_end() {
    title(b"at the end of the user half");
    let hole = map(1, PRIVATE_ANONYMOUS);
    must(call(MUNMAP, [hole, ONE]));
    let asks = |pages: u64, to: u64| call(MINCORE, [hole, pages * ONE, to]);
    let is_it = |end: &u64| asks(0, *end) == 0 && asks(0, end + 1) != 0;
    let Some(end) = ENDS.into_iter().find(is_it) else {
        return title(b"  nobody knows where that is");
    };
    say(
        b"  no page, and a place one byte further ",
        asks(0, end + 1),
    );
    say(b"  a hole, and a place for it ", asks(1, end - 1));
    say(
        b"  a hole of two pages, and a place for one ",
        asks(2, end - 1),
    );
    say(b"  the same, and a place for two ", asks(2, end - 2));
}
fn its_own() {
    title(b"new memory");
    let at = map(8, PRIVATE_ANONYMOUS);
    see_which(b"  nobody has touched it ", at, 4 * ONE);
    see_which(b"  the same again ", at, 4 * ONE);
    see_which(b"  one byte of a page ", at, 1);
    see_which(b"  one byte more than a page ", at, ONE + 1);
    touch(at + 2 * ONE);
    see_which(b"  what was touched ", at + 2 * ONE, ONE);
    let zero = map(1, PRIVATE_ANONYMOUS);
    look(zero);
    see_which(b"  what was only read ", zero, ONE);
    must(call(MPROTECT, [at + 2 * ONE, ONE, 0]));
    see_which(b"  where nobody may read any more ", at + 2 * ONE, ONE);
    must(call(MADVISE, [at, 8 * ONE, DONTNEED]));
    see_which(b"  after it was given back ", at, 8 * ONE);

    title(b"a hole");
    let at = map(8, PRIVATE_ANONYMOUS);
    for page in 0..8 {
        touch(at + page * ONE)
    }
    see_which(b"  before ", at, 8 * ONE);
    must(call(MUNMAP, [at + 3 * ONE, ONE]));
    see_which(b"  a hole in the middle ", at, 8 * ONE);
    see_which(b"  from the hole on ", at + 3 * ONE, 4 * ONE);
    see_which(b"  behind it ", at + 4 * ONE, 4 * ONE);
    must(call(MPROTECT, [at + 5 * ONE, ONE, 1]));
    see_which(b"  over two borders ", at + 4 * ONE, 4 * ONE);
}
/// Whoever answers this may do so in several steps. So what is far behind the first page has to be right too, and at its own place. Of the
/// pages it touches the last one first, and none beside another. Then nobody has a reason to bring more than these.
fn a_long_one() {
    const PAGES: usize = 200;
    const TOUCHED: [usize; 9] = [0, 2, 63, 65, 127, 130, 150, 191, 199];
    /// All that is said of this many pages, and one more place that nobody may write to.
    fn says(words: &[u8], at: u64, pages: usize) {
        let mut said = [OLD; PAGES + 1];
        let answer = call(MINCORE, [at, pages as u64 * ONE, said.as_mut_ptr() as u64]);
        say(words, answer);
        let first = |sign: u8, from: usize| (from..=PAGES).find(|&n| said[n] == sign);
        let mut next = first(1, 0);
        while let Some(page) = next {
            say(b"    it has page ", page as i64);
            next = first(1, page + 1)
        }
        let has = |sign: u8| said.iter().filter(|one| **one == sign).count() as i64;
        say(b"    so many not ", has(0));
        say(b"    nothing is said of the last ", has(OLD));
        say(b"    from ", first(OLD, 0).map_or(-1, |n| n as i64));
    }
    title(b"many pages");
    let at = map(PAGES as u64, PRIVATE_ANONYMOUS);
    for page in TOUCHED.into_iter().rev() {
        touch(at + page as u64 * ONE)
    }
    says(b"  200 ", at, PAGES);
    says(b"  129 ", at, 129);
    must(call(MUNMAP, [at + 140 * ONE, ONE]));
    says(b"  a hole at 140 ", at, PAGES);
}
/// The pages of a program are its child's too, from the first moment on.
fn a_child() {
    title(b"a child");
    let its = map(2, PRIVATE_ANONYMOUS);
    let both = map(2, SHARED_ANONYMOUS);
    touch(its);
    see_which(b"  shared memory that nobody has touched ", both, 2 * ONE);
    let child = fork();
    if child == 0 {
        see_which(b"  what its parent has touched ", its, ONE);
        touch(both);
        see_which(b"  shared memory that it has touched ", both, ONE);
        exit(0)
    }
    ended(child, 0);
    see_which(
        b"  shared memory that only the child has touched ",
        both,
        ONE,
    );
}
/// Linux says yes to each page of a file to whoever couldn't write that. Else it says which are in its cache, and this one is, because it
/// has just been read.
fn a_file(own: *const u8) {
    title(b"a file");
    let file = must(call(OPENAT, [AT_FDCWD, own as u64, 0]));
    let mut first = [0u8; 8];
    must(call(READ, [file, first.as_mut_ptr() as u64, 8]));
    let at = must(call(MMAP, [0, ONE, READ_WRITE, PRIVATE, file]));
    see_which(b"  nobody has touched it here ", at, ONE);
    look(at);
    see_which(b"  it was read ", at, ONE);
    touch(at);
    see_which(b"  it was written ", at, ONE);
}

fn main(start: Start) {
    mistakes();
    at_the_end();
    its_own();
    a_long_one();
    a_child();
    a_file(start.path.as_ptr().cast());
}
