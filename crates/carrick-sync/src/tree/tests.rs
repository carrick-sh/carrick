use super::*;
use core::cell::UnsafeCell;

/// One with a time, and the number by which the list beside the tree knows it.
struct One {
    time: u32,
    nr: usize,
    its: UnsafeCell<Branches<One>>,
}
impl HasBranches for One {
    unsafe fn branches<R>(&self, f: impl FnOnce(&mut Branches<Self>) -> R) -> R {
        // SAFETY: there is one thread, and no `f` here asks for another place.
        f(unsafe { &mut *self.its.get() })
    }
}
/// The tree leads to it, so nobody else may own it alone meanwhile, as a `Box` that moves would.
struct Kept(ptr::NonNull<One>);
impl Kept {
    fn new(time: u32, nr: usize) -> Kept {
        let its = UnsafeCell::new(Branches::NONE);
        Kept(ptr::NonNull::from(Box::leak(Box::new(One {
            time,
            nr,
            its,
        }))))
    }
}
impl core::ops::Deref for Kept {
    type Target = One;
    fn deref(&self) -> &One {
        // SAFETY: it's there until this is dropped.
        unsafe { self.0.as_ref() }
    }
}
impl Drop for Kept {
    fn drop(&mut self) {
        // SAFETY: it's from a box, and no test lets go of one that is in a tree that somebody still looks at.
        drop(unsafe { Box::from_raw(self.0.as_ptr()) })
    }
}
/// Those below `at`, in their order, and how high it is.
fn walks(at: *const One, up: *const One, all: &mut Vec<usize>) -> i32 {
    // SAFETY: the tests let go of nobody who is in a tree.
    let Some(it) = (unsafe { at.as_ref() }) else {
        return 0;
    };
    // SAFETY: as above.
    let its = unsafe { it.branches(|b| Branches { ..*b }) };
    assert!(ptr::eq(its.up, up), "who is above");
    let left = walks(its.left, at, all);
    all.push(it.nr);
    let right = walks(its.right, at, all);
    let leans = match right - left {
        0 => Leans::Not,
        1 => Leans::To(Side::Right),
        -1 => Leans::To(Side::Left),
        by => panic!("one side is higher by {by}"),
    };
    assert_eq!(its.leans, leans, "which side is higher");
    left.max(right) + 1
}
fn is(tree: &Tree<One>, list: &[Kept]) -> i32 {
    let list: Vec<_> = list.iter().map(|one| one.nr).collect();
    let (mut one, mut row) = (None, Vec::new());
    // SAFETY: the tests let go of nobody who is in a tree.
    while let Some(next) = unsafe { tree.after(one) } {
        row.push(next.nr);
        one = Some(next)
    }
    assert_eq!(row, list, "one after the other");
    let mut all = Vec::new();
    let high = walks(tree.top, ptr::null(), &mut all);
    assert_eq!(all, list, "who stands in the tree, and where");
    high
}
/// How many it has looked at, too.
fn comes(tree: &mut Tree<One>, list: &mut Vec<Kept>, new: Kept) -> u32 {
    let mut looks = 0;
    // SAFETY: it stays where it is until it has left.
    let before = unsafe {
        tree.comes(&new, |it| {
            looks += 1;
            it.time > new.time
        })
    };
    let place = list.iter().take_while(|it| it.time <= new.time).count();
    let wanted = place.checked_sub(1).map(|at| list[at].nr);
    assert_eq!(before.map(|it| it.nr), wanted, "behind whom it stands");
    list.insert(place, new);
    looks
}

/// Random steps, beside a plain list with an order. There are few times, so many are the same, and among those whoever came first stands first.
/// It fills up and is emptied again and again, so each way to turn comes at the top and further down.
#[test]
fn it_does_what_a_plain_list_does() {
    let (steps, checks) = if cfg!(miri) { (3_000, 10) } else { (20_000, 1) };
    let (mut tree, mut list) = (Tree::<One>::default(), Vec::new());
    let mut random = 0x9e37_79b9_u32;
    let mut next = |below: usize| {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        random as usize % below
    };
    for step in 0..steps {
        // It grows for 250 steps, and shrinks for as many.
        let grows = step / 250 % 2 == 0;
        let is_common = next(4) != 0;
        if list.is_empty() || grows == is_common {
            let new = Kept::new(next(40) as u32, step);
            comes(&mut tree, &mut list, new);
        } else {
            let gone = list.remove(next(list.len()));
            // SAFETY: it's there until the end of this block.
            unsafe { tree.leaves(&gone) }
        }
        if step % checks == 0 {
            is(&tree, &list);
        }
    }
}
/// The page's limit: 18 looks among 7,000, however they came.
#[test]
fn among_seven_thousand_it_looks_at_18() {
    const MANY: u32 = if cfg!(miri) { 300 } else { 7_000 };
    type Times = fn(u32) -> u32;
    let orders: [(&str, Times); 4] = [
        ("each is the last", |n| n),
        ("each is the first", |n| MANY - n),
        ("all are the same", |_| 5),
        (
            "from both ends",
            |n| if n % 2 == 0 { n } else { 2 * MANY - n },
        ),
    ];
    for (name, time) in orders {
        let (mut tree, mut all) = (Tree::<One>::default(), Vec::new());
        let mut most = 0;
        for n in 0..MANY {
            let new = Kept::new(time(n), n as usize);
            // SAFETY: it stays where it is until the tree has gone.
            unsafe {
                tree.comes(&new, |it| it.time > new.time);
            }
            all.push(new)
        }
        for time in 0..2 * MANY {
            let mut looks = 0;
            let mut next = tree.top;
            // SAFETY: they're all still there.
            while let Some(it) = unsafe { next.as_ref() } {
                looks += 1;
                let side = if it.time > time {
                    Side::Left
                } else {
                    Side::Right
                };
                // SAFETY: as above.
                next = unsafe { it.branches(|b| *b.down(side)) }
            }
            most = most.max(looks)
        }
        assert!(most <= 18, "{name}: {most} looks for one that comes")
    }
}
