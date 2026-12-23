//! Copies between the kernel and a program.
use crate::support::*;
use carrick_arch::*;

/// Two pages that a program may write, one that it may only read, and nothing before or after.
const START: u64 = 0x7f_0000_1000;
const READ_ONLY: u64 = START + 2 * PAGE as u64;
const END: u64 = READ_ONLY + PAGE as u64;
const ROOM: usize = 3 * PAGE;

/// A copy moves every byte up to the first that the program couldn't use, no byte after it, and
/// says how many are left. One round is one copy each way.
pub fn stop_at_a_hole(cx: &mut Cx) {
    assert!(programs::kernel_is_kept_out(), "PAN off at test start");
    let space = Space::new();
    let pages = [new_frame(), new_frame(), new_frame()];
    for (page, at) in pages.iter().zip((START..).step_by(PAGE)) {
        let write = at < READ_ONLY;
        let execute = false;
        space.map(at, *page, Rights { write, execute });
    }
    space.activate();
    let kernel = new_bytes(ROOM);
    // The same three pages, as the kernel sees them.
    let theirs = pages.map(|page| A::window(page).as_ptr());
    let byte = |at: u64| {
        let at = (at - START) as usize;
        // SAFETY: inside one of the three pages.
        unsafe { theirs[at / PAGE].add(at % PAGE) }
    };
    let edges = [START, START + PAGE as u64, READ_ONLY, END];
    for round in 0..cx.rounds() {
        // Most copies are short and start near an edge, where the odd cases are.
        let near = edges[cx.chance.below(4) as usize];
        let at = near - 40 + cx.chance.below(80);
        let most = [16, 80, ROOM as u64][cx.chance.below(3) as usize];
        let len = cx.chance.below(most) as usize;
        let skip = cx.chance.below(16) as usize;
        let len = len.min(ROOM - skip);
        for into_program in [false, true] {
            let end = if into_program { READ_ONLY } else { END };
            let (old, new) = (cx.chance.next() as u8, cx.chance.next() as u8 | 1);
            let new = |i: usize| new.wrapping_mul(i as u8 | 1).wrapping_add(i as u8);
            let fits = if (START..end).contains(&at) {
                len.min((end - at) as usize)
            } else {
                0
            };
            // SAFETY: inside `kernel` and the three pages. No program runs.
            unsafe {
                for i in 0..ROOM {
                    let mine = kernel.add(i);
                    let theirs = byte(START + i as u64);
                    let (from, to) = if into_program {
                        (mine, theirs)
                    } else {
                        (theirs, mine)
                    };
                    from.write(new(i));
                    to.write(old);
                }
                let (mine, theirs) = (kernel.add(skip), at as *mut u8);
                let left = if into_program {
                    A::copy_user(theirs, mine, len)
                } else {
                    A::copy_user(mine, theirs, len)
                };
                assert!(
                    programs::kernel_is_kept_out(),
                    "kernel flags dirty after copy_user"
                );
                let what = (round, into_program, at, len, skip);
                assert_eq!(left, len - fits, "{what:x?}");
                let first = at.wrapping_sub(START) as usize;
                for i in 0..ROOM {
                    let (to, start, shift) = if into_program {
                        (byte(START + i as u64), first, skip.wrapping_sub(first))
                    } else {
                        (kernel.add(i), skip, first.wrapping_sub(skip))
                    };
                    let copied = i.wrapping_sub(start) < fits;
                    let want = if copied {
                        new(i.wrapping_add(shift))
                    } else {
                        old
                    };
                    #[expect(clippy::disallowed_methods, reason = "one byte, which assembly wrote")]
                    let is = to.read();
                    assert_eq!(is, want, "{what:x?} byte {i:#x}");
                }
            }
        }
        words(cx);
        assert!(programs::kernel_is_kept_out(), "round {round}");
        if cx.cpu == FIRST {
            cx.shared.out[0].store((round + 1) as u64, Relaxed);
        }
        cx.record_done(round + 1);
    }
}

/// The same for one number, read or swapped.
fn words(cx: &mut Cx) {
    let old = cx.chance.next() as u32;
    let new = !old;
    let load = |at| A::user_u32(user(at), UserOp::Load);
    let swap = |at, old, new| A::user_u32(user(at), UserOp::CompareAndSwap { old, new });
    let at = START + 4 * cx.chance.below(2 * PAGE as u64 / 4);
    let was = load(at).unwrap();
    assert!(
        programs::kernel_is_kept_out(),
        "kernel flags dirty after user_u32 load"
    );
    assert_eq!(swap(at, was, old), Ok(was));
    assert!(
        programs::kernel_is_kept_out(),
        "PAN off after successful swap"
    );
    assert_eq!(
        swap(at, new, new),
        Ok(old),
        "it wasn't there, so nothing changes"
    );
    assert!(
        programs::kernel_is_kept_out(),
        "PAN off after non-matching swap"
    );
    assert_eq!(load(at), Ok(old));
    assert!(
        programs::kernel_is_kept_out(),
        "kernel flags dirty after second user_u32 load"
    );
    assert!(load(END - 4).is_ok());
    assert_eq!(swap(END - 4, old, new), Err(Refused));
    for hole in [START - 4, END] {
        assert_eq!(load(hole), Err(Refused));
        assert!(
            programs::kernel_is_kept_out(),
            "kernel flags dirty after refused user_u32 load"
        );
        assert_eq!(swap(hole, old, new), Err(Refused));
    }
}
