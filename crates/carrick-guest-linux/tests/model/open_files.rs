//! One table of descriptors, and several threads of its process (`SLICE4.md` 4.14).
//!
//! **It runs the library's own table,** `descriptors.rs`, compiled in here by its path. A fork copies one number in each hold, so that others come
//! in between. The files are the model's: such a file only notes that it's closed.
use super::{
    fewer_in_the_model,
    machine::{beside, join_all, nothing_is_left, start},
    platform::{Loom, Seat, top, whole},
    tests_beside, wrong,
};
use carrick_kernel::drain_here;
use carrick_linux_abi::{Access, CloseOnExec, Errno, Fd, Limit};
use carrick_mem::{Pool, Ref};
use carrick_sync::{At, Current, Top, Until, Word};
pub(super) use descriptors::{Closing, Files};
use descriptors::{Copying, Numbers, OpenFile, What};
use std::{boxed::Box, cell::Cell};

#[path = "../../src/descriptors.rs"]
#[expect(dead_code, reason = "the scenarios only open, close, look up and copy")]
mod descriptors;
#[path = "../../src/table.rs"]
pub(super) mod table;
use super::{at_file, bells::bell, counters::counter, news};
use around::{devices, epoll, node, pidfd, pipe, signal, streams};
#[cfg(carrick_planted)]
use node::Attr;

/// What `descriptors.rs` takes from its own crate, as far as it's named there.
mod around {
    pub(super) mod epoll {
        use carrick_linux_abi::PollEvents;
        use carrick_mem::Sys;
        use carrick_sync::{At, Drain, Level};
        use std::marker::PhantomData;
        /// Nobody makes one here.
        pub(crate) struct Set<S: Sys>(PhantomData<fn() -> S>);
        impl<S: Sys> Set<S> {
            pub(crate) fn look<H: Level>(&self, _: &mut At<'_, H>) -> PollEvents {
                PollEvents::NONE
            }
            pub(crate) fn close(&self, _: &mut At<'_, Drain>) {}
        }
        /// Nobody watches a file here.
        pub(crate) struct Watchers<S: Sys>(PhantomData<fn() -> S>);
        impl<S: Sys> Default for Watchers<S> {
            fn default() -> Self {
                Watchers(PhantomData)
            }
        }
        impl<S: Sys> Watchers<S> {
            pub(crate) fn close(&self, _: &mut At<'_, Drain>) {}
        }
    }
    pub(super) mod devices {
        /// Nobody opens another one here.
        #[derive(Clone, Copy)]
        #[expect(dead_code, reason = "the library's own says what each is")]
        pub(crate) enum MemDevice {
            Null,
            Random,
        }
    }
    pub(super) mod node {
        use carrick_mem::Sys;
        use std::marker::PhantomData;
        /// Nobody opens one here.
        pub(crate) struct Place<S: Sys>(PhantomData<fn() -> S>);
        pub(crate) struct Shown<S: Sys>(PhantomData<fn() -> S>);
        #[cfg(carrick_planted)]
        #[derive(Clone, Copy)]
        pub(crate) struct Attr;
    }
    pub(super) mod streams {
        use carrick_linux_abi::PollEvents;
        use carrick_mem::{Pooled, Sys};
        use carrick_sync::{At, Drain, Level};
        use std::marker::PhantomData;
        /// Nobody makes one here.
        pub(crate) struct Socket<S: Sys>(PhantomData<fn() -> S>);
        impl<S: Sys> Pooled for Socket<S> {
            fn last(&mut self, _: &mut At<'_, Drain>) {}
        }
        impl<S: Sys> Socket<S> {
            pub(crate) fn look<H: Level>(&self, _: &mut At<'_, H>) -> PollEvents {
                PollEvents::NONE
            }
        }
    }
    pub(super) mod signal {
        pub(crate) use super::super::super::signal::until_a_signal;
        use carrick_sync::Until;
        /// Nobody makes one here.
        pub(crate) struct Fatal(Until);
        impl Fatal {
            pub(crate) fn until(self) -> Until {
                self.0
            }
        }
    }
    pub(super) mod pidfd {
        use carrick_linux_abi::PollEvents;
        use carrick_mem::Sys;
        use carrick_sync::{At, Level};
        use std::marker::PhantomData;
        /// Nobody opens one here.
        pub(crate) struct Somebody<S: Sys>(PhantomData<fn() -> S>);
        impl<S: Sys> Somebody<S> {
            pub(crate) fn look<H: Level>(&self, _: &mut At<'_, H>) -> PollEvents {
                PollEvents::NONE
            }
        }
    }
    pub(super) mod pipe {
        use super::super::IS_CLOSED;
        use carrick_linux_abi::{PollEvent, PollEvents};
        use carrick_mem::Sys;
        use carrick_sync::{At, Drain, Level};
        use std::marker::PhantomData;

        pub(crate) struct PipeId(pub(crate) u64);
        /// The files of the scenarios. Each knows which one it is.
        pub(crate) struct Reading<S: Sys>(pub(crate) usize, pub(crate) PhantomData<fn() -> S>);
        /// Nobody opens one here, and none with a name.
        pub(crate) struct Writing<S: Sys>(Reading<S>);
        pub(crate) struct Named<S: Sys>(Reading<S>, super::node::Place<S>);
        impl<S: Sys> Named<S> {
            pub(crate) fn place(&self) -> &super::node::Place<S> {
                &self.1
            }
            pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
                self.0.look(at)
            }
            pub(crate) fn close(&self, at: &mut At<'_, Drain>) {
                self.0.close(at)
            }
        }
        impl<S: Sys> Writing<S> {
            pub(crate) fn puts(&self) -> &Reading<S> {
                &self.0
            }
        }
        impl<S: Sys> Reading<S> {
            pub(crate) fn id(&self) -> PipeId {
                PipeId(self.0 as u64)
            }
            pub(crate) fn takes(&self) -> &Self {
                self
            }
            pub(crate) fn look<H: Level>(&self, _: &mut At<'_, H>) -> PollEvents {
                PollEvent::IN.into()
            }
            pub(crate) fn close(&self, _: &mut At<'_, Drain>) {
                let mut closed = IS_CLOSED.get();
                assert!(!closed[self.0], "a file is closed twice");
                closed[self.0] = true;
                IS_CLOSED.set(closed)
            }
        }
        impl<S: Sys> std::ops::Deref for Writing<S> {
            type Target = Reading<S>;
            fn deref(&self) -> &Reading<S> {
                &self.0
            }
        }
    }
}

carrick_kernel::scenarios! {
    a_close_beside_a_read_and_a_fork = a_close_beside_a_read_and_a_fork::<SHIPS>, Some(2);
}

pub(super) const FILES: usize = 2;
std::thread_local! {
    /// Which of the files have been closed in this order.
    static IS_CLOSED: Cell<[bool; FILES]> = const { Cell::new([false; FILES]) };
}
pub(super) fn fd(n: usize) -> Fd {
    Fd::new(n as u64).expect("a small one")
}
/// A table with two files, which have the first numbers.
pub(super) fn with_two_files<const SHIPS: bool>(at: &mut At<'_, Top>) -> Files<Loom<SHIPS>> {
    IS_CLOSED.set([false; FILES]);
    // They stay until the next order has begun, as the machine does.
    let pool: &'static Pool<OpenFile<Loom<SHIPS>>> =
        Box::leak(Box::new(Pool::new::<Loom<SHIPS>>()));
    let files = Files::new();
    let numbers = Numbers {
        from: Fd::STDIN,
        below: Limit(16),
    };
    for n in 0..FILES {
        let what = What::Reading(pipe::Reading(n, std::marker::PhantomData));
        let file = Ref::new(at, pool, OpenFile::new(what, Access::Read)).expect("there is memory");
        assert_eq!(files.open(at, file, numbers, CloseOnExec(false)), Ok(fd(n)))
    }
    files
}
/// As `fork` makes one.
pub(super) fn copy_of<const SHIPS: bool>(
    at: &mut At<'_, Top>,
    files: &Files<Loom<SHIPS>>,
) -> Files<Loom<SHIPS>> {
    let word = Word::<Loom<SHIPS>>::new(Seat::new());
    // SAFETY: `word` is this thread's, for as long as it waits.
    let me = unsafe { Current::new(&word) };
    let copying = Copying::new_with_until(files, at, &me, Until::default());
    let mut copying = copying.expect("nobody ends it").expect("there is memory");
    loop {
        if let Some(copy) = copying.goes_on(at).expect("there is memory") {
            break copy;
        }
    }
}
/// Which of them have been closed.
pub(super) fn are_closed() -> [bool; FILES] {
    IS_CLOSED.get()
}
/// Which files a table has. Whoever looks one up has it until the look is over, and it's open that long.
fn who_is_there<const SHIPS: bool>(files: &Files<Loom<SHIPS>>) -> [bool; FILES] {
    let there = [0, 1].map(|n| match files.get(&mut top(), fd(n)) {
        Ok(file) => {
            let What::Reading(end) = file.what() else {
                unreachable!("only such files")
            };
            assert_eq!(end.0, n, "a number stands for another file");
            loom::thread::yield_now();
            assert!(
                !IS_CLOSED.get()[n],
                "a file is closed, and somebody reads it"
            );
            true
        }
        Err(why) => {
            assert_eq!(why, Errno::EBADF);
            false
        }
    });
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    there
}
/// Threads of one process: one closes both of its files, the lowest number first, and one reads them. Meanwhile it forks, and the child's
/// table is as the parent's was at one moment. A file is closed once, by whoever has it last.
fn a_close_beside_a_read_and_a_fork<const SHIPS: bool>() {
    start::<SHIPS>(|_, _| Ok(()));
    let at = &mut top();
    let files: &'static Files<Loom<SHIPS>> = Box::leak(Box::new(with_two_files(at)));
    beside::<SHIPS>(|| {
        for n in 0..FILES {
            files
                .close(&mut top(), fd(n))
                .expect("nobody else closes it")
        }
        drain_here::<Loom<SHIPS>>(&mut top().lend())
    });
    beside::<SHIPS>(|| _ = who_is_there(files));

    let its = copy_of(at, files);
    let there = who_is_there(&its);
    assert_ne!(
        there,
        [true, false],
        "the child has what was closed first, and not what was closed after it"
    );
    its.close_all(at).goes_on();
    drain_here::<Loom<SHIPS>>(&mut at.lend());
    join_all::<SHIPS>();
    // The process ends. Its table has kept a place for each number that was closed.
    files.close_all(at).goes_on();
    assert_eq!(
        IS_CLOSED.get(),
        [true; FILES],
        "a file that nobody has is open"
    );
    nothing_is_left::<SHIPS>()
}
