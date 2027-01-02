//! flock(2): an open file locks its file, for itself or together with others who do the same.
//!
//! [`file_locks`](crate::file_locks) has the locks, and who waits for them. Here is which files have some. Whatever is in a tree that keeps
//! [notes](crate::at_file) does. Linux has them at any open file, also at a pipe and under `/proc`. Nobody has written that yet, and it's counted.
//!
//! `file_locks` in `programs` has asked real Linux.
use crate::{
    arguments,
    descriptors::{OpenFile, What},
    file_locks::{Asked, Lock},
    files::not_a_place,
    linux::{Early, LinuxThread},
    load::Steps,
    node::{Node, Place},
    paths::walk_end,
    signal::{self, Cut},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Errno, Fd, LockAsks};
use carrick_mem::{Ref, Sys};

arguments! {
    pub(crate) struct FlockArgs { file: Fd | EBADF, asks: LockAsks | EINVAL }
}
/// What one open file has of its file's locks. It keeps the file too, because the locks are kept there.
///
/// Its parts go in this order: first its lock, and then the file.
pub(crate) struct ItsLock<S: Sys> {
    lock: Ref<Lock<S>>,
    _file: Node<S>,
}
impl<S: Sys> Clone for ItsLock<S> {
    fn clone(&self) -> Self {
        ItsLock {
            lock: self.lock.clone(),
            _file: self._file.clone(),
        }
    }
}
/// flock(2)
pub(crate) fn flock<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FlockArgs,
) -> Result<(), Early> {
    let (fd, asks) = (args.file.read()?, args.asks.read()?);
    let file = not_a_place(me.process.files.open.get(&mut cx.at, fd)?)?;
    let its = match file.lock(&mut cx.at) {
        Some(its) => its,
        // flock(2) has a word of its own for that.
        None => first_lock(cx, me, &file).map_err(|why| match why {
            Early::Refused(Errno::ENOMEM) => Early::NoMemory(Errno::ENOLCK),
            Early::Refused(_)
            | Early::NoMemory(_)
            | Early::Unwritten
            | Early::Dying
            | Early::Again
            | Early::Moved => why,
        })?,
    };
    let LockAsks::Takes { kind, may_wait } = asks else {
        its.lock.lets_go(&mut cx.at);
        return Ok(());
    };
    let asked = signal::waits(cx, me, Cut::Restarts, |cx| {
        let until = may_wait.then(signal::until_a_signal);
        Ok(its.lock.asks(&mut cx.at, &cx.me, kind, until)?)
    })?;
    match asked {
        Asked::HasIt => Ok(()),
        Asked::IsHeld => Err(Errno::EAGAIN.into()),
    }
}
#[inline(never)]
fn first_lock<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &OpenFile<S>,
) -> Result<ItsLock<S>, Early> {
    let linux = me.process.linux;
    let node = place_of(file.what()).ok_or(Early::Unwritten)?.node();
    let locks = node.locks(&mut Steps::new(cx, me), linux);
    let locks = locks.map_err(|why| walk_end(cx, me, why))?;
    let (locks, _file) = locks.ok_or(Early::Unwritten)?;
    let lock = Lock::new(&mut cx.at, linux.locks, locks)?;
    Ok(file.gets_a_lock(&mut cx.at, &ItsLock { lock, _file }))
}
/// Where it is in a tree.
fn place_of<S: Sys>(what: &What<S>) -> Option<&Place<S>> {
    match what {
        What::File(place, _) | What::Folder(place, _) | What::Device(_, Some(place)) => Some(place),
        What::Named(named) => Some(named.place()),
        What::Device(_, None)
        | What::Input(_)
        | What::Output(_)
        | What::Reading(_)
        | What::Writing(_)
        | What::Counter(_)
        | What::Timer(_)
        | What::Set(_)
        | What::Somebody(_)
        | What::Signals(_)
        | What::Socket(_)
        | What::Place(_) => None,
    }
}
