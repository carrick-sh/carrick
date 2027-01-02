//! The devices that every container has in `/dev`: null(4), full(4) and random(4). None of them has anything behind it, so nobody ever waits there,
//! and two who have the same one open have nothing in common.
//!
//! The record `devices` has what Linux says of each.
use crate::{
    args::not_copied,
    linux::{Early, LinuxThread},
    signal,
    write::split,
};
use carrick_arch::PAGE;
use carrick_kernel::{Cx, Kernel};
use carrick_linux_abi::{ByteCount, Device, Errno, FileKind, Gid, Mode, Owner, Uid};
use carrick_mem::{AccessError, Sys, Transfer, UserRange};
use carrick_sync::{At, StreamL};
use carrick_wire::{Racy, must, wrong};

/// The ones that are only memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemDevice {
    Null,
    Zero,
    Full,
    Random,
    /// It differs from `Random` only in what poll(2) and epoll(7) say.
    Urandom,
}
impl MemDevice {
    /// Each of them with its name in `/dev`.
    pub(crate) const ALL: [(MemDevice, &'static [u8]); 5] = [
        (MemDevice::Null, b"null"),
        (MemDevice::Zero, b"zero"),
        (MemDevice::Full, b"full"),
        (MemDevice::Random, b"random"),
        (MemDevice::Urandom, b"urandom"),
    ];
    fn number(self) -> Device {
        match self {
            MemDevice::Null => Device::NULL,
            MemDevice::Zero => Device::ZERO,
            MemDevice::Full => Device::FULL,
            MemDevice::Random => Device::RANDOM,
            MemDevice::Urandom => Device::URANDOM,
        }
    }
    /// Root's, and everybody may use it.
    pub(crate) fn owner(self) -> Owner {
        let mode = if wrong!(OnlyRootHasDevices) {
            Mode(0o600)
        } else {
            Mode(0o666)
        };
        Owner::new(
            self.number(),
            Uid(0),
            Gid(0),
            mode.of_a(FileKind::Characters),
        )
    }
    /// What a file in a tree is, wherever that is. `None` for any other device and for a pipe.
    pub(crate) fn of(owner: &Owner) -> Option<MemDevice> {
        let is_one = owner.mode == owner.mode.of_a(FileKind::Characters)
            || wrong!(ABlockDeviceIsTheNullDevice);
        let mut all = MemDevice::ALL.into_iter().map(|(device, _)| device);
        all.find(|device| is_one && device.number() == owner.is)
    }
    /// What an ioctl(2) hears that the device doesn't know.
    pub(crate) fn unknown_control(self) -> Errno {
        match self {
            MemDevice::Random | MemDevice::Urandom if !wrong!(EveryDeviceIsNoTerminal) => {
                Errno::EINVAL
            }
            MemDevice::Null
            | MemDevice::Zero
            | MemDevice::Full
            | MemDevice::Random
            | MemDevice::Urandom => Errno::ENOTTY,
        }
    }
}

/// What these devices are to sendfile(2) and splice(2), which never have bytes of the program in hand *(record: `devices_between`)*.
impl MemDevice {
    /// Makes up their bytes. `None` if it has none for them: the null device isn't just empty there.
    pub(crate) fn gives<S: Sys>(
        self,
        kernel: &'static Kernel<S>,
    ) -> Option<impl Fn(&mut At<'_, StreamL>, &Racy<'_>)> {
        let zeros = match self {
            MemDevice::Zero | MemDevice::Full => true,
            MemDevice::Random | MemDevice::Urandom => false,
            MemDevice::Null if wrong!(TheNullDeviceGivesZeros) => true,
            MemDevice::Null => return None,
        };
        Some(move |at: &mut At<'_, StreamL>, to: &Racy<'_>| {
            if zeros {
                to.copy_from(must(ZEROS.get(..to.len()), "it is a part of a page"));
            } else {
                random_page(kernel, at, to)
            }
        })
    }
    /// EINVAL where a write(2) finds no room, also if there is nothing to take.
    pub(crate) fn swallows(self) -> Result<(), Errno> {
        match self {
            MemDevice::Full if !wrong!(TheFullDeviceSwallows) => Err(Errno::EINVAL),
            MemDevice::Null
            | MemDevice::Zero
            | MemDevice::Full
            | MemDevice::Random
            | MemDevice::Urandom => Ok(()),
        }
    }
}
/// Piece by piece over the kernel's own stack. Nobody needs to clear that one: whoever reads the file or the pipe has the same bytes.
#[inline(never)]
fn random_page<S: Sys>(kernel: &Kernel<S>, at: &mut At<'_, StreamL>, to: &Racy<'_>) {
    let mut bytes = [0; PIECE];
    let mut done = 0;
    while done < to.len() {
        let len = to.len().saturating_sub(done).min(PIECE);
        let ours = must(bytes.get_mut(..len), "a piece is no longer");
        if done == 0 || !wrong!(OnlyTheFirstPieceIsRandom) {
            kernel.random(at, ours);
        }
        must(to.part(done, len), "it is a part of what is left").copy_from(ours);
        done = done.saturating_add(len)
    }
}

/// So many random bytes cross the kernel's own stack at once. That is small.
const PIECE: usize = 512;
static ZEROS: [u8; PAGE] = [0; PAGE];

/// What a program reads there, into one buffer behind the other.
pub(crate) fn read<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    device: MemDevice,
    buffers: impl Iterator<Item = UserRange>,
) -> Result<ByteCount, Early> {
    match device {
        // Its end, before the first byte. So it never looks at the buffer's bytes.
        MemDevice::Null => Ok(ByteCount::capped(0)),
        MemDevice::Zero | MemDevice::Full => moves(cx, me, buffers, With::Zeros),
        MemDevice::Random | MemDevice::Urandom => random(cx, me, buffers),
    }
}
/// Fresh random bytes, as getrandom(2) has them too.
#[inline(never)]
pub(crate) fn random<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    buffers: impl Iterator<Item = UserRange>,
) -> Result<ByteCount, Early> {
    let mut bytes = [0; PIECE];
    let done = moves(cx, me, buffers, With::Random(&mut bytes));
    // The program's keys may be among the last ones. These writes are volatile, or the compiler would leave them out.
    Racy::of(&mut bytes).copy_from(&[0; PIECE]);
    done
}
enum With<'a> {
    Zeros,
    /// Through these, which still have some of them afterwards.
    Random(
        /// Bare: random bytes, which mean nothing to us.
        &'a mut [u8; PIECE],
    ),
    /// The program's bytes go here, and no further.
    Nobody(
        /// Bare: whatever a program writes.
        &'a mut [u8; PIECE],
    ),
}
/// Piece by piece. If there is a hole in the buffers, every byte before it counts. It's EFAULT only if that is none.
#[inline(never)]
fn moves<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    buffers: impl Iterator<Item = UserRange>,
    mut with: With<'_>,
) -> Result<ByteCount, Early> {
    let mut done = 0usize;
    for mut rest in buffers {
        while !rest.is_empty() {
            // It can go on for 2 GiB, and nothing in it waits.
            if done > 0 && !wrong!(RandomNeverBreathes) {
                signal::breathe(cx, me)?
            }
            let most = match with {
                With::Zeros => PAGE,
                With::Random(_) | With::Nobody(_) => PIECE,
            };
            let (piece, later) = split(rest, most);
            rest = later;
            let mut to = Transfer::new(&cx.space, piece);
            let moved = match &mut with {
                With::Zeros => {
                    let zeros = must(ZEROS.get(..piece.len()), "a piece is no longer");
                    to.put_bytes(&mut cx.at, &cx.me, zeros)
                }
                With::Random(bytes) => {
                    let ours = must(bytes.get_mut(..piece.len()), "a piece is no longer");
                    if done == 0 || !wrong!(EveryPieceIsTheSame) {
                        cx.kernel().random(&mut cx.at, ours)
                    }
                    to.put(&mut cx.at, &cx.me, &Racy::of(ours))
                }
                With::Nobody(bytes) => {
                    let ours = must(bytes.get_mut(..piece.len()), "a piece is no longer");
                    to.get(&mut cx.at, &cx.me, &Racy::of(ours))
                }
            };
            match moved {
                Ok(()) => done = done.saturating_add(piece.len()),
                Err(AccessError::Fault { done: some }) if done > 0 || some > 0 => {
                    if wrong!(AHoleLosesTheCount) {
                        return Err(Errno::EFAULT.into());
                    }
                    return Ok(ByteCount::capped(done.saturating_add(some)));
                }
                Err(why) => return Err(not_copied(cx, why).into()),
            }
        }
    }
    Ok(ByteCount::capped(done))
}

/// What comes of `len` bytes that a program writes there.
///
/// Bare: a count of bytes.
pub(crate) fn write<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    device: MemDevice,
    len: usize,
    buffers: impl Iterator<Item = UserRange>,
) -> Result<ByteCount, Early> {
    match device {
        // It takes everything and looks at nothing.
        MemDevice::Null | MemDevice::Zero => Ok(ByteCount::capped(len)),
        MemDevice::Full if wrong!(ThereIsAlwaysRoom) => Ok(ByteCount::capped(len)),
        // Also for no bytes at all.
        MemDevice::Full => Err(Errno::ENOSPC.into()),
        MemDevice::Random | MemDevice::Urandom if wrong!(RandomTakesFromNowhere) => {
            Ok(ByteCount::capped(len))
        }
        MemDevice::Random | MemDevice::Urandom => swallow(cx, me, buffers),
    }
}
/// It looks at the program's bytes, as Linux does, and then nobody needs them: the kernel's own random numbers don't get better by them.
#[inline(never)]
fn swallow<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    buffers: impl Iterator<Item = UserRange>,
) -> Result<ByteCount, Early> {
    moves(cx, me, buffers, With::Nobody(&mut [0; PIECE]))
}

#[cfg(test)]
mod tests;
