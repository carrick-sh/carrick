//! What socket(2) is asked for. Nobody has written sockets yet, so there is no family that a program can have.
use crate::{FromArg, call::only_here::OnlyHere};
use carrick_wire::{low_half, wrong};

/// A family of sockets: address_families(7). There is none, so no number is one, and nobody ever has a value of this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoFamily {}
impl OnlyHere for NoFamily {}
impl FromArg for NoFamily {
    fn from_arg(_: u64) -> Option<NoFamily> {
        None
    }
}
/// The type of a socket, and beside it `SOCK_CLOEXEC` and `SOCK_NONBLOCK`. Any other bit is EINVAL, before anybody asks for the family.
/// Whether there is such a type, a family would have to say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketKind(());
impl OnlyHere for SocketKind {}
impl FromArg for SocketKind {
    fn from_arg(raw: u64) -> Option<SocketKind> {
        const KIND: u32 = 0xf;
        const CLOSES: u32 = 0o2_000_000;
        const NONBLOCKING: u32 = 0o4_000;
        let others = low_half(raw) & !(KIND | CLOSES | NONBLOCKING);
        (others == 0 || wrong!(ASocketTakesAnyFlag)).then_some(SocketKind(()))
    }
}
