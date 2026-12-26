//! What socket(2) is asked for. Nobody has written sockets yet, so there is no family that a program can have.
use crate::{FromArg, call::only_here::OnlyHere};
use carrick_wire::{low_half, wrong};

/// A number that a family of sockets can have on Linux: address_families(7). There is none here, so nobody needs to know which it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketFamily(());
impl OnlyHere for SocketFamily {}
impl FromArg for SocketFamily {
    /// The first number that no family can have. Linux 6.12 says so: from here on it doesn't look at the type any more.
    fn from_arg(raw: u64) -> Option<SocketFamily> {
        const FAMILIES: u32 = 46;
        (low_half(raw) < FAMILIES || wrong!(AnyNumberIsAFamily)).then_some(SocketFamily(()))
    }
}
/// The type of a socket, and beside it `SOCK_CLOEXEC` and `SOCK_NONBLOCK`. Any other bit is EINVAL, before anybody asks for the family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketKind {
    /// Bare: one of the page's types, or a number that is none.
    kind: u32,
}
impl SocketKind {
    /// Whether Linux has such a type. If not, that is EINVAL for each number that a family can have, and comes before the question whether
    /// there is that family *(record of `no_sockets`)*. Whether a family has this type, only the family could say.
    pub fn is_one(self) -> bool {
        const PACKET: u32 = 10;
        self.kind <= PACKET && !(wrong!(ThePacketIsNoType) && self.kind == PACKET)
    }
}
impl OnlyHere for SocketKind {}
impl FromArg for SocketKind {
    fn from_arg(raw: u64) -> Option<SocketKind> {
        const KIND: u32 = 0xf;
        const CLOSES: u32 = 0o2_000_000;
        const NONBLOCKING: u32 = 0o4_000;
        let raw = low_half(raw);
        let others = raw & !(KIND | CLOSES | NONBLOCKING);
        (others == 0 || wrong!(ASocketTakesAnyFlag)).then_some(SocketKind { kind: raw & KIND })
    }
}
