//! Addresses and ports. An address is one type with two kinds, IPv4 and IPv6.
use carrick_wire::InARow;
pub use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::num::NonZeroU16;

/// A port. 0 isn't one: whoever says 0 wants any that is free.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Port(NonZeroU16);
impl Port {
    /// Bare: the number as people write it.
    pub const fn new(nr: u16) -> Option<Port> {
        match NonZeroU16::new(nr) {
            Some(nr) => Some(Port(nr)),
            None => None,
        }
    }
    /// Bare: as above.
    pub const fn nr(self) -> u16 {
        self.0.get()
    }
}

impl InARow for Port {
    fn after(self) -> Option<Port> {
        self.0.checked_add(1).map(Port)
    }
}

/// Ports from one to another, both with it. It's never empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    first: Port,
    last: Port,
}
impl PortRange {
    /// `None` if the last comes before the first.
    pub const fn new(first: Port, last: Port) -> Option<PortRange> {
        if first.nr() <= last.nr() {
            Some(PortRange { first, last })
        } else {
            None
        }
    }
    pub const fn first(self) -> Port {
        self.first
    }
    pub const fn last(self) -> Port {
        self.last
    }
    pub fn has(self, port: Port) -> bool {
        (self.first..=self.last).contains(&port)
    }
    /// Bare: a count of ports.
    pub fn many(self) -> u32 {
        u32::from(self.last.nr())
            .saturating_sub(self.first.nr().into())
            .saturating_add(1)
    }
    /// The next one, and after the last the first again.
    pub fn after(self, port: Port) -> Port {
        let next = InARow::after(port).filter(|next| self.has(*next));
        next.unwrap_or(self.first)
    }
}

/// An address, and a port there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    pub ip: IpAddr,
    pub port: Port,
}

/// Nobody in this machine has that address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotOurs;

/// One address that this machine has: each of `127.0.0.0/8`, and `::1`.
///
/// An IPv4 address that is written inside of an IPv6 one isn't ours. Whoever lets its programs write that takes it apart first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ours(IpAddr);
impl Ours {
    pub fn new(ip: IpAddr) -> Result<Ours, NotOurs> {
        ip.is_loopback().then_some(Ours(ip)).ok_or(NotOurs)
    }
    /// Where a connect to this address goes. To the one for all addresses, it goes to the first of our own.
    pub fn reached_by(ip: IpAddr) -> Result<Ours, NotOurs> {
        match ip {
            IpAddr::V4(all) if all.is_unspecified() => Ok(Ours(Ipv4Addr::LOCALHOST.into())),
            IpAddr::V6(all) if all.is_unspecified() => Ok(Ours(Ipv6Addr::LOCALHOST.into())),
            IpAddr::V4(_) | IpAddr::V6(_) => Ours::new(ip),
        }
    }
    pub fn ip(self) -> IpAddr {
        self.0
    }
    pub fn family(self) -> Family {
        match self.0 {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    V4,
    V6,
}

/// Whose connections `::` takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Takes {
    ItsFamily,
    /// Those over IPv4 too.
    BothFamilies,
}
/// For which of our addresses somebody has a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Host {
    One(Ours),
    /// `0.0.0.0`, or `::` without IPv4.
    All(Family),
    /// `::` with IPv4.
    Everything,
}
impl Host {
    /// Only `::` can take both families. For any other address it makes no difference what `takes` says.
    pub fn new(ip: IpAddr, takes: Takes) -> Result<Host, NotOurs> {
        Ok(match (ip, takes) {
            (IpAddr::V4(all), _) if all.is_unspecified() => Host::All(Family::V4),
            (IpAddr::V6(all), Takes::ItsFamily) if all.is_unspecified() => Host::All(Family::V6),
            (IpAddr::V6(all), Takes::BothFamilies) if all.is_unspecified() => Host::Everything,
            (IpAddr::V4(_) | IpAddr::V6(_), _) => Host::One(Ours::new(ip)?),
        })
    }
    pub fn ip(self) -> IpAddr {
        match self {
            Host::One(ours) => ours.ip(),
            Host::All(Family::V4) => Ipv4Addr::UNSPECIFIED.into(),
            Host::All(Family::V6) | Host::Everything => Ipv6Addr::UNSPECIFIED.into(),
        }
    }
}
