#![no_std]
#![no_main]

//! A stream at an address that means many machines: ip(7) has such addresses for datagrams, and says nothing of a stream there.

mod shared;
mod shared_cpus;
mod shared_tcp;
use shared::*;
use shared_cpus::takes_cpu;
use shared_tcp::*;

pub fn main(_: Start) {
    takes_cpu(0);
    for (words, at) in [
        (&b"to a group, 224.0.0.1:"[..], [224, 0, 0, 1]),
        (b"to everybody, 255.255.255.255:", [255; 4]),
    ] {
        title(words);
        let it = Tcp::new(0);
        say(b"  bind ", it.bind(Address::new(at, 0)));
        say(
            b"  its name is that address ",
            (it.address().at == at).into(),
        );
        say(b"  listen ", call(LISTEN, [it.0, 1]));
        say(b"  poll ", it.signs());
        it.close()
    }
}
