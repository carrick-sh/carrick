#![no_std]
#![no_main]

//! What Linux says about ports, `connect`, `listen`, and `bind` after a listener stops with
//! `shutdown(SHUT_RD)`, while a nonblocking `connect` waits at a full queue, once connected, and
//! after a refused `connect` (#5840, N4). Loopback only, one process, no signals.

mod shared;
mod shared_tcp;
use shared::*;
use shared_tcp::*;

fn free_port() -> u16 {
    let tmp = Tcp::new(0);
    must(tmp.bind(Address::new(LOOPBACK, 0)));
    let port = tmp.address().port();
    tmp.close();
    port
}

fn poll_out(sock: Tcp) -> i64 {
    #[repr(C)]
    struct Polled {
        fd: i32,
        events: i16,
        revents: i16,
    }
    let mut p = Polled {
        fd: sock.0 as i32,
        events: OUT,
        revents: 0,
    };
    let time = [10u64, 0];
    let n = must(call(
        PPOLL,
        [&raw mut p as u64, 1, &raw const time as u64, 0],
    ));
    if n == 0 {
        stop(b"  poll timed out ", 0);
    }
    p.revents as i64
}

fn stopped_listener(label: &[u8], named: bool) {
    title(label);
    let port = if named { free_port() } else { 0 };
    let l = Tcp::new(0);
    must(l.bind(Address::new(LOOPBACK, port)));
    must(call(LISTEN, [l.0, 1]));
    let bound_port = l.address().port();
    must(call(SHUTDOWN, [l.0, SHUT_RD]));

    let other = Tcp::new(0);
    say(
        b"  other socket bind same port ",
        other.bind(Address::new(LOOPBACK, bound_port)),
    );
    other.close();

    say(b"  listen again ", call(LISTEN, [l.0, 1]));
    say(
        b"  same port after listen again ",
        (l.address().port() == bound_port).into(),
    );
    l.close();

    let port2 = if named { free_port() } else { 0 };
    let l2 = Tcp::new(0);
    must(l2.bind(Address::new(LOOPBACK, port2)));
    must(call(LISTEN, [l2.0, 1]));
    must(call(SHUTDOWN, [l2.0, SHUT_RD]));
    say(
        b"  bind on stopped listener ",
        l2.bind(Address::new(LOOPBACK, 0)),
    );
    l2.close();
}

fn connect_on_listeners() {
    title(b"connect and bind on active and stopped listeners:");
    let target = Tcp::listens(4);
    let to = target.address();

    let l = Tcp::listens(1);
    say(b"  connect on active listener ", l.connect(to));
    say(
        b"  bind on active listener ",
        l.bind(Address::new(LOOPBACK, 0)),
    );
    must(call(SHUTDOWN, [l.0, SHUT_RD]));
    let rc = l.connect(to);
    say(b"  connect on stopped listener ", rc);
    if rc == 0 {
        let accepted = target.accept();
        accepted.close();
    }
    say(b"  connect again after that ", l.connect(to));
    say(
        b"  bind after connect on stopped ",
        l.bind(Address::new(LOOPBACK, 0)),
    );
    say(
        b"  listen after connect on stopped ",
        call(LISTEN, [l.0, 1]),
    );
    l.close();
    target.close();
}

fn full_queue_and_connected() {
    title(b"nonblocking connect at full queue, then connected:");
    let l = Tcp::listens(1);
    let to = l.address();

    // Fill the accept queue (backlog=1 holds 2 completed connections on Linux) with blocking clients.
    let f1 = Tcp::new(0);
    must(f1.connect(to));
    let f2 = Tcp::new(0);
    must(f2.connect(to));

    let waiter = Tcp::new(NONBLOCKING);
    say(b"  first connect at full queue ", waiter.connect(to));
    say(b"  second connect while connecting ", waiter.connect(to));
    say(b"  listen while connecting ", call(LISTEN, [waiter.0, 1]));
    say(
        b"  bind while connecting ",
        waiter.bind(Address::new(LOOPBACK, 0)),
    );

    // Drain fillers so the waiting connect completes on SYN retransmit.
    l.accept().close();
    l.accept().close();
    let _ = poll_out(waiter);
    let accepted = l.accept();
    say(b"  error once connected ", waiter.error());
    say(b"  connect once connected ", waiter.connect(to));
    say(b"  connect again once connected ", waiter.connect(to));
    say(b"  listen on connected ", call(LISTEN, [waiter.0, 1]));
    say(
        b"  bind on connected ",
        waiter.bind(Address::new(LOOPBACK, 0)),
    );

    accepted.close();
    waiter.close();
    f1.close();
    f2.close();
    l.close();
}

fn after_refused() {
    title(b"connect, bind, and listen after refused connect:");
    let dead_port = free_port();
    let dead = Address::new(LOOPBACK, dead_port);
    let live = Tcp::listens(2);
    let live_addr = live.address();

    let c = Tcp::new(0);
    say(b"  blocking connect to closed port ", c.connect(dead));
    say(b"  bind after refused ", c.bind(Address::new(LOOPBACK, 0)));
    let rc = c.connect(live_addr);
    say(b"  connect to live after refused ", rc);
    if rc == 0 {
        let a = live.accept();
        a.close();
    }
    c.close();

    let c2 = Tcp::new(0);
    say(b"  blocking connect2 to closed port ", c2.connect(dead));
    say(b"  listen after refused ", call(LISTEN, [c2.0, 1]));
    c2.close();

    live.close();
}

pub fn main(_: Start) {
    stopped_listener(b"named port listener after shutdown(SHUT_RD):", true);
    stopped_listener(b"port-0 listener after shutdown(SHUT_RD):", false);
    connect_on_listeners();
    full_queue_and_connected();
    after_refused();
}
