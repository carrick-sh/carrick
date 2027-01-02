//! A message on its way, and sockets that come, go and connect meanwhile: whether it finds somebody, and whom.
use super::{
    datagram::{CantBind, Reads, Sent},
    ports::{Lets, NoPort},
    post::{
        Here, all, ends, friend, has_mail, reads_at_once, says_what_is_there, stranger, there,
        this, to_the_friend,
    },
    server::goes_back,
};
use carrick_kernel::model::{machine::join_all, platform::whole};
use std::sync::{Arc, Mutex};

carrick_kernel::scenarios! {
    a_send_beside_a_connect = a_send_beside_a_connect::<SHIPS>, None, None;
    a_stranger_beside_a_connect = a_stranger_beside_a_connect::<SHIPS>, None, None;
    a_stranger_beside_two_connects = a_stranger_beside_two_connects::<SHIPS>, None, None;
    a_send_beside_a_close = a_send_beside_a_close::<SHIPS>, None, None;
    a_send_beside_a_close_and_a_bind = a_send_beside_a_close_and_a_bind::<SHIPS>, Some(3), Some(3);
    a_refused_bind_beside_a_connect = a_refused_bind::<SHIPS>, None, None;
}

/// What the other CPU has heard.
type Heard = Arc<Mutex<Option<Sent>>>;
impl<const SHIPS: bool> Here<SHIPS> {
    /// Somebody with this address sends to where everybody sends.
    fn somebody_sends(&self, from: super::Spot) -> Heard {
        let heard = Heard::default();
        let (socket, letter, hears) = (self.socket(), self.letter(from), heard.clone());
        self.beside(move |here| {
            let sent = here.sends(&socket, letter, there());
            *hears.lock().expect("nobody has stopped") = Some(sent);
            goes_back::<SHIPS>(socket)
        });
        heard
    }
}
/// Once all are done.
fn sent<const SHIPS: bool>(heard: &Heard) -> Sent {
    join_all::<SHIPS>();
    let sent = *heard.lock().expect("nobody has stopped");
    sent.expect("it has sent")
}

/// A socket connects to the one who is just sending to it. It was there before the connect, and it's there after it.
fn a_send_beside_a_connect<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let socket = here.bound(this());
        let heard = here.somebody_sends(friend());
        here.connects(&socket, to_the_friend()).expect("it goes on");
        let sent = sent::<SHIPS>(&heard);
        assert_eq!(sent, Sent::Went, "somebody was there all the time");
        let got = reads_at_once(&socket, Reads::Takes).expect("it went");
        assert_eq!(got.from(), friend());
        says_what_is_there(&socket);
        goes_back::<SHIPS>((got, socket))
    })
}
/// The same while somebody else sends, and another socket is there for all addresses. The message goes to that one, or came before the connect.
fn a_stranger_beside_a_connect<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (behind, socket) = (here.bound(all()), here.bound(this()));
        let heard = here.somebody_sends(stranger());
        here.connects(&socket, to_the_friend()).expect("it goes on");
        let was_there = has_mail(&socket);
        let sent = sent::<SHIPS>(&heard);
        assert_eq!(
            has_mail(&socket),
            was_there,
            "a stranger's message after the connect"
        );
        assert_eq!(sent, Sent::Went, "another socket was there for it");
        assert_ne!(has_mail(&socket), has_mail(&behind), "one of them has it");
        goes_back::<SHIPS>((behind, socket))
    })
}
/// The socket connects, and then to nothing again. The message may be lost, because it was for nobody twice. But somebody was there.
fn a_stranger_beside_two_connects<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (behind, socket) = (here.bound(all()), here.bound(this()));
        let heard = here.somebody_sends(stranger());
        for to in [to_the_friend(), None] {
            here.connects(&socket, to).expect("it goes on")
        }
        let sent = sent::<SHIPS>(&heard);
        assert_ne!(sent, Sent::NobodyIsThere, "somebody was there all the time");
        let have = [&behind, &socket].map(has_mail).into_iter();
        let have = have.filter(|has| *has).count();
        assert_eq!(have, usize::from(sent == Sent::Went), "how many have it");
        goes_back::<SHIPS>((behind, socket))
    })
}
/// A socket closes, and another one is there for all addresses. The closed one has the message only if that came before, and then it goes with it.
fn a_send_beside_a_close<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (behind, socket) = (here.bound(all()), here.bound(this()));
        let heard = here.somebody_sends(friend());
        ends(&socket);
        let sent = sent::<SHIPS>(&heard);
        assert_eq!(sent, Sent::Went, "another socket was there for it");
        assert!(
            !has_mail(&socket),
            "a message lies in an inbox that is over"
        );
        assert_eq!(
            here.messages(),
            u64::from(has_mail(&behind)),
            "a message counts, and nobody has it"
        );
        goes_back::<SHIPS>((behind, socket))
    })
}
/// The only socket closes, and the next one takes its port. The send finds the first one, or the second, or nobody. Nothing is lost: each socket leaves the
/// table before it's over.
fn a_send_beside_a_close_and_a_bind<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (socket, next, room) = (here.socket(), here.socket(), here.room());
        let first = here.binds(&socket, (this(), Lets::NOTHING), here.room());
        first.expect("nobody has it");
        let heard = here.somebody_sends(friend());
        ends(&socket);
        let second = here.binds(&next, (this(), Lets::NOTHING), room);
        second.expect("the port is free after the close");
        let sent = sent::<SHIPS>(&heard);
        assert_ne!(sent, Sent::Lost, "only one has left, and a message is lost");
        let is_there = sent == Sent::Went && here.messages() > 0;
        assert_eq!(has_mail(&next), is_there, "the next one has it");
        goes_back::<SHIPS>((socket, next))
    })
}
/// Somebody wants the address of a socket that lets nobody pass and just connects. It's refused at each moment.
fn a_refused_bind<const SHIPS: bool>() {
    Here::<SHIPS>::with(|here| {
        let (socket, other, room) = (here.socket(), here.socket(), here.room());
        let first = here.binds(&socket, (this(), Lets::NOTHING), here.room());
        first.expect("nobody has it");
        here.beside(move |here| {
            let end = here.binds(&other, (this(), Lets::EVERYTHING), room);
            let taken = Err(CantBind::NoPort(NoPort::Taken));
            assert_eq!(end, taken, "it got in beside a connect");
            goes_back::<SHIPS>(other)
        });
        for to in [to_the_friend(), None] {
            here.connects(&socket, to).expect("it goes on")
        }
        join_all::<SHIPS>();
        goes_back::<SHIPS>(socket)
    })
}
