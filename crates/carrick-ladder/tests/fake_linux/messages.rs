//! What stands beside the bytes of a message: sendmsg(2), unix(7). `unix_rights` and `unix_beside` in `programs` ask real Linux what comes of it. Here is
//! what they can't say: that a long one holds up nobody else.
use super::poll_lists::half;
use super::*;

const SOCKETPAIR: u64 = 53;
const SENDMSG: u64 = 46;
/// Where a message is: its header, its one piece, and what stands beside that.
const HEADER: u64 = OWN + 0x40;
const PIECE: u64 = HEADER + 0x40;
const BESIDE: u64 = PIECE + 0x40;
const A_HEADER: usize = 16;
/// `SOL_SOCKET`, and then `SCM_RIGHTS`.
const RIGHTS: u64 = 1 << 32 | 1;
/// The pipe of a [long call](a_long_call) has the numbers below.
const READER: u32 = 5;
const SENDER: u32 = 6;

impl Family {
    /// It has a new pair, with the two lowest numbers that are free.
    fn has_a_pair(&mut self) {
        let call = [with_a_third(1, 0), with_a_fourth(1, half(OWN))];
        self.asks([SOCKETPAIR, call[0], call[1]], bytes(0))
    }
    /// The message has one byte, and so much beside it.
    fn has_a_message(&mut self, beside: usize) {
        let words = [0, 0, PIECE, 1, BESIDE, beside as u64, 0];
        for (at, word) in (HEADER..).step_by(8).zip(words) {
            self.0.push(Step::Store(at, word))
        }
        self.0.push(Step::Store(PIECE, OWN));
        self.0.push(Step::Store(PIECE + 8, 1))
    }
    /// The same with these files.
    fn has_a_message_with(&mut self, files: &[u32]) {
        let len = A_HEADER + 4 * files.len();
        self.has_a_message(len);
        self.0.push(Step::Store(BESIDE, len as u64));
        self.0.push(Step::Store(BESIDE + 8, RIGHTS));
        for (at, two) in (BESIDE + 16..).step_by(8).zip(files.chunks(2)) {
            let second = two.get(1).copied().unwrap_or_default();
            self.0.push(Step::Store(at, with_a_third(two[0], second)))
        }
    }
    fn does_send(&mut self, through: u32) {
        self.asks([SENDMSG, through.into(), HEADER], bytes(1))
    }
}
/// None of these headers names a file. It gives way before the last one: [`a_long_call`].
#[test]
fn many_headers_give_way() {
    const MANY: usize = 96;
    alone("messages::many_headers_give_way", || {
        let comes = |all: &mut Family| {
            all.has_a_pair();
            all.has_a_message(MANY * A_HEADER);
            all.0.push(Step::Store(BESIDE, A_HEADER as u64));
            all.0.push(Step::Store(BESIDE + 8, RIGHTS));
            // A program has only so many steps, so the others go through the pipe.
            let (one, others) = (A_HEADER as u32, MANY - 1);
            all.moves(WRITE, [4, one], BESIDE, bytes(A_HEADER));
            let times = others as u64 - 1;
            all.0.push(Step::Repeat { back: 2, times });
            let len = A_HEADER * others;
            all.moves(READ, [3, len as u32], BESIDE + 16, bytes(len));
            // The last one is shorter than itself, so nothing is sent: that could give way too.
            all.0.push(Step::Store(BESIDE + 16 * others as u64, 0))
        };
        let program = a_long_call(
            comes,
            |_| (),
            |_| (),
            |all, _| all.asks([SENDMSG, SENDER.into(), HEADER], Errno::EINVAL.into()),
        );
        let each = [(String::from("many headers give way"), program)];
        let mut host = linux_then(1);
        long_calls(&mut host, each, &[FIRST], EXITED, |_, _, _| ());
        stop(host)
    })
}
/// A message has the ends of many pairs in it, and nobody else has any of them. Its reader goes. Once another program gets the CPU, the files that are on their
/// way to those ends are still there. So it's compared with the same message, and no files on their way to its ends.
#[test]
fn ends_in_an_end_go_in_parts() {
    /// A program has only so many steps.
    const ENDS: u32 = 20;
    /// For the files of one message: itself, its list, and its place.
    const PIECES: u64 = 3;
    alone("messages::ends_in_an_end_go_in_parts", || {
        // After the fork, so its child has none of them.
        let uses = |sends: u64| {
            move |all: &mut Family| {
                all.has_a_pair();
                let ends = SENDER + 1..=SENDER + ENDS;
                // Any file will do for them, and the pipe is open.
                all.has_a_message_with(&[3, 4]);
                for sender in ends.clone().map(|end| end + 1) {
                    all.has_a_pair();
                    all.0.push(Step::Call([sends, sender.into(), HEADER]));
                    // So the next pair begins with this number.
                    all.0.push(Step::Call([CLOSE, sender.into(), 0]))
                }
                let (first, last) = (u64::from(*ends.start()), u64::from(*ends.end()));
                all.has_a_message_with(&ends.collect::<Vec<_>>());
                all.does_send(SENDER);
                all.asks([CLOSE_RANGE, first, last], ().into())
            }
        };
        let closes = |all: &mut Family, _| all.asks([CLOSE, READER.into(), 0], ().into());
        let each = [SENDMSG, GETPID].map(|sends| {
            let program = a_long_call(|_| (), uses(sends), |_| (), closes);
            (String::from("the reader of many ends goes"), program)
        });
        let mut host = linux_then(1);
        let mut still_there = Vec::new();
        long_calls(
            &mut host,
            each,
            &[FIRST, SECOND],
            EXITED,
            |host, slow, _| {
                only_one_is_at(host, SECOND);
                let counts = host.counts();
                let [out, back] = [Count::PieceOut, Count::PieceBack].map(|of| counts[of as usize]);
                still_there.push(out - back);
                host.let_go(SECOND);
                slow.serve(host, |_, _| ())
            },
        );
        let of_files = still_there[0].saturating_sub(still_there[1]);
        assert_eq!(of_files, PIECES * u64::from(ENDS), "all of them go at once");
        stop(host)
    })
}
