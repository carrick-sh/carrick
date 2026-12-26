//! What the first line of a script says: execve(2), "Interpreter scripts".
//!
//! `tests/stack.rs` asks real Linux about each case here, and about some thousands of random lines.
use crate::Errno;
use carrick_wire::wrong;

/// So much of a file is looked at, and whatever is behind it doesn't count. If the line goes on, the last byte can only end a
/// name.
const LINE: usize = 256;

/// A file that begins with `#!`, and so is run by another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Script<'a> {
    /// The path of that. It may be empty, if the file ends before one begins, or if there is a zero.
    ///
    /// Bare: a path that nobody has looked at yet. It has no zero in it.
    pub interpreter: &'a [u8],
    /// All of the rest of the line is one argument. It may be empty.
    ///
    /// Bare: a string of a program, and it has no zero in it.
    pub argument: Option<&'a [u8]>,
}
impl<'a> Script<'a> {
    /// `head` is how the file begins. `None` if it's no script, and ENOEXEC if nobody can say who runs it.
    ///
    /// Bare: a part of a file, and this makes the type of it.
    pub fn read(head: &'a [u8]) -> Result<Option<Script<'a>>, Errno> {
        let line = head.get(..LINE).unwrap_or(head);
        let Some(text) = line.strip_prefix(b"#!") else {
            return Ok(None);
        };
        let newline = text.iter().position(|byte| *byte == b'\n');
        // Behind the end of a file are zeros, and a zero ends all that there is. So its last blanks aren't the end of the line.
        let file_ends = newline.is_none() && line.len() < LINE.saturating_sub(1);
        let (text, ends) = if let Some(end) = newline {
            (without_blanks(text.get(..end).unwrap_or(text)), true)
        } else if file_ends || wrong!(ALineIsReadToItsEnd) {
            (text, true)
        } else {
            let (last, text) = match text.split_last() {
                Some((last, before)) if line.len() == LINE => (*last, before),
                _ => (0, text),
            };
            let less = without_blanks(text);
            let ends = less.len() < text.len() || is_blank(last) || last == 0;
            (less, ends)
        };
        let Some(start) = text.iter().position(|byte| !is_blank(*byte)) else {
            // Only blanks.
            let nobody = Script {
                interpreter: &[],
                argument: None,
            };
            return if file_ends {
                Ok(Some(nobody))
            } else {
                Err(Errno::ENOEXEC)
            };
        };
        let text = text.get(start..).unwrap_or_default();
        let end = text.iter().position(|byte| is_blank(*byte) || *byte == 0);
        if end.is_none() && !ends {
            return Err(Errno::ENOEXEC);
        }
        let (interpreter, rest) = text
            .split_at_checked(end.unwrap_or(text.len()))
            .unwrap_or((text, &[]));
        let argument = rest.first().filter(|byte| is_blank(**byte)).map(|_| {
            let start = rest.iter().position(|byte| !is_blank(*byte));
            up_to_a_zero(
                start
                    .and_then(|start| rest.get(start..))
                    .unwrap_or_default(),
            )
        });
        Ok(Some(Script {
            interpreter,
            argument,
        }))
    }
}
/// Bare: a byte of a line.
fn is_blank(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}
/// Bare: a part of a line.
fn without_blanks(text: &[u8]) -> &[u8] {
    let last = text.iter().rposition(|byte| !is_blank(*byte));
    let end = last.map_or(0, |last| last.saturating_add(1));
    text.get(..end).unwrap_or(text)
}
/// Bare: a part of a file.
pub(crate) fn up_to_a_zero(text: &[u8]) -> &[u8] {
    text.split(|byte| *byte == 0).next().unwrap_or(text)
}
