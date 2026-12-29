//! What an expression is worth at one place, and how `printf` writes it.
use crate::{
    ast::{BinOp, Expr, UnaryOp, Var},
    check::PrintfChunk,
    known::{Known, WhyNot},
};
use carrick_wire::wrong;
use std::fmt;

/// A number or a text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Value {
    /// D's `int`: 32 bits.
    Int(i32),
    /// 64 bits with a sign.
    Long(i64),
    /// 64 bits without one.
    Uint(u64),
    /// A text.
    Str(String),
}

/// Why a clause stopped in the middle. It's counted and said, and what it would have added to the answer is missing there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    DividedByZero,
    /// The result has no room in its type. For two of D's `int`, `dtrace` shows the lower 32 bits then, as if nothing were wrong.
    TooBig,
    /// It wanted something that this one sample doesn't have.
    NotKnown(&'static str, WhyNot),
    /// The check before the run lets no such script through.
    Types,
}
impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Stop::DividedByZero => f.write_str("division by zero"),
            Stop::TooBig => {
                f.write_str("a result that doesn't fit into its type (an int has 32 bits)")
            }
            Stop::NotKnown(what, why) => write!(f, "{what} isn't known: {why}"),
            Stop::Types => f.write_str("a text where a number should be"),
        }
    }
}

/// Whoever knows what a variable is worth just now.
pub(crate) trait Knows {
    fn value(&self, var: Var) -> Known<Value>;
}

impl Value {
    /// No condition is made of a text.
    fn holds(&self) -> Result<bool, Stop> {
        match self {
            Value::Int(n) => Ok(*n != 0),
            Value::Long(n) => Ok(*n != 0),
            Value::Uint(n) => Ok(*n != 0),
            Value::Str(_) => Err(Stop::Types),
        }
    }
    /// All 64 bits as a number with a sign.
    fn signed(&self) -> Result<i64, Stop> {
        match self {
            Value::Int(n) => Ok(i64::from(*n)),
            Value::Long(n) => Ok(*n),
            Value::Uint(n) => Ok(n.cast_signed()),
            Value::Str(_) => Err(Stop::Types),
        }
    }
}

/// Whether a condition holds.
pub(crate) fn holds(condition: &Expr, here: &dyn Knows) -> Result<bool, Stop> {
    value(condition, here)?.holds()
}
/// The code of an `exit()`.
pub(crate) fn code(expr: &Expr, here: &dyn Knows) -> Result<i64, Stop> {
    value(expr, here)?.signed()
}
/// All of them, or the first thing that stopped it.
pub(crate) fn values(all: &[Expr], here: &dyn Knows) -> Result<Vec<Value>, Stop> {
    all.iter().map(|one| value(one, here)).collect()
}
/// What an expression is worth here.
fn value(expr: &Expr, here: &dyn Knows) -> Result<Value, Stop> {
    let truth = |is: bool| Value::Int(i32::from(is));
    match expr {
        // A number is an `int` if it fits.
        Expr::Int(n) => Ok(i32::try_from(*n).map_or(Value::Long(*n), Value::Int)),
        Expr::Uint(n) => Ok(Value::Uint(*n)),
        Expr::Str(text) => Ok(Value::Str(text.clone())),
        Expr::Var(var) => match here.value(*var) {
            Known::Is(value) => Ok(value),
            Known::Not(why) => {
                let name = var.desc().map_or("it", |desc| desc.name);
                Err(Stop::NotKnown(name, why))
            }
        },
        Expr::Unary(op, inner) => {
            let inner = value(inner, here)?;
            match (op, inner) {
                (UnaryOp::Not, inner) => Ok(truth(!inner.holds()?)),
                (UnaryOp::Neg, Value::Int(n)) => {
                    n.checked_neg().map(Value::Int).ok_or(Stop::TooBig)
                }
                (UnaryOp::Neg, Value::Long(n)) => Ok(Value::Long(n.wrapping_neg())),
                (UnaryOp::Neg, Value::Uint(n)) => Ok(Value::Uint(n.wrapping_neg())),
                (UnaryOp::Neg, Value::Str(_)) => Err(Stop::Types),
                (UnaryOp::Pos, inner) => Ok(inner),
            }
        }
        // The other side isn't even asked if this one is enough.
        Expr::Binary(BinOp::And, left, right) => {
            Ok(truth(holds(left, here)? && holds(right, here)?))
        }
        Expr::Binary(BinOp::Or, left, right) => {
            Ok(truth(holds(left, here)? || holds(right, here)?))
        }
        Expr::Binary(op, left, right) => binary(*op, value(left, here)?, value(right, here)?),
    }
}
fn binary(op: BinOp, left: Value, right: Value) -> Result<Value, Stop> {
    // As in C: next to a number without a sign, the other one has none either.
    match (left, right) {
        (Value::Str(a), Value::Str(b)) => compared(op, &a, &b).ok_or(Stop::Types),
        (Value::Int(a), Value::Int(b)) => {
            let made = match op {
                BinOp::Add => a.checked_add(b),
                BinOp::Sub => a.checked_sub(b),
                BinOp::Mul => a.checked_mul(b),
                BinOp::Div | BinOp::Mod if b == 0 => return Err(Stop::DividedByZero),
                BinOp::Div => a.checked_div(b),
                BinOp::Mod => a.checked_rem(b),
                BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                    return compared(op, &a, &b).ok_or(Stop::Types);
                }
                BinOp::And | BinOp::Or => return Err(Stop::Types),
            };
            if wrong!(AnIntHas64Bits) && made.is_none() {
                return binary(op, Value::Long(i64::from(a)), Value::Long(i64::from(b)));
            }
            made.map(Value::Int).ok_or(Stop::TooBig)
        }
        (left @ (Value::Int(_) | Value::Long(_)), right @ (Value::Int(_) | Value::Long(_))) => {
            let (a, b) = (left.signed()?, right.signed()?);
            let made = match op {
                BinOp::Add => a.wrapping_add(b),
                BinOp::Sub => a.wrapping_sub(b),
                BinOp::Mul => a.wrapping_mul(b),
                BinOp::Div | BinOp::Mod if b == 0 => return Err(Stop::DividedByZero),
                // `None` is only for the smallest number divided by -1.
                BinOp::Div => a.checked_div(b).ok_or(Stop::TooBig)?,
                BinOp::Mod => a.checked_rem(b).ok_or(Stop::TooBig)?,
                BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                    return compared(op, &a, &b).ok_or(Stop::Types);
                }
                BinOp::And | BinOp::Or => return Err(Stop::Types),
            };
            Ok(Value::Long(made))
        }
        (left, right) => {
            let a = left.signed()?.cast_unsigned();
            let b = right.signed()?.cast_unsigned();
            let made = match op {
                BinOp::Add => a.wrapping_add(b),
                BinOp::Sub => a.wrapping_sub(b),
                BinOp::Mul => a.wrapping_mul(b),
                BinOp::Div => a.checked_div(b).ok_or(Stop::DividedByZero)?,
                BinOp::Mod => a.checked_rem(b).ok_or(Stop::DividedByZero)?,
                BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                    return compared(op, &a, &b).ok_or(Stop::Types);
                }
                BinOp::And | BinOp::Or => return Err(Stop::Types),
            };
            Ok(Value::Uint(made))
        }
    }
}
/// `None` for whatever compares nothing.
fn compared<T: Ord>(op: BinOp, a: &T, b: &T) -> Option<Value> {
    let is = match op {
        BinOp::Eq => a == b,
        BinOp::Ne => a != b,
        BinOp::Lt => a < b,
        BinOp::Le => a <= b,
        BinOp::Gt => a > b,
        BinOp::Ge => a >= b,
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod | BinOp::And | BinOp::Or => {
            return None;
        }
    };
    Some(Value::Int(i32::from(is)))
}

/// What `printf` writes.
pub(crate) fn printed(format: &[PrintfChunk], args: &[Value]) -> Result<String, Stop> {
    let (mut out, mut args) = (String::new(), args.iter());
    for chunk in format {
        let (left_align, zero_pad, width, letter) = match chunk {
            PrintfChunk::Literal(text) => {
                out.push_str(text);
                continue;
            }
            PrintfChunk::Spec {
                left_align,
                zero_pad,
                width,
                letter,
                ..
            } => (*left_align, *zero_pad, *width, *letter),
        };
        let arg = args.next().ok_or(Stop::Types)?;
        let text = match (letter, arg) {
            ('s', Value::Str(text)) => escaped(text),
            ('d' | 'i', Value::Int(n)) => n.to_string(),
            ('d' | 'i', Value::Long(n)) => n.to_string(),
            ('d' | 'i', Value::Uint(n)) => n.to_string(),
            ('u', _) => bits(arg)?.to_string(),
            ('x', _) if wrong!(HexIsCutTo32Bits) => {
                format!("{:x}", bits(arg)? & u64::from(u32::MAX))
            }
            ('x', _) => format!("{:x}", bits(arg)?),
            ('X', _) => format!("{:X}", bits(arg)?),
            ('o', _) => format!("{:o}", bits(arg)?),
            ('c', _) => {
                let byte = arg.signed()?.rem_euclid(256);
                char::from(u8::try_from(byte).map_err(|_| Stop::Types)?).to_string()
            }
            _ => return Err(Stop::Types),
        };
        let fill = width.saturating_sub(text.chars().count());
        if left_align {
            out.push_str(&text);
            out.push_str(&" ".repeat(fill));
        } else if zero_pad {
            // The sign comes before the zeros.
            let digits = text.strip_prefix('-');
            out.push_str(if digits.is_some() { "-" } else { "" });
            out.push_str(&"0".repeat(fill));
            out.push_str(digits.unwrap_or(&text));
        } else {
            out.push_str(&" ".repeat(fill));
            out.push_str(&text);
        }
    }
    Ok(out)
}
/// The number's bits. An `int` has 32 of them, so its -1 is `ffffffff`.
fn bits(value: &Value) -> Result<u64, Stop> {
    match value {
        Value::Int(n) => Ok(u64::from(n.cast_unsigned())),
        Value::Long(_) | Value::Uint(_) => Ok(value.signed()?.cast_unsigned()),
        Value::Str(_) => Err(Stop::Types),
    }
}
/// A text of the guest can't do anything to a terminal.
pub(crate) fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for one in text.chars() {
        match one {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            one if one.is_control() => out.push_str(&format!("\\x{:02x}", u32::from(one))),
            one => out.push(one),
        }
    }
    out
}
