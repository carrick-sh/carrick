//! What can be refused without any looks: a word that a place doesn't have, types that don't fit, and `printf`'s format.
use crate::ast::{
    AggName, BinOp, Clause, DType, Expr, Line, MAX_PRINTF_WIDTH, ProbeSpec, Refused, Script, Stmt,
    UnaryOp, Var,
};
use carrick_wire::wrong;
use std::collections::{BTreeMap, btree_map::Entry};

/// One piece of `printf`'s format.
pub(crate) enum PrintfChunk {
    Literal(String),
    Spec {
        left_align: bool,
        zero_pad: bool,
        width: usize,
        long: bool,
        letter: char,
    },
}

/// What one `printf` letter takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Takes {
    Number,
    Text,
}
fn takes(letter: char) -> Option<Takes> {
    match letter {
        'd' | 'i' | 'u' | 'x' | 'X' | 'o' | 'c' => Some(Takes::Number),
        's' => Some(Takes::Text),
        _ => None,
    }
}

/// Everything that is wrong with a script, whatever it will run on.
pub(crate) fn check_script(script: &Script) -> Result<(), Refused> {
    let mut tables = BTreeMap::new();
    for clause in &script.clauses {
        no_place_twice(clause)?;
        if let Some(condition) = &clause.predicate {
            let ty = check_expr(condition, clause.line, clause)?;
            wants_number(ty, clause.line, "a condition")?;
        }
        let exits = clause
            .body
            .iter()
            .filter(|stmt| matches!(stmt, Stmt::Exit { .. }));
        if exits.count() > 1 {
            // `dtrace` ends with 0 then, whatever both say.
            return Err(Refused::syntax(clause.line, "a clause can have one exit()"));
        }
        for stmt in &clause.body {
            check_stmt(stmt, clause, &mut tables)?;
        }
    }
    Ok(())
}

/// By name: where a table comes first, and the types of its keys there.
type Tables<'a> = BTreeMap<&'a AggName, (Line, Vec<DType>)>;

fn check_stmt<'a>(stmt: &'a Stmt, clause: &Clause, tables: &mut Tables<'a>) -> Result<(), Refused> {
    match stmt {
        Stmt::AggCount { name, keys, line } => {
            let types = keys.iter().map(|key| check_expr(key, *line, clause));
            let types: Vec<DType> = types.collect::<Result<_, _>>()?;
            match tables.entry(name) {
                Entry::Vacant(new) => {
                    new.insert((*line, types));
                }
                Entry::Occupied(known) => {
                    let (first, wanted) = known.get();
                    if *wanted != types {
                        let (types, wanted) = (format_types(&types), format_types(wanted));
                        return Err(Refused::syntax(
                            *line,
                            format!(
                                "{name} key types ({types}) do not match first use on line {first} ({wanted})"
                            ),
                        ));
                    }
                }
            }
        }
        Stmt::Printf { format, args, line } => {
            let chunks = parse_printf_format(format, *line)?;
            let letters = chunks.iter().filter_map(|chunk| match chunk {
                PrintfChunk::Spec { letter, long, .. } => Some((*letter, *long)),
                PrintfChunk::Literal(_) => None,
            });
            let letters: Vec<_> = letters.collect();
            if args.len() != letters.len() {
                let (wanted, are) = (letters.len(), args.len());
                return Err(Refused::syntax(
                    *line,
                    format!("printf() expects {wanted} argument(s) for format string, got {are}"),
                ));
            }
            for ((arg, (letter, long)), number) in args.iter().zip(letters).zip(1u32..) {
                let ty = if let Expr::Var(Var::Probefunc | Var::Probemod) = arg {
                    // Whoever prints one of these sees that it's empty.
                    DType::Str
                } else if let Expr::Int(n) = arg
                    && i32::try_from(*n).is_err()
                {
                    DType::Long
                } else {
                    check_expr(arg, *line, clause)?
                };
                let fits = match takes(letter) {
                    Some(Takes::Number) => ty.is_numeric(),
                    Some(Takes::Text) => ty == DType::Str,
                    None => false,
                };
                if long && ty == DType::Int {
                    return Err(Refused::syntax(
                        *line,
                        format!(
                            "printf() argument {number} is an int, so '%{letter}' goes without an l"
                        ),
                    ));
                }
                if !fits {
                    let ty = ty.label();
                    return Err(Refused::syntax(
                        *line,
                        format!(
                            "printf() argument {number} has type {ty}, incompatible with '%{letter}'"
                        ),
                    ));
                }
            }
        }
        Stmt::Exit { code, line } => {
            let ty = check_expr(code, *line, clause)?;
            if ty != DType::Int {
                let ty = ty.label();
                return Err(Refused::syntax(
                    *line,
                    format!("exit() needs an int, which has 32 bits, and this is a {ty}"),
                ));
            }
        }
    }
    Ok(())
}

/// Whether a clause that names a place twice would run once there or twice, nobody should have to guess.
fn no_place_twice(clause: &Clause) -> Result<(), Refused> {
    let mut before = Vec::new();
    for probe in &clause.probes {
        for place in probe.places() {
            let name = match probe {
                ProbeSpec::Tick { probename, .. } => probename.as_str(),
                ProbeSpec::Begin
                | ProbeSpec::End
                | ProbeSpec::Profile { .. }
                | ProbeSpec::ThreadsWaits { .. }
                | ProbeSpec::ThreadsReady { .. }
                | ProbeSpec::ThreadsAll
                | ProbeSpec::LockWaits => place.name(),
            };
            if before.contains(&name) {
                return Err(Refused::syntax(
                    clause.line,
                    format!("this clause has the same place twice: {probe}"),
                ));
            }
            before.push(name);
        }
    }
    Ok(())
}

/// `var` has to be known at every place where the clause runs.
fn check_var(var: Var, line: Line, clause: &Clause) -> Result<DType, Refused> {
    let Some(desc) = var.desc() else {
        return Err(Refused::syntax(line, "a variable without a type"));
    };
    let mut probes = clause.probes.iter();
    let without = probes.find(|probe| probe.places().iter().any(|place| !place.has(var)));
    if let Some(probe) = without
        && !wrong!(ATickIsOnCpuZero)
    {
        return Err(Refused::unavailable(
            line,
            desc.name,
            &format!("{probe} has none"),
        ));
    }
    if matches!(var, Var::Probefunc | Var::Probemod) {
        return Err(Refused::syntax(
            line,
            format!(
                "{} is always empty here, so it can only be printed. To find who waits for a lock, use lock:::waits",
                desc.name
            ),
        ));
    }
    Ok(desc.ty)
}

fn wants_number(ty: DType, line: Line, who: &str) -> Result<(), Refused> {
    if ty.is_numeric() {
        return Ok(());
    }
    let ty = ty.label();
    Err(Refused::syntax(
        line,
        format!("{who} needs a number, and this is a {ty}"),
    ))
}

fn check_expr(expr: &Expr, line: Line, clause: &Clause) -> Result<DType, Refused> {
    match expr {
        Expr::Int(n) if i32::try_from(*n).is_ok() => Ok(DType::Int),
        // Alone in a `printf` it's the same number either way.
        Expr::Int(n) if u32::try_from(*n).is_ok() => Err(Refused::syntax(
            line,
            format!(
                "{n} fits into 32 bits only without a sign, and what D makes of that isn't recorded yet"
            ),
        )),
        Expr::Int(_) => Ok(DType::Long),
        Expr::Uint(_) => Ok(DType::Unsigned),
        Expr::Str(_) => Ok(DType::Str),
        Expr::Var(var) => check_var(*var, line, clause),
        Expr::Unary(op, inner) => {
            let ty = check_expr(inner, line, clause)?;
            match op {
                UnaryOp::Not => {
                    wants_number(ty, line, "'!'")?;
                    Ok(DType::Int)
                }
                UnaryOp::Neg | UnaryOp::Pos => {
                    if !ty.is_numeric() {
                        return Err(Refused::syntax(
                            line,
                            format!("unary arithmetic requires an integer, got {}", ty.label()),
                        ));
                    }
                    Ok(ty)
                }
            }
        }
        Expr::Binary(op, lhs, rhs) => {
            let lt = check_expr(lhs, line, clause)?;
            let rt = check_expr(rhs, line, clause)?;
            match op {
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                    if !lt.is_numeric() || !rt.is_numeric() {
                        return Err(Refused::syntax(
                            line,
                            format!(
                                "arithmetic operator requires integers, got {} and {}",
                                lt.label(),
                                rt.label()
                            ),
                        ));
                    }
                    if lt == DType::Unsigned || rt == DType::Unsigned {
                        Ok(DType::Unsigned)
                    } else if lt == DType::Long || rt == DType::Long {
                        Ok(DType::Long)
                    } else {
                        Ok(DType::Int)
                    }
                }
                BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::Eq | BinOp::Ne => {
                    let ok = (lt.is_numeric() && rt.is_numeric())
                        || (lt == DType::Str && rt == DType::Str);
                    if !ok {
                        return Err(Refused::syntax(
                            line,
                            format!("cannot compare {} with {}", lt.label(), rt.label()),
                        ));
                    }
                    Ok(DType::Int)
                }
                BinOp::And | BinOp::Or => {
                    wants_number(lt, line, "'&&' or '||'")?;
                    wants_number(rt, line, "'&&' or '||'")?;
                    Ok(DType::Int)
                }
            }
        }
    }
}

pub(crate) fn parse_printf_format(format: &str, line: Line) -> Result<Vec<PrintfChunk>, Refused> {
    let chars: Vec<char> = format.chars().collect();
    let mut pos: usize = 0;
    let mut chunks = Vec::new();
    let mut lit = String::new();

    while let Some(ch) = chars.get(pos).copied() {
        pos = pos.saturating_add(1);
        if ch != '%' {
            lit.push(ch);
            continue;
        }
        if chars.get(pos) == Some(&'%') {
            pos = pos.saturating_add(1);
            lit.push('%');
            continue;
        }
        if !lit.is_empty() {
            chunks.push(PrintfChunk::Literal(std::mem::take(&mut lit)));
        }

        let mut left_align = false;
        let mut zero_pad = false;
        while let Some(flag) = chars.get(pos).copied() {
            match flag {
                '-' => {
                    left_align = true;
                    pos = pos.saturating_add(1);
                }
                '0' => {
                    zero_pad = true;
                    pos = pos.saturating_add(1);
                }
                _ => break,
            }
        }
        if left_align {
            zero_pad = false;
        }

        let mut width: usize = 0;
        while let Some(digit) = chars.get(pos).copied() {
            if let Some(d) = digit.to_digit(10) {
                let d_usize = usize::try_from(d).unwrap_or(0);
                width = width
                    .checked_mul(10)
                    .and_then(|w| w.checked_add(d_usize))
                    .ok_or_else(|| {
                        Refused::syntax(
                            line,
                            format!("printf width exceeds maximum of {MAX_PRINTF_WIDTH}"),
                        )
                    })?;
                if width > MAX_PRINTF_WIDTH {
                    return Err(Refused::syntax(
                        line,
                        format!("printf width {width} exceeds maximum of {MAX_PRINTF_WIDTH}"),
                    ));
                }
                pos = pos.saturating_add(1);
            } else {
                break;
            }
        }

        if chars.get(pos) == Some(&'.') {
            return Err(Refused::dtrace_only(line, "printf precision '.N'"));
        }

        if matches!(chars.get(pos), Some(&'h' | &'z' | &'j' | &'t')) {
            let mod_ch = chars.get(pos).copied().unwrap_or('?');
            return Err(Refused::dtrace_only(
                line,
                &format!("printf length modifier '{mod_ch}'"),
            ));
        }

        let mut long = false;
        while matches!(chars.get(pos), Some(&'l')) {
            long = true;
            pos = pos.saturating_add(1);
        }

        let Some(letter) = chars.get(pos).copied() else {
            return Err(Refused::syntax(line, "incomplete printf format specifier"));
        };
        pos = pos.saturating_add(1);

        let Some(takes) = takes(letter) else {
            return Err(Refused::syntax(
                line,
                format!("unsupported printf specifier '%{letter}'"),
            ));
        };
        if zero_pad && (takes == Takes::Text || letter == 'c') {
            return Err(Refused::syntax(
                line,
                format!("'%0{letter}' would fill a text with zeros"),
            ));
        }

        chunks.push(PrintfChunk::Spec {
            left_align,
            zero_pad,
            width,
            long,
            letter,
        });
    }

    if !lit.is_empty() {
        chunks.push(PrintfChunk::Literal(lit));
    }

    Ok(chunks)
}

fn format_types(types: &[DType]) -> String {
    if types.is_empty() {
        return "scalar".to_owned();
    }
    types
        .iter()
        .map(|t| t.label())
        .collect::<Vec<_>>()
        .join(", ")
}
