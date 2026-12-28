//! Upfront static checking pass run before anything executes.
//!
//! Reads every variable, place, field, and `printf` format specifier from [`crate::Catalog`],
//! refusing unavailable values (`pid`, `execname`, unsampled rates), type mismatches, `printf`
//! prototype/width errors, and inconsistent aggregation key tuples before any sample is touched.
use crate::ast::{
    AggName, BinOp, Clause, DType, Expr, Line, MAX_PRINTF_WIDTH, ParseError, ProbeSpec, RateHz,
    Script, Stmt, UnaryOp, Var,
};
use crate::catalog::{Availability, Catalog, FormatArgKind};
use std::collections::{BTreeMap, BTreeSet};

/// Parsed `printf` conversion specifier produced by the static checker and reused by the engine.
#[derive(Clone, Debug, PartialEq, Eq)]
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

/// Validates a parsed [`Script`] statically against `catalog` (types, availability, `printf`
/// prototypes and widths, aggregation key consistency, and constant divide-by-zero).
pub fn check_script(script: &Script, catalog: &Catalog) -> Result<(), ParseError> {
    let mut agg_schemas: BTreeMap<AggName, (Line, Vec<DType>)> = BTreeMap::new();

    for clause in &script.clauses {
        let clause_fields = collect_clause_fields(clause, catalog);
        if let Some(pred) = &clause.predicate {
            let ty = check_expr(pred, clause.line, &clause_fields)?;
            if ty == DType::Stack {
                return Err(ParseError::syntax(
                    clause.line,
                    "stack() cannot be used as a predicate condition",
                ));
            }
        }
        for stmt in &clause.body {
            match stmt {
                Stmt::AggCount { name, keys, line } => {
                    let mut key_types = Vec::with_capacity(keys.len());
                    for k in keys {
                        key_types.push(check_expr(k, *line, &clause_fields)?);
                    }
                    if let Some((first_line, expected)) = agg_schemas.get(name) {
                        if *expected != key_types {
                            return Err(ParseError::syntax(
                                *line,
                                format!(
                                    "{name} key types ({}) do not match first use on line {first_line} ({})",
                                    format_types(&key_types),
                                    format_types(expected)
                                ),
                            ));
                        }
                    } else {
                        agg_schemas.insert(name.clone(), (*line, key_types));
                    }
                }
                Stmt::Printf { format, args, line } => {
                    let chunks = parse_printf_format(format, *line)?;
                    let specs: Vec<char> = chunks
                        .iter()
                        .filter_map(|c| match c {
                            PrintfChunk::Spec { letter, .. } => Some(*letter),
                            PrintfChunk::Literal(_) => None,
                        })
                        .collect();
                    if args.len() != specs.len() {
                        return Err(ParseError::syntax(
                            *line,
                            format!(
                                "printf() expects {} argument(s) for format string, got {}",
                                specs.len(),
                                args.len()
                            ),
                        ));
                    }
                    for (idx, (arg, letter)) in args.iter().zip(specs.iter()).enumerate() {
                        let arg_ty = check_expr(arg, *line, &clause_fields)?;
                        let Some(desc) = Catalog::format_spec(*letter) else {
                            return Err(ParseError::syntax(
                                *line,
                                format!("unsupported printf specifier '%{letter}'"),
                            ));
                        };
                        let ok = match desc.requires {
                            FormatArgKind::Numeric => arg_ty.is_numeric(),
                            FormatArgKind::Str => arg_ty == DType::Str,
                        };
                        if !ok {
                            return Err(ParseError::syntax(
                                *line,
                                format!(
                                    "printf() argument {} has type {}, incompatible with '%{letter}'",
                                    idx.saturating_add(1),
                                    arg_ty.label()
                                ),
                            ));
                        }
                    }
                }
                Stmt::Exit { code, line } => {
                    let ty = check_expr(code, *line, &clause_fields)?;
                    if !ty.is_numeric() {
                        return Err(ParseError::syntax(
                            *line,
                            format!("exit() expects an integer, got {}", ty.label()),
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

/// Additional run-time-configuration checks performed BEFORE any sample is processed:
/// - refuses `profile-N` / `waits-N` / `ready-N` if `N` does not match `sampled_rate`,
/// - refuses custom providers when no custom events are supplied to back them.
pub fn check_for_run(
    script: &Script,
    sampled_rate: Option<RateHz>,
    custom_providers_present: &BTreeSet<String>,
) -> Result<(), ParseError> {
    for clause in &script.clauses {
        for probe in &clause.probes {
            match probe {
                ProbeSpec::Profile { rate: Some(wanted) } => {
                    check_rate(clause.line, "profile", *wanted, sampled_rate)?;
                }
                ProbeSpec::ThreadsWaits { rate: Some(wanted) } => {
                    check_rate(clause.line, "threads:::waits", *wanted, sampled_rate)?;
                }
                ProbeSpec::ThreadsReady { rate: Some(wanted) } => {
                    check_rate(clause.line, "threads:::ready", *wanted, sampled_rate)?;
                }
                ProbeSpec::Custom { provider, name } => {
                    if !custom_providers_present.contains(provider) {
                        return Err(ParseError::unavailable(
                            clause.line,
                            &format!("{provider}:::{name}"),
                            "this provider is not emitted by Looks and no custom events were given",
                        ));
                    }
                }
                ProbeSpec::Begin
                | ProbeSpec::End
                | ProbeSpec::Profile { rate: None }
                | ProbeSpec::Tick { .. }
                | ProbeSpec::ThreadsWaits { rate: None }
                | ProbeSpec::ThreadsReady { rate: None }
                | ProbeSpec::ThreadsAll => {}
            }
        }
    }
    Ok(())
}

fn check_rate(
    line: Line,
    prefix: &str,
    wanted: RateHz,
    sampled_rate: Option<RateHz>,
) -> Result<(), ParseError> {
    match sampled_rate {
        Some(actual) if actual == wanted => Ok(()),
        Some(actual) => Err(ParseError::unavailable(
            line,
            &format!("{prefix}-{}", wanted.get()),
            &format!("requested {}, but Looks was sampled at {}", wanted, actual),
        )),
        None => Err(ParseError::unavailable(
            line,
            &format!("{prefix}-{}", wanted.get()),
            "sampling rate of Looks is unknown; use wildcard '*' or set sampled_rate",
        )),
    }
}

/// Returns all string literals compared against `func(...)` in `script` that are not present in
/// `known` (the set of function names from a built kernel image).
pub fn missing_func_names(script: &Script, known: &BTreeSet<String>) -> Vec<String> {
    func_name_literals(script)
        .into_iter()
        .filter(|name| !known.contains(name))
        .collect()
}

/// Returns all string literals compared against `func(...)` in the script (for example
/// `/func(arg0) == "carrick_sync::lock::SpinLock::wait"/`), so callers can check them against a
/// real kernel's symbol table.
pub fn func_name_literals(script: &Script) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for clause in &script.clauses {
        if let Some(pred) = &clause.predicate {
            collect_func_literals(pred, &mut out);
        }
        for stmt in &clause.body {
            match stmt {
                Stmt::AggCount { keys, .. } => {
                    for k in keys {
                        collect_func_literals(k, &mut out);
                    }
                }
                Stmt::Printf { args, .. } => {
                    for a in args {
                        collect_func_literals(a, &mut out);
                    }
                }
                Stmt::Exit { code, .. } => collect_func_literals(code, &mut out),
            }
        }
    }
    out
}

fn collect_func_literals(expr: &Expr, out: &mut BTreeSet<String>) {
    match expr {
        Expr::Binary(BinOp::Eq | BinOp::Ne, lhs, rhs) => {
            if let (Expr::Func(_), Expr::Str(s)) | (Expr::Str(s), Expr::Func(_)) =
                (lhs.as_ref(), rhs.as_ref())
            {
                out.insert(s.clone());
            }
            collect_func_literals(lhs, out);
            collect_func_literals(rhs, out);
        }
        Expr::Binary(_, lhs, rhs) => {
            collect_func_literals(lhs, out);
            collect_func_literals(rhs, out);
        }
        Expr::Unary(_, inner) | Expr::Func(inner) => collect_func_literals(inner, out),
        Expr::Int(_)
        | Expr::Uint(_)
        | Expr::Str(_)
        | Expr::Var(_)
        | Expr::Stack(_)
        | Expr::Field(_) => {}
    }
}

/// Returns true if any aggregation key in `script` directly uses a raw address (`arg0` or `caller`
/// without `func()`), which cannot be compared across two different kernel builds.
pub(crate) fn uses_raw_address_key(script: &Script) -> Option<(Line, &'static str)> {
    for clause in &script.clauses {
        for stmt in &clause.body {
            if let Stmt::AggCount { keys, line, .. } = stmt {
                for key in keys {
                    if let Some(var_name) = raw_address_var(key) {
                        return Some((*line, var_name));
                    }
                }
            }
        }
    }
    None
}

fn raw_address_var(expr: &Expr) -> Option<&'static str> {
    match expr {
        Expr::Var(Var::Arg0) => Some("arg0"),
        Expr::Var(Var::Caller) => Some("caller"),
        Expr::Func(_) => None,
        Expr::Unary(_, inner) => raw_address_var(inner),
        Expr::Binary(_, lhs, rhs) => raw_address_var(lhs).or_else(|| raw_address_var(rhs)),
        Expr::Int(_)
        | Expr::Uint(_)
        | Expr::Str(_)
        | Expr::Var(
            Var::Cpu
            | Var::Tid
            | Var::Probefunc
            | Var::Probeprov
            | Var::Probemod
            | Var::Probename
            | Var::Arg1
            | Var::Idle
            | Var::Timestamp,
        )
        | Expr::Stack(_)
        | Expr::Field(_) => None,
    }
}

fn collect_clause_fields(clause: &Clause, catalog: &Catalog) -> BTreeMap<&'static str, DType> {
    let mut map = BTreeMap::new();
    for probe in &clause.probes {
        let prov_name = match probe {
            ProbeSpec::Begin | ProbeSpec::End => "dtrace",
            ProbeSpec::Profile { .. } | ProbeSpec::Tick { .. } => "profile",
            ProbeSpec::ThreadsWaits { .. }
            | ProbeSpec::ThreadsReady { .. }
            | ProbeSpec::ThreadsAll => "threads",
            ProbeSpec::Custom { provider, .. } => provider.as_str(),
        };
        if let Some(prov) = catalog.provider(prov_name) {
            for place in prov.places {
                for f in place.fields {
                    if matches!(f.availability, Availability::Known) {
                        map.insert(f.name, f.ty);
                    }
                }
            }
        }
    }
    map
}

fn check_expr(
    expr: &Expr,
    line: Line,
    clause_fields: &BTreeMap<&'static str, DType>,
) -> Result<DType, ParseError> {
    match expr {
        Expr::Int(_) => Ok(DType::Int64),
        Expr::Uint(_) => Ok(DType::Uint64),
        Expr::Str(_) => Ok(DType::Str),
        Expr::Stack(_) => Ok(DType::Stack),
        Expr::Var(var) => Ok(var_type(*var)),
        Expr::Field(name) => clause_fields.get(name.as_str()).copied().ok_or_else(|| {
            ParseError::syntax(line, format!("unknown field '{name}' for this probe"))
        }),
        Expr::Func(addr) => {
            let inner = check_expr(addr, line, clause_fields)?;
            if !inner.is_numeric() {
                return Err(ParseError::syntax(
                    line,
                    format!("func() expects an integer address, got {}", inner.label()),
                ));
            }
            Ok(DType::Str)
        }
        Expr::Unary(op, inner) => {
            let ty = check_expr(inner, line, clause_fields)?;
            match op {
                UnaryOp::Not => {
                    if ty == DType::Stack {
                        return Err(ParseError::syntax(line, "cannot apply '!' to stack()"));
                    }
                    Ok(DType::Int64)
                }
                UnaryOp::Neg | UnaryOp::Pos => {
                    if !ty.is_numeric() {
                        return Err(ParseError::syntax(
                            line,
                            format!("unary arithmetic requires an integer, got {}", ty.label()),
                        ));
                    }
                    Ok(ty)
                }
            }
        }
        Expr::Binary(op, lhs, rhs) => {
            let lt = check_expr(lhs, line, clause_fields)?;
            let rt = check_expr(rhs, line, clause_fields)?;
            match op {
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                    if !lt.is_numeric() || !rt.is_numeric() {
                        return Err(ParseError::syntax(
                            line,
                            format!(
                                "arithmetic operator requires integers, got {} and {}",
                                lt.label(),
                                rt.label()
                            ),
                        ));
                    }
                    if lt == DType::Uint64 || rt == DType::Uint64 {
                        Ok(DType::Uint64)
                    } else {
                        Ok(DType::Int64)
                    }
                }
                BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::Eq | BinOp::Ne => {
                    let ok = (lt.is_numeric() && rt.is_numeric())
                        || (lt == DType::Str && rt == DType::Str);
                    if !ok {
                        return Err(ParseError::syntax(
                            line,
                            format!("cannot compare {} with {}", lt.label(), rt.label()),
                        ));
                    }
                    Ok(DType::Int64)
                }
                BinOp::And | BinOp::Or => {
                    if lt == DType::Stack || rt == DType::Stack {
                        return Err(ParseError::syntax(
                            line,
                            "stack() cannot be used with '&&' or '||'",
                        ));
                    }
                    Ok(DType::Int64)
                }
            }
        }
    }
}

pub(crate) fn var_type(var: Var) -> DType {
    match var {
        Var::Cpu | Var::Idle => DType::Int64,
        Var::Tid | Var::Arg0 | Var::Arg1 | Var::Caller | Var::Timestamp => DType::Uint64,
        Var::Probefunc | Var::Probeprov | Var::Probemod | Var::Probename => DType::Str,
    }
}

pub(crate) fn parse_printf_format(
    format: &str,
    line: Line,
) -> Result<Vec<PrintfChunk>, ParseError> {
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
                        ParseError::syntax(
                            line,
                            format!("printf width exceeds maximum of {MAX_PRINTF_WIDTH}"),
                        )
                    })?;
                if width > MAX_PRINTF_WIDTH {
                    return Err(ParseError::syntax(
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
            return Err(ParseError::dtrace_only(line, "printf precision '.N'"));
        }

        let mut long = false;
        while matches!(chars.get(pos), Some(&'l')) {
            long = true;
            pos = pos.saturating_add(1);
        }

        let Some(letter) = chars.get(pos).copied() else {
            return Err(ParseError::syntax(
                line,
                "incomplete printf format specifier",
            ));
        };
        pos = pos.saturating_add(1);

        if Catalog::format_spec(letter).is_none() {
            return Err(ParseError::syntax(
                line,
                format!("unsupported printf specifier '%{letter}'"),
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
