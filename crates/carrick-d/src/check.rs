//! Upfront static checking pass run before anything executes.
//!
//! Reads every variable, place, field, and `printf` format specifier from [`crate::Catalog`],
//! refusing unavailable values (`pid`, `execname`, `arg0`, `arg1`, `lock`, `caller_place`,
//! `func()`, `stack()`, unsampled rates), missing fields across multi-probe clauses, type
//! mismatches, `printf` prototype/width errors, and inconsistent aggregation key tuples before
//! any sample is touched.
use crate::ast::{
    AggName, BinOp, Clause, DType, Expr, Line, MAX_PRINTF_WIDTH, ParseError, ProbeSpec, RateHz,
    Script, Stmt, UnaryOp, Var,
};
use crate::catalog::{Availability, Catalog, FormatArgKind, PlaceMatch};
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
/// prototypes and widths, aggregation key consistency, and misleading `probefunc` predicates).
pub fn check_script(script: &Script, catalog: &Catalog) -> Result<(), ParseError> {
    let mut agg_schemas: BTreeMap<AggName, (Line, Vec<DType>)> = BTreeMap::new();

    for clause in &script.clauses {
        let clause_fields = collect_clause_fields(clause, catalog);
        let has_empty_probefunc = clause.probes.iter().all(|p| {
            matches!(
                p,
                ProbeSpec::Profile { .. }
                    | ProbeSpec::ThreadsWaits { .. }
                    | ProbeSpec::ThreadsReady { .. }
                    | ProbeSpec::ThreadsAll
                    | ProbeSpec::LockWaits
                    | ProbeSpec::Tick { .. }
            )
        });
        if let Some(pred) = &clause.predicate {
            let _ = check_expr(pred, clause.line, &clause_fields)?;
            if has_empty_probefunc && compares_probefunc_nonempty(pred) {
                return Err(ParseError::syntax(
                    clause.line,
                    "probefunc is always empty on this probe; use lock:::waits to count lock waiters",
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

/// Whether a [`carrick_inspect::Names`] resolver was supplied to a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamesAvailability {
    /// A `Names` table was supplied.
    Present,
    /// No `Names` table was supplied.
    Missing,
}

/// Upfront run-time checks performed BEFORE any sample is processed:
/// - refuses `profile-N` / `waits-N` / `ready-N` if `N` does not match `asked_rate` (or if
///   `asked_rate` is `None`),
/// - refuses `lock:::waits` when `Names` is missing (naming `build_kernel_with_names`),
/// - refuses custom providers when no custom events are supplied to back them.
pub fn check_for_run(
    script: &Script,
    asked_rate: Option<RateHz>,
    names: NamesAvailability,
    custom_providers_present: &BTreeSet<String>,
) -> Result<(), ParseError> {
    let has_names = matches!(names, NamesAvailability::Present);
    for clause in &script.clauses {
        for probe in &clause.probes {
            match probe {
                ProbeSpec::Profile { rate: Some(wanted) } => {
                    check_rate(clause.line, "profile", *wanted, asked_rate)?;
                }
                ProbeSpec::ThreadsWaits { rate: Some(wanted) } => {
                    check_rate(clause.line, "threads:::waits", *wanted, asked_rate)?;
                }
                ProbeSpec::ThreadsReady { rate: Some(wanted) } => {
                    check_rate(clause.line, "threads:::ready", *wanted, asked_rate)?;
                }
                ProbeSpec::LockWaits => {
                    if !has_names {
                        return Err(ParseError::unavailable(
                            clause.line,
                            "lock:::waits",
                            "requires kernel symbols with DWARF lines (build with build_kernel_with_names)",
                        ));
                    }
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
    asked_rate: Option<RateHz>,
) -> Result<(), ParseError> {
    if carrick_wire::wrong!(AssumedRateNotChecked) {
        return Ok(());
    }
    match asked_rate {
        Some(actual) if actual == wanted => Ok(()),
        Some(actual) => Err(ParseError::unavailable(
            line,
            &format!("{prefix}-{}", wanted.get()),
            &format!("requested {wanted}, but Looks was sampled at {actual}"),
        )),
        None => Err(ParseError::unavailable(
            line,
            &format!("{prefix}-{}", wanted.get()),
            "sampling rate of Looks is not recorded; use wildcard '*' or supply LooksFacts::asked_rate",
        )),
    }
}

fn compares_probefunc_nonempty(expr: &Expr) -> bool {
    match expr {
        Expr::Binary(BinOp::Eq, lhs, rhs) => {
            if let (Expr::Var(Var::Probefunc), Expr::Str(s))
            | (Expr::Str(s), Expr::Var(Var::Probefunc)) = (lhs.as_ref(), rhs.as_ref())
                && !s.is_empty()
            {
                return true;
            }
            compares_probefunc_nonempty(lhs) || compares_probefunc_nonempty(rhs)
        }
        Expr::Binary(_, lhs, rhs) => {
            compares_probefunc_nonempty(lhs) || compares_probefunc_nonempty(rhs)
        }
        Expr::Unary(_, inner) => compares_probefunc_nonempty(inner),
        Expr::Int(_) | Expr::Uint(_) | Expr::Str(_) | Expr::Var(_) | Expr::Field(_) => false,
    }
}

fn fields_for_probe(probe: &ProbeSpec, catalog: &Catalog) -> BTreeMap<&'static str, DType> {
    let mut map = BTreeMap::new();
    let (prov_name, match_place): (&str, fn(&PlaceMatch, &ProbeSpec) -> bool) = match probe {
        ProbeSpec::Begin => ("dtrace", |m, _| matches!(m, PlaceMatch::Exact("BEGIN"))),
        ProbeSpec::End => ("dtrace", |m, _| matches!(m, PlaceMatch::Exact("END"))),
        ProbeSpec::Profile { .. } => ("profile", |m, _| {
            matches!(m, PlaceMatch::RatePrefix("profile-"))
        }),
        ProbeSpec::Tick { .. } => ("profile", |m, _| matches!(m, PlaceMatch::TickPrefix(_))),
        ProbeSpec::ThreadsWaits { .. } => ("threads", |m, _| {
            matches!(m, PlaceMatch::RatePrefix("waits-"))
        }),
        ProbeSpec::ThreadsReady { .. } => ("threads", |m, _| {
            matches!(m, PlaceMatch::RatePrefix("ready-"))
        }),
        ProbeSpec::ThreadsAll => ("threads", |m, _| matches!(m, PlaceMatch::RatePrefix(_))),
        ProbeSpec::LockWaits => ("lock", |m, _| matches!(m, PlaceMatch::Exact("waits"))),
        ProbeSpec::Custom { provider, .. } => (provider.as_str(), |m, p| match (m, p) {
            (PlaceMatch::Exact(n), ProbeSpec::Custom { name, .. }) => *n == name || name == "*",
            _ => false,
        }),
    };
    if let Some(prov) = catalog.provider(prov_name) {
        for place in prov.places {
            if match_place(&place.matcher, probe) {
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

fn collect_clause_fields(clause: &Clause, catalog: &Catalog) -> BTreeMap<&'static str, DType> {
    let mut iter = clause.probes.iter();
    let Some(first) = iter.next() else {
        return BTreeMap::new();
    };
    let mut common = fields_for_probe(first, catalog);
    if carrick_wire::wrong!(FieldNotCheckedOnAllProbes) {
        for probe in iter {
            common.extend(fields_for_probe(probe, catalog));
        }
        return common;
    }
    for probe in iter {
        let next = fields_for_probe(probe, catalog);
        common.retain(|k, ty| next.get(k) == Some(ty));
    }
    common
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
        Expr::Var(var) => Ok(var_type(*var)),
        Expr::Field(name) => clause_fields.get(name.as_str()).copied().ok_or_else(|| {
            ParseError::syntax(
                line,
                format!("field '{name}' is not exposed by every probe in this clause"),
            )
        }),
        Expr::Unary(op, inner) => {
            let ty = check_expr(inner, line, clause_fields)?;
            match op {
                UnaryOp::Not => Ok(DType::Int64),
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
                BinOp::And | BinOp::Or => Ok(DType::Int64),
            }
        }
    }
}

pub(crate) fn var_type(var: Var) -> DType {
    match var {
        Var::Cpu | Var::Idle => DType::Int64,
        Var::Tid | Var::Caller | Var::Timestamp => DType::Uint64,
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

        if matches!(chars.get(pos), Some(&'h' | &'z' | &'j' | &'t')) {
            let mod_ch = chars.get(pos).copied().unwrap_or('?');
            return Err(ParseError::dtrace_only(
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
