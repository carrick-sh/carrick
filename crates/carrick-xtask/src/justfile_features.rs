//! Guard `justfile` Cargo `--features` lists against workspace crate manifests.
//!
//! Recipes that only run on a remote venue (such as `test-soft-a64-runtime` on
//! Linux arm64, or macOS/FreeBSD/NetBSD branches of `_platform_features`) are
//! not compiled by every host CI job. When a crate feature is renamed or
//! removed, a stale feature name in `justfile` otherwise stays invisible until
//! that venue runs (#3733).
//!
//! This checker scans every Cargo invocation in `justfile` (expanding
//! top-level `just` variable branches, `replace(...)` calls, recipe-local
//! shell variable assignments, and `$(...)` subshells) and verifies that every
//! named feature exists in the selected package(s) from `cargo metadata`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

const MAX_VAR_DEPTH: usize = 8;
const MAX_BRANCHES: usize = 64;

/// Top-level justfile variables that expand to command wrappers rather than
/// feature lists; expanding them would mask the real `cargo` invocation.
const OPAQUE_JUST_VARS: &[&str] = &[
    "_admit",
    "_cargo",
    "_lease_runner",
    "_xtask",
    "_xtask_test_artifacts",
];

/// Extract `package_name -> declared_features` from `cargo metadata --no-deps`.
pub(crate) fn package_features_from_metadata(
    metadata: &Value,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut out = BTreeMap::new();
    let Some(packages) = metadata.get("packages").and_then(Value::as_array) else {
        return out;
    };
    for package in packages {
        let Some(name) = package.get("name").and_then(Value::as_str) else {
            continue;
        };
        let features = package
            .get("features")
            .and_then(Value::as_object)
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default();
        out.insert(name.to_owned(), features);
    }
    out
}

/// Validate every `--features` / `-F` list passed to a Cargo command in
/// `justfile` against `package_features`.
pub(crate) fn feature_errors(
    justfile: &str,
    package_features: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<String> {
    let just_vars = parse_top_level_vars(justfile);
    let recipes = parse_recipes(justfile);
    let mut errors = Vec::new();
    let mut seen = BTreeSet::new();

    for recipe in &recipes {
        let mut shell_vars: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut expanded_lines: Vec<(usize, Vec<String>)> = Vec::new();

        for &(line_no, ref logical) in &recipe.lines {
            let variants = expand_just_interpolations(logical, &just_vars);
            for variant in &variants {
                collect_shell_assignments(variant, &mut shell_vars);
            }
            expanded_lines.push((line_no, variants));
        }

        for (line_no, variants) in &expanded_lines {
            for variant in variants {
                for segment in extract_command_segments(variant) {
                    check_segment(
                        &recipe.name,
                        *line_no,
                        &segment,
                        &shell_vars,
                        package_features,
                        &mut errors,
                        &mut seen,
                    );
                }
            }
        }
    }

    errors
}

#[derive(Debug)]
struct Recipe {
    name: String,
    lines: Vec<(usize, String)>,
}

/// Parse top-level `name := expr` and `export name := expr` bindings into all
/// statically reachable string branches of each variable.
fn parse_top_level_vars(justfile: &str) -> BTreeMap<String, Vec<String>> {
    let mut vars: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let raw_lines: Vec<&str> = justfile.lines().collect();
    let mut idx = 0;

    while idx < raw_lines.len() {
        let line = raw_lines[idx];
        idx += 1;
        if line.is_empty()
            || line.starts_with(' ')
            || line.starts_with('\t')
            || line.trim_start().starts_with('#')
        {
            continue;
        }
        let mut joined = line.to_owned();
        while joined.trim_end().ends_with('\\') && idx < raw_lines.len() {
            let trimmed_len = joined.trim_end().len();
            joined.truncate(trimmed_len.saturating_sub(1));
            joined.push(' ');
            joined.push_str(raw_lines[idx].trim_start());
            idx += 1;
        }

        let trimmed = joined.trim();
        let rest = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        let Some((lhs, rhs)) = rest.split_once(":=") else {
            continue;
        };
        let name = lhs.trim();
        if !is_ident(name) {
            continue;
        }
        let values = eval_just_expr(rhs.trim(), &vars, 0);
        vars.insert(name.to_owned(), dedup_strings(values));
    }

    vars
}

/// Evaluate a justfile expression into all statically reachable string values.
fn eval_just_expr(expr: &str, vars: &BTreeMap<String, Vec<String>>, depth: usize) -> Vec<String> {
    if depth >= MAX_VAR_DEPTH {
        return vec![String::new()];
    }
    let expr = expr.trim();
    if expr.is_empty() {
        return vec![String::new()];
    }
    if expr.starts_with("if ") {
        let branches = extract_if_branches(expr);
        if !branches.is_empty() {
            let mut out = Vec::new();
            for branch in branches {
                out.extend(eval_just_expr(&branch, vars, depth + 1));
            }
            return dedup_strings(out);
        }
    }
    if let Some(parts) = split_top_level_plus(expr) {
        let mut acc = vec![String::new()];
        for part in parts {
            let vals = eval_just_expr(part, vars, depth + 1);
            let mut next = Vec::new();
            for prefix in &acc {
                for suffix in &vals {
                    if next.len() >= MAX_BRANCHES {
                        break;
                    }
                    let mut combined = prefix.clone();
                    combined.push_str(suffix);
                    next.push(combined);
                }
            }
            acc = dedup_strings(next);
        }
        return acc;
    }
    if let Some(inner) = expr
        .strip_prefix("replace(")
        .and_then(|s| s.strip_suffix(')'))
        && let Some((target_expr, from_lit, to_lit)) = split_three_args(inner)
        && let (Some(from), Some(to)) = (unquote_just(from_lit), unquote_just(to_lit))
    {
        return dedup_strings(
            eval_just_expr(target_expr, vars, depth + 1)
                .into_iter()
                .map(|val| val.replace(&from, &to))
                .collect(),
        );
    }
    if let Some(lit) = unquote_just(expr) {
        return vec![lit];
    }
    if is_ident(expr)
        && let Some(vals) = vars.get(expr)
    {
        return vals.clone();
    }
    vec![String::new()]
}

/// Extract the body of every `{ ... }` branch in a justfile `if/else` chain.
fn extract_if_branches(expr: &str) -> Vec<String> {
    let mut branches = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'{' => {
                let start = i + 1;
                let mut brace_depth = 1usize;
                i += 1;
                while i < bytes.len() && brace_depth > 0 {
                    let c = bytes[i];
                    if escaped {
                        escaped = false;
                    } else if in_double {
                        if c == b'\\' {
                            escaped = true;
                        } else if c == b'"' {
                            in_double = false;
                        }
                    } else if in_single {
                        if c == b'\'' {
                            in_single = false;
                        }
                    } else {
                        match c {
                            b'"' => in_double = true,
                            b'\'' => in_single = true,
                            b'{' => brace_depth += 1,
                            b'}' => brace_depth -= 1,
                            _ => {}
                        }
                    }
                    i += 1;
                }
                if brace_depth == 0 {
                    let end = i.saturating_sub(1);
                    if start <= end {
                        branches.push(expr[start..end].trim().to_owned());
                    }
                }
            }
            _ => i += 1,
        }
    }

    branches
}

fn split_top_level_plus(expr: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut paren = 0usize;
    let mut brace = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (i, ch) in expr.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '{' => brace += 1,
            '}' => brace = brace.saturating_sub(1),
            '+' if paren == 0 && brace == 0 => {
                parts.push(expr[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }

    if parts.is_empty() {
        None
    } else {
        parts.push(expr[start..].trim());
        Some(parts)
    }
}

fn split_three_args(inner: &str) -> Option<(&str, &str, &str)> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut paren = 0usize;
    let mut brace = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (i, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '{' => brace += 1,
            '}' => brace = brace.saturating_sub(1),
            ',' if paren == 0 && brace == 0 => {
                parts.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(inner[start..].trim());
    if parts.len() == 3 {
        Some((parts[0], parts[1], parts[2]))
    } else {
        None
    }
}

fn unquote_just(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return Some(out);
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Some(inner.to_owned());
    }
    None
}

fn parse_recipes(justfile: &str) -> Vec<Recipe> {
    let mut recipes = Vec::new();
    let lines: Vec<&str> = justfile.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim_start();
        if line.is_empty()
            || line.starts_with(' ')
            || line.starts_with('\t')
            || trimmed.starts_with('#')
            || trimmed.starts_with('[')
            || trimmed.starts_with("set ")
            || trimmed.starts_with("alias ")
            || trimmed.starts_with("export ")
            || trimmed.contains(":=")
        {
            i += 1;
            continue;
        }
        let header = trimmed.strip_prefix('@').unwrap_or(trimmed);
        let Some((before_colon, _)) = header.split_once(':') else {
            i += 1;
            continue;
        };
        let Some(name) = before_colon.split_whitespace().next() else {
            i += 1;
            continue;
        };
        if !is_recipe_name(name) {
            i += 1;
            continue;
        }

        i += 1;
        let mut body_lines = Vec::new();
        while i < lines.len() {
            let body = lines[i];
            if !body.is_empty() && !body.starts_with(' ') && !body.starts_with('\t') {
                break;
            }
            let start_line_no = i + 1;
            let trimmed_body = body.trim();
            i += 1;
            if trimmed_body.is_empty() || trimmed_body.starts_with('#') {
                continue;
            }
            let mut logical = trimmed_body.to_owned();
            while logical.ends_with('\\') && i < lines.len() {
                logical.pop();
                logical.push(' ');
                let next_body = lines[i];
                if !next_body.is_empty()
                    && !next_body.starts_with(' ')
                    && !next_body.starts_with('\t')
                {
                    break;
                }
                logical.push_str(next_body.trim());
                i += 1;
            }
            body_lines.push((start_line_no, logical));
        }

        recipes.push(Recipe {
            name: name.to_owned(),
            lines: body_lines,
        });
    }

    recipes
}

/// Expand every non-opaque `{{expr}}` interpolation in `line` into all branch
/// variants whose evaluation produces at least one non-empty value.
fn expand_just_interpolations(line: &str, vars: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut variants = vec![String::new()];
    let mut rest = line;

    while let Some(open) = rest.find("{{") {
        let prefix = &rest[..open];
        for v in &mut variants {
            v.push_str(prefix);
        }
        let after_open = &rest[open + 2..];
        let Some(close) = after_open.find("}}") else {
            for v in &mut variants {
                v.push_str(&rest[open..]);
            }
            return variants;
        };
        let expr = after_open[..close].trim();
        let raw_placeholder = &rest[open..open + 2 + close + 2];
        rest = &after_open[close + 2..];

        let replacement = if OPAQUE_JUST_VARS.contains(&expr) {
            None
        } else {
            let evaluated = eval_just_expr(expr, vars, 0);
            if evaluated.iter().any(|s| !s.is_empty()) {
                Some(evaluated)
            } else {
                None
            }
        };

        match replacement {
            Some(values) => {
                let mut next = Vec::new();
                for base in &variants {
                    for val in &values {
                        if next.len() >= MAX_BRANCHES {
                            break;
                        }
                        let mut combined = base.clone();
                        combined.push_str(val);
                        next.push(combined);
                    }
                }
                variants = dedup_strings(next);
            }
            None => {
                for v in &mut variants {
                    v.push_str(raw_placeholder);
                }
            }
        }
    }

    for v in &mut variants {
        v.push_str(rest);
    }
    dedup_strings(variants)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum QuoteKind {
    Unquoted,
    Single,
    Double,
}

#[derive(Debug, Clone)]
struct ShellToken {
    text: String,
    quote: QuoteKind,
}

/// Split a shell line into individual simple command segments, including any
/// commands embedded inside `$(...)` command substitutions.
fn extract_command_segments(line: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut pending = vec![line.to_owned()];

    while let Some(current) = pending.pop() {
        let mut outer = String::with_capacity(current.len());
        let bytes = current.as_bytes();
        let mut i = 0;
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;

        while i < bytes.len() {
            let b = bytes[i];
            if escaped {
                outer.push(b as char);
                escaped = false;
                i += 1;
                continue;
            }
            if in_single {
                outer.push(b as char);
                if b == b'\'' {
                    in_single = false;
                }
                i += 1;
                continue;
            }
            if b == b'\\' {
                outer.push('\\');
                escaped = true;
                i += 1;
                continue;
            }
            if b == b'"' {
                in_double = !in_double;
                outer.push('"');
                i += 1;
                continue;
            }
            if !in_double && b == b'\'' {
                in_single = true;
                outer.push('\'');
                i += 1;
                continue;
            }
            if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                let start = i + 2;
                let mut depth = 1usize;
                let mut sub_single = false;
                let mut sub_double = false;
                let mut sub_esc = false;
                i += 2;
                while i < bytes.len() && depth > 0 {
                    let c = bytes[i];
                    if sub_esc {
                        sub_esc = false;
                    } else if sub_single {
                        if c == b'\'' {
                            sub_single = false;
                        }
                    } else if sub_double {
                        if c == b'\\' {
                            sub_esc = true;
                        } else if c == b'"' {
                            sub_double = false;
                        }
                    } else {
                        match c {
                            b'\\' => sub_esc = true,
                            b'\'' => sub_single = true,
                            b'"' => sub_double = true,
                            b'(' => depth += 1,
                            b')' => depth -= 1,
                            _ => {}
                        }
                    }
                    i += 1;
                }
                if depth == 0 {
                    let end = i.saturating_sub(1);
                    if start <= end {
                        pending.push(current[start..end].to_owned());
                    }
                }
                outer.push_str("$SUBSHELL");
                continue;
            }
            // Note: `current` is UTF-8; copy whole chars when non-ASCII.
            if b < 0x80 {
                outer.push(b as char);
                i += 1;
            } else if let Some(ch) = current[i..].chars().next() {
                outer.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }

        split_simple_commands(&outer, &mut segments);
    }

    segments
}

/// Split a shell command line (without expanding `$(...)`) into simple
/// commands separated by unquoted `;`, `&&`, `||`, `|`, `{`, `}`, or shell
/// control keywords (`then`, `else`, `do`).
fn split_simple_commands(line: &str, out: &mut Vec<String>) {
    let bytes = line.as_bytes();
    let mut start = 0;
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut just_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            just_depth += 1;
            i += 2;
            continue;
        }
        if just_depth > 0 && b == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            just_depth -= 1;
            i += 2;
            continue;
        }
        if just_depth > 0 {
            i += 1;
            continue;
        }
        match b {
            b'\\' => {
                escaped = true;
                i += 1;
            }
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'#' if i == start || bytes[i - 1].is_ascii_whitespace() => {
                // Rest of line is a shell comment.
                push_trimmed_segment(&line[start..i], out);
                return;
            }
            b';' | b'|' | b'{' | b'}' => {
                push_trimmed_segment(&line[start..i], out);
                if b == b'|' && i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                    i += 2;
                } else {
                    i += 1;
                }
                start = i;
            }
            b'&' if i + 1 < bytes.len() && bytes[i + 1] == b'&' => {
                push_trimmed_segment(&line[start..i], out);
                i += 2;
                start = i;
            }
            _ => i += 1,
        }
    }
    push_trimmed_segment(&line[start..], out);
}

fn push_trimmed_segment(raw: &str, out: &mut Vec<String>) {
    let mut s = raw.trim();
    loop {
        let next = if let Some(rest) = s.strip_prefix("then ") {
            rest
        } else if let Some(rest) = s.strip_prefix("else ") {
            rest
        } else if let Some(rest) = s.strip_prefix("do ") {
            rest
        } else if let Some(rest) = s.strip_prefix("elif ") {
            rest
        } else {
            break;
        };
        s = next.trim_start();
    }
    if !s.is_empty() {
        out.push(s.to_owned());
    }
}

fn collect_shell_assignments(line: &str, shell_vars: &mut BTreeMap<String, Vec<String>>) {
    let mut segments = Vec::new();
    split_simple_commands(line, &mut segments);
    for segment in segments {
        let tokens = tokenize_shell(&segment);
        let assignment = match tokens.as_slice() {
            [only] if only.quote == QuoteKind::Unquoted => only,
            [kw, rest]
                if kw.quote == QuoteKind::Unquoted
                    && matches!(kw.text.as_str(), "local" | "export" | "readonly")
                    && rest.quote == QuoteKind::Unquoted =>
            {
                rest
            }
            _ => continue,
        };
        let Some((lhs, rhs)) = assignment.text.split_once('=') else {
            continue;
        };
        if !is_ident(lhs) || rhs.contains("$(") {
            continue;
        }
        let value = strip_matching_quotes(rhs);
        let entry = shell_vars.entry(lhs.to_owned()).or_default();
        if !entry.contains(&value) {
            entry.push(value);
        }
    }
}

fn strip_matching_quotes(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.to_owned();
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.to_owned();
    }
    raw.to_owned()
}

/// Tokenize one simple shell command into words, preserving whether each word
/// was single-quoted, double-quoted, or unquoted (and keeping `{{...}}` whole).
fn tokenize_shell(segment: &str) -> Vec<ShellToken> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = segment.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        while i < chars.len() && chars[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }

        // Stop at shell redirections.
        if chars[i] == '>' || chars[i] == '<' {
            break;
        }

        let start = i;
        let mut buf = String::new();
        let mut all_single = chars[i] == '\'';
        let mut all_double = chars[i] == '"';
        let mut saw_unquoted = false;
        let mut just_depth = 0usize;

        while i < chars.len() {
            let ch = chars[i];
            if just_depth > 0 {
                buf.push(ch);
                if ch == '}' && i + 1 < chars.len() && chars[i + 1] == '}' {
                    buf.push('}');
                    just_depth -= 1;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if ch.is_ascii_whitespace() || ch == '>' || ch == '<' {
                break;
            }
            if ch == '{' && i + 1 < chars.len() && chars[i + 1] == '{' {
                buf.push('{');
                buf.push('{');
                just_depth += 1;
                saw_unquoted = true;
                i += 2;
                continue;
            }
            if ch == '\'' {
                let was_start = i == start;
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    buf.push(chars[i]);
                    i += 1;
                }
                if i < chars.len() {
                    i += 1;
                }
                if !was_start || (i < chars.len() && !chars[i].is_ascii_whitespace()) {
                    all_single = false;
                }
                all_double = false;
                continue;
            }
            if ch == '"' {
                let was_start = i == start;
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 1;
                        buf.push(chars[i]);
                    } else {
                        buf.push(chars[i]);
                    }
                    i += 1;
                }
                if i < chars.len() {
                    i += 1;
                }
                if !was_start || (i < chars.len() && !chars[i].is_ascii_whitespace()) {
                    all_double = false;
                }
                all_single = false;
                continue;
            }
            if ch == '\\' && i + 1 < chars.len() {
                i += 1;
                buf.push(chars[i]);
                saw_unquoted = true;
                all_single = false;
                all_double = false;
                i += 1;
                continue;
            }
            buf.push(ch);
            saw_unquoted = true;
            all_single = false;
            all_double = false;
            i += 1;
        }

        // Preserve raw quotes inside `var="..."` assignments so
        // `collect_shell_assignments` sees the assignment intact.
        let quote = if all_single && !saw_unquoted {
            QuoteKind::Single
        } else if all_double && !saw_unquoted {
            QuoteKind::Double
        } else {
            QuoteKind::Unquoted
        };
        tokens.push(ShellToken { text: buf, quote });
    }

    tokens
}

#[allow(clippy::too_many_arguments)]
fn check_segment(
    recipe: &str,
    line_no: usize,
    segment: &str,
    shell_vars: &BTreeMap<String, Vec<String>>,
    package_features: &BTreeMap<String, BTreeSet<String>>,
    errors: &mut Vec<String>,
    seen: &mut BTreeSet<String>,
) {
    let tokens = tokenize_shell(segment);
    let Some(cargo_idx) = find_cargo_command_index(&tokens) else {
        return;
    };
    let cargo_args: Vec<ShellToken> = tokens[cargo_idx + 1..]
        .iter()
        .take_while(|t| t.text != "--")
        .cloned()
        .collect();

    for expanded in expand_shell_tokens(&cargo_args, shell_vars) {
        check_cargo_args(
            recipe,
            line_no,
            &expanded,
            shell_vars,
            package_features,
            errors,
            seen,
        );
    }
}

/// Return the index of `cargo` / `{{_cargo}}` if this simple command invokes
/// Cargo (after optional just/shell prefixes), or `None` for non-Cargo
/// commands like `echo`, `just`, or `python3`.
fn find_cargo_command_index(tokens: &[ShellToken]) -> Option<usize> {
    let mut i = 0;
    while i < tokens.len() {
        let raw = tokens[i].text.as_str();
        let word = if i == 0 {
            raw.trim_start_matches(['@', '-'])
        } else {
            raw
        };
        if word == "cargo" || word == "{{_cargo}}" {
            return Some(i);
        }
        if word == "exec" || word == "{{_admit}}" {
            i += 1;
            continue;
        }
        if word == "env" {
            i += 1;
            while i < tokens.len() {
                let next = tokens[i].text.as_str();
                if next == "-u" && i + 1 < tokens.len() {
                    i += 2;
                } else if is_env_assignment(next) {
                    i += 1;
                } else {
                    break;
                }
            }
            continue;
        }
        if is_env_assignment(word) {
            i += 1;
            continue;
        }
        if word == "{{_lease_runner}}" || word == "{{_xtask}}" {
            // Skip through `--` if this wrapper runs a nested command.
            if let Some(pos) = tokens[i + 1..].iter().position(|t| t.text == "--") {
                i = i + 1 + pos + 1;
                continue;
            }
            return None;
        }
        return None;
    }
    None
}

fn is_env_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(lhs, _)| is_ident(lhs))
}

/// Expand shell `$var` / `${var}` references in Cargo arguments using
/// recipe-local assignments. Unquoted variables are word-split; double-quoted
/// variables remain a single argument.
fn expand_shell_tokens(
    tokens: &[ShellToken],
    shell_vars: &BTreeMap<String, Vec<String>>,
) -> Vec<Vec<String>> {
    let mut variants: Vec<Vec<String>> = vec![Vec::new()];

    for token in tokens {
        let replacements: Option<(Vec<String>, bool)> = match token.quote {
            QuoteKind::Single => None,
            QuoteKind::Double => exact_shell_var_name(&token.text)
                .and_then(|name| shell_vars.get(name))
                .filter(|vals| vals.iter().any(|v| !v.is_empty()))
                .map(|vals| (vals.clone(), false)),
            QuoteKind::Unquoted => exact_shell_var_name(&token.text)
                .and_then(|name| shell_vars.get(name))
                .filter(|vals| vals.iter().any(|v| !v.is_empty()))
                .map(|vals| (vals.clone(), true)),
        };

        match replacements {
            Some((vals, word_split)) => {
                let mut next = Vec::new();
                for base in &variants {
                    for val in &vals {
                        if next.len() >= MAX_BRANCHES {
                            break;
                        }
                        let mut copy = base.clone();
                        if word_split {
                            for sub in tokenize_shell(val) {
                                copy.push(sub.text);
                            }
                        } else {
                            copy.push(val.clone());
                        }
                        next.push(copy);
                    }
                }
                variants = next;
            }
            None => {
                for base in &mut variants {
                    base.push(token.text.clone());
                }
            }
        }
    }

    variants
}

fn exact_shell_var_name(text: &str) -> Option<&str> {
    if let Some(rest) = text.strip_prefix("${").and_then(|s| s.strip_suffix('}'))
        && is_ident(rest)
    {
        return Some(rest);
    }
    if let Some(rest) = text.strip_prefix('$')
        && is_ident(rest)
    {
        return Some(rest);
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn check_cargo_args(
    recipe: &str,
    line_no: usize,
    args: &[String],
    shell_vars: &BTreeMap<String, Vec<String>>,
    package_features: &BTreeMap<String, BTreeSet<String>>,
    errors: &mut Vec<String>,
    seen: &mut BTreeSet<String>,
) {
    // Skip Cargo invocations targeting an external/nested manifest outside the
    // root workspace (e.g. `fuzz/Cargo.toml` or nested fixture crates).
    if args
        .iter()
        .any(|a| a == "--manifest-path" || a.starts_with("--manifest-path="))
    {
        return;
    }

    let mut selected_packages: Vec<String> = Vec::new();
    let mut has_dynamic_packages = false;
    let mut feature_specs: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--workspace" {
            has_dynamic_packages = true;
            i += 1;
            continue;
        }
        if (arg == "-p" || arg == "--package") && i + 1 < args.len() {
            let pkg = &args[i + 1];
            if pkg.starts_with('$') || pkg.contains("{{") {
                has_dynamic_packages = true;
            } else {
                selected_packages.push(pkg.clone());
            }
            i += 2;
            continue;
        }
        if let Some(pkg) = arg
            .strip_prefix("--package=")
            .or_else(|| arg.strip_prefix("-p="))
        {
            if pkg.starts_with('$') || pkg.contains("{{") {
                has_dynamic_packages = true;
            } else {
                selected_packages.push(pkg.to_owned());
            }
            i += 1;
            continue;
        }
        if (arg == "--features" || arg == "-F") && i + 1 < args.len() {
            feature_specs.push(args[i + 1].clone());
            i += 2;
            continue;
        }
        if let Some(val) = arg
            .strip_prefix("--features=")
            .or_else(|| arg.strip_prefix("-F="))
        {
            feature_specs.push(val.to_owned());
            i += 1;
            continue;
        }
        if matches!(
            arg,
            "--target"
                | "--profile"
                | "--message-format"
                | "--config"
                | "--bin"
                | "--test"
                | "--example"
                | "--bench"
                | "--prefix"
                | "--exclude"
        ) && i + 1 < args.len()
        {
            i += 2;
            continue;
        }
        if arg.starts_with('$') {
            // An unexpanded shell variable in Cargo's package/flag position
            // (such as `$pkgs`, `$macos_crates`, `$selection`) can supply `-p`
            // selections at runtime.
            has_dynamic_packages = true;
        }
        i += 1;
    }

    if feature_specs.is_empty() {
        return;
    }

    for spec in &feature_specs {
        for item in extract_feature_items(spec, shell_vars, 0) {
            validate_feature_item(
                recipe,
                line_no,
                &item,
                &selected_packages,
                has_dynamic_packages,
                package_features,
                errors,
                seen,
            );
        }
    }
}

/// Extract every static feature name from a `--features` value, expanding any
/// recipe-local `$var` / `${var}` references and stripping dynamic shell
/// parameter expansions like `${features:+,$features}`.
fn extract_feature_items(
    raw: &str,
    shell_vars: &BTreeMap<String, Vec<String>>,
    depth: usize,
) -> Vec<String> {
    if depth >= MAX_VAR_DEPTH {
        return Vec::new();
    }
    let mut expanded = vec![String::new()];
    let bytes = raw.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                let start = i + 2;
                let mut brace = 1usize;
                i += 2;
                while i < bytes.len() && brace > 0 {
                    if bytes[i] == b'{' {
                        brace += 1;
                    } else if bytes[i] == b'}' {
                        brace -= 1;
                    }
                    i += 1;
                }
                let inner = if brace == 0 {
                    &raw[start..i.saturating_sub(1)]
                } else {
                    ""
                };
                if is_ident(inner)
                    && let Some(vals) = shell_vars.get(inner)
                    && vals.iter().any(|v| !v.is_empty())
                {
                    expanded = append_variants(expanded, vals);
                } else {
                    // Dynamic shell expansion (e.g. `${features:+,$features}`):
                    // treat as a separator so adjacent static feature names
                    // remain intact.
                    for s in &mut expanded {
                        s.push(',');
                    }
                }
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end > start {
                let name = &raw[start..end];
                i = end;
                if let Some(vals) = shell_vars.get(name)
                    && vals.iter().any(|v| !v.is_empty())
                {
                    expanded = append_variants(expanded, vals);
                } else {
                    for s in &mut expanded {
                        s.push(',');
                    }
                }
                continue;
            }
        }
        if let Some(ch) = raw[i..].chars().next() {
            for s in &mut expanded {
                s.push(ch);
            }
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    let mut items = Vec::new();
    for text in expanded {
        if text.contains('$') {
            items.extend(extract_feature_items(&text, shell_vars, depth + 1));
            continue;
        }
        for part in text.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
            let part = part.trim();
            if part.is_empty() || part.contains("{{") {
                continue;
            }
            items.push(part.to_owned());
        }
    }
    dedup_strings(items)
}

fn append_variants(bases: Vec<String>, suffixes: &[String]) -> Vec<String> {
    let mut next = Vec::new();
    for base in &bases {
        for suffix in suffixes {
            if next.len() >= MAX_BRANCHES {
                break;
            }
            let mut combined = base.clone();
            combined.push_str(suffix);
            next.push(combined);
        }
    }
    dedup_strings(next)
}

#[allow(clippy::too_many_arguments)]
fn validate_feature_item(
    recipe: &str,
    line_no: usize,
    item: &str,
    selected_packages: &[String],
    has_dynamic_packages: bool,
    package_features: &BTreeMap<String, BTreeSet<String>>,
    errors: &mut Vec<String>,
    seen: &mut BTreeSet<String>,
) {
    let mut record = |msg: String| {
        if seen.insert(msg.clone()) {
            errors.push(msg);
        }
    };

    if let Some((pkg, feat)) = item.split_once('/') {
        let pkg = pkg.strip_suffix('?').unwrap_or(pkg);
        match package_features.get(pkg) {
            None => record(format!(
                "justfile:{line_no} ({recipe}): `--features` names `{item}`, but `{pkg}` is not a workspace package"
            )),
            Some(features) if !features.contains(feat) => record(format!(
                "justfile:{line_no} ({recipe}): `--features` names `{item}`, which package `{pkg}` does not declare"
            )),
            Some(_) => {}
        }
        return;
    }

    if !selected_packages.is_empty() && !has_dynamic_packages {
        let mut known = Vec::new();
        for pkg in selected_packages {
            match package_features.get(pkg) {
                Some(features) => known.push((pkg.as_str(), features)),
                None => record(format!(
                    "justfile:{line_no} ({recipe}): `-p {pkg}` is not a workspace package"
                )),
            }
        }
        if !known.is_empty() && !known.iter().any(|(_, feats)| feats.contains(item)) {
            let names: Vec<&str> = known.iter().map(|(pkg, _)| *pkg).collect();
            if names.len() == 1 {
                record(format!(
                    "justfile:{line_no} ({recipe}): `--features` names `{item}`, which package `{}` does not declare",
                    names[0]
                ));
            } else {
                record(format!(
                    "justfile:{line_no} ({recipe}): `--features` names `{item}`, which none of `{}` declares",
                    names.join(", ")
                ));
            }
        }
        return;
    }

    if !package_features.values().any(|feats| feats.contains(item)) {
        record(format!(
            "justfile:{line_no} ({recipe}): `--features` names `{item}`, which no workspace package declares"
        ));
    }
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_recipe_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn dedup_strings(values: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(values.len());
    for val in values {
        if seen.insert(val.clone()) {
            out.push(val);
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::process::Command;

    fn pkg_map(entries: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<String>> {
        entries
            .iter()
            .map(|(pkg, feats)| {
                (
                    (*pkg).to_owned(),
                    feats.iter().map(|f| (*f).to_owned()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn workspace_justfile_features_exist_in_package_manifests() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let justfile = std::fs::read_to_string(root.join("justfile")).expect("read justfile");
        let mut cmd = Command::new("cargo");
        crate::test_cargo_env::clean_cargo_env(&mut cmd);
        let output = cmd
            .current_dir(&root)
            .args([
                "metadata",
                "--format-version",
                "1",
                "--no-deps",
                "--locked",
                "--offline",
            ])
            .output()
            .expect("run cargo metadata");
        assert!(
            output.status.success(),
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let metadata: Value = serde_json::from_slice(&output.stdout).expect("parse metadata JSON");
        let features = package_features_from_metadata(&metadata);
        assert!(
            features.contains_key("carrick-runtime"),
            "workspace metadata must include carrick-runtime"
        );
        let errors = feature_errors(&justfile, &features);
        assert!(
            errors.is_empty(),
            "justfile references nonexistent Cargo features:\n{}",
            errors.join("\n")
        );

        // Anti-vacuity: mutating representative real justfile feature lists
        // (shell variable, inactive just branch, qualified cross-macos feature,
        // and replace() expression) must each turn the guard red.
        for (needle, replacement, expected_feat) in [
            (
                "carrier-pool-test-control",
                "missing-pool-test-control",
                "missing-pool-test-control",
            ),
            (
                "debug-all,alloc-census,fs-memory",
                "debug-nonexistent,alloc-census,fs-memory",
                "debug-nonexistent",
            ),
            (
                "carrick-embed/platform-macos",
                "carrick-embed/platform-nonexistent",
                "carrick-embed/platform-nonexistent",
            ),
            (
                "carrick-runtime/syscall-shim",
                "carrick-runtime/nonexistent-shim",
                "carrick-runtime/nonexistent-shim",
            ),
        ] {
            assert!(
                justfile.contains(needle),
                "expected real justfile to contain `{needle}`"
            );
            let mutated = justfile.replace(needle, replacement);
            let mutated_errors = feature_errors(&mutated, &features);
            assert!(
                mutated_errors.iter().any(|e| e.contains(expected_feat)),
                "mutating `{needle}` -> `{replacement}` must fail the guard, got: {mutated_errors:?}"
            );
        }
    }

    #[test]
    fn rejects_nonexistent_feature_on_single_package() {
        let pkgs = pkg_map(&[("carrick-runtime", &["platform-linux", "test-support"])]);
        let justfile =
            "check-rt:\n    cargo test -p carrick-runtime --features platform-linux,bogus\n";
        let errors = feature_errors(justfile, &pkgs);
        assert_eq!(errors.len(), 1, "errors: {errors:?}");
        assert!(errors[0].contains("bogus") && errors[0].contains("carrick-runtime"));
    }

    #[test]
    fn rejects_renamed_feature_in_shell_var_with_parameter_expansion() {
        let pkgs = pkg_map(&[(
            "carrick-runtime",
            &[
                "platform-linux",
                "syscall-shim",
                "test-support",
                "carrier-pool-test-control",
            ],
        )]);
        let justfile = "\
test-soft-a64-runtime:
    #!/usr/bin/env bash
    features=\"${CARRICK_SOFT_A64_FEATURES:-}\"
    runtime_features=\"platform-linux,syscall-shim,test-support,kvm-pool-test-control${features:+,$features}\"
    {{_admit}} {{_cargo}} test --locked -p carrick-runtime --lib \\
        --no-default-features --features \"$runtime_features\" \\
        -- \"$filter\"
";
        let errors = feature_errors(justfile, &pkgs);
        assert_eq!(errors.len(), 1, "errors: {errors:?}");
        assert!(
            errors[0].contains("kvm-pool-test-control") && errors[0].contains("carrick-runtime"),
            "unexpected error: {}",
            errors[0]
        );

        let fixed = justfile.replace("kvm-pool-test-control", "carrier-pool-test-control");
        assert!(
            feature_errors(&fixed, &pkgs).is_empty(),
            "fixed recipe must pass"
        );
    }

    #[test]
    fn rejects_nonexistent_feature_in_inactive_just_variable_branch() {
        let pkgs = pkg_map(&[(
            "carrick-cli",
            &["platform-linux", "platform-freebsd", "debug-portable"],
        )]);
        let justfile = "\
_platform_features := if os() == \"macos\" { \"\" \\
} else if os() == \"linux\" { \"--no-default-features --features platform-linux\" \\
} else if os() == \"freebsd\" { \"--no-default-features --features platform-freebsd\" \\
} else { \"--no-default-features --features platform-nonexistent\" }

_debug_features := if os() == \"macos\" { \"debug-missing\" \\
} else { \"debug-portable\" }

check-all:
    {{_admit}} {{_cargo}} check -p carrick-cli {{_platform_features}} --features {{_debug_features}}
";
        let errors = feature_errors(justfile, &pkgs);
        assert_eq!(errors.len(), 2, "errors: {errors:?}");
        assert!(errors.iter().any(|e| e.contains("platform-nonexistent")));
        assert!(errors.iter().any(|e| e.contains("debug-missing")));
    }

    #[test]
    fn validates_replace_expression_on_just_variable() {
        let pkgs = pkg_map(&[
            ("carrick-engine", &["platform-linux", "platform-freebsd"]),
            ("carrick-runtime", &["syscall-shim"]),
        ]);
        let good = "\
_platform_features := if os() == \"linux\" { \"--no-default-features --features syscall-shim,platform-linux\" \\
} else { \"--no-default-features --features platform-freebsd\" }

test-eng:
    {{_admit}} {{_cargo}} test -p carrick-engine {{replace(_platform_features, \"syscall-shim\", \"carrick-runtime/syscall-shim\")}}
";
        assert!(feature_errors(good, &pkgs).is_empty());

        let bad = "\
_platform_features := if os() == \"linux\" { \"--no-default-features --features syscall-shim,platform-linux\" \\
} else { \"--no-default-features --features platform-freebsd\" }

test-eng:
    {{_admit}} {{_cargo}} test -p carrick-engine {{_platform_features}}
";
        let errors = feature_errors(bad, &pkgs);
        assert_eq!(errors.len(), 1, "errors: {errors:?}");
        assert!(errors[0].contains("syscall-shim") && errors[0].contains("carrick-engine"));
    }

    #[test]
    fn rejects_unknown_package_or_feature_in_qualified_spec_and_subshell() {
        let pkgs = pkg_map(&[
            ("carrick-cli", &["platform-macos"]),
            ("carrick-runtime", &["platform-macos"]),
        ]);
        let justfile = "\
cross:
    macos_features=\"carrick-cli/platform-macos,carrick-runtime/missing-feat,carrick-ghost/platform-macos\"
    crates=\"$({{_admit}} {{_cargo}} tree -p carrick-cli -p carrick-runtime --no-default-features --features \"$macos_features\" | sort -u)\"
";
        let errors = feature_errors(justfile, &pkgs);
        assert_eq!(errors.len(), 2, "errors: {errors:?}");
        assert!(
            errors
                .iter()
                .any(|e| e.contains("carrick-runtime/missing-feat"))
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("carrick-ghost/platform-macos"))
        );
    }

    #[test]
    fn validates_shell_if_else_feature_variable_and_ignores_comments_and_post_separator() {
        let pkgs = pkg_map(&[("carrick-runtime", &["platform-linux"])]);
        let justfile = "\
lint:
    # cargo test -p carrick-runtime --features ignored-in-comment
    echo cargo test -p carrick-runtime --features ignored-in-echo
    if [ \"{{os()}}\" = \"macos\" ]; then features=\"\"; else features=\"--no-default-features --features bogus-branch\"; fi
    {{_admit}} {{_cargo}} clippy -p carrick-runtime $features -- --features ignored-after-dashdash
";
        let errors = feature_errors(justfile, &pkgs);
        assert_eq!(errors.len(), 1, "errors: {errors:?}");
        assert!(errors[0].contains("bogus-branch"));
    }

    #[test]
    fn handles_multi_package_and_dynamic_package_selections() {
        let pkgs = pkg_map(&[
            ("carrick-cli", &["platform-freebsd"]),
            ("carrick-x86-cpl0", &["test-support"]),
        ]);
        let ok_multi =
            "t:\n    cargo check -p carrick-cli -p carrick-x86-cpl0 --features platform-freebsd\n";
        assert!(feature_errors(ok_multi, &pkgs).is_empty());

        let bad_multi =
            "t:\n    cargo check -p carrick-cli -p carrick-x86-cpl0 --features nonexistent\n";
        let errors = feature_errors(bad_multi, &pkgs);
        assert_eq!(errors.len(), 1, "errors: {errors:?}");
        assert!(errors[0].contains("nonexistent"));

        let bad_dynamic = "t:\n    cargo test $pkgs --features nowhere-at-all\n";
        let errors = feature_errors(bad_dynamic, &pkgs);
        assert_eq!(errors.len(), 1, "errors: {errors:?}");
        assert!(errors[0].contains("nowhere-at-all"));
    }
}
