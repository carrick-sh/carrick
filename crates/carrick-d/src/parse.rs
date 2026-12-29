//! Hand-written bounded lexer and recursive-descent parser for carrick's D subset.
//!
//! No external parser crate is used, and no byte-slicing is performed on untrusted input.
//! Every unsupported DTrace construct, unavailable value, type mismatch, or unknown word is
//! refused with its 1-based line number before anything runs.
use crate::ast::{
    AggName, BinOp, Clause, DurationNs, Expr, Limits, Line, MIN_TICK_INTERVAL, ParseError,
    ProbeSpec, RateHz, Script, Stmt, UnaryOp, Var,
};
use crate::catalog::{Availability, Catalog, FieldDesc, PlaceDesc, PlaceMatch, ProviderDesc};
use crate::check::check_script;

/// Parses and statically checks a D script using the default [`Catalog`] and [`Limits`].
pub fn parse(input: &str) -> Result<Script, ParseError> {
    parse_with_catalog(input, &Catalog::default(), Limits::default())
}

/// Parses and statically checks a D script against an explicit [`Catalog`] and [`Limits`].
pub fn parse_with_catalog(
    input: &str,
    catalog: &Catalog,
    limits: Limits,
) -> Result<Script, ParseError> {
    if input.len() > limits.max_bytes {
        return Err(ParseError::syntax(
            Line(1),
            format!(
                "script exceeds maximum length of {} bytes",
                limits.max_bytes
            ),
        ));
    }
    let tokens = lex(input, limits)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        catalog,
        limits,
        total_stmts: 0,
        expr_nodes: 0,
        in_predicate: false,
        clause_fields: Vec::new(),
    };
    let script = parser.parse_script()?;
    check_script(&script, catalog)?;
    Ok(script)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    Int(i64),
    Uint(u64),
    Str(String),
    Colon,
    Comma,
    Semi,
    At,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Slash,
    Star,
    Percent,
    Plus,
    Minus,
    Bang,
    Assign,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Arrow,
    Eof,
}

#[derive(Clone, Debug)]
struct Token {
    kind: TokKind,
    line: Line,
    /// True if there was whitespace or a comment immediately before this token.
    separated: bool,
}

fn lex(input: &str, limits: Limits) -> Result<Vec<Token>, ParseError> {
    let chars: Vec<char> = input.chars().collect();
    let mut pos: usize = 0;
    let mut line: usize = 1;
    let mut tokens: Vec<Token> = Vec::new();
    let mut separated = true;

    // Optional `#!...` shebang on line 1.
    if chars.first() == Some(&'#') && chars.get(1) == Some(&'!') {
        while let Some(c) = chars.get(pos).copied() {
            pos = pos.saturating_add(1);
            if c == '\n' {
                line = line.saturating_add(1);
                break;
            }
        }
    }

    while let Some(ch) = chars.get(pos).copied() {
        if ch.is_ascii_whitespace() {
            if ch == '\n' {
                line = line.saturating_add(1);
            }
            pos = pos.saturating_add(1);
            separated = true;
            continue;
        }

        // Line comment `// ...`
        if ch == '/' && chars.get(pos.saturating_add(1)) == Some(&'/') {
            pos = pos.saturating_add(2);
            while let Some(c) = chars.get(pos).copied() {
                pos = pos.saturating_add(1);
                if c == '\n' {
                    line = line.saturating_add(1);
                    break;
                }
            }
            separated = true;
            continue;
        }

        // Block comment `/* ... */`
        if ch == '/' && chars.get(pos.saturating_add(1)) == Some(&'*') {
            let start_line = Line(line);
            pos = pos.saturating_add(2);
            let mut closed = false;
            while let Some(c) = chars.get(pos).copied() {
                if c == '*' && chars.get(pos.saturating_add(1)) == Some(&'/') {
                    pos = pos.saturating_add(2);
                    closed = true;
                    break;
                }
                if c == '\n' {
                    line = line.saturating_add(1);
                }
                pos = pos.saturating_add(1);
            }
            if !closed {
                return Err(ParseError::syntax(start_line, "unterminated block comment"));
            }
            separated = true;
            continue;
        }

        // Preprocessor / `#pragma` directives
        if ch == '#' {
            let directive_line = Line(line);
            pos = pos.saturating_add(1);
            let mut word = String::from("#");
            while let Some(c) = chars.get(pos).copied() {
                if c.is_ascii_alphanumeric() || c == '_' {
                    word.push(c);
                    pos = pos.saturating_add(1);
                } else {
                    break;
                }
            }
            if word == "#pragma" {
                return Err(ParseError::dtrace_only(directive_line, "#pragma"));
            }
            return Err(ParseError::dtrace_only(directive_line, &word));
        }

        if tokens.len() >= limits.max_tokens {
            return Err(ParseError::syntax(
                Line(line),
                format!("script exceeds maximum of {} tokens", limits.max_tokens),
            ));
        }

        let tok_line = Line(line);
        let tok_sep = separated;
        separated = false;

        // String literal
        if ch == '"' {
            pos = pos.saturating_add(1);
            let mut out = String::new();
            let mut closed = false;
            while let Some(c) = chars.get(pos).copied() {
                pos = pos.saturating_add(1);
                if c == '"' {
                    closed = true;
                    break;
                }
                if c == '\n' {
                    return Err(ParseError::syntax(tok_line, "unterminated string literal"));
                }
                if c == '\\' {
                    let Some(esc) = chars.get(pos).copied() else {
                        return Err(ParseError::syntax(tok_line, "unterminated string escape"));
                    };
                    pos = pos.saturating_add(1);
                    match esc {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        '\\' => out.push('\\'),
                        '"' => out.push('"'),
                        '0' => out.push('\0'),
                        other => {
                            return Err(ParseError::syntax(
                                tok_line,
                                format!("unsupported escape '\\{other}'"),
                            ));
                        }
                    }
                } else {
                    out.push(c);
                }
            }
            if !closed {
                return Err(ParseError::syntax(tok_line, "unterminated string literal"));
            }
            tokens.push(Token {
                kind: TokKind::Str(out),
                line: tok_line,
                separated: tok_sep,
            });
            continue;
        }

        // Integer literal (decimal, 0x hex, 0 octal; supports full u64 range for kernel addresses)
        if ch.is_ascii_digit() {
            let mut raw = String::new();
            let is_hex =
                ch == '0' && matches!(chars.get(pos.saturating_add(1)), Some(&'x') | Some(&'X'));
            let uval: u64 = if is_hex {
                pos = pos.saturating_add(2);
                while let Some(c) = chars.get(pos).copied() {
                    if c.is_ascii_hexdigit() {
                        raw.push(c);
                        pos = pos.saturating_add(1);
                    } else {
                        break;
                    }
                }
                if raw.is_empty() {
                    return Err(ParseError::syntax(tok_line, "empty hex integer literal"));
                }
                u64::from_str_radix(&raw, 16)
                    .map_err(|_| ParseError::syntax(tok_line, "integer literal out of range"))?
            } else {
                while let Some(c) = chars.get(pos).copied() {
                    if c.is_ascii_digit() {
                        raw.push(c);
                        pos = pos.saturating_add(1);
                    } else {
                        break;
                    }
                }
                if raw.len() > 1 && raw.starts_with('0') {
                    u64::from_str_radix(&raw, 8).map_err(|_| {
                        ParseError::syntax(tok_line, "invalid octal integer literal")
                    })?
                } else {
                    raw.parse::<u64>()
                        .map_err(|_| ParseError::syntax(tok_line, "integer literal out of range"))?
                }
            };
            let kind = match i64::try_from(uval) {
                Ok(s) => TokKind::Int(s),
                Err(_) => TokKind::Uint(uval),
            };
            tokens.push(Token {
                kind,
                line: tok_line,
                separated: tok_sep,
            });
            continue;
        }

        // Identifier
        if ch.is_ascii_alphabetic() || ch == '_' {
            let mut ident = String::new();
            while let Some(c) = chars.get(pos).copied() {
                if c.is_ascii_alphanumeric() || c == '_' {
                    ident.push(c);
                    pos = pos.saturating_add(1);
                } else {
                    break;
                }
            }
            tokens.push(Token {
                kind: TokKind::Ident(ident),
                line: tok_line,
                separated: tok_sep,
            });
            continue;
        }

        // Two-character and single-character punctuation / operators
        let next = chars.get(pos.saturating_add(1)).copied();
        let (kind, advance) = match (ch, next) {
            ('<', Some('<')) => {
                return Err(ParseError::dtrace_only(tok_line, "bitwise shift '<<'"));
            }
            ('>', Some('>')) => {
                return Err(ParseError::dtrace_only(tok_line, "bitwise shift '>>'"));
            }
            ('=', Some('=')) => (TokKind::Eq, 2),
            ('!', Some('=')) => (TokKind::Ne, 2),
            ('<', Some('=')) => (TokKind::Le, 2),
            ('>', Some('=')) => (TokKind::Ge, 2),
            ('&', Some('&')) => (TokKind::And, 2),
            ('|', Some('|')) => (TokKind::Or, 2),
            ('-', Some('>')) => (TokKind::Arrow, 2),
            (':', _) => (TokKind::Colon, 1),
            (',', _) => (TokKind::Comma, 1),
            (';', _) => (TokKind::Semi, 1),
            ('@', _) => (TokKind::At, 1),
            ('{', _) => (TokKind::LBrace, 1),
            ('}', _) => (TokKind::RBrace, 1),
            ('(', _) => (TokKind::LParen, 1),
            (')', _) => (TokKind::RParen, 1),
            ('[', _) => (TokKind::LBracket, 1),
            (']', _) => (TokKind::RBracket, 1),
            ('/', _) => (TokKind::Slash, 1),
            ('*', _) => (TokKind::Star, 1),
            ('%', _) => (TokKind::Percent, 1),
            ('+', _) => (TokKind::Plus, 1),
            ('-', _) => (TokKind::Minus, 1),
            ('!', _) => (TokKind::Bang, 1),
            ('=', _) => (TokKind::Assign, 1),
            ('<', _) => (TokKind::Lt, 1),
            ('>', _) => (TokKind::Gt, 1),
            ('?', _) => {
                return Err(ParseError::dtrace_only(tok_line, "ternary '?:'"));
            }
            ('&', _) => {
                return Err(ParseError::dtrace_only(tok_line, "bitwise/address '&'"));
            }
            ('|', _) => {
                return Err(ParseError::dtrace_only(tok_line, "bitwise '|'"));
            }
            ('^', _) => {
                return Err(ParseError::dtrace_only(tok_line, "bitwise '^'"));
            }
            ('~', _) => {
                return Err(ParseError::dtrace_only(tok_line, "bitwise '~'"));
            }
            ('$', _) => {
                return Err(ParseError::dtrace_only(tok_line, "macro argument '$'"));
            }
            ('`', _) => {
                return Err(ParseError::dtrace_only(tok_line, "kernel symbol '`'"));
            }
            (other, _) => {
                return Err(ParseError::syntax(
                    tok_line,
                    format!("unexpected character '{other}'"),
                ));
            }
        };
        pos = pos.saturating_add(advance);
        tokens.push(Token {
            kind,
            line: tok_line,
            separated: tok_sep,
        });
    }

    tokens.push(Token {
        kind: TokKind::Eof,
        line: Line(line),
        separated: true,
    });
    Ok(tokens)
}

struct Parser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    catalog: &'a Catalog,
    limits: Limits,
    total_stmts: usize,
    expr_nodes: usize,
    in_predicate: bool,
    clause_fields: Vec<&'static FieldDesc>,
}

impl Parser<'_> {
    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .or_else(|| self.tokens.last())
            .unwrap_or(&EOF_TOKEN)
    }

    fn peek_next(&self) -> &Token {
        self.tokens
            .get(self.pos.saturating_add(1))
            .or_else(|| self.tokens.last())
            .unwrap_or(&EOF_TOKEN)
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos = self.pos.saturating_add(1);
        }
        tok
    }

    fn count_node(&mut self) -> Result<(), ParseError> {
        self.expr_nodes = self.expr_nodes.saturating_add(1);
        if self.expr_nodes > self.limits.max_expr_nodes {
            return Err(ParseError::syntax(
                self.peek().line,
                format!(
                    "expression exceeds maximum of {} terms/nodes",
                    self.limits.max_expr_nodes
                ),
            ));
        }
        Ok(())
    }

    fn parse_script(&mut self) -> Result<Script, ParseError> {
        let mut clauses = Vec::new();
        while !matches!(self.peek().kind, TokKind::Eof) {
            if clauses.len() >= self.limits.max_clauses {
                return Err(ParseError::syntax(
                    self.peek().line,
                    format!(
                        "script exceeds maximum of {} clauses",
                        self.limits.max_clauses
                    ),
                ));
            }
            clauses.push(self.parse_clause()?);
        }
        if clauses.is_empty() {
            return Err(ParseError::syntax(Line(1), "empty script"));
        }
        Ok(Script { clauses })
    }

    fn parse_clause(&mut self) -> Result<Clause, ParseError> {
        let line = self.peek().line;

        // Refuse top-level DTrace declarations immediately.
        if let TokKind::Ident(word) = &self.peek().kind
            && is_dtrace_declaration(word)
        {
            return Err(ParseError::dtrace_only(line, word));
        }

        self.clause_fields.clear();
        let mut probes = Vec::new();
        let (first_probe, first_fields) = self.parse_probe_spec()?;
        probes.push(first_probe);
        self.clause_fields.extend(first_fields);
        while matches!(self.peek().kind, TokKind::Comma) {
            self.bump();
            let (probe, fields) = self.parse_probe_spec()?;
            probes.push(probe);
            if carrick_wire::wrong!(FieldNotCheckedOnAllProbes) {
                self.clause_fields.extend(fields);
            } else {
                // Every probe-specific field used in this clause must exist on EVERY probe of
                // the clause (unavailable fields stay in the list only so they still report their
                // specific "not available yet" sentence).
                self.clause_fields.retain(|f| {
                    matches!(f.availability, Availability::Unavailable(_))
                        || fields.iter().any(|g| g.name == f.name && g.ty == f.ty)
                });
                for g in fields {
                    if matches!(g.availability, Availability::Unavailable(_))
                        && !self.clause_fields.iter().any(|f| f.name == g.name)
                    {
                        self.clause_fields.push(g);
                    }
                }
            }
        }

        let predicate = if matches!(self.peek().kind, TokKind::Slash) {
            self.bump();
            self.in_predicate = true;
            let expr = self.parse_root_expr();
            self.in_predicate = false;
            let expr = expr?;
            if !matches!(self.peek().kind, TokKind::Slash) {
                return Err(ParseError::syntax(
                    self.peek().line,
                    "expected '/' to close predicate",
                ));
            }
            self.bump();
            Some(expr)
        } else {
            None
        };

        if !matches!(self.peek().kind, TokKind::LBrace) {
            return Err(ParseError::syntax(
                self.peek().line,
                "expected '{' to start clause body",
            ));
        }
        self.bump();

        let mut body = Vec::new();
        while !matches!(self.peek().kind, TokKind::RBrace | TokKind::Eof) {
            if matches!(self.peek().kind, TokKind::Semi) {
                self.bump();
                continue;
            }
            if self.total_stmts >= self.limits.max_stmts {
                return Err(ParseError::syntax(
                    self.peek().line,
                    format!(
                        "script exceeds maximum of {} statements",
                        self.limits.max_stmts
                    ),
                ));
            }
            if let Some(stmt) = self.parse_stmt()? {
                self.total_stmts = self.total_stmts.saturating_add(1);
                body.push(stmt);
            }
        }

        if !matches!(self.peek().kind, TokKind::RBrace) {
            return Err(ParseError::syntax(
                self.peek().line,
                "expected '}' to close clause body",
            ));
        }
        self.bump();

        Ok(Clause {
            probes,
            predicate,
            body,
            line,
        })
    }

    fn parse_probe_spec(&mut self) -> Result<(ProbeSpec, Vec<&'static FieldDesc>), ParseError> {
        let line = self.peek().line;
        let mut parts: Vec<String> = Vec::new();
        let mut current = String::new();
        let mut saw_any = false;

        loop {
            if matches!(self.peek().kind, TokKind::Colon) {
                parts.push(std::mem::take(&mut current));
                self.bump();
                saw_any = true;
                if parts.len() > 3 {
                    return Err(ParseError::syntax(
                        line,
                        "probe description has more than four ':'-separated parts",
                    ));
                }
            } else if let TokKind::Ident(s) = self.peek().kind.clone() {
                if saw_any && !current.is_empty() && self.peek().separated {
                    break;
                }
                current.push_str(&s);
                self.bump();
                saw_any = true;
            } else if let TokKind::Int(n) = self.peek().kind {
                if saw_any && !current.is_empty() && self.peek().separated {
                    break;
                }
                current.push_str(&n.to_string());
                self.bump();
                saw_any = true;
            } else if let TokKind::Uint(u) = self.peek().kind {
                if saw_any && !current.is_empty() && self.peek().separated {
                    break;
                }
                current.push_str(&u.to_string());
                self.bump();
                saw_any = true;
            } else if matches!(self.peek().kind, TokKind::Minus) {
                if saw_any && !current.is_empty() && self.peek().separated {
                    break;
                }
                current.push('-');
                self.bump();
                saw_any = true;
            } else if matches!(self.peek().kind, TokKind::Star) {
                if saw_any && !current.is_empty() && self.peek().separated {
                    break;
                }
                current.push('*');
                self.bump();
                saw_any = true;
            } else if matches!(
                self.peek().kind,
                TokKind::Comma | TokKind::Slash | TokKind::LBrace | TokKind::Eof
            ) {
                break;
            } else {
                return Err(ParseError::syntax(
                    self.peek().line,
                    "expected probe specification",
                ));
            }
        }

        if !saw_any {
            return Err(ParseError::syntax(line, "expected probe specification"));
        }
        parts.push(current);
        resolve_probe_spec(line, &parts, self.catalog)
    }

    fn parse_stmt(&mut self) -> Result<Option<Stmt>, ParseError> {
        let line = self.peek().line;
        if matches!(self.peek().kind, TokKind::At) {
            return Ok(Some(self.parse_agg_stmt()?));
        }
        let TokKind::Ident(name) = self.peek().kind.clone() else {
            return Err(ParseError::syntax(
                line,
                "expected '@', 'printf', or 'exit' statement",
            ));
        };
        if name == "printf" {
            return Ok(Some(self.parse_printf_stmt()?));
        }
        if name == "exit" {
            return Ok(Some(self.parse_exit_stmt()?));
        }
        if name == "self" && matches!(self.peek_next().kind, TokKind::Arrow) {
            return Err(ParseError::dtrace_only(line, "self->"));
        }
        if name == "this" && matches!(self.peek_next().kind, TokKind::Arrow) {
            return Err(ParseError::dtrace_only(line, "this->"));
        }
        if is_dtrace_function(&name) && matches!(self.peek_next().kind, TokKind::LParen) {
            return Err(ParseError::dtrace_only(line, &format!("{name}()")));
        }
        if is_dtrace_declaration(&name) {
            return Err(ParseError::dtrace_only(line, &name));
        }
        if matches!(self.peek_next().kind, TokKind::Assign) {
            return Err(ParseError::dtrace_only(line, "variable assignment"));
        }
        if carrick_wire::wrong!(AnUnknownWordIsIgnored) {
            while !matches!(
                self.peek().kind,
                TokKind::Semi | TokKind::RBrace | TokKind::Eof
            ) {
                self.bump();
            }
            if matches!(self.peek().kind, TokKind::Semi) {
                self.bump();
            }
            return Ok(None);
        }
        if matches!(self.peek_next().kind, TokKind::LParen) {
            return Err(ParseError::syntax(
                line,
                format!("unknown action '{name}()'"),
            ));
        }
        Err(ParseError::syntax(
            line,
            format!("unknown statement '{name}'"),
        ))
    }

    fn parse_agg_stmt(&mut self) -> Result<Stmt, ParseError> {
        let line = self.peek().line;
        self.bump(); // consume '@'
        let name = if let TokKind::Ident(ident) = &self.peek().kind {
            if !self.peek().separated {
                let s = ident.clone();
                self.bump();
                AggName(s)
            } else {
                AggName(String::new())
            }
        } else {
            AggName(String::new())
        };

        let mut keys = Vec::new();
        if matches!(self.peek().kind, TokKind::LBracket) {
            self.bump();
            if matches!(self.peek().kind, TokKind::RBracket) {
                return Err(ParseError::syntax(
                    self.peek().line,
                    "empty aggregation key list '[]'",
                ));
            }
            loop {
                if keys.len() >= self.limits.max_keys {
                    return Err(ParseError::syntax(
                        self.peek().line,
                        format!(
                            "aggregation exceeds maximum of {} keys",
                            self.limits.max_keys
                        ),
                    ));
                }
                keys.push(self.parse_root_expr()?);
                if matches!(self.peek().kind, TokKind::Comma) {
                    self.bump();
                } else {
                    break;
                }
            }
            if !matches!(self.peek().kind, TokKind::RBracket) {
                return Err(ParseError::syntax(
                    self.peek().line,
                    "expected ']' after aggregation keys",
                ));
            }
            self.bump();
        }

        if !matches!(self.peek().kind, TokKind::Assign) {
            return Err(ParseError::syntax(
                self.peek().line,
                "expected '=' in aggregation statement",
            ));
        }
        self.bump();

        let agg_line = self.peek().line;
        let TokKind::Ident(agg_fn) = self.peek().kind.clone() else {
            return Err(ParseError::syntax(
                agg_line,
                "expected aggregation function 'count()'",
            ));
        };
        self.bump();

        if agg_fn != "count" {
            if is_dtrace_aggregation(&agg_fn) {
                return Err(ParseError::syntax(
                    agg_line,
                    format!("{agg_fn}() is DTrace's, but carrick doesn't have it (use count())"),
                ));
            }
            return Err(ParseError::syntax(
                agg_line,
                format!("unknown aggregation '{agg_fn}()'"),
            ));
        }

        if !matches!(self.peek().kind, TokKind::LParen) {
            return Err(ParseError::syntax(
                self.peek().line,
                "expected '(' after 'count'",
            ));
        }
        self.bump();
        if !matches!(self.peek().kind, TokKind::RParen) {
            return Err(ParseError::syntax(
                self.peek().line,
                "'count()' takes no arguments",
            ));
        }
        self.bump();
        self.expect_stmt_end()?;

        Ok(Stmt::AggCount { name, keys, line })
    }

    fn parse_printf_stmt(&mut self) -> Result<Stmt, ParseError> {
        let line = self.peek().line;
        self.bump(); // consume 'printf'
        if !matches!(self.peek().kind, TokKind::LParen) {
            return Err(ParseError::syntax(
                self.peek().line,
                "expected '(' after 'printf'",
            ));
        }
        self.bump();

        let TokKind::Str(format) = self.peek().kind.clone() else {
            return Err(ParseError::syntax(
                self.peek().line,
                "first argument to 'printf' must be a string literal",
            ));
        };
        self.bump();

        let mut args = Vec::new();
        while matches!(self.peek().kind, TokKind::Comma) {
            self.bump();
            args.push(self.parse_root_expr()?);
        }

        if !matches!(self.peek().kind, TokKind::RParen) {
            return Err(ParseError::syntax(
                self.peek().line,
                "expected ')' after 'printf' arguments",
            ));
        }
        self.bump();
        self.expect_stmt_end()?;

        Ok(Stmt::Printf { format, args, line })
    }

    fn parse_exit_stmt(&mut self) -> Result<Stmt, ParseError> {
        let line = self.peek().line;
        self.bump(); // consume 'exit'
        if !matches!(self.peek().kind, TokKind::LParen) {
            return Err(ParseError::syntax(
                self.peek().line,
                "expected '(' after 'exit'",
            ));
        }
        self.bump();
        let code = self.parse_root_expr()?;
        if !matches!(self.peek().kind, TokKind::RParen) {
            return Err(ParseError::syntax(
                self.peek().line,
                "expected ')' after 'exit' argument",
            ));
        }
        self.bump();
        self.expect_stmt_end()?;
        Ok(Stmt::Exit { code, line })
    }

    /// In D, the final statement before `}` may omit its trailing `;`.
    fn expect_stmt_end(&mut self) -> Result<(), ParseError> {
        if matches!(self.peek().kind, TokKind::Semi) {
            self.bump();
            return Ok(());
        }
        if matches!(self.peek().kind, TokKind::RBrace) {
            return Ok(());
        }
        Err(ParseError::syntax(
            self.peek().line,
            "expected ';' after statement",
        ))
    }

    fn check_depth(&self, depth: usize) -> Result<usize, ParseError> {
        let next = depth.saturating_add(1);
        if next > self.limits.max_depth {
            return Err(ParseError::syntax(
                self.peek().line,
                format!(
                    "expression exceeds maximum nesting depth of {}",
                    self.limits.max_depth
                ),
            ));
        }
        Ok(next)
    }

    fn parse_root_expr(&mut self) -> Result<Expr, ParseError> {
        self.expr_nodes = 0;
        self.parse_expr(0)
    }

    fn parse_expr(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let depth = self.check_depth(depth)?;
        self.parse_or(depth)
    }

    fn parse_or(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let mut left = self.parse_and(depth)?;
        while matches!(self.peek().kind, TokKind::Or) {
            self.bump();
            self.count_node()?;
            let right = self.parse_and(depth)?;
            left = Expr::Binary(BinOp::Or, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let mut left = self.parse_eq(depth)?;
        while matches!(self.peek().kind, TokKind::And) {
            self.bump();
            self.count_node()?;
            let right = self.parse_eq(depth)?;
            left = Expr::Binary(BinOp::And, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_eq(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let mut left = self.parse_rel(depth)?;
        loop {
            let op = if matches!(self.peek().kind, TokKind::Eq) {
                BinOp::Eq
            } else if matches!(self.peek().kind, TokKind::Ne) {
                BinOp::Ne
            } else {
                break;
            };
            self.bump();
            self.count_node()?;
            let right = self.parse_rel(depth)?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_rel(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let mut left = self.parse_add(depth)?;
        loop {
            let op = if matches!(self.peek().kind, TokKind::Lt) {
                BinOp::Lt
            } else if matches!(self.peek().kind, TokKind::Le) {
                BinOp::Le
            } else if matches!(self.peek().kind, TokKind::Gt) {
                BinOp::Gt
            } else if matches!(self.peek().kind, TokKind::Ge) {
                BinOp::Ge
            } else {
                break;
            };
            self.bump();
            self.count_node()?;
            let right = self.parse_add(depth)?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_add(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let mut left = self.parse_mul(depth)?;
        loop {
            let op = if matches!(self.peek().kind, TokKind::Plus) {
                BinOp::Add
            } else if matches!(self.peek().kind, TokKind::Minus) {
                BinOp::Sub
            } else {
                break;
            };
            self.bump();
            self.count_node()?;
            let right = self.parse_mul(depth)?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_mul(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let mut left = self.parse_unary(depth)?;
        loop {
            let op_line = self.peek().line;
            let op = if matches!(self.peek().kind, TokKind::Star) {
                BinOp::Mul
            } else if matches!(self.peek().kind, TokKind::Slash) {
                if self.in_predicate
                    && matches!(self.peek_next().kind, TokKind::LBrace | TokKind::Eof)
                {
                    break;
                }
                BinOp::Div
            } else if matches!(self.peek().kind, TokKind::Percent) {
                BinOp::Mod
            } else {
                break;
            };
            self.bump();
            self.count_node()?;
            let right = self.parse_unary(depth)?;
            if matches!(op, BinOp::Div | BinOp::Mod) && const_eval_int(&right) == Some(0) {
                return Err(ParseError::syntax(
                    op_line,
                    "expression contains division by zero",
                ));
            }
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let op = if matches!(self.peek().kind, TokKind::Bang) {
            Some(UnaryOp::Not)
        } else if matches!(self.peek().kind, TokKind::Minus) {
            Some(UnaryOp::Neg)
        } else if matches!(self.peek().kind, TokKind::Plus) {
            Some(UnaryOp::Pos)
        } else {
            None
        };
        if let Some(op) = op {
            self.bump();
            self.count_node()?;
            let next_depth = self.check_depth(depth)?;
            let inner = self.parse_unary(next_depth)?;
            return Ok(Expr::Unary(op, Box::new(inner)));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Expr, ParseError> {
        self.count_node()?;
        let tok = self.peek().clone();
        if let TokKind::Int(n) = tok.kind {
            self.bump();
            return Ok(Expr::Int(n));
        }
        if let TokKind::Uint(u) = tok.kind {
            self.bump();
            return Ok(Expr::Uint(u));
        }
        if let TokKind::Str(s) = tok.kind {
            self.bump();
            return Ok(Expr::Str(s));
        }
        if matches!(tok.kind, TokKind::LParen) {
            self.bump();
            let expr = self.parse_expr(depth)?;
            if !matches!(self.peek().kind, TokKind::RParen) {
                return Err(ParseError::syntax(
                    self.peek().line,
                    "expected ')' to close grouped expression",
                ));
            }
            self.bump();
            return Ok(expr);
        }
        let TokKind::Ident(name) = tok.kind else {
            return Err(ParseError::syntax(tok.line, "expected expression"));
        };
        self.bump();
        if name == "self" && matches!(self.peek().kind, TokKind::Arrow) {
            return Err(ParseError::dtrace_only(tok.line, "self->"));
        }
        if name == "this" && matches!(self.peek().kind, TokKind::Arrow) {
            return Err(ParseError::dtrace_only(tok.line, "this->"));
        }
        if matches!(name.as_str(), "args" | "uregs" | "regs")
            && matches!(self.peek().kind, TokKind::LBracket)
        {
            return Err(ParseError::dtrace_only(tok.line, &format!("{name}[]")));
        }
        if name == "stack" && matches!(self.peek().kind, TokKind::LParen) {
            return Err(ParseError::unavailable(
                tok.line,
                "stack()",
                "kernel symbol names are not available yet; they come from the tracer base in a later piece",
            ));
        }
        if name == "func" && matches!(self.peek().kind, TokKind::LParen) {
            return Err(ParseError::unavailable(
                tok.line,
                "func()",
                "kernel symbol names are not available yet; they come from the tracer base in a later piece",
            ));
        }
        if matches!(self.peek().kind, TokKind::LParen) {
            if is_dtrace_function(&name) {
                return Err(ParseError::dtrace_only(tok.line, &format!("{name}()")));
            }
            return Err(ParseError::syntax(
                tok.line,
                format!("unknown function '{name}()'"),
            ));
        }
        // Check universal built-in variable table first (including unavailable ones like pid/execname).
        if let Some(desc) = Catalog::builtin_var(&name) {
            match desc.availability {
                Availability::Known => {
                    if let Some(var) = desc.var {
                        return Ok(Expr::Var(var));
                    }
                }
                Availability::Unavailable(reason) => {
                    return Err(ParseError::unavailable(tok.line, desc.name, reason));
                }
            }
        }
        // Check probe-specific fields declared by the current clause's places.
        if let Some(field) = self.clause_fields.iter().find(|f| f.name == name) {
            match field.availability {
                Availability::Known => {
                    return Ok(match field.name {
                        "idle" => Expr::Var(Var::Idle),
                        _ => Expr::Field(name),
                    });
                }
                Availability::Unavailable(reason) => {
                    return Err(ParseError::unavailable(tok.line, field.name, reason));
                }
            }
        }
        match name.as_str() {
            "arg0" => {
                return Err(ParseError::unavailable(
                    tok.line,
                    "arg0",
                    "arg0 is not available yet; use `idle` to distinguish idle CPUs",
                ));
            }
            "arg1" => {
                return Err(ParseError::unavailable(
                    tok.line,
                    "arg1",
                    "program PC (arg1) is not sampled yet; use `idle` to distinguish idle CPUs",
                ));
            }
            "lock" => {
                return Err(ParseError::unavailable(
                    tok.line,
                    "lock",
                    "lock is not available yet; lock identity comes from the tracer base in a later piece",
                ));
            }
            "caller_place" => {
                return Err(ParseError::unavailable(
                    tok.line,
                    "caller_place",
                    "caller_place is not available yet; kernel symbol names come from the tracer base in a later piece",
                ));
            }
            "idle" => {
                return Err(ParseError::unavailable(
                    tok.line,
                    "idle",
                    "not exposed by every probe in this clause",
                ));
            }
            _ => {}
        }
        if is_dtrace_var(&name) {
            return Err(ParseError::dtrace_only(tok.line, &name));
        }
        Err(ParseError::syntax(
            tok.line,
            format!("unknown identifier '{name}'"),
        ))
    }
}

static EOF_TOKEN: Token = Token {
    kind: TokKind::Eof,
    line: Line(1),
    separated: true,
};

fn const_eval_int(expr: &Expr) -> Option<i64> {
    match expr {
        Expr::Int(n) => Some(*n),
        Expr::Uint(u) => i64::try_from(*u).ok(),
        Expr::Unary(UnaryOp::Neg, inner) => const_eval_int(inner).map(i64::wrapping_neg),
        Expr::Unary(UnaryOp::Pos, inner) => const_eval_int(inner),
        Expr::Unary(UnaryOp::Not, inner) => const_eval_int(inner).map(|n| i64::from(n == 0)),
        Expr::Binary(op, lhs, rhs) => {
            let a = const_eval_int(lhs)?;
            let b = const_eval_int(rhs)?;
            match op {
                BinOp::Add => Some(a.wrapping_add(b)),
                BinOp::Sub => Some(a.wrapping_sub(b)),
                BinOp::Mul => Some(a.wrapping_mul(b)),
                BinOp::Div => (b != 0).then(|| a.checked_div(b).unwrap_or(i64::MIN)),
                BinOp::Mod => (b != 0).then(|| a.checked_rem(b).unwrap_or(0)),
                BinOp::Lt => Some(i64::from(a < b)),
                BinOp::Le => Some(i64::from(a <= b)),
                BinOp::Gt => Some(i64::from(a > b)),
                BinOp::Ge => Some(i64::from(a >= b)),
                BinOp::Eq => Some(i64::from(a == b)),
                BinOp::Ne => Some(i64::from(a != b)),
                BinOp::And => Some(i64::from(a != 0 && b != 0)),
                BinOp::Or => Some(i64::from(a != 0 || b != 0)),
            }
        }
        Expr::Str(_) | Expr::Var(_) | Expr::Field(_) => None,
    }
}

fn resolve_probe_spec(
    line: Line,
    parts: &[String],
    catalog: &Catalog,
) -> Result<(ProbeSpec, Vec<&'static FieldDesc>), ParseError> {
    let raw = parts.join(":");
    match parts {
        [single] => {
            for prov in catalog.providers() {
                if !prov.allow_shorthand {
                    continue;
                }
                if let Some(matched) = match_provider_place(line, prov, single, &raw)? {
                    return Ok(matched);
                }
            }
            if single == "ERROR" || is_dtrace_provider(single) {
                return Err(ParseError::dtrace_only(line, &raw));
            }
            Err(ParseError::syntax(line, format!("unknown probe '{raw}'")))
        }
        [prov_name, module, func, name] => {
            if (!module.is_empty() && module != "*") || (!func.is_empty() && func != "*") {
                if catalog.provider(prov_name).is_some() || is_dtrace_provider(prov_name) {
                    return Err(ParseError::dtrace_only(line, &raw));
                }
                return Err(ParseError::syntax(line, format!("unknown probe '{raw}'")));
            }
            if let Some(prov) = catalog.provider(prov_name) {
                if name == "*" || name.is_empty() {
                    let all_fields: Vec<&'static FieldDesc> =
                        prov.places.iter().flat_map(|p| p.fields.iter()).collect();
                    let spec = match prov.name {
                        "profile" => ProbeSpec::Profile { rate: None },
                        "threads" => ProbeSpec::ThreadsAll,
                        other => ProbeSpec::Custom {
                            provider: other.to_owned(),
                            name: "*".to_owned(),
                        },
                    };
                    return Ok((spec, all_fields));
                }
                if let Some(matched) = match_provider_place(line, prov, name, &raw)? {
                    return Ok(matched);
                }
                if prov.name == "dtrace" && name == "ERROR" {
                    return Err(ParseError::dtrace_only(line, &raw));
                }
                return Err(ParseError::syntax(
                    line,
                    format!("unknown {} probe '{raw}'", prov.name),
                ));
            }
            if is_dtrace_provider(prov_name) {
                return Err(ParseError::dtrace_only(line, &raw));
            }
            Err(ParseError::syntax(line, format!("unknown probe '{raw}'")))
        }
        _ => {
            if let Some(first) = parts.first()
                && is_dtrace_provider(first)
            {
                return Err(ParseError::dtrace_only(line, &raw));
            }
            Err(ParseError::syntax(
                line,
                format!("probe '{raw}' must be BEGIN, END, tick-N, or provider:module:func:name"),
            ))
        }
    }
}

fn match_provider_place(
    line: Line,
    prov: &ProviderDesc,
    name: &str,
    raw: &str,
) -> Result<Option<(ProbeSpec, Vec<&'static FieldDesc>)>, ParseError> {
    for place in prov.places {
        if let Some(spec) = match_place(line, prov.name, place, name, raw)? {
            return Ok(Some((spec, place.fields.iter().collect())));
        }
    }
    Ok(None)
}

fn match_place(
    line: Line,
    prov_name: &str,
    place: &PlaceDesc,
    name: &str,
    raw: &str,
) -> Result<Option<ProbeSpec>, ParseError> {
    match place.matcher {
        PlaceMatch::Exact(exact) => {
            if name != exact {
                return Ok(None);
            }
            let spec = match (prov_name, exact) {
                ("dtrace", "BEGIN") => ProbeSpec::Begin,
                ("dtrace", "END") => ProbeSpec::End,
                ("lock", "waits") => ProbeSpec::LockWaits,
                _ => ProbeSpec::Custom {
                    provider: prov_name.to_owned(),
                    name: exact.to_owned(),
                },
            };
            Ok(Some(spec))
        }
        PlaceMatch::RatePrefix(prefix) => {
            let Some(rest) = name.strip_prefix(prefix) else {
                return Ok(None);
            };
            let rate = parse_rate_or_star(line, rest, raw)?;
            let spec = match (prov_name, prefix) {
                ("profile", "profile-") => ProbeSpec::Profile { rate },
                ("threads", "waits-") => ProbeSpec::ThreadsWaits { rate },
                ("threads", "ready-") => ProbeSpec::ThreadsReady { rate },
                _ => ProbeSpec::Custom {
                    provider: prov_name.to_owned(),
                    name: name.to_owned(),
                },
            };
            Ok(Some(spec))
        }
        PlaceMatch::TickPrefix(prefix) => {
            let Some(rest) = name.strip_prefix(prefix) else {
                return Ok(None);
            };
            let interval = parse_tick_rest(line, rest, raw)?;
            if interval < MIN_TICK_INTERVAL {
                return Err(ParseError::syntax(
                    line,
                    format!(
                        "tick interval in '{raw}' is below the 200us minimum ({}ns)",
                        interval.as_nanos()
                    ),
                ));
            }
            Ok(Some(ProbeSpec::Tick {
                interval,
                probename: name.to_owned(),
            }))
        }
    }
}

fn parse_rate_or_star(line: Line, rest: &str, raw: &str) -> Result<Option<RateHz>, ParseError> {
    if rest == "*" {
        return Ok(None);
    }
    let trimmed = rest.strip_suffix("hz").unwrap_or(rest);
    let hz: u64 = trimmed
        .parse()
        .map_err(|_| ParseError::syntax(line, format!("invalid rate in probe '{raw}'")))?;
    let Some(rate) = RateHz::new(hz) else {
        return Err(ParseError::syntax(
            line,
            format!("probe rate must be positive in '{raw}'"),
        ));
    };
    Ok(Some(rate))
}

fn parse_tick_rest(line: Line, rest: &str, raw: &str) -> Result<DurationNs, ParseError> {
    if let Some(digits) = rest
        .strip_suffix("nsec")
        .or_else(|| rest.strip_suffix("ns"))
    {
        return Ok(DurationNs(parse_positive_u64(line, digits, raw)?));
    }
    if let Some(digits) = rest
        .strip_suffix("usec")
        .or_else(|| rest.strip_suffix("us"))
    {
        let n = parse_positive_u64(line, digits, raw)?;
        let ns = n.checked_mul(1_000).ok_or_else(|| {
            ParseError::syntax(line, format!("tick interval overflow in '{raw}'"))
        })?;
        return Ok(DurationNs(ns));
    }
    if let Some(digits) = rest
        .strip_suffix("msec")
        .or_else(|| rest.strip_suffix("ms"))
    {
        let n = parse_positive_u64(line, digits, raw)?;
        let ns = n.checked_mul(1_000_000).ok_or_else(|| {
            ParseError::syntax(line, format!("tick interval overflow in '{raw}'"))
        })?;
        return Ok(DurationNs(ns));
    }
    if let Some(digits) = rest.strip_suffix("hz") {
        let hz = parse_positive_u64(line, digits, raw)?;
        let ns = 1_000_000_000u64.checked_div(hz).unwrap_or(1).max(1);
        return Ok(DurationNs(ns));
    }
    if let Some(digits) = rest.strip_suffix("sec").or_else(|| rest.strip_suffix('s')) {
        let n = parse_positive_u64(line, digits, raw)?;
        let ns = n.checked_mul(1_000_000_000).ok_or_else(|| {
            ParseError::syntax(line, format!("tick interval overflow in '{raw}'"))
        })?;
        return Ok(DurationNs(ns));
    }
    if let Some(digits) = rest.strip_suffix("min").or_else(|| rest.strip_suffix('m')) {
        let n = parse_positive_u64(line, digits, raw)?;
        let ns = n.checked_mul(60_000_000_000).ok_or_else(|| {
            ParseError::syntax(line, format!("tick interval overflow in '{raw}'"))
        })?;
        return Ok(DurationNs(ns));
    }
    let hz = parse_positive_u64(line, rest, raw)?;
    let ns = 1_000_000_000u64.checked_div(hz).unwrap_or(1).max(1);
    Ok(DurationNs(ns))
}

fn parse_positive_u64(line: Line, digits: &str, raw: &str) -> Result<u64, ParseError> {
    let val: u64 = digits
        .parse()
        .map_err(|_| ParseError::syntax(line, format!("invalid interval in probe '{raw}'")))?;
    if val == 0 {
        return Err(ParseError::syntax(
            line,
            format!("interval must be positive in probe '{raw}'"),
        ));
    }
    Ok(val)
}

fn is_dtrace_provider(name: &str) -> bool {
    matches!(
        name,
        "syscall"
            | "fbt"
            | "io"
            | "proc"
            | "vminfo"
            | "sysinfo"
            | "sched"
            | "lockstat"
            | "mib"
            | "ip"
            | "tcp"
            | "udp"
            | "sdt"
            | "mach_trap"
            | "objc"
    ) || name.starts_with("pid")
}

fn is_dtrace_function(name: &str) -> bool {
    matches!(
        name,
        "copyin"
            | "copyinstr"
            | "copyinto"
            | "copyout"
            | "copyoutstr"
            | "ustack"
            | "jstack"
            | "trace"
            | "tracemem"
            | "printa"
            | "print"
            | "trunc"
            | "clear"
            | "normalize"
            | "denormalize"
            | "freopen"
            | "strjoin"
            | "substr"
            | "strstr"
            | "index"
            | "rindex"
            | "strlen"
            | "strchr"
            | "strrchr"
            | "strtok"
            | "dirname"
            | "basename"
            | "cleanpath"
            | "progenyof"
            | "rand"
            | "speculate"
            | "speculation"
            | "commit"
            | "discard"
            | "stop"
            | "raise"
            | "chill"
            | "system"
            | "breakpoint"
            | "panic"
            | "sym"
            | "mod"
            | "usym"
            | "ufunc"
            | "umod"
            | "uaddr"
            | "inet_ntoa"
            | "lltostr"
            | "htonl"
            | "htons"
            | "ntohl"
            | "ntohs"
    )
}

fn is_dtrace_aggregation(name: &str) -> bool {
    matches!(
        name,
        "sum" | "min" | "max" | "avg" | "quantize" | "lquantize" | "llquantize" | "stddev"
    )
}

fn is_dtrace_var(name: &str) -> bool {
    matches!(
        name,
        "curthread"
            | "curpsinfo"
            | "curlwpsinfo"
            | "curcpu"
            | "errno"
            | "walltimestamp"
            | "vtimestamp"
            | "machtimestamp"
            | "ppid"
            | "uid"
            | "gid"
            | "zonename"
            | "cwd"
            | "root"
            | "ucaller"
            | "stackdepth"
            | "ustackdepth"
            | "arg2"
            | "arg3"
            | "arg4"
            | "arg5"
            | "arg6"
            | "arg7"
            | "arg8"
            | "arg9"
            | "ipid"
            | "id"
            | "epid"
            | "ipl"
    )
}

fn is_dtrace_declaration(name: &str) -> bool {
    matches!(
        name,
        "typedef"
            | "struct"
            | "union"
            | "enum"
            | "translator"
            | "inline"
            | "provider"
            | "unsigned"
            | "signed"
            | "int"
            | "char"
            | "long"
            | "short"
            | "string"
            | "int64_t"
            | "uint64_t"
            | "int32_t"
            | "uint32_t"
    )
}
