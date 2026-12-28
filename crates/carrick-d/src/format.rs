//! Text (dtrace-like) and fixed-form JSON rendering for [`RunOutput`] and [`DiffOutput`].
use crate::diff::{DiffOutput, Direction};
use crate::engine::{AggKey, KeyPart, RunOutput, escape_guest_text, i64_to_u64_wrapping};
use std::cmp::Ordering;

impl RunOutput {
    /// Formats the run output as human-readable text matching DTrace's `-q` output layout.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for p in &self.prints {
            out.push_str(p);
        }

        // DTrace always prints a blank line separating `printf` output from aggregations
        // (which is also the trailing empty line when no aggregations are printed).
        out.push('\n');

        for table in &self.tables {
            if !table.rows.is_empty() {
                let mut rows: Vec<(&AggKey, u64)> =
                    table.rows.iter().map(|(k, &v)| (k, v)).collect();
                // DTrace prints aggregations sorted ascending by count (highest last),
                // with equal-count integer keys ordered as unsigned 64-bit numbers.
                rows.sort_by(|(ka, va), (kb, vb)| {
                    va.cmp(vb).then_with(|| cmp_agg_key_dtrace(ka, kb))
                });
                for (key, count) in rows {
                    format_agg_row(&mut out, key, count);
                }
            }
            if table.dropped > 0 {
                out.push_str(&format!(
                    "dropped {} rows in {} (table limit {})\n",
                    table.dropped, table.name, self.max_table_rows
                ));
            }
        }

        if self.lost.total > 0 {
            out.push_str(&format!(
                "lost {} samples (cpu={}, moved={}, list_changed={}, too_many_threads={})\n",
                self.lost.total,
                self.lost.cpu,
                self.lost.moved,
                self.lost.list_changed,
                self.lost.too_many_threads
            ));
        }

        if !self.stripped_frames.is_empty() {
            out.push_str(&format!(
                "stripped leading frames: {}\n",
                self.stripped_frames.join(", ")
            ));
        }

        if self.timed_out {
            let secs = self.timeout_ns.checked_div(1_000_000_000).unwrap_or(0);
            out.push_str(&format!("ended after {secs}s limit (no exit)\n"));
        }

        out
    }

    /// Formats the run output as deterministic, fixed-schema JSON (`schema: 1`).
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\"schema\":1,\"exit_code\":");
        match self.exit_code {
            Some(c) => out.push_str(&c.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(&format!(",\"timed_out\":{},\"prints\":[", self.timed_out));
        for (i, p) in self.prints.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, p);
        }
        out.push_str("],\"errors\":[");
        for (i, e) in self.errors.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, e);
        }
        out.push_str("],\"tables\":[");
        for (ti, table) in self.tables.iter().enumerate() {
            if ti > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(&mut out, &table.name.0);
            out.push_str(&format!(",\"dropped\":{},\"rows\":[", table.dropped));
            let mut rows: Vec<(&AggKey, u64)> = table.rows.iter().map(|(k, &v)| (k, v)).collect();
            rows.sort_by(|(ka, va), (kb, vb)| va.cmp(vb).then_with(|| cmp_agg_key_dtrace(ka, kb)));
            for (ri, (key, count)) in rows.iter().enumerate() {
                if ri > 0 {
                    out.push(',');
                }
                out.push_str("{\"key\":");
                push_json_key(&mut out, key);
                out.push_str(&format!(",\"count\":{count}}}"));
            }
            out.push_str("]}");
        }
        out.push_str("],\"stripped_frames\":[");
        for (i, f) in self.stripped_frames.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, f);
        }
        out.push_str(&format!(
            "],\"lost\":{{\"total\":{},\"cpu\":{},\"moved\":{},\"list_changed\":{},\"too_many_threads\":{}}}}}",
            self.lost.total,
            self.lost.cpu,
            self.lost.moved,
            self.lost.list_changed,
            self.lost.too_many_threads
        ));
        out
    }
}

impl DiffOutput {
    /// Formats a before-against-after comparison as human-readable text.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for table in &self.tables {
            out.push_str(&format!(
                "{} (before total {}, after total {})\n",
                table.name, table.before_total, table.after_total
            ));
            for row in &table.rows {
                let tag = match row.direction {
                    Direction::Grew => "+",
                    Direction::Shrank => "-",
                    Direction::Same => "=",
                };
                let key_text = format_key_inline(&row.key);
                out.push_str(&format!(
                    "  [{tag}] {key_text}: {} -> {} ({:+}, {} -> {}, {})\n",
                    row.before_count,
                    row.after_count,
                    row.delta_count,
                    row.before_share,
                    row.after_share,
                    row.delta_share
                ));
            }
            if table.before_dropped > 0 || table.after_dropped > 0 {
                out.push_str(&format!(
                    "  dropped in {}: before={}, after={}\n",
                    table.name, table.before_dropped, table.after_dropped
                ));
            }
        }
        if self.before_lost.total > 0 || self.after_lost.total > 0 {
            out.push_str(&format!(
                "lost samples: before={}, after={}\n",
                self.before_lost.total, self.after_lost.total
            ));
        }
        out
    }

    /// Formats a before-against-after comparison as deterministic, fixed-schema JSON (`schema: 1`).
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\"schema\":1,\"tables\":[");
        for (ti, table) in self.tables.iter().enumerate() {
            if ti > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(&mut out, &table.name.0);
            out.push_str(&format!(
                ",\"before_total\":{},\"after_total\":{},\"before_dropped\":{},\"after_dropped\":{},\"rows\":[",
                table.before_total, table.after_total, table.before_dropped, table.after_dropped
            ));
            for (ri, row) in table.rows.iter().enumerate() {
                if ri > 0 {
                    out.push(',');
                }
                let dir = match row.direction {
                    Direction::Grew => "grew",
                    Direction::Shrank => "shrank",
                    Direction::Same => "same",
                };
                out.push_str("{\"key\":");
                push_json_key(&mut out, &row.key);
                out.push_str(&format!(
                    ",\"before_count\":{},\"after_count\":{},\"delta_count\":{},\"before_bps\":{},\"after_bps\":{},\"delta_bps\":{},\"direction\":\"{dir}\"}}",
                    row.before_count,
                    row.after_count,
                    row.delta_count,
                    row.before_share.0,
                    row.after_share.0,
                    row.delta_share.0
                ));
            }
            out.push_str("]}");
        }
        out.push_str(&format!(
            "],\"before_lost\":{},\"after_lost\":{}}}",
            self.before_lost.total, self.after_lost.total
        ));
        out
    }
}

fn cmp_agg_key_dtrace(a: &AggKey, b: &AggKey) -> Ordering {
    for (ka, kb) in a.0.iter().zip(b.0.iter()) {
        let ord = match (ka, kb) {
            (KeyPart::Int(x), KeyPart::Int(y)) => {
                i64_to_u64_wrapping(*x).cmp(&i64_to_u64_wrapping(*y))
            }
            _ => ka.cmp(kb),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.0.len().cmp(&b.0.len())
}

fn format_agg_row(out: &mut String, key: &AggKey, count: u64) {
    let has_stack = key.0.iter().any(|p| matches!(p, KeyPart::Stack(_)));
    if has_stack {
        for part in &key.0 {
            match part {
                KeyPart::Stack(frames) => {
                    if frames.is_empty() {
                        out.push_str("              <empty>\n");
                    } else {
                        for frame in frames {
                            out.push_str(&format!("              {}\n", escape_guest_text(frame)));
                        }
                    }
                }
                KeyPart::Int(n) => {
                    out.push_str(&format!(" {n:>8}\n"));
                }
                KeyPart::Str(s) => {
                    out.push_str(&format!("  {}\n", escape_guest_text(s)));
                }
            }
        }
        out.push_str(&format!(" {count:>16}\n"));
        return;
    }

    for part in &key.0 {
        match part {
            KeyPart::Int(n) => {
                out.push_str(&format!(" {n:>8}"));
            }
            KeyPart::Str(s) => {
                let escaped = escape_guest_text(s);
                out.push_str(&format!("  {escaped:<50}"));
            }
            KeyPart::Stack(_) => {}
        }
    }
    out.push_str(&format!(" {count:>16}\n"));
}

fn format_key_inline(key: &AggKey) -> String {
    if key.0.is_empty() {
        return "<scalar>".to_owned();
    }
    let parts: Vec<String> = key
        .0
        .iter()
        .map(|part| match part {
            KeyPart::Int(n) => n.to_string(),
            KeyPart::Str(s) => escape_guest_text(s),
            KeyPart::Stack(frames) => {
                if frames.is_empty() {
                    "<empty>".to_owned()
                } else {
                    frames
                        .iter()
                        .map(|f| escape_guest_text(f))
                        .collect::<Vec<_>>()
                        .join(" <- ")
                }
            }
        })
        .collect();
    parts.join(", ")
}

fn push_json_key(out: &mut String, key: &AggKey) {
    out.push('[');
    for (i, part) in key.0.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        match part {
            KeyPart::Int(n) => out.push_str(&n.to_string()),
            KeyPart::Str(s) => push_json_str(out, s),
            KeyPart::Stack(frames) => {
                out.push('[');
                for (fi, f) in frames.iter().enumerate() {
                    if fi > 0 {
                        out.push(',');
                    }
                    push_json_str(out, f);
                }
                out.push(']');
            }
        }
    }
    out.push(']');
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
