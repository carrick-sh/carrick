//! Turns the long tables of `docs/linux.md` into lists. In a table each row touches the next one, so two branches that change two
//! neighbours are a conflict. In a list an empty line keeps them apart.
use super::Result;
#[cfg(carrick_planted)]
use carrick_wire::wrong;

/// A table that becomes a list.
#[derive(Clone, Copy)]
enum Table {
    /// The calls that work.
    Calls,
    /// What differs on purpose, with the reason.
    OnPurpose,
    /// What differs for now.
    ForNow,
}
impl Table {
    const ALL: [Table; 3] = [Table::Calls, Table::OnPurpose, Table::ForNow];
    fn head(self) -> &'static str {
        match self {
            Table::Calls => "| Call | CPU | What works, and with which limits |",
            Table::OnPurpose => "| Where | What a program notices | Why |",
            Table::ForNow => "| Where | What a program notices |",
        }
    }
    fn entry(self, row: &str) -> Result<String> {
        let cells = cells(row).ok_or_else(|| format!("what row is this?  {row}"))?;
        let cells: Vec<&str> = cells.iter().map(String::as_str).collect();
        match (self, &cells[..]) {
            (Table::Calls, [call, "both", what]) => Ok(format!("- **{call}:** {}", stop(what))),
            (Table::Calls, [call, "x86-64", what]) => {
                Ok(format!("- **{call}, only on x86-64:** {}", stop(what)))
            }
            (Table::OnPurpose, [title, what, why]) => Ok(format!(
                "- {}\n  {}\n  *Why:* {}",
                stop(title),
                stop(what),
                stop(why)
            )),
            (Table::ForNow, [title, what]) => Ok(format!("- {}\n  {}", stop(title), stop(what))),
            _ => Err(format!("this row has other columns than its table:  {row}")),
        }
    }
}

/// What stands between the bars. A bar in a cell is written `\|`.
fn cells(row: &str) -> Option<Vec<String>> {
    let row = row.strip_prefix('|')?.strip_suffix('|')?;
    let row = row.replace("\\|", "\0");
    let cells = row.split('|');
    Some(cells.map(|it| it.trim().replace('\0', "|")).collect())
}
/// A cell can do without a full stop, and a sentence that another one follows can't.
fn stop(text: &str) -> String {
    let (inner, bold) = match text.strip_suffix("**") {
        Some(inner) => (inner, "**"),
        None => (text, ""),
    };
    match inner.ends_with(['.', '?', '!']) {
        true => text.to_owned(),
        false => format!("{inner}.{bold}"),
    }
}

/// The page with lists. One that has them already stays as it is.
pub fn convert(page: &str) -> Result<String> {
    if !page.lines().any(|line| line == Table::Calls.head()) {
        return Ok(page.to_owned());
    }
    let mut new: Vec<String> = Vec::new();
    let mut lines = page.lines().peekable();
    while let Some(line) = lines.next() {
        if let Some(table) = Table::ALL.into_iter().find(|table| table.head() == line) {
            lines.next();
            let mut rows: Vec<&str> = Vec::new();
            while let Some(row) = lines.next_if(|line| line.starts_with('|')) {
                rows.push(row)
            }
            if wrong!(ARowGetsLost) {
                rows.pop();
            }
            let entries = rows.into_iter().map(|row| table.entry(row));
            new.push(entries.collect::<Result<Vec<_>>>()?.join("\n\n"));
            continue;
        }
        match line {
            "These work:" => new.push(
                "These work, within the limits that are named, and on both CPUs unless it says otherwise:"
                    .to_owned(),
            ),
            "the table above." => new.push("the list above.".to_owned()),
            // Then comes a line for each CPU with the names of all others. `Call` and the list above it say the same, and every
            // branch with a new call would have to change it.
            "**Every other call answers ENOSYS.** For these there is a place in the kernel, but no" => {
                new.push("**Every other call answers ENOSYS.**".to_owned());
                let text = [lines.next(), lines.next()];
                if text != [Some("code yet:"), Some("")] {
                    return Err(format!("what is this about the other calls?  {text:?}"));
                }
                while lines.next_if(|line| is_of_others(line)).is_some() {}
            }
            _ => {
                let touches = new.last().is_some_and(|last| !last.is_empty());
                if line.starts_with("- **") && touches {
                    new.push(String::new())
                }
                new.push(line.to_owned())
            }
        }
    }
    let new = new.join("\n") + "\n";
    match new.lines().find(|line| is_of_others(line)) {
        None => Ok(new),
        Some(line) => Err(format!("this line about the other calls is left:  {line}")),
    }
}
fn is_of_others(line: &str) -> bool {
    line.starts_with("- On both CPUs: `") || line.starts_with("- Only on x86-64: `")
}
