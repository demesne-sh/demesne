//! Reads the claims once for a chain's judgment.
//!
//! Each claim a judgment names is a sub-select that parses the whole claims setting again when it is reached. A chain's
//! function that answers for a statement reads them once instead, into a record, the first time a call has to judge.

use crate::Sql;
use crate::genfn::{GenFn, Language};
use demesne_runtime::quote_literal;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// The record that holds the claims a call has read.
const TOLD: &str = "demesne_c";
/// Whether this call has read them.
const IS_TOLD: &str = "demesne_told";
const DECLARED_LAST: &str = "  demesne_route record;\nBEGIN\n";
const JUDGED: &str = "demesne_ok := ";
/// How much of a name Postgres keeps.
const NAME_BYTES: usize = 63;
/// How many columns Postgres takes in a row.
const COLUMNS: usize = 1600;
/// How many claims one judgment reads before reading them together is worth a statement.
const WORTH_A_READ: usize = 2;

/// Whether `claim` can name a column as it is: Postgres cuts no letter of it, and it needs nothing escaped.
fn names_a_column(claim: &str) -> bool {
    !claim.is_empty() && claim.len() <= NAME_BYTES && !claim.contains(|c: char| c == '"' || c == '\\' || c.is_control())
}

/// Returns `text` with each claim it reads by `opening` taken from the record, and adds the claims to `named`.
fn taken_from_the_record<'t>(text: &'t str, opening: &str, named: &mut Vec<&'t str>) -> String {
    let (mut out, mut rest) = (String::with_capacity(text.len()), text);
    while let Some((before, after)) = rest.split_once(opening) {
        out.push_str(before);
        if let Some((claim, close)) = after.split_once('\'').filter(|(claim, close)| close.starts_with(')') && names_a_column(claim)) {
            write!(out, "{TOLD}.\"{claim}\"").expect("fmt::Write for String never fails");
            named.push(claim);
            rest = &close[1..];
        } else {
            out.push_str(opening);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

impl Sql<'_> {
    /// Has each chain's function that remembers its answers read the claims once a call, and only where it has to judge.
    ///
    /// A chain that follows a `path` reads them as before. The rules are checked as they are written before this.
    pub(crate) fn claims_told_once(&self, fns: &mut [GenFn]) {
        for f in fns.iter_mut().filter(|f| f.language == Language::Plpgsql && f.raw_body && !f.body.contains("demesne_path")) {
            if let Some(body) = self.told_once(&f.body) {
                f.body = body;
            }
        }
    }

    fn told_once(&self, body: &str) -> Option<String> {
        let (declared, judged) = body.split_once(DECLARED_LAST).filter(|_| body.contains(".memo_once'"))?;
        let (setting, cast) = self.claims_setting();
        let setting = quote_literal(setting);
        let opening = format!("(SELECT current_setting({setting}, true)::{cast} ->> '");
        let (mut claims, mut most, mut lines) = (BTreeSet::new(), 0, Vec::new());
        for line in judged.split('\n') {
            let told = line.trim_start().strip_prefix(JUDGED).filter(|judgment| !judgment.starts_with("substr(")).map(|_| {
                let mut named = Vec::new();
                (taken_from_the_record(line, &opening, &mut named), named)
            });
            match told {
                Some((read, named)) if !named.is_empty() => {
                    most = most.max(named.len());
                    claims.extend(named);
                    lines.push((read, true));
                }
                _ => lines.push((line.to_owned(), false)),
            }
        }
        if most < WORTH_A_READ || claims.len() > COLUMNS {
            return None;
        }
        let columns = claims.iter().map(|claim| format!("\"{claim}\" text")).collect::<Vec<_>>().join(", ");
        // What is no object has no claims, and `->>` finds none in it; `to_record` would raise.
        let read = format!(
            "SELECT demesne_j.* INTO {TOLD} FROM (SELECT current_setting({setting}, true)::{cast} AS v OFFSET 0) demesne_v, {cast}_to_record(CASE {cast}_typeof(demesne_v.v) WHEN 'object' THEN demesne_v.v END) AS demesne_j({columns});"
        );
        let judged: Vec<String> = lines
            .into_iter()
            .map(|(line, reads)| {
                if !reads {
                    return line;
                }
                let pad = &line[..line.len() - line.trim_start().len()];
                format!("{pad}IF NOT {IS_TOLD} THEN\n{pad}  {read}\n{pad}  {IS_TOLD} := true;\n{pad}END IF;\n{line}")
            })
            .collect();
        Some(format!("{declared}  {TOLD} record;\n  {IS_TOLD} boolean := false;\n{DECLARED_LAST}{}", judged.join("\n")))
    }
}

#[cfg(test)]
mod tests {
    use super::taken_from_the_record;

    const OPENING: &str = "(SELECT current_setting('c', true)::json ->> '";

    fn taken(text: &str) -> (String, Vec<&str>) {
        let mut named = Vec::new();
        (taken_from_the_record(text, OPENING, &mut named), named)
    }

    #[test]
    fn a_claim_is_taken_from_the_record_wherever_it_is_read() {
        let (sub, held) = (format!("{OPENING}sub')"), format!("{OPENING}held')::jsonb"));
        assert_eq!(
            taken(&format!("a = {sub} AND ({held} @> '[]' OR b IN (SELECT f({sub})))")),
            ("a = demesne_c.\"sub\" AND (demesne_c.\"held\"::jsonb @> '[]' OR b IN (SELECT f(demesne_c.\"sub\")))".to_owned(), vec!["sub", "held", "sub"])
        );
        assert_eq!(taken(&format!("a = {OPENING}Tenant-Id')")).0, "a = demesne_c.\"Tenant-Id\"", "a name keeps its letters");
    }

    #[test]
    fn a_name_no_column_can_keep_apart_is_read_as_before() {
        for claim in ["a''b", "a\"b", "", &"x".repeat(64), &"é".repeat(32)] {
            let text = format!("a = {OPENING}{claim}') AND b");
            assert_eq!(taken(&text), (text.clone(), vec![]), "{claim}");
        }
        let long = "x".repeat(63);
        assert_eq!(taken(&format!("{OPENING}{long}')")).0, format!("demesne_c.\"{long}\""));
    }

    #[test]
    fn what_reads_the_claims_another_way_stays() {
        for text in [
            "(SELECT (current_setting('c', true)::json -> 'sub')::jsonb)",
            "(SELECT current_setting('other', true)::json ->> 'sub')",
            "'(SELECT current_setting(''c'', true)::json ->> ''sub'')'",
        ] {
            assert_eq!(taken(text), (text.to_owned(), vec![]));
        }
    }
}
