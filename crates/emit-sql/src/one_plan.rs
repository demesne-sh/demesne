//! A projection that `keeps one plan`: what its query must be for a plan made for nobody to suit every caller.

use crate::BORROWED;
use crate::rules_beside::RulesBeside;
use crate::stops::{Shape, shape};
use demesne_syntax::Spec;
use std::collections::BTreeSet;

const A_SET: &str = " = ANY(ARRAY(SELECT e FROM jsonb_array_elements_text(";

/// The borrowed rules whose rows are few, since every way into one begins at rows whose keys the claims name.
///
/// A plan kept for every caller knows nothing of how many those are, and guesses that the whole table is read. As a
/// list the keys are worked out first, and an index finds the rows that carry them.
pub(crate) struct WalkedFromTheClaims {
    few: BTreeSet<String>,
}

impl WalkedFromTheClaims {
    pub(crate) fn over(s: &Spec, rules: &RulesBeside) -> Self {
        let is_a_key = |table: &str, column: &str| s.objects.iter().any(|o| o.table == table && o.pk_cols.is_empty() && o.pk() == column);
        let few = rules.rewritten(|rule, few| {
            let Some((head, asked)) = rule.split_once(" WHERE ") else { return (rule.to_owned(), false) };
            let table = head.rsplit(' ').next().unwrap_or_default();
            let begins = begins_at_the_claims(asked, &|atom| asks_one_of(atom, few) || names_a_set(atom, table, &is_a_key));
            (format!("{head} WHERE {}", listed(asked, few)), begins)
        });
        WalkedFromTheClaims { few }
    }

    pub(crate) fn listed(&self, rule: &str) -> String {
        listed(rule, &self.few)
    }
}

/// Whether the test asks one of the rules, by its row or by a list of its keys.
fn asks_one_of(atom: &str, few: &BTreeSet<String>) -> bool {
    let listed = || atom.split_once(&format!(" = ANY(ARRAY(SELECT {BORROWED}.key FROM "))?.1.split(' ').next();
    borrowed(atom).map(|(rule, _)| rule).or_else(listed).is_some_and(|rule| few.contains(rule))
}

fn begins_at_the_claims(rule: &str, named: &dyn Fn(&str) -> bool) -> bool {
    match shape(rule) {
        Shape::Within(inner) => begins_at_the_claims(inner, named),
        Shape::All(parts) => parts.into_iter().any(|p| begins_at_the_claims(p, named)),
        Shape::Any(ways) => ways.into_iter().all(|w| begins_at_the_claims(w, named)),
        Shape::Atom(atom) => named(atom),
    }
}

fn names_a_set(atom: &str, table: &str, is_a_key: &dyn Fn(&str, &str) -> bool) -> bool {
    atom.split_once(A_SET).is_some_and(|(column, _)| is_a_key(table, column.strip_prefix(table).and_then(|c| c.strip_prefix('.')).unwrap_or(column)))
}

/// The rule named beside the query and the column asked of it, in the test that a row's column is one of its keys.
fn borrowed(atom: &str) -> Option<(&str, &str)> {
    let (rule, by) = atom.strip_prefix("EXISTS (SELECT 1 FROM ")?.split_once(' ')?;
    let column = by.strip_prefix(BORROWED)?.strip_prefix(" WHERE ")?.strip_prefix(BORROWED)?.strip_prefix(".key = ")?.strip_suffix(')')?;
    column.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'"')).then_some((rule, column))
}

/// Writes the test of a column against few keys as a list, where the rule asks it to let in. Under a `NOT` it stays.
fn listed(rule: &str, few: &BTreeSet<String>) -> String {
    let each = |parts: Vec<&str>, by: &str| parts.into_iter().map(|p| listed(p, few)).collect::<Vec<_>>().join(by);
    match shape(rule) {
        Shape::Within(inner) => format!("({})", listed(inner, few)),
        Shape::All(parts) => each(parts, " AND "),
        Shape::Any(ways) => each(ways, " OR "),
        Shape::Atom(atom) => match borrowed(atom) {
            Some((rule, column)) if few.contains(rule) => {
                format!("{column} = ANY(ARRAY(SELECT {BORROWED}.key FROM {rule} {BORROWED} WHERE {BORROWED}.key IS NOT NULL))")
            }
            _ => atom.to_owned(),
        },
    }
}

/// Whether the query reads a setting outside a sub-select of its own. Postgres works such a one out while it plans, to
/// guess how many rows match, and a plan that is kept would keep the first caller's guess.
pub(crate) fn reads_a_claim_for_each_row(query: &str) -> bool {
    query.match_indices("current_setting(").any(|(at, _)| {
        let within = innermost_select(&query[..at]);
        within.is_none_or(|text| text.contains(" WHERE ") || text.contains(" ON "))
    })
}

/// The text from the start of the innermost bracketed `SELECT` still open at the end of `before`.
fn innermost_select(before: &str) -> Option<&str> {
    let (mut open, mut quoted) = (Vec::new(), false);
    for (at, c) in before.char_indices() {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => open.push(at),
            ')' if !quoted => {
                open.pop();
            }
            _ => {}
        }
    }
    open.into_iter().rev().map(|at| &before[at..]).find(|text| text.starts_with("(SELECT "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_claim_read_in_a_sub_select_of_its_own_is_read_once() {
        for once in [
            "SELECT t.id FROM t WHERE t.a = (SELECT current_setting('c', true)::json ->> 'a')",
            "SELECT t.id FROM t WHERE t.a = (SELECT NULLIF(current_setting('c', true), '')::jsonb ->> 'a')",
            "SELECT t.id FROM t WHERE t.id = ANY(ARRAY(SELECT e FROM jsonb_array_elements_text((SELECT NULLIF(current_setting('c', true), '') ->> 'x')::jsonb) e))",
            "WITH r AS NOT MATERIALIZED (SELECT t.id AS key FROM t WHERE (t.a = (SELECT current_setting('c', true)))) SELECT 1 FROM r",
        ] {
            assert!(!reads_a_claim_for_each_row(once), "{once}");
        }
        for each in [
            "SELECT t.id FROM t WHERE t.a = current_setting('c', true)",
            "SELECT t.id FROM t WHERE EXISTS (SELECT 1 FROM u WHERE u.a = current_setting('c', true))",
            "WITH r AS NOT MATERIALIZED (SELECT t.id AS key FROM t WHERE (t.a = current_setting('c', true))) SELECT 1 FROM r",
            "SELECT t.id FROM t WHERE t.a = (SELECT current_setting('c', true)) AND t.b = current_setting('d', true)",
        ] {
            assert!(reads_a_claim_for_each_row(each), "{each}");
        }
    }

    #[test]
    fn only_a_few_keys_asked_to_let_in_become_a_list() {
        const ASKED: &str = "EXISTS (SELECT 1 FROM demesne_rule_0 demesne_borrowed WHERE demesne_borrowed.key = t.a_id)";
        const LISTED: &str = "t.a_id = ANY(ARRAY(SELECT demesne_borrowed.key FROM demesne_rule_0 demesne_borrowed WHERE demesne_borrowed.key IS NOT NULL))";
        let few = BTreeSet::from(["demesne_rule_0".to_owned()]);
        for rule in ["ASKED", "a = b AND (ASKED)", "((c IS NULL) OR ASKED)"] {
            assert_eq!(listed(&rule.replace("ASKED", ASKED), &few), rule.replace("ASKED", LISTED));
        }
        for rule in ["(NOT (ASKED))", "(ASKED) IS NOT TRUE", "a = b AND (ASKED) IS NOT TRUE"] {
            let rule = rule.replace("ASKED", ASKED);
            assert_eq!(listed(&rule, &few), rule);
        }
        assert_eq!(listed(ASKED, &BTreeSet::new()), ASKED, "a rule of many rows");
    }
}
