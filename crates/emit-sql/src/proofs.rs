use crate::rls::scan_definers;
use crate::{GenFn, Sql};
use demesne_gocompat::quote;
use demesne_runtime::quote_literal;
use demesne_syntax::{ClaimProof, Finding, Spec};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

fn function(s: &Spec, p: &ClaimProof) -> String {
    format!("{}.{}", s.definer_schema(), p.borrow().function_name())
}

fn asked(s: &Spec, p: &ClaimProof) -> String {
    format!("(SELECT {}(", function(s, p))
}

/// The parts of `sql` whose truth is turned round, by where each opens and closes.
///
/// A statement that leaves the function where a condition isn't met turns nothing round.
fn turned_round(sql: &str) -> Vec<(usize, usize)> {
    let (mut opened, mut quoted, mut out) = (Vec::new(), false, Vec::new());
    for (i, c) in sql.bytes().enumerate() {
        match c {
            b'\'' => quoted = !quoted,
            b'(' if !quoted => opened.push(i),
            b')' if !quoted => {
                let Some(open) = opened.pop() else { continue };
                let (before, after) = (sql[..open].trim_end(), sql[i + 1..].trim_start());
                let kept = before.strip_suffix("EXISTS").map_or(before, str::trim_end);
                let turned = match kept.strip_suffix("NOT IN").or_else(|| kept.strip_suffix("NOT")) {
                    Some(earlier) => Some(earlier.trim_end()),
                    None if after.starts_with("IS NOT TRUE") || after.starts_with("IS FALSE") => Some(before),
                    None => None,
                };
                if turned.is_some_and(|earlier| !earlier.ends_with("IF")) {
                    out.push((open, i));
                }
            }
            _ => {}
        }
    }
    out
}

struct Texts {
    policies: Vec<(String, String)>,
    functions: BTreeMap<String, String>,
}

impl Texts {
    fn all(&self) -> impl Iterator<Item = (&str, &str)> {
        self.policies.iter().map(|(n, t)| (n.as_str(), t.as_str())).chain(self.functions.iter().map(|(n, t)| (n.as_str(), t.as_str())))
    }

    /// Each function that reads the proven claim, with the function it calls to do so, itself where it reads the claim.
    fn readers(&self, asked: &str) -> BTreeMap<&str, &str> {
        let mut callers: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for (name, text) in &self.functions {
            for called in scan_definers(text, name.split_once('.').map_or("", |(schema, _)| schema)) {
                callers.entry(called).or_default().push(name);
            }
        }
        let mut readers: BTreeMap<&str, &str> = self.functions.iter().filter(|(_, t)| t.contains(asked)).map(|(n, _)| (n.as_str(), n.as_str())).collect();
        let mut next: VecDeque<&str> = readers.keys().copied().collect();
        while let Some(reader) = next.pop_front() {
            for &caller in callers.get(reader).into_iter().flatten() {
                if !readers.contains_key(caller) {
                    readers.insert(caller, reader);
                    next.push_back(caller);
                }
            }
        }
        readers
    }
}

fn path(readers: &BTreeMap<&str, &str>, from: &str) -> String {
    let mut steps = vec![from.to_owned()];
    let mut at = from;
    while let Some(next) = readers.get(at).filter(|next| **next != at) {
        steps.push((*next).to_owned());
        at = next;
    }
    steps.join(" -> ")
}

impl Sql<'_> {
    /// The SQL that tests claim `key` for `value`, and for its proof where the spec declares one.
    pub(crate) fn claim_is(&self, key: &str, value: &str) -> String {
        let test = format!("{} = {}", self.claim(key), quote_literal(value));
        match self.s.proofs.iter().find(|p| p.claim == key && p.value == value) {
            Some(p) => format!("({test} AND {}{})))", asked(self.s, p), self.id_claim(&p.at)),
            None => test,
        }
    }

    pub(crate) fn tell_of_proofs(&self, fns: &mut [GenFn]) {
        for f in fns.iter_mut().filter(|f| f.returns.contains("via_claim_keys")) {
            for p in &self.s.proofs {
                if f.body.contains(&quote_literal(&p.claim)) && f.body.contains(&quote_literal(&p.value)) {
                    write!(f.body, " /* carrying a listed claim is not enough where {} proves it: it must hold for the caller too */", function(self.s, p))
                        .expect("fmt::Write for String never fails");
                }
            }
        }
    }

    pub(crate) fn unsound_proofs(&self) -> Vec<Finding> {
        if self.s.proofs.is_empty() {
            return Vec::new();
        }
        let (rls, fns) = match (self.emit_rls(), self.emit_definers()) {
            (Ok(rls), Ok(fns)) => (rls, fns),
            (Err(e), _) | (_, Err(e)) => return vec![Finding::unplaced(format!("the proofs cannot be checked: {e}"))],
        };
        let mut texts = Texts { policies: Vec::new(), functions: BTreeMap::new() };
        for p in rls.policies {
            let name = format!("policy {} on {}", quote(&p.name), quote(&p.table));
            texts.policies.extend([(name.clone(), p.using), (name, p.check)]);
        }
        for f in &fns {
            let text = texts.functions.entry(format!("{}.{}", f.schema(), f.name)).or_default();
            text.push_str(&f.text());
            text.push('\n');
        }
        self.s.proofs.iter().flat_map(|p| self.unsound(p, &texts)).collect()
    }

    fn unsound(&self, p: &ClaimProof, texts: &Texts) -> Vec<Finding> {
        let refuse = |why: String| Finding::at(p.pos.line, format!("prove {}: {why}", p.display()));
        let (asked, own) = (asked(self.s, p), function(self.s, p));
        let readers = texts.readers(&asked);
        if !texts.all().any(|(_, text)| text.contains(&asked)) {
            return vec![refuse("no rule reads the claim for that value, so the proof is never asked: is the value spelt as the rules spell it?".into())];
        }
        if readers.contains_key(own.as_str()) {
            return vec![refuse(format!("the proof reads the claim it proves, through {}", path(&readers, &own)))];
        }
        let calls: Vec<(String, Option<&str>)> = std::iter::once((asked, None)).chain(readers.keys().map(|r| (format!("{r}("), Some(*r)))).collect();
        let mut out = BTreeSet::new();
        for (site, text) in texts.all() {
            let turned = turned_round(text);
            if turned.is_empty() {
                continue;
            }
            for (call, reader) in &calls {
                if text.match_indices(call.as_str()).any(|(at, _)| turned.iter().any(|&(open, close)| open <= at && at < close)) {
                    let through = reader.map_or_else(String::new, |r| format!(", through {}", path(&readers, r)));
                    out.insert(format!(
                        "{site} reads it under a `not`{through}: whoever fails the proof would be let in there. Say the rule without the `not`"
                    ));
                }
            }
        }
        out.into_iter().map(refuse).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::turned_round;

    #[test]
    fn what_a_not_turns_round_is_found_and_a_guard_that_leaves_is_not() {
        for (sql, want) in [
            ("(a AND (b)) IS NOT TRUE", vec!["(a AND (b))"]),
            ("x AND NOT EXISTS (SELECT 1 FROM t WHERE (b))", vec!["(SELECT 1 FROM t WHERE (b))"]),
            ("NOT (a OR b) AND (c)", vec!["(a OR b)"]),
            ("(a, b) NOT IN (SELECT c, d FROM t WHERE (e)) AND (f)", vec!["(SELECT c, d FROM t WHERE (e))"]),
            ("a IN (SELECT b FROM t) AND (c)", vec![]),
            ("(a) IS NOT NULL AND (b)", vec![]),
            ("IF NOT EXISTS (SELECT 1 FROM t) THEN RETURN; END IF", vec![]),
            ("IF (a) IS NOT TRUE THEN RETURN NULL; END IF", vec![]),
            ("a = '(b) IS NOT TRUE' AND (c)", vec![]),
        ] {
            let got: Vec<&str> = turned_round(sql).into_iter().map(|(open, close)| &sql[open..=close]).collect();
            assert_eq!(got, want, "{sql}");
        }
    }
}
