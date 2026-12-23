use crate::Sql;
use crate::write_reach::{split_top, wraps_whole};
use demesne_model::SpecExt;
use demesne_runtime::quote_literal;
use demesne_syntax::{Repr, Spec, ViaObject};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

const BORROWS_FOLLOWED: usize = 8;

pub(crate) type Needs = BTreeMap<String, BTreeSet<String>>;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Shape<'t> {
    Any(Vec<&'t str>),
    All(Vec<&'t str>),
    Within(&'t str),
    Atom(&'t str),
}

pub(crate) fn shape(s: &str) -> Shape<'_> {
    if split_top(s, "CASE ").len() > 1 {
        return Shape::Atom(s);
    }
    let any = split_top(s, " OR ");
    if any.len() > 1 {
        return Shape::Any(any);
    }
    let all = split_top(s, " AND ");
    if all.len() > 1 {
        return Shape::All(all);
    }
    match s.strip_prefix('(').and_then(|inner| inner.strip_suffix(')')) {
        Some(inner) if wraps_whole(s) && !inner.starts_with("SELECT ") => Shape::Within(inner),
        _ => Shape::Atom(s),
    }
}

#[derive(Debug)]
pub(crate) struct ClaimText {
    before: String,
    after: String,
}

impl ClaimText {
    pub(crate) fn of(sql: &Sql<'_>) -> Self {
        const KEY: &str = "demesne:key";
        let text = sql.claim(KEY);
        let (before, after) = text.split_once(&quote_literal(KEY)).unwrap_or((&text, ""));
        ClaimText { before: before.to_owned(), after: after.to_owned() }
    }

    fn test<'t>(&self, atom: &'t str) -> Option<(&'t str, &'t str)> {
        let (key, rest) = plain_literal(atom.strip_prefix(self.before.as_str())?)?;
        let (value, rest) = plain_literal(rest.strip_prefix(self.after.as_str())?.strip_prefix(" = ")?)?;
        rest.is_empty().then_some((key, value))
    }
}

impl ClaimText {
    pub(crate) fn in_a_column(table: &str, column: &str) -> Self {
        ClaimText { before: format!("({table}.{column} ->> "), after: ")".to_owned() }
    }

    pub(crate) fn reads(&self, text: &str) -> usize {
        text.matches(self.before.as_str()).count()
    }

    /// `text` with each claim read as `other` reads it.
    pub(crate) fn read_as(&self, other: &ClaimText, text: &str) -> String {
        let mut parts = text.split(self.before.as_str());
        let mut out = parts.next().unwrap_or_default().to_owned();
        for part in parts {
            match plain_literal(part).and_then(|(key, rest)| rest.strip_prefix(self.after.as_str()).map(|rest| (key, rest))) {
                Some((key, rest)) => out.extend([other.before.as_str(), &quote_literal(key), &other.after, rest]),
                None => out.extend([self.before.as_str(), part]),
            }
        }
        out
    }
}

fn plain_literal(s: &str) -> Option<(&str, &str)> {
    let (inner, rest) = s.strip_prefix('\'')?.split_once('\'')?;
    (!rest.starts_with('\'')).then_some((inner, rest))
}

fn both(mut a: Needs, b: Needs) -> Needs {
    for (key, values) in b {
        let kept = match a.get(&key) {
            Some(held) if held.len() <= values.len() => continue,
            _ => values,
        };
        a.insert(key, kept);
    }
    a
}

fn either(a: Needs, b: &Needs) -> Needs {
    a.into_iter().filter_map(|(key, values)| b.get(&key).map(|more| (key, values.union(more).cloned().collect()))).collect()
}

#[derive(Debug)]
pub(crate) struct Stops<'a> {
    s: &'a Spec,
    borrowed: BTreeMap<String, &'a ViaObject>,
    needed: RefCell<BTreeMap<String, Needs>>,
}

impl<'a> Stops<'a> {
    pub(crate) fn new(s: &'a Spec) -> Self {
        let borrowed = s
            .objects
            .iter()
            .flat_map(|o| &o.relations)
            .filter_map(|r| match &r.repr {
                Repr::Object(vo) => Some((vo.function_name(), vo)),
                _ => None,
            })
            .collect();
        Stops { s, borrowed, needed: RefCell::default() }
    }

    pub(crate) fn before_calls(&self, sql: &Sql<'_>, rule: &str) -> String {
        Rewrite { stops: self, sql, claims: ClaimText::of(sql), schema: format!("{}.", self.s.definer_schema()) }.rule(rule, &Needs::new())
    }

    pub(crate) fn needed_by(&self, claims: &ClaimText, rule: &str) -> Needs {
        self.needs(claims, rule, BORROWS_FOLLOWED)
    }

    fn function<'t>(&self, atom: &'t str) -> Option<&'t str> {
        let call = atom.strip_prefix(self.s.definer_schema())?.strip_prefix('.')?;
        let (name, _) = call.split_once('(')?;
        wraps_whole(&call[name.len()..]).then_some(name)
    }

    fn needs_of_call(&self, name: &str, hops: usize) -> Needs {
        let Some(vo) = self.borrowed.get(name).filter(|_| hops > 0) else { return Needs::new() };
        if let Some(known) = self.needed.borrow().get(name) {
            return known.clone();
        }
        self.needed.borrow_mut().insert(name.to_owned(), Needs::new());
        let sql = Sql::new(self.s);
        let needs = self.borrowed_rule(&sql, vo).map_or_else(Needs::new, |rule| self.needs(&ClaimText::of(&sql), &rule, hops - 1));
        self.needed.borrow_mut().insert(name.to_owned(), needs.clone());
        needs
    }

    fn borrowed_rule(&self, sql: &Sql<'_>, vo: &ViaObject) -> Option<String> {
        let other = self.s.object_by_name(&vo.object)?;
        let virt = sql.virtual_levels().ok()?;
        match &vo.admits {
            Some(op) => sql.object_admission_for(other, op, &virt).ok(),
            None => sql.object_verb_predicate_for(other, &vo.verb, vo.op.as_deref().unwrap_or(""), &virt).ok(),
        }
    }

    fn needs(&self, claims: &ClaimText, rule: &str, hops: usize) -> Needs {
        match shape(rule) {
            Shape::Within(inner) => self.needs(claims, inner, hops),
            Shape::All(parts) => parts.into_iter().map(|p| self.needs(claims, p, hops)).fold(Needs::new(), both),
            Shape::Any(parts) => parts.into_iter().map(|p| self.needs(claims, p, hops)).reduce(|a, b| either(a, &b)).unwrap_or_default(),
            Shape::Atom(atom) => match claims.test(atom) {
                Some((key, value)) => Needs::from([(key.to_owned(), BTreeSet::from([value.to_owned()]))]),
                None => self.function(atom).map_or_else(Needs::new, |name| self.needs_of_call(name, hops)),
            },
        }
    }
}

#[derive(Debug)]
struct Rewrite<'r> {
    stops: &'r Stops<'r>,
    sql: &'r Sql<'r>,
    claims: ClaimText,
    schema: String,
}

impl Rewrite<'_> {
    fn rule(&self, rule: &str, known: &Needs) -> String {
        match shape(rule) {
            Shape::Atom(atom) => match self.asked_first(atom, known) {
                Some(first) => format!("({first} AND {atom})"),
                None => atom.to_owned(),
            },
            Shape::Within(inner) => format!("({})", self.rule(inner, known)),
            Shape::Any(arms) => arms.into_iter().map(|arm| self.rule(arm, known)).collect::<Vec<_>>().join(" OR "),
            Shape::All(parts) => self.all(rule, &parts, known),
        }
    }

    fn all(&self, rule: &str, parts: &[&str], known: &Needs) -> String {
        if !parts.iter().any(|p| p.contains(&self.schema)) {
            return rule.to_owned();
        }
        let (request, rest): (Vec<&str>, Vec<&str>) = parts.iter().copied().partition(|p| self.of_the_request(p));
        let known = request.iter().map(|p| self.stops.needs(&self.claims, p, 0)).fold(known.clone(), both);
        let mut first: Vec<String> = request.iter().map(|p| if wraps_whole(p) { format!("{p} IS TRUE") } else { format!("({p}) IS TRUE") }).collect();
        for asked in rest.iter().filter_map(|p| self.asked_first(p, &known)) {
            if !first.contains(&asked) {
                first.push(asked);
            }
        }
        let rest = rest.into_iter().map(|p| match shape(p) {
            Shape::Atom(atom) => atom.to_owned(),
            _ => self.rule(p, &known),
        });
        first.into_iter().chain(rest).collect::<Vec<_>>().join(" AND ")
    }

    fn of_the_request(&self, part: &str) -> bool {
        match shape(part) {
            Shape::Atom(atom) => self.claims.test(atom).is_some(),
            Shape::Within(inner) => self.of_the_request(inner),
            Shape::Any(parts) | Shape::All(parts) => parts.into_iter().all(|p| self.of_the_request(p)),
        }
    }

    fn asked_first(&self, atom: &str, known: &Needs) -> Option<String> {
        let mut needs = self.stops.needs_of_call(self.stops.function(atom)?, BORROWS_FOLLOWED);
        needs.retain(|key, values| known.get(key).is_none_or(|held| !held.is_subset(values)));
        let tests: Vec<String> = needs.iter().map(|(key, values)| format!("({}) IS TRUE", self.test(key, values))).collect();
        (!tests.is_empty()).then(|| tests.join(" AND "))
    }

    fn test(&self, key: &str, values: &BTreeSet<String>) -> String {
        let values: Vec<String> = values.iter().map(|v| quote_literal(v)).collect();
        match values.as_slice() {
            [only] => format!("{} = {only}", self.sql.claim(key)),
            many => format!("{} = ANY (ARRAY[{}])", self.sql.claim(key), many.join(", ")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_is_taken_apart_only_where_it_joins_conditions() {
        for (text, want) in [
            ("a OR (b AND c)", Shape::Any(vec!["a", "(b AND c)"])),
            ("a AND (b OR c)", Shape::All(vec!["a", "(b OR c)"])),
            ("(a AND b)", Shape::Within("a AND b")),
            ("(a) = (b)", Shape::Atom("(a) = (b)")),
            ("(a AND b) IS NOT TRUE", Shape::Atom("(a AND b) IS NOT TRUE")),
            ("(SELECT f(x) WHERE a AND b)", Shape::Atom("(SELECT f(x) WHERE a AND b)")),
            ("EXISTS (SELECT 1 FROM t WHERE a AND b)", Shape::Atom("EXISTS (SELECT 1 FROM t WHERE a AND b)")),
            ("CASE WHEN a AND b THEN c ELSE false END", Shape::Atom("CASE WHEN a AND b THEN c ELSE false END")),
            ("a = ' AND ' AND b", Shape::All(vec!["a = ' AND '", "b"])),
        ] {
            assert_eq!(shape(text), want, "{text}");
        }
    }

    #[test]
    fn what_both_sides_need_is_joined_and_what_one_side_needs_alone_is_dropped() {
        let needs = |of: &[(&str, &[&str])]| -> Needs { of.iter().map(|(k, vs)| ((*k).to_owned(), vs.iter().map(|v| (*v).to_owned()).collect())).collect() };
        let (one, other) = (needs(&[("act", &["a"]), ("desk", &["d"])]), needs(&[("act", &["b", "c"])]));
        assert_eq!(either(one.clone(), &other), needs(&[("act", &["a", "b", "c"])]));
        assert_eq!(both(other, one), needs(&[("act", &["a"]), ("desk", &["d"])]));
    }
}
