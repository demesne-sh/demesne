use crate::Sql;
use crate::write_reach::{split_top, wraps_whole};
use demesne_model::SpecExt;
use demesne_model::analysis::as_borrowed;
use demesne_runtime::quote_literal;
use demesne_syntax::{Repr, Spec, ViaObject};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const BORROWS_FOLLOWED: usize = 8;

pub(crate) type Needs = BTreeMap<String, BTreeSet<String>>;
pub(crate) type Settled = BTreeMap<String, String>;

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

/// Where a part of a text stands: its first byte and its length.
pub(crate) type Place = (usize, usize);

pub(crate) fn place(part: &str) -> Place {
    (part.as_ptr() as usize, part.len())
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

    pub(crate) fn test<'t>(&self, atom: &'t str) -> Option<(&'t str, &'t str)> {
        let (key, rest) = plain_literal(atom.strip_prefix(self.before.as_str())?)?;
        let (value, rest) = plain_literal(rest.strip_prefix(self.after.as_str())?.strip_prefix(" = ")?)?;
        rest.is_empty().then_some((key, value))
    }
}

impl ClaimText {
    pub(crate) fn in_a_column(table: &str, column: &str) -> Self {
        ClaimText { before: format!("({table}.{column} ->> "), after: ")".to_owned() }
    }

    pub(crate) fn of_a_variable(operator: &str, variable: &str) -> Self {
        ClaimText { before: format!("({variable} {operator} "), after: ")".to_owned() }
    }

    /// The claims read as JSON, as [`Sql::claim_object`] writes them.
    pub(crate) fn of_objects(sql: &Sql<'_>) -> Self {
        const KEY: &str = "demesne:key";
        let text = sql.claim_object(KEY);
        let (before, after) = text.split_once(&quote_literal(KEY)).unwrap_or((&text, ""));
        ClaimText { before: before.to_owned(), after: after.to_owned() }
    }

    pub(crate) fn of_key(&self, key: &str) -> String {
        format!("{}{}{}", self.before, quote_literal(key), self.after)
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

    /// Whether a condition is one call of the claims alone, or a column within the set one returns.
    pub(crate) fn asks_the_request_alone(&self, sql: &Sql<'_>, atom: &str) -> bool {
        self.rewrite(sql).asks_the_request_alone(atom)
    }

    pub(crate) fn before_calls(&self, sql: &Sql<'_>, rule: &str) -> String {
        self.rewrite(sql).rule(rule, &Known::default())
    }

    fn rewrite<'r>(&'r self, sql: &'r Sql<'r>) -> Rewrite<'r> {
        let claims = ClaimText::of(sql);
        let once = claims.before.starts_with("(SELECT ");
        Rewrite { stops: self, sql, claims, once, schema: format!("{}.", self.s.definer_schema()), costs: RefCell::default() }
    }

    /// The columns the conditions hold equal to a claim, by name.
    pub(crate) fn columns_of(&self, sql: &Sql<'_>, parts: &[&str], columns: &mut BTreeMap<String, String>) {
        let rewrite = self.rewrite(sql);
        for part in parts {
            rewrite.columns_of_the_request(part, columns);
        }
    }

    /// Takes a way in apart into the calls asked once a statement, each written so beside the call as it stood, and the
    /// conditions left.
    pub(crate) fn settled<'t>(&self, sql: &Sql<'_>, way: &'t str, columns: &BTreeMap<String, String>) -> (Settled, Vec<&'t str>) {
        let mut parts = Vec::new();
        joined(way, &mut parts);
        let rewrite = self.rewrite(sql);
        let mut known = Known { columns: columns.clone(), ..Known::default() };
        for part in &parts {
            rewrite.columns_of_the_request(part, &mut known.columns);
        }
        let (mut settled, mut rest) = (Settled::new(), Vec::new());
        for part in parts {
            let asked = rewrite.asked_once(part, &known);
            if rewrite.once && rewrite.asks_the_request_alone(&asked) {
                settled.insert(asked, part.to_owned());
            } else {
                rest.push(part);
            }
        }
        (settled, rest)
    }

    /// The settled calls as one condition, each after the tests of the claims that every way through it needs, but for what
    /// is `known` of them already.
    pub(crate) fn asked_after_their_needs(&self, sql: &Sql<'_>, settled: &Settled, known: &Needs) -> String {
        let rewrite = self.rewrite(sql);
        let mut asked: Vec<String> = settled.values().filter_map(|call| rewrite.asked_first(call, known)).collect();
        asked.dedup();
        asked.into_iter().chain(settled.keys().cloned()).collect::<Vec<_>>().join(" AND ")
    }

    /// As [`Self::needed_by`], keeping what each part of the rule needs, for a caller who goes on to ask it of the parts. What is
    /// kept is of one rule's text, by where the part stands in it.
    pub(crate) fn needed_by_each(&self, claims: &ClaimText, rule: &str, kept: &mut HashMap<Place, Needs>) -> Needs {
        if let Some(known) = kept.get(&place(rule)) {
            return known.clone();
        }
        let needs = match shape(rule) {
            Shape::Within(inner) => self.needed_by_each(claims, inner, kept),
            Shape::All(parts) => parts.into_iter().map(|p| self.needed_by_each(claims, p, kept)).fold(Needs::new(), both),
            Shape::Any(parts) => parts.into_iter().map(|p| self.needed_by_each(claims, p, kept)).reduce(|a, b| either(a, &b)).unwrap_or_default(),
            Shape::Atom(atom) => self.needed_by(claims, atom),
        };
        kept.insert(place(rule), needs.clone());
        needs
    }

    pub(crate) fn needed_by(&self, claims: &ClaimText, rule: &str) -> Needs {
        self.needs(claims, rule, BORROWS_FOLLOWED)
    }

    fn function<'t>(&self, atom: &'t str) -> Option<&'t str> {
        self.call(atom).map(|(name, _)| name)
    }

    fn call<'t>(&self, atom: &'t str) -> Option<(&'t str, &'t str)> {
        let call = atom.strip_prefix(self.s.definer_schema())?.strip_prefix('.')?;
        let (name, _) = call.split_once('(')?;
        let args = &call[name.len()..];
        wraps_whole(args).then(|| (name, &args[1..args.len() - 1]))
    }

    fn names_a_purpose(&self, key: &str) -> bool {
        key != "kind" && !self.s.levels().iter().any(|l| l.claim_key() == key) && !self.s.subjects.iter().any(|sub| sub.identifies() == key)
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
        let other = &*as_borrowed(self.s.object_by_name(&vo.object)?, vo);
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

fn ways_in<'t>(way: &'t str, each: &mut Vec<&'t str>) {
    let mut inner = way;
    while let Shape::Within(within) = shape(inner) {
        inner = within;
    }
    match shape(inner) {
        Shape::Any(ways) => {
            for way in ways {
                ways_in(way, each);
            }
        }
        Shape::All(_) | Shape::Within(_) | Shape::Atom(_) => each.push(way),
    }
}

fn joined<'t>(way: &'t str, parts: &mut Vec<&'t str>) {
    match shape(way) {
        Shape::All(all) => all.into_iter().for_each(|part| joined(part, parts)),
        Shape::Within(inner) if stands_without_brackets(inner) => joined(inner, parts),
        Shape::Within(_) | Shape::Any(_) | Shape::Atom(_) => parts.push(way),
    }
}

/// Whether a text means the same beside an ` AND ` without its brackets: not an `or`, nor a text with a `CASE` outside any
/// brackets, whose own words `shape` doesn't take apart.
fn stands_without_brackets(inner: &str) -> bool {
    !matches!(shape(inner), Shape::Any(_)) && split_top(inner, "CASE ").len() == 1
}

fn is_column(s: &str) -> bool {
    !s.is_empty() && s.split('.').count() <= 2 && s.split('.').all(|part| part.chars().all(|c| c.is_alphanumeric() || c == '_') && !part.is_empty())
}

fn unqualified(column: &str) -> &str {
    column.rsplit('.').next().unwrap_or(column)
}

/// What a condition costs a row it is asked of, the least first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Cost {
    Plain,
    OnePurpose,
    OnceAStatement,
    EachRow,
}

#[derive(Debug, Clone, Default)]
struct Known {
    needs: Needs,
    columns: BTreeMap<String, String>,
}

#[derive(Debug)]
struct Rewrite<'r> {
    stops: &'r Stops<'r>,
    sql: &'r Sql<'r>,
    claims: ClaimText,
    once: bool,
    schema: String,
    costs: RefCell<HashMap<String, Cost>>,
}

impl Rewrite<'_> {
    fn rule(&self, rule: &str, known: &Known) -> String {
        match shape(rule) {
            Shape::Atom(atom) => {
                let asked = self.asked_once(atom, known);
                match self.asked_first(atom, &known.needs) {
                    Some(first) => format!("({first} AND {asked})"),
                    None => asked,
                }
            }
            Shape::Within(inner) => format!("({})", self.rule(inner, known)),
            Shape::Any(arms) => self.any(arms, known),
            Shape::All(parts) => self.all(rule, &parts, known),
        }
    }

    /// The ways in, the cheapest first: across those a way in lists itself, where one asked once a statement would else follow one asked of each row.
    fn any(&self, arms: Vec<&str>, known: &Known) -> String {
        let arms = self.cheapest_first(arms);
        let mut each = Vec::new();
        for arm in &arms {
            ways_in(arm, &mut each);
        }
        let late = each.iter().skip_while(|way| self.cost(way) != Cost::EachRow).any(|way| self.cost(way) == Cost::OnceAStatement);
        let asked = if late { self.cheapest_first(each) } else { arms };
        asked.into_iter().map(|arm| self.rule(arm, known)).collect::<Vec<_>>().join(" OR ")
    }

    fn cost(&self, part: &str) -> Cost {
        if let Some(known) = self.costs.borrow().get(part) {
            return *known;
        }
        let cost = self.cost_of(part);
        self.costs.borrow_mut().insert(part.to_owned(), cost);
        cost
    }

    fn cost_of(&self, part: &str) -> Cost {
        let whole = match shape(part) {
            Shape::Within(inner) => return self.cost(inner),
            Shape::Any(parts) | Shape::All(parts) => parts.into_iter().map(|p| self.cost(p)).max().unwrap_or(Cost::EachRow),
            Shape::Atom(atom) if self.is_plain(atom) => Cost::Plain,
            Shape::Atom(atom) if self.asks_the_request_alone(atom) && !self.casts_a_claim(atom) => Cost::OnceAStatement,
            Shape::Atom(_) => Cost::EachRow,
        };
        let purpose = || self.stops.needs(&self.claims, part, BORROWS_FOLLOWED).keys().any(|key| self.stops.names_a_purpose(key));
        if whole != Cost::Plain && purpose() { Cost::OnePurpose } else { whole }
    }

    /// Whether the test reads the row and the claims alone and can't raise an error, as a cast of a claim could.
    fn is_plain(&self, atom: &str) -> bool {
        let read = self.claims.read_as(&ClaimText::in_a_column("c", "c"), atom);
        !["SELECT ", "::", self.schema.as_str()].iter().any(|s| read.contains(s))
    }

    /// Whether the test turns a claim into another type than text, which raises an error for a claim that isn't one.
    fn casts_a_claim(&self, atom: &str) -> bool {
        let read = self.claims.read_as(&ClaimText::in_a_column("c", "c"), atom);
        read.split("::").skip(1).any(|cast| !cast.starts_with("text"))
    }

    fn asks_the_request_alone(&self, atom: &str) -> bool {
        let set = atom.split_once(" IN ").filter(|(column, _)| is_column(column)).map_or(atom, |(_, set)| set);
        let Some(call) = set.strip_prefix("(SELECT ").and_then(|s| s.strip_suffix(')')) else { return false };
        self.stops.call(call).is_some_and(|(_, args)| split_top(args, ", ").into_iter().all(|arg| self.is_settled(arg)))
    }

    fn is_settled(&self, arg: &str) -> bool {
        arg == "NULL" || self.is_a_claim(arg) || plain_literal(arg).is_some_and(|(_, rest)| rest.is_empty())
    }

    fn cheapest_first<'t>(&self, mut parts: Vec<&'t str>) -> Vec<&'t str> {
        if parts.iter().any(|part| part.contains(&self.schema)) {
            parts.sort_by_cached_key(|part| self.cost(part));
        }
        parts
    }

    fn all(&self, rule: &str, parts: &[&str], known: &Known) -> String {
        if !parts.iter().any(|p| p.contains(&self.schema)) {
            return rule.to_owned();
        }
        let (request, rest): (Vec<&str>, Vec<&str>) = parts.iter().copied().partition(|p| self.of_the_request(p));
        let mut known = known.clone();
        known.needs = request.iter().map(|p| self.stops.needs(&self.claims, p, 0)).fold(known.needs, both);
        if self.once {
            for p in &rest {
                self.columns_of_the_request(p, &mut known.columns);
            }
        }
        let mut first: Vec<String> = request.iter().map(|p| if wraps_whole(p) { format!("{p} IS TRUE") } else { format!("({p}) IS TRUE") }).collect();
        for asked in rest.iter().filter_map(|p| self.asked_first(p, &known.needs)) {
            if !first.contains(&asked) {
                first.push(asked);
            }
        }
        let (plain, asked): (Vec<&str>, Vec<&str>) = rest.into_iter().partition(|p| self.cost(p) == Cost::Plain);
        let rest = plain.into_iter().chain(asked).map(|p| match shape(p) {
            Shape::Atom(atom) => self.asked_once(atom, &known),
            _ => self.rule(p, &known),
        });
        first.into_iter().chain(rest).collect::<Vec<_>>().join(" AND ")
    }

    fn columns_of_the_request(&self, part: &str, columns: &mut BTreeMap<String, String>) {
        match shape(part) {
            Shape::Atom(atom) => {
                if let Some((column, claim)) = atom.split_once(" = ")
                    && is_column(column)
                    && self.is_a_claim(claim)
                {
                    columns.insert(unqualified(column).to_owned(), claim.to_owned());
                }
            }
            Shape::Within(inner) => self.columns_of_the_request(inner, columns),
            Shape::All(parts) => parts.into_iter().for_each(|p| self.columns_of_the_request(p, columns)),
            Shape::Any(_) => {}
        }
    }

    fn is_a_claim(&self, s: &str) -> bool {
        let key = s.strip_prefix(self.claims.before.as_str()).and_then(plain_literal);
        let cast = key.and_then(|(_, rest)| rest.strip_prefix(self.claims.after.as_str()));
        cast.is_some_and(|cast| cast.is_empty() || cast.strip_prefix("::").is_some_and(is_column))
    }

    fn asked_once(&self, atom: &str, known: &Known) -> String {
        Self::probe_of_the_request(atom, known)
            .or_else(|| self.call_of_the_request(atom, known))
            .map_or_else(|| atom.to_owned(), |asked| format!("(SELECT {asked})"))
    }

    fn probe_of_the_request(atom: &str, known: &Known) -> Option<String> {
        let (probe, column) = atom.strip_prefix("EXISTS (SELECT 1 FROM ")?.strip_suffix(')')?.split_once(" = ")?;
        let (table, key) = probe.split_once(" hop WHERE hop.")?;
        let claim = known.columns.get(unqualified(column)).filter(|_| is_column(table) && is_column(key) && is_column(column))?;
        Some(format!("EXISTS (SELECT 1 FROM {probe} = {claim})"))
    }

    fn call_of_the_request(&self, atom: &str, known: &Known) -> Option<String> {
        let (name, args) = self.stops.call(atom).filter(|(name, _)| self.stops.s.external_by_name(name).is_none())?;
        let mut from_the_row = false;
        let settled = split_top(args, ", ").into_iter().map(|arg| {
            if is_column(arg) && arg != "NULL" {
                from_the_row = true;
                return known.columns.get(unqualified(arg)).cloned();
            }
            self.is_settled(arg).then(|| arg.to_owned())
        });
        let settled = settled.collect::<Option<Vec<_>>>()?.join(", ");
        from_the_row.then(|| format!("{}{name}({settled})", self.schema))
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
    fn a_part_keeps_the_brackets_it_needs_beside_an_and() {
        for (way, want) in [
            ("(a AND (b)) AND ((c AND d))", vec!["a", "b", "c", "d"]),
            ("(a OR b) AND c", vec!["(a OR b)", "c"]),
            ("(a OR CASE WHEN x THEN y ELSE false END) AND c", vec!["(a OR CASE WHEN x THEN y ELSE false END)", "c"]),
            ("((a OR CASE WHEN x THEN y ELSE false END)) AND c", vec!["(a OR CASE WHEN x THEN y ELSE false END)", "c"]),
            ("(CASE WHEN x THEN y ELSE false END OR a) AND c", vec!["(CASE WHEN x THEN y ELSE false END OR a)", "c"]),
            ("(a AND CASE WHEN x THEN y ELSE false END) AND c", vec!["(a AND CASE WHEN x THEN y ELSE false END)", "c"]),
        ] {
            let mut parts = Vec::new();
            joined(way, &mut parts);
            assert_eq!(parts, want, "{way}");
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
