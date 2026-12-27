use crate::Proof;
use crate::rls::scan_definers;
use crate::{Execute, GenFn, Sql};
use demesne_gocompat::quote;
use demesne_model::SpecExt;
use demesne_runtime::quote_literal;
use demesne_syntax::{ClaimProof, Finding, Object, Perm, PermNode, Repr, Spec, ViaObject};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn function(s: &Spec, p: &ClaimProof) -> String {
    format!("{}.{}", s.definer_schema(), p.borrow().function_name())
}

fn asked(s: &Spec, p: &ClaimProof) -> String {
    format!("(SELECT {}(", function(s, p))
}

const NAME_BYTES: usize = 63;

/// The names a spec gives its generated functions itself.
pub(crate) fn chosen_names(o: &Object) -> impl Iterator<Item = &str> {
    let exports = o.exports.iter().map(|e| e.name.as_str());
    let probes = o.probes.iter().map(|p| p.name.as_str());
    let nearests = o.nearests.iter().map(|n| n.name.as_str());
    let checks = o.point_checks.iter().map(|c| c.name.as_str());
    let elements = o.elements.iter().map(|e| e.name.as_str());
    exports.chain(probes).chain(nearests).chain(checks).chain(elements).chain(o.projections.iter().map(|p| p.name.as_str()))
}

/// What marks a test that takes the claim's word, so the check can tell it from one that only saves a call.
fn word(s: &Spec, p: &ClaimProof) -> String {
    format!("/* {} is not asked here */", function(s, p))
}

/// The function that answers a borrow where a `not` turns the answer round: it takes a proven claim's word.
pub(crate) fn twin_of(function: &str) -> String {
    format!("{function}_upper")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Turn {
    Times(usize),
    ByTheRow(String),
    RequiredRow(String),
    BarredRow(String),
    /// The text compares or tests the part in a way that tells no side.
    Untold,
}

/// A part of a statement, and how what stands around it turns its truth round.
struct Part {
    open: usize,
    close: usize,
    turn: Turn,
}

const COMPARES: [&str; 9] = ["IS DISTINCT", "IS NOT DISTINCT", "IS NULL", "IS UNKNOWN", "IS NOT UNKNOWN", "=", "<", ">", "!="];
const COMPARED: [&str; 8] = ["DISTINCT FROM", " =", " <", " >", "<=", ">=", "<>", "!="];

/// The row whose own column says which way round a part is wanted: it must hold where the column is so, and else must not.
fn compared_with(after: &str) -> Option<String> {
    let (rest, sign) = [("IS DISTINCT FROM (", " = "), ("IS NOT DISTINCT FROM (", " <> ")].iter().find_map(|(w, sign)| Some((after.strip_prefix(w)?, sign)))?;
    let row = &rest[..rest.find(')')?];
    (row.matches(" = ").count() + row.matches(" <> ").count() == 1 && row.contains(sign)).then(|| row.replacen(" <> ", " = ", 1))
}

/// Whether the text ends by comparing what comes next. `= ANY` doesn't: one more answer there only lets more in.
fn compares_the_next(before: &str) -> bool {
    let compares = |text: &str| COMPARED.iter().any(|w| text.ends_with(w));
    match (before.strip_suffix(" ALL"), before.strip_suffix(" ANY")) {
        (Some(all), _) => compares(all),
        (_, Some(any)) => compares(any) && !any.ends_with(" ="),
        _ => compares(before) || before.ends_with("@>"),
    }
}

/// Whether a `NOT` stands ahead of what an `IN` or an `= ANY` looks for in the next bracket: `NOT x IN (…)`.
fn turned_before_its_operand(before: &str, bare: &str, parts: &[Part]) -> bool {
    let Some(operand) = [" NOT IN", " IN", " = ANY"].iter().find_map(|w| before.strip_suffix(w)) else { return false };
    let operand = &bare[..operand.len()];
    let (mut at, mut after_an_and) = (operand.len(), false);
    while let Some(start) = operand[..at].rfind([' ', '\n', '(', ')']) {
        match (operand.as_bytes()[start], &operand[start + 1..at]) {
            (_, "BETWEEN") if after_an_and => after_an_and = false,
            (_, "NOT" | "END") => return !after_an_and,
            (_, "AND") if !after_an_and => after_an_and = true,
            (_, "AND" | "OR" | "WHERE" | "WHEN" | "THEN" | "ELSE" | "RETURN" | "SELECT") | (b'(', _) => return false,
            _ => {}
        }
        at = match parts.iter().find(|p| p.close == start) {
            Some(bracket) => bracket.open,
            None if operand.as_bytes()[start] == b')' => return true,
            None => start,
        };
    }
    !after_an_and && &operand[..at] == "NOT"
}

/// The text with each character inside a literal made `_`, so that every other one keeps its place.
fn without_literals(sql: &str) -> String {
    let mut quoted = false;
    let kept = |c: char| {
        quoted ^= c == '\'';
        if quoted && c != '\'' { "_".repeat(c.len_utf8()) } else { c.to_string() }
    };
    sql.chars().map(kept).collect()
}

fn turn_of(sql: &str, bare: &str, (open, close): (usize, usize), parts: &[Part]) -> Turn {
    let (before, after) = (sql[..open].trim_end(), sql[close + 1..].trim_start());
    if let Some(row) = compared_with(after) {
        return Turn::ByTheRow(row);
    }
    if COMPARES.iter().any(|w| after.starts_with(w)) || compares_the_next(before) || turned_before_its_operand(before, bare, parts) {
        return Turn::Untold;
    }
    if let Some(row) = before.strip_suffix(" THEN").and_then(|b| b.rsplit_once("CASE WHEN ")).map(|(_, row)| row).filter(|row| !row.contains(" WHEN ")) {
        return Turn::RequiredRow(row.to_owned());
    }
    if let Some(earlier) = before.strip_suffix(" ELSE").filter(|b| b.ends_with(')'))
        && let Some(Turn::RequiredRow(row)) = parts.iter().find(|p| p.close + 1 == earlier.len()).map(|p| &p.turn)
    {
        return Turn::BarredRow(row.clone());
    }
    let kept = before.strip_suffix("EXISTS").map_or(before, str::trim_end);
    let by_a_not = kept.ends_with("NOT IN") || kept.ends_with("NOT");
    let by_a_test = after.starts_with("IS NOT TRUE") || after.starts_with("IS FALSE");
    Turn::Times(usize::from(by_a_not) + usize::from(by_a_test))
}

/// What a `CASE` of one condition does to its truth, by what follows its `THEN`: told where one of the two answers is fixed.
fn turn_of_a_case(rest: &str) -> Turn {
    let (mut depth, mut quoted, mut cases, mut other) = (0usize, false, 0usize, None);
    for (i, c) in rest.bytes().enumerate() {
        match c {
            b'\'' => quoted = !quoted,
            _ if quoted => {}
            b'(' => depth += 1,
            b')' if depth == 0 => break,
            b')' => depth -= 1,
            _ if depth > 0 => {}
            b'C' if word_at(rest, i, "CASE") => cases += 1,
            b'W' if cases == 0 && word_at(rest, i, "WHEN") => return Turn::Untold,
            b'E' if cases == 0 && word_at(rest, i, "ELSE") => other = Some(i),
            b'E' if word_at(rest, i, "END") && cases > 0 => cases -= 1,
            b'E' if word_at(rest, i, "END") => {
                let Some(at) = other else { return Turn::Untold };
                return match (rest[..at].trim(), rest[at + 4..i].trim()) {
                    (_, "false") | ("true", _) => Turn::Times(0),
                    ("false", _) | (_, "true") => Turn::Times(1),
                    _ => Turn::Untold,
                };
            }
            _ => {}
        }
    }
    Turn::Untold
}

/// What an `IF` does to its condition's truth, by how the function goes on where the condition is met.
fn turn_of_an_if(then: &str) -> Turn {
    let left = then.trim_start().strip_prefix("RETURN").and_then(|r| r.split(';').next()).map(|r| r.trim().to_ascii_lowercase());
    match left.as_deref() {
        Some("true") => Turn::Times(0),
        Some("" | "false" | "null") => Turn::Times(1),
        _ => Turn::Untold,
    }
}

/// Whether the word starts at `at`, as a word of its own.
fn word_at(sql: &str, at: usize, word: &str) -> bool {
    let part_of_a_name = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    sql.as_bytes()[at..].starts_with(word.as_bytes())
        && !part_of_a_name(at.checked_sub(1).and_then(|i| sql.as_bytes().get(i)))
        && !part_of_a_name(sql.as_bytes().get(at + word.len()))
}

/// What is open at a place in a statement.
enum Open {
    Bracket(usize),
    If(usize),
    Case { at: usize, alone: bool, asked: Option<usize> },
    Except { at: usize, alone: bool },
    Block,
}

/// Notes the condition a `WHEN` starts, and whether it is the only one its `CASE` has had, with nothing before it.
fn asks_a_condition(opened: &mut [Open], sql: &str, when: usize) {
    if let Some(Open::Case { at, alone, asked }) = opened.last_mut() {
        *alone = sql[*at + "CASE".len()..when].trim().is_empty();
        *asked = Some(when);
    }
}

/// What starts and doesn't end before `close` tells no side for anything in it.
fn never_closed(opened: &Open, close: usize) -> Option<Part> {
    match *opened {
        Open::Bracket(open) | Open::If(open) | Open::Case { at: open, .. } | Open::Except { at: open, .. } => Some(Part { open, close, turn: Turn::Untold }),
        Open::Block => None,
    }
}

/// The parts of a statement: its brackets, each `CASE` and each condition in one, the condition of an `IF`, and what an `EXCEPT` takes away.
fn parts_of(sql: &str) -> Vec<Part> {
    let bare = without_literals(sql);
    let (mut opened, mut quoted, mut out) = (Vec::new(), false, Vec::new());
    let taken_away = |opened: &mut Vec<Open>, out: &mut Vec<Part>, close: usize| {
        if let Some(&Open::Except { at, alone }) = opened.last() {
            opened.pop();
            out.push(Part { open: at, close, turn: if alone { Turn::Times(1) } else { Turn::Untold } });
        }
    };
    for (i, c) in sql.bytes().enumerate() {
        let word = |w: &str| word_at(sql, i, w);
        let ended = || sql[..i].ends_with("END ");
        match c {
            b'\'' => quoted = !quoted,
            _ if quoted => {}
            b'(' => opened.push(Open::Bracket(i)),
            b')' => {
                taken_away(&mut opened, &mut out, i);
                let inside = opened.iter().rposition(|o| matches!(o, Open::Bracket(_))).map_or(0, |bracket| bracket + 1);
                out.extend(opened.drain(inside..).filter_map(|o| never_closed(&o, i)));
                if let Some(Open::Bracket(open)) = opened.pop() {
                    out.push(Part { open, close: i, turn: turn_of(sql, &bare, (open, i), &out) });
                }
            }
            b';' => taken_away(&mut opened, &mut out, i),
            b'B' if word("BEGIN") => opened.push(Open::Block),
            b'C' if word("CASE") && !ended() => opened.push(Open::Case { at: i, alone: true, asked: None }),
            b'W' if word("WHEN") => asks_a_condition(&mut opened, sql, i),
            b'I' | b'E' if (word("IF") || word("ELSIF")) && !ended() => opened.push(Open::If(i)),
            b'T' if word("THEN") => match opened.last_mut() {
                Some(Open::Case { alone, asked, .. }) => {
                    let turn = if *alone { turn_of_a_case(&sql[i + 4..]) } else { Turn::Untold };
                    out.extend(asked.take().map(|open| Part { open, close: i, turn }));
                }
                Some(&mut Open::If(open)) => {
                    opened.pop();
                    out.push(Part { open, close: i, turn: turn_of_an_if(&sql[i + 4..]) });
                }
                _ => {}
            },
            b'E' if word("EXCEPT") => {
                taken_away(&mut opened, &mut out, i);
                opened.push(Open::Except { at: i, alone: true });
            }
            b'U' | b'I' if word("UNION") || word("INTERSECT") => {
                if let Some(Open::Except { alone, .. }) = opened.last_mut() {
                    *alone = false;
                }
            }
            b'E' if word("END") && !["END IF", "END LOOP"].iter().any(|w| sql[i..].starts_with(w)) => match opened.last() {
                Some(&Open::Case { at, .. }) => {
                    opened.pop();
                    out.push(Part { open: at, close: i + 2, turn: turn_of(sql, &bare, (at, i + 2), &out) });
                }
                Some(Open::Block) => {
                    opened.pop();
                }
                _ => {}
            },
            _ => {}
        }
    }
    taken_away(&mut opened, &mut out, sql.len());
    out.extend(opened.iter().filter_map(|o| never_closed(o, sql.len())));
    out.sort_by_key(|p| p.open);
    out
}

/// Which side of a rule a place in it stands on: what holds there admits, or keeps out. `None` where the text doesn't say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Side {
    Admits,
    KeepsOut,
}

impl Side {
    fn turned(self, times: usize) -> Self {
        match (self, times % 2) {
            (side, 0) => side,
            (Side::Admits, _) => Side::KeepsOut,
            (Side::KeepsOut, _) => Side::Admits,
        }
    }
}

fn side_at<'p>(parts: &'p [Part], at: usize, own: Option<&'p Turn>) -> Option<Side> {
    let (mut side, mut awaited) = (Side::Admits, None);
    for turn in parts.iter().filter(|p| p.open <= at && at < p.close).map(|p| &p.turn).chain(own) {
        match turn {
            Turn::Times(times) => side = side.turned(*times),
            Turn::ByTheRow(row) => awaited = Some(row),
            Turn::RequiredRow(row) if awaited == Some(row) => (side, awaited) = (side.turned(1), None),
            Turn::BarredRow(row) if awaited == Some(row) => awaited = None,
            Turn::RequiredRow(_) | Turn::BarredRow(_) => {}
            Turn::Untold => return None,
        }
    }
    awaited.is_none().then_some(side)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Reading {
    AsksTheProof,
    TakesItsWord,
    Calls(String),
}

/// A place in a text that reads the proven claim, itself or through a function.
struct Place {
    side: Option<Side>,
    reads: Reading,
}

struct Texts {
    policies: Vec<(String, String)>,
    functions: BTreeMap<String, String>,
}

/// Whether the function bounds a rule from above and something asks it, so its callers' places are what counts.
fn answers_its_callers(name: &str, called: &BTreeSet<String>) -> bool {
    name.contains("_upper") && called.contains(name)
}

impl Texts {
    fn all(&self) -> impl Iterator<Item = (&str, &str)> {
        self.policies.iter().map(|(n, t)| (n.as_str(), t.as_str())).chain(self.functions.iter().map(|(n, t)| (n.as_str(), t.as_str())))
    }

    /// The way from a function to one whose text reads the claim, by the calls between them.
    fn way_to(&self, from: &str, schema: &str, reads: impl Fn(&str) -> bool) -> Option<String> {
        let (mut seen, mut next) = (BTreeSet::from([from.to_owned()]), VecDeque::from([vec![from.to_owned()]]));
        while let Some(way) = next.pop_front() {
            let Some(text) = way.last().and_then(|at| self.functions.get(at)) else { continue };
            if reads(text) {
                return Some(way.join(" -> "));
            }
            for called in scan_definers(text, schema).into_iter().filter(|name| seen.insert(name.clone())) {
                next.push_back(way.iter().cloned().chain([called]).collect());
            }
        }
        None
    }

    fn called(&self, schema: &str) -> BTreeSet<String> {
        self.all().flat_map(|(site, text)| scan_definers(text, schema).into_iter().filter(move |name| name != site)).collect()
    }
}

/// How the text of one proof's readings looks.
struct Proven {
    asked: Vec<String>,
    word: Vec<String>,
}

impl Proven {
    fn read_in(&self, text: &str) -> bool {
        self.asked.iter().chain(&self.word).any(|w| text.contains(w))
    }

    fn places(&self, text: &str, schema: &str) -> Vec<Place> {
        let (parts, bare) = (parts_of(text), without_literals(text));
        let at = |found: &[String], reads: &Reading| -> Vec<Place> {
            found
                .iter()
                .flat_map(|found| text.match_indices(found.as_str()))
                .map(|(at, _)| Place { side: side_at(&parts, at, None), reads: reads.clone() })
                .collect()
        };
        let mut out = at(&self.asked, &Reading::AsksTheProof);
        out.extend(at(&self.word, &Reading::TakesItsWord));
        for name in scan_definers(text, schema).into_iter().collect::<BTreeSet<_>>() {
            for (at, _) in text.match_indices(&format!("{name}(")) {
                let arguments = parts.iter().find(|p| p.open == at + name.len()).map(|p| p.close);
                let side = arguments.and_then(|close| side_at(&parts, at, Some(&turn_of(text, &bare, (at, close), &parts))));
                out.push(Place { side, reads: Reading::Calls(name.clone()) });
            }
        }
        out
    }
}

/// Why a text can't be asked on a side: what it reads there, itself or through the function named.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fault {
    AsksTheProof,
    TakesItsWord,
    Untold(Option<String>),
    Through(String, Side),
}

type Faults = BTreeMap<(String, Side), Fault>;

fn fault_of(places: &[Place], base: Side, faults: &Faults) -> Option<Fault> {
    let turns = usize::from(base == Side::KeepsOut);
    places.iter().find_map(|place| {
        let side = place.side.map(|side| side.turned(turns));
        match (&place.reads, side) {
            (Reading::AsksTheProof, Some(Side::KeepsOut)) => Some(Fault::AsksTheProof),
            (Reading::TakesItsWord, Some(Side::Admits)) => Some(Fault::TakesItsWord),
            (Reading::AsksTheProof | Reading::TakesItsWord, None) => Some(Fault::Untold(None)),
            (Reading::Calls(name), Some(side)) => faults.contains_key(&(name.clone(), side)).then(|| Fault::Through(name.clone(), side)),
            (Reading::Calls(name), None) => {
                [Side::Admits, Side::KeepsOut].into_iter().find(|side| faults.contains_key(&(name.clone(), *side))).map(|_| Fault::Untold(Some(name.clone())))
            }
            _ => None,
        }
    })
}

/// Each function that can't be asked on a side. A fault only ever names one found before it, so the way to its cause ends.
fn faults(places: &BTreeMap<&str, Vec<Place>>) -> Faults {
    let mut out = Faults::new();
    let keys: Vec<(&str, Side)> = places.keys().flat_map(|name| [(*name, Side::Admits), (*name, Side::KeepsOut)]).collect();
    loop {
        let before = out.len();
        for (name, side) in &keys {
            let key = ((*name).to_owned(), *side);
            if out.contains_key(&key) {
                continue;
            }
            if let Some(fault) = fault_of(&places[name], *side, &out) {
                out.insert(key, fault);
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

fn told(fault: &Fault, faults: &Faults) -> String {
    let (mut cause, mut steps) = (fault, Vec::new());
    while let Fault::Through(name, side) = cause {
        steps.push(name.as_str());
        let Some(next) = faults.get(&(name.clone(), *side)) else { break };
        cause = next;
    }
    let through = if steps.is_empty() { String::new() } else { format!(", through {}", steps.join(" -> ")) };
    match cause {
        Fault::TakesItsWord => format!("takes the claim's word{through} where that lets a caller in, and no proof is asked"),
        Fault::Untold(call) => {
            let by = call.as_ref().map_or_else(String::new, |name| format!(" by a call of {name}"));
            format!("reads it{through}{by} where the text doesn't say which side of a `not` it is on")
        }
        Fault::AsksTheProof | Fault::Through(..) => {
            format!("reads it under a `not`{through}: whoever fails the proof would be let in there. Say the rule without the `not`")
        }
    }
}

/// The rules a borrow asks of the object it is over.
fn rules_borrowed<'o>(obj: &'o Object, vo: &'o ViaObject) -> impl Iterator<Item = &'o PermNode> {
    let own = obj.perms.iter().filter(|pm| vo.admits.is_none() && pm.verb == vo.verb);
    let command = vo.admits.as_deref().or(vo.op.as_deref()).or_else(|| own.clone().next().map(Perm::maps)).unwrap_or_default();
    let mapped = obj.perms.iter().filter(move |pm| vo.admits.is_some() && pm.maps() == command);
    let arms = obj.admits.iter().filter(move |a| a.ops.iter().any(|op| op == command)).map(|a| &a.tree);
    let lent = obj.marker_lends_for(command).flat_map(|lend| obj.perms.iter().filter(|pm| pm.verb == lend.verb));
    own.chain(mapped).chain(lent).map(|pm| &pm.tree).chain(arms).chain(obj.requires.iter().map(|r| &r.tree))
}

impl Sql<'_> {
    /// The SQL that tests claim `key` for `value`, and for its proof where the spec declares one.
    pub(crate) fn claim_is(&self, key: &str, value: &str) -> String {
        let test = format!("{} = {}", self.claim(key), quote_literal(value));
        match self.s.proofs.iter().find(|p| p.claim == key && p.value == value) {
            Some(p) if self.keeps_out_here() => format!("({} {test})", word(self.s, p)),
            Some(p) => format!("({test} AND {}{})))", asked(self.s, p), self.id_claim(&p.at)),
            None => test,
        }
    }

    /// Whether a borrow's rule reads a proven claim, so a `not` around it needs the twin that takes the claim's word.
    ///
    /// The check of the whole text refuses what this overlooks.
    fn takes_the_claims_word(&self, vo: &ViaObject) -> bool {
        !self.s.proofs.is_empty() && self.reads_a_proven_claim(vo, &mut BTreeSet::new())
    }

    fn reads_a_proven_claim(&self, vo: &ViaObject, seen: &mut BTreeSet<String>) -> bool {
        let proven = |key: &str, value: &str| self.s.proofs.iter().any(|p| p.claim == key && p.value == value);
        let Some(obj) = self.s.object_by_name(&vo.object).filter(|_| seen.insert(vo.function_name())) else { return false };
        if self.s.grants.iter().any(|g| obj.scoped.contains(&g.level) && proven(g.claim_key(), g.claim_value())) {
            return true;
        }
        rules_borrowed(obj, vo).flat_map(PermNode::leaves_deep).any(|t| {
            proven(t.claim_key(), t.claim_val())
                || obj.relations.iter().filter(|r| r.name == t.ident()).any(|r| match &r.repr {
                    Repr::Object(next) => self.reads_a_proven_claim(next, seen),
                    _ => false,
                })
        })
    }

    /// Whether a borrow under a `not` is asked of a function of its own: its rule reads a proven claim, or follows a chain, itself
    /// or through what it borrows in turn, so the two sides of a `not` differ.
    pub(crate) fn needs_a_twin(&self, vo: &ViaObject) -> bool {
        self.takes_the_claims_word(vo) || self.follows_a_chain(vo, &mut BTreeSet::new()) || self.has_a_second(vo, &mut BTreeSet::new())
    }

    fn has_a_second(&self, vo: &ViaObject, seen: &mut BTreeSet<String>) -> bool {
        if self.s.barred.is_empty() {
            return false;
        }
        let Some(obj) = self.s.object_by_name(&vo.object).filter(|_| seen.insert(vo.function_name())) else { return false };
        rules_borrowed(obj, vo).any(|rule| {
            self.goes_by_a_barred_claim(obj, rule)
                || rule.leaves_deep().into_iter().any(|t| {
                    obj.relations.iter().filter(|r| r.name == t.ident()).any(|r| match &r.repr {
                        Repr::Object(next) => self.has_a_second(next, seen),
                        _ => false,
                    })
                })
        })
    }

    fn follows_a_chain(&self, vo: &ViaObject, seen: &mut BTreeSet<String>) -> bool {
        let Some(obj) = self.s.object_by_name(&vo.object).filter(|_| seen.insert(vo.function_name())) else { return false };
        rules_borrowed(obj, vo).flat_map(PermNode::leaves_deep).any(|t| {
            obj.relations.iter().filter(|r| r.name == t.ident()).any(|r| match &r.repr {
                Repr::Composition(_) => true,
                Repr::Object(next) => self.follows_a_chain(next, seen),
                _ => false,
            })
        })
    }

    /// The twins that Postgres could not keep apart from another function, by a name it cuts or one already given, each with why.
    fn unnamed_twins(&self) -> BTreeMap<String, String> {
        let borrow = |r: &'_ demesne_syntax::Relation| if let Repr::Object(vo) = &r.repr { Some(vo.clone()) } else { None };
        let borrows: Vec<ViaObject> = self.s.relations().filter_map(|(_, r)| borrow(r)).collect();
        let proofs: Vec<ViaObject> = self.s.proofs.iter().map(ClaimProof::borrow).collect();
        let functions: BTreeSet<String> = borrows.iter().chain(&proofs).map(ViaObject::function_name).collect();
        let chosen: BTreeSet<&str> = self.s.objects.iter().flat_map(chosen_names).collect();
        let mut out = BTreeMap::new();
        for vo in borrows.iter().filter(|vo| self.needs_a_twin(vo)) {
            let (borrow, twin) = (vo.function_name(), twin_of(&vo.function_name()));
            if twin.len() > NAME_BYTES {
                let why = format!(
                    "{borrow} needs a second function, {twin}, whose name is {} bytes, and Postgres cuts a name at {NAME_BYTES}: shorten the object's or the permission's name",
                    twin.len()
                );
                out.insert(twin, why);
            } else if functions.contains(&twin) || chosen.contains(twin.as_str()) {
                let why = format!("{borrow} needs a second function, {twin}, and another function of the spec has that name: rename it");
                out.insert(twin, why);
            }
        }
        out
    }

    /// Whether what is written next keeps callers out where it holds, so a proven claim is taken at its word there and a chain is asked by its upper bound.
    pub(crate) fn keeps_out_here(&self) -> bool {
        self.bounds_above() == (self.proof == Proof::Asked)
    }

    pub(crate) fn asks_the_twin(&self, vo: &ViaObject) -> bool {
        self.keeps_out_here() && self.needs_a_twin(vo)
    }

    pub(crate) fn borrow_fn(&self, vo: &ViaObject) -> String {
        if self.asks_the_twin(vo) { twin_of(&vo.function_name()) } else { vo.function_name() }
    }

    pub(crate) fn tell_of_proofs(&self, fns: &mut [GenFn]) {
        for f in fns.iter_mut().filter(|f| f.returns.contains("via_claim_keys")) {
            let named = self.s.proofs.iter().filter(|p| f.body.contains(&quote_literal(&p.claim)) && f.body.contains(&quote_literal(&p.value)));
            let told: Vec<String> = named
                .map(|p| format!(" /* carrying a listed claim is not enough where {} proves it: it must hold for the caller too */", function(self.s, p)))
                .collect();
            f.body.push_str(&told.concat());
        }
    }

    pub(crate) fn unsound_proofs(&self) -> Vec<Finding> {
        let unnamed = self.unnamed_twins();
        if self.s.proofs.is_empty() && unnamed.is_empty() {
            return Vec::new();
        }
        match self.texts() {
            Ok(texts) => {
                let (schema, called) = (self.s.definer_schema(), texts.called(self.s.definer_schema()));
                let asked = unnamed.into_iter().filter(|(twin, _)| called.contains(&format!("{schema}.{twin}")));
                asked.map(|(_, why)| Finding::unplaced(why)).chain(self.s.proofs.iter().flat_map(|p| self.unsound(p, &texts))).collect()
            }
            Err(_) if self.s.proofs.is_empty() => Vec::new(),
            Err(e) => vec![Finding::unplaced(format!("the proofs cannot be checked: {e}"))],
        }
    }

    /// The rules and the functions they call. A rule that is kept whole is read as the policy would say it, before it is taken apart.
    fn texts(&self) -> Result<Texts, crate::Error> {
        let whole = self.s.outline.as_ref().is_some_and(|line| line.whole);
        let rls = if whole { self.whole_policies().map_err(crate::Error::unplaced)? } else { self.emit_rls()? };
        let fns: Vec<GenFn> = self.definers_as_said().map_err(crate::Error::unplaced)?.into_iter().filter(|f| f.execute != Execute::Policies).collect();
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
        Ok(texts)
    }

    pub(crate) fn pairs_misasked(&self) -> Result<Vec<Finding>, crate::Error> {
        self.misasked(&self.texts()?)
    }

    fn misasked(&self, texts: &Texts) -> Result<Vec<Finding>, crate::Error> {
        let schema = self.s.definer_schema();
        let of_a_second = self.seconds_functions();
        let borrows = self.s.relations().filter_map(|(_, r)| if let Repr::Object(vo) = &r.repr { Some(vo.function_name()) } else { None });
        let chosen: BTreeSet<String> = self.s.objects.iter().flat_map(chosen_names).map(str::to_owned).chain(borrows).collect();
        let mut out: BTreeSet<String> = self.misnamed(&self.definers_as_said().map_err(crate::Error::unplaced)?, &chosen).into_iter().collect();
        for (site, text) in texts.all() {
            out.extend(crate::barred::asked_alone(text).map(|claim| {
                format!("{site} keeps a caller out by claim {} where its second can't be asked beside it: say the rule without the `not`", quote(claim))
            }));
        }
        let proven = Proven { asked: Vec::new(), word: self.s.barred.iter().map(crate::barred::second_asked).collect() };
        let places: BTreeMap<&str, Vec<Place>> = texts.functions.iter().map(|(name, text)| (name.as_str(), proven.places(text, schema))).collect();
        let (faults, called) = (faults(&places), texts.called(schema));
        let told = |site: &str, fault: &Fault| match told(fault, &faults) {
            why if why.contains("takes the claim's word") => format!("{site} asks a claim's second where that lets a caller in"),
            why => format!("{site} {why}"),
        };
        for (site, text) in &texts.policies {
            out.extend(fault_of(&proven.places(text, schema), Side::Admits, &faults).map(|fault| told(site, &fault)));
        }
        for site in texts.functions.keys().filter(|name| !answers_its_callers(name, &called) && !of_a_second.contains(*name)) {
            out.extend(faults.get(&(site.clone(), Side::Admits)).map(|fault| told(site, fault)));
        }
        Ok(out.into_iter().map(|why| Finding::unplaced(format!("claims with a second: {why}"))).collect())
    }

    fn unsound(&self, p: &ClaimProof, texts: &Texts) -> Vec<Finding> {
        let refuse = |why: String| Finding::at(p.pos.line, format!("prove {}: {why}", p.display()));
        let (schema, own) = (self.s.definer_schema(), function(self.s, p));
        let proven = Proven { asked: vec![asked(self.s, p)], word: vec![word(self.s, p)] };
        if !texts.all().any(|(_, text)| proven.read_in(text)) {
            return vec![refuse("no rule reads the claim for that value, so the proof is never asked: is the value spelt as the rules spell it?".into())];
        }
        if let Some(way) = texts.way_to(&own, schema, |text| proven.read_in(text)) {
            return vec![refuse(format!("the proof reads the claim it proves, through {way}"))];
        }
        let places: BTreeMap<&str, Vec<Place>> = texts.functions.iter().map(|(name, text)| (name.as_str(), proven.places(text, schema))).collect();
        let (faults, called) = (faults(&places), texts.called(schema));
        let mut out = BTreeSet::new();
        for (site, text) in &texts.policies {
            out.extend(fault_of(&proven.places(text, schema), Side::Admits, &faults).map(|fault| format!("{site} {}", told(&fault, &faults))));
        }
        for site in texts.functions.keys().filter(|name| !answers_its_callers(name, &called)) {
            out.extend(faults.get(&(site.clone(), Side::Admits)).map(|fault| format!("{site} {}", told(fault, &faults))));
        }
        out.into_iter().map(refuse).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{Proven, Side, Sql, Texts, parts_of, side_at};
    use demesne_syntax::{Spec, parse};

    fn sides(sql: &str) -> Vec<Option<Side>> {
        let parts = parts_of(sql);
        sql.match_indices('@').map(|(at, _)| side_at(&parts, at, None)).collect()
    }

    #[test]
    fn a_call_with_no_brackets_round_it_is_on_the_side_its_not_says() {
        let (admits, keeps_out) = (Some(Side::Admits), Some(Side::KeepsOut));
        for (sql, want) in [
            ("a AND auth.f(x)", vec![admits]),
            ("NOT auth.f(x) AND auth.f(x)", vec![keeps_out, admits]),
            ("auth.f(x) IS NOT TRUE", vec![keeps_out]),
            ("NOT auth.f(x) IS NOT TRUE", vec![admits]),
            ("auth.f((SELECT b)) = false", vec![None]),
            ("IF auth.f(x) THEN RETURN false; END IF", vec![keeps_out]),
            ("IF NOT auth.f(x) THEN RETURN false; END IF", vec![admits]),
        ] {
            let proven = Proven { asked: vec!["(SELECT auth.p(".into()], word: vec!["/* p */".into()] };
            let got: Vec<Option<Side>> = proven.places(sql, "auth").into_iter().map(|p| p.side).collect();
            assert_eq!(got, want, "{sql}");
        }
    }

    #[test]
    fn which_side_of_a_rule_a_place_is_on() {
        let (admits, keeps_out) = (Some(Side::Admits), Some(Side::KeepsOut));
        for (sql, want) in [
            ("(a AND (@)) IS NOT TRUE", vec![keeps_out]),
            ("x AND NOT EXISTS (SELECT 1 FROM t WHERE (@))", vec![keeps_out]),
            ("NOT EXISTS (SELECT 1 FROM t WHERE (@) IS NOT TRUE)", vec![admits]),
            ("NOT EXISTS (SELECT 1 FROM t WHERE (@) IS NOT FALSE)", vec![keeps_out]),
            ("NOT (@ OR b) AND (@)", vec![keeps_out, admits]),
            ("(a, b) NOT IN (SELECT c, d FROM t WHERE (@)) AND (@)", vec![keeps_out, admits]),
            ("a IN (SELECT b FROM t WHERE @) AND (@)", vec![admits, admits]),
            ("(@) IS NOT NULL AND (b)", vec![admits]),
            ("IF NOT EXISTS (SELECT 1 FROM t WHERE @) THEN RETURN; END IF", vec![admits]),
            ("IF (@) IS NOT TRUE THEN RETURN NULL; END IF", vec![admits]),
            ("a = '(b) IS NOT TRUE' AND (@)", vec![admits]),
            ("IF (@) THEN RETURN false; END IF", vec![keeps_out]),
            ("IF (@) THEN RETURN true; END IF", vec![admits]),
            ("IF a AND EXISTS (SELECT 1 FROM t WHERE @) THEN RETURN NULL; END IF; RETURN (@)", vec![keeps_out, admits]),
            ("IF NOT (@) THEN RETURN true; END IF", vec![keeps_out]),
            ("IF (@) THEN x := 1; END IF", vec![None]),
            ("IF a THEN RETURN false; END IF; IF b THEN RETURN (@); END IF", vec![admits]),
            ("CASE WHEN (@) THEN a ELSE b END", vec![None]),
            ("CASE WHEN (@) THEN (a) ELSE false END", vec![admits]),
            ("CASE WHEN (@) THEN true ELSE (a) END", vec![admits]),
            ("CASE WHEN (@) THEN false ELSE (a) END", vec![keeps_out]),
            ("NOT EXISTS (SELECT 1 WHERE CASE WHEN (@) THEN (a) ELSE false END)", vec![keeps_out]),
            ("CASE WHEN (@) THEN CASE WHEN a THEN b ELSE false END ELSE c END", vec![None]),
            ("CASE WHEN (@) THEN CASE WHEN a THEN b ELSE c END ELSE false END", vec![admits]),
            ("CASE WHEN a THEN b WHEN (@) THEN c ELSE false END", vec![None]),
            ("CASE WHEN (@) THEN b WHEN a THEN c ELSE false END", vec![None]),
            ("CASE WHEN a AND (@) THEN false ELSE b END", vec![keeps_out]),
            ("CASE WHEN NOT (@) THEN false ELSE b END", vec![admits]),
            ("CASE WHEN a AND (@) THEN x ELSE y END", vec![None]),
            ("CASE WHEN a THEN b WHEN c AND (@) THEN d ELSE false END", vec![None]),
            ("CASE a WHEN (@) THEN true ELSE false END", vec![None]),
            ("NOT CASE WHEN a THEN (@) ELSE (@) END AND (@)", vec![keeps_out, keeps_out, admits]),
            ("CASE WHEN (@) THEN (a) ELSE false END IS NOT TRUE", vec![keeps_out]),
            ("CASE WHEN (@) THEN (a) ELSE false END IS DISTINCT FROM b", vec![None]),
            ("IF CASE WHEN (@) THEN a ELSE false END THEN RETURN false; END IF; RETURN (@)", vec![keeps_out, admits]),
            ("BEGIN CASE a WHEN 1 THEN IF (@) THEN RETURN NULL; END IF; RETURN (@); ELSE RETURN (@); END CASE; END", vec![keeps_out, admits, admits]),
            ("(SELECT count(*) FROM t WHERE (@)) < 1", vec![None]),
            ("1 >= (SELECT count(*) FROM t WHERE (@))", vec![None]),
            ("ARRAY(SELECT a FROM t WHERE (@)) < x", vec![None]),
            ("x <> ALL (SELECT a FROM t WHERE (@))", vec![None]),
            ("x <> ANY (SELECT a FROM t WHERE (@))", vec![None]),
            ("x = ANY (SELECT a FROM t WHERE (@))", vec![admits]),
            ("SELECT a UNION ALL (SELECT b WHERE (@))", vec![admits]),
            ("x IN (SELECT a WHERE (@) EXCEPT (SELECT b WHERE (@))) AND (@)", vec![admits, keeps_out, admits]),
            ("x IN (SELECT a EXCEPT SELECT b WHERE (@) EXCEPT SELECT c WHERE (@))", vec![keeps_out, keeps_out]),
            ("x IN (SELECT a EXCEPT SELECT b UNION SELECT c WHERE (@))", vec![None]),
            ("(CASE WHEN a THEN (@)) AND (@)", vec![None, admits]),
            ("IF (@) AND b", vec![None]),
            ("(a OR (@)", vec![None]),
            ("NOT x = ANY (SELECT a FROM t WHERE (@)) AND (@)", vec![None, admits]),
            ("NOT t.x IN (SELECT a FROM t WHERE (@))", vec![None]),
            ("NOT (a, b) IN (SELECT a, b FROM t WHERE (@))", vec![None]),
            ("NOT a AND x IN (SELECT a FROM t WHERE (@))", vec![admits]),
            ("NOT CASE WHEN a THEN b ELSE c END IN (SELECT a FROM t WHERE (@))", vec![None]),
            ("NOT (x)::text IN (SELECT a FROM t WHERE (@))", vec![None]),
            ("NOT a ->> 'k' = ANY (SELECT a FROM t WHERE (@))", vec![None]),
            ("(NOT a) = b AND f(x) IN (SELECT a FROM t WHERE (@))", vec![admits]),
            ("NOT a ->> 'x AND y' = ANY (SELECT a FROM t WHERE (@))", vec![None]),
            ("NOT a ->> 'x (y' = ANY (SELECT a FROM t WHERE (@))", vec![None]),
            ("a = 'NOT b' AND x IN (SELECT a FROM t WHERE (@))", vec![admits]),
            ("NOT x BETWEEN a AND b = ANY (SELECT a FROM t WHERE (@))", vec![None]),
            ("NOT x BETWEEN a AND (b) AND y IN (SELECT a FROM t WHERE (@))", vec![admits]),
            ("NOT x NOT IN (SELECT a FROM t WHERE (@))", vec![None]),
            ("a AND x NOT IN (SELECT a FROM t WHERE (@))", vec![keeps_out]),
            ("(@) IS NULL OR x <> (@)", vec![None, None]),
            ("NOT EXISTS (SELECT 1 FROM t WHERE (CASE WHEN s.r = 'must' THEN (@) ELSE (@) END) IS NOT DISTINCT FROM (s.r = 'must'))", vec![None, None]),
            ("NOT EXISTS (SELECT 1 FROM t WHERE (CASE WHEN s.r = 'must' THEN (@) ELSE (@) END) IS DISTINCT FROM (s.r <> 'must'))", vec![None, None]),
            ("NOT EXISTS (SELECT 1 FROM t WHERE (a OR CASE WHEN s.r = 'must' THEN (@) ELSE (@) END) IS DISTINCT FROM (s.r = 'must'))", vec![admits, keeps_out]),
            ("NOT EXISTS (SELECT 1 FROM t WHERE (CASE WHEN s.r = 'must' THEN (@) ELSE (@) END) IS NOT DISTINCT FROM (s.r <> 'must'))", vec![admits, keeps_out]),
            ("NOT EXISTS (SELECT 1 FROM t WHERE (@) IS DISTINCT FROM (s.r = 'must'))", vec![None]),
            ("NOT EXISTS (SELECT 1 FROM t WHERE (CASE WHEN s.q = 'must' THEN (@) ELSE (@) END) IS DISTINCT FROM (s.r = 'must'))", vec![None, None]),
            ("CASE WHEN a = 'b' THEN (@) ELSE (@) END", vec![admits, admits]),
        ] {
            assert_eq!(sides(sql), want, "{sql}");
        }
        for (before, compares) in [("x @>", true), ("x <> ALL", true), ("a UNION ALL", false), ("x = ANY", false), ("x ->>", false)] {
            assert_eq!(super::compares_the_next(before), compares, "{before}");
        }
    }

    const SPEC: &str = r#"topology { level estate }
subject member { anchor estate; reach self; identifies sub; roles none }
subject surveyor { anchor estate; reach self; identifies surveyor_id; roles none }
object estates {
  table estates
  scoped estate
  permission spans = @claim("office", "head") and @row(state, "open") @rls predicate
}
object shelf {
  table shelves
  scoped estate
  permission across = @claim("span", "estate") and @row(state, "open") @rls predicate
}
prove claim span = "estate" by estates->spans at claim estate_id
object book {
  table books
  scoped estate
  relation shelf: shelf via object shelf->across on shelf_id
  relation spare: shelf via object shelf->across on spare_id
  permission view = @scoped and shelf and not spare @rls maps select
}
"#;

    fn said(s: &Spec, plant: impl Fn(&mut Texts)) -> String {
        let sql = Sql::new(s);
        let mut texts = sql.texts().expect("the spec compiles");
        plant(&mut texts);
        sql.unsound(&s.proofs[0], &texts).iter().map(ToString::to_string).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn a_twin_in_the_wrong_place_is_refused() {
        let s = parse(SPEC).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(said(&s, |_| ()), "");
        let swap = |from: &'static str, to: &'static str| {
            move |texts: &mut Texts| {
                let changed = texts.policies.iter_mut().filter(|(_, t)| t.contains(from)).map(|(_, t)| *t = t.replace(from, to)).count();
                assert!(changed > 0, "no policy says {from}");
            }
        };
        let twin = said(&s, swap("auth.shelf_can_across(", "auth.shelf_can_across_upper("));
        assert!(twin.contains("takes the claim's word, through auth.shelf_can_across_upper where that lets a caller in"), "{twin}");
        let proved = said(&s, swap("auth.shelf_can_across_upper(", "auth.shelf_can_across("));
        assert!(proved.contains("reads it under a `not`, through auth.shelf_can_across"), "{proved}");
    }

    #[test]
    fn a_bare_test_in_the_function_that_admits_is_refused() {
        let s = parse(SPEC).unwrap_or_else(|e| panic!("{e}"));
        let bare = said(&s, |texts| {
            let twin = texts.functions["auth.shelf_can_across_upper"].clone();
            texts.functions.insert("auth.shelf_can_across".into(), twin);
        });
        assert!(bare.contains("policy \"books_select\" on \"books\" takes the claim's word, through auth.shelf_can_across where"), "{bare}");
    }

    #[test]
    fn a_second_asked_where_it_lets_in_and_a_first_asked_alone_are_refused() {
        let src = SPEC.replace("prove claim span = \"estate\" by estates->spans at claim estate_id\n", "claim span barred by span_there\n");
        let s = parse(&src).unwrap_or_else(|e| panic!("{e}"));
        let sql = Sql::new(&s);
        let said = |plant: &dyn Fn(&mut Texts)| {
            let mut texts = sql.texts().expect("the spec compiles");
            plant(&mut texts);
            sql.misasked(&texts).expect("the check runs").iter().map(ToString::to_string).collect::<Vec<_>>().join("\n")
        };
        assert_eq!(said(&|_| ()), "");
        let swap = |from: &'static str, to: &'static str| {
            move |texts: &mut Texts| {
                let changed = texts.policies.iter_mut().filter(|(_, t)| t.contains(from)).map(|(_, t)| *t = t.replace(from, to)).count();
                assert!(changed > 0, "no policy says {from}");
            }
        };
        let lets_in = said(&swap("auth.shelf_can_across(", "auth.shelf_can_across_upper("));
        assert!(lets_in.contains("policy \"books_select\" on \"books\" asks a claim's second where that lets a caller in"), "{lets_in}");
        let alone = said(&|texts| {
            let twin = texts.functions.get_mut("auth.shelf_can_across_upper").expect("the second function");
            *twin = twin.replacen("'span')", "'span' /* asked without its second */)", 1);
        });
        assert!(alone.contains("auth.shelf_can_across_upper keeps a caller out by claim \"span\" where its second can't be asked"), "{alone}");
    }

    #[test]
    fn a_twin_that_postgres_would_take_for_another_function_is_refused() {
        let long = "across_a_very_long_way_from_one_estate_to_another_one";
        let taken = "  permission across_upper = @scoped and @row(state, \"shut\") @rls predicate\n}\nprove";
        let lent = "  relation other: shelf via object shelf->across_upper on spare_id\n  permission view";
        for (src, want) in [
            (SPEC.replace("across", long), "bytes, and Postgres cuts a name at 63"),
            (SPEC.replace("}\nprove", taken).replace("  permission view", lent), "another function of the spec has that name"),
        ] {
            let s = parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
            let said = Sql::new(&s).unsound_proofs().iter().map(ToString::to_string).collect::<Vec<_>>().join("\n");
            assert!(said.contains(want), "{said}");
        }
    }
}
