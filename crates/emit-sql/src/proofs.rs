use crate::rls::scan_definers;
use crate::{GenFn, Sql};
use demesne_gocompat::quote;
use demesne_model::SpecExt;
use demesne_runtime::quote_literal;
use demesne_syntax::{ClaimProof, Finding, Perm, PermNode, Repr, Spec, ViaObject};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn function(s: &Spec, p: &ClaimProof) -> String {
    format!("{}.{}", s.definer_schema(), p.borrow().function_name())
}

fn asked(s: &Spec, p: &ClaimProof) -> String {
    format!("(SELECT {}(", function(s, p))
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
}

/// A bracketed part of a statement, and how what stands around it turns its truth round.
struct Part {
    open: usize,
    close: usize,
    turn: Turn,
}

fn compared_with(after: &str) -> Option<String> {
    let rest = ["IS DISTINCT FROM (", "IS NOT DISTINCT FROM ("].iter().find_map(|words| after.strip_prefix(words))?;
    Some(rest[..rest.find(')')?].replacen(" <> ", " = ", 1))
}

fn turn_of(sql: &str, (open, close): (usize, usize), parts: &[Part]) -> Turn {
    let (before, after) = (sql[..open].trim_end(), sql[close + 1..].trim_start());
    if let Some(row) = compared_with(after) {
        return Turn::ByTheRow(row);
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
    let negated = kept.strip_suffix("NOT IN").or_else(|| kept.strip_suffix("NOT")).map(str::trim_end);
    let leaves = |earlier: &str| earlier.ends_with("IF");
    let by_a_not = negated.is_some_and(|earlier| !leaves(earlier));
    let by_a_test = (after.starts_with("IS NOT TRUE") || after.starts_with("IS FALSE")) && !leaves(before);
    Turn::Times(usize::from(by_a_not) + usize::from(by_a_test))
}

/// A statement that leaves the function where a condition isn't met turns nothing round.
fn parts_of(sql: &str) -> Vec<Part> {
    let (mut opened, mut quoted, mut out) = (Vec::new(), false, Vec::new());
    for (i, c) in sql.bytes().enumerate() {
        match c {
            b'\'' => quoted = !quoted,
            b'(' if !quoted => opened.push(i),
            b')' if !quoted => {
                if let Some(open) = opened.pop() {
                    out.push(Part { open, close: i, turn: turn_of(sql, (open, i), &out) });
                }
            }
            _ => {}
        }
    }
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

fn side_at(parts: &[Part], at: usize) -> Option<Side> {
    let (mut side, mut awaited) = (Side::Admits, None);
    for part in parts.iter().filter(|p| p.open <= at && at < p.close) {
        match &part.turn {
            Turn::Times(times) => side = side.turned(*times),
            Turn::ByTheRow(row) => awaited = Some(row),
            Turn::RequiredRow(row) if awaited == Some(row) => (side, awaited) = (side.turned(1), None),
            Turn::BarredRow(row) if awaited == Some(row) => awaited = None,
            Turn::RequiredRow(_) | Turn::BarredRow(_) => {}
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
    asked: String,
    word: String,
}

impl Proven {
    fn read_in(&self, text: &str) -> bool {
        text.contains(&self.asked) || text.contains(&self.word)
    }

    fn places(&self, text: &str, schema: &str) -> Vec<Place> {
        let parts = parts_of(text);
        let at = |found: &str, reads: &Reading| -> Vec<Place> {
            text.match_indices(found).map(|(at, _)| Place { side: side_at(&parts, at), reads: reads.clone() }).collect()
        };
        let mut out = at(&self.asked, &Reading::AsksTheProof);
        out.extend(at(&self.word, &Reading::TakesItsWord));
        for name in scan_definers(text, schema) {
            out.extend(at(&format!("{name}("), &Reading::Calls(name.clone())));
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

impl Sql<'_> {
    /// The SQL that tests claim `key` for `value`, and for its proof where the spec declares one.
    pub(crate) fn claim_is(&self, key: &str, value: &str) -> String {
        let test = format!("{} = {}", self.claim(key), quote_literal(value));
        match self.s.proofs.iter().find(|p| p.claim == key && p.value == value) {
            Some(p) if self.bounds_above() => format!("({} {test})", word(self.s, p)),
            Some(p) => format!("({test} AND {}{})))", asked(self.s, p), self.id_claim(&p.at)),
            None => test,
        }
    }

    /// Whether a borrow's rule reads a proven claim, so a `not` around it needs the twin that takes the claim's word.
    ///
    /// The check of the whole text refuses what this overlooks.
    pub(crate) fn takes_the_claims_word(&self, vo: &ViaObject) -> bool {
        !self.s.proofs.is_empty() && self.reads_a_proven_claim(vo, &mut BTreeSet::new())
    }

    fn reads_a_proven_claim(&self, vo: &ViaObject, seen: &mut BTreeSet<String>) -> bool {
        let proven = |key: &str, value: &str| self.s.proofs.iter().any(|p| p.claim == key && p.value == value);
        let Some(obj) = self.s.object_by_name(&vo.object).filter(|_| seen.insert(vo.function_name())) else { return false };
        if self.s.grants.iter().any(|g| obj.scoped.contains(&g.level) && proven(g.claim_key(), g.claim_value())) {
            return true;
        }
        let own = obj.perms.iter().filter(|pm| vo.admits.is_none() && pm.verb == vo.verb);
        let command = vo.admits.as_deref().or(vo.op.as_deref()).or_else(|| own.clone().next().map(Perm::maps)).unwrap_or_default();
        let mapped = obj.perms.iter().filter(|pm| vo.admits.is_some() && pm.maps() == command);
        let arms = obj.admits.iter().filter(|a| a.ops.iter().any(|op| op == command)).map(|a| &a.tree);
        let trees = own.chain(mapped).map(|pm| &pm.tree).chain(arms).chain(obj.requires.iter().map(|r| &r.tree));
        trees.flat_map(PermNode::leaves_deep).any(|t| {
            proven(t.claim_key(), t.claim_val())
                || obj.relations.iter().filter(|r| r.name == t.ident()).any(|r| match &r.repr {
                    Repr::Object(next) => self.reads_a_proven_claim(next, seen),
                    _ => false,
                })
        })
    }

    pub(crate) fn asks_the_twin(&self, vo: &ViaObject) -> bool {
        self.bounds_above() && self.takes_the_claims_word(vo)
    }

    pub(crate) fn borrow_fn(&self, vo: &ViaObject) -> String {
        if self.asks_the_twin(vo) {
            twin_of(&vo.function_name())
        } else {
            vo.function_name()
        }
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
        if self.s.proofs.is_empty() {
            return Vec::new();
        }
        match self.texts() {
            Ok(texts) => self.s.proofs.iter().flat_map(|p| self.unsound(p, &texts)).collect(),
            Err(e) => vec![Finding::unplaced(format!("the proofs cannot be checked: {e}"))],
        }
    }

    fn texts(&self) -> Result<Texts, crate::Error> {
        let (rls, fns) = (self.emit_rls()?, self.emit_definers()?);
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

    fn unsound(&self, p: &ClaimProof, texts: &Texts) -> Vec<Finding> {
        let refuse = |why: String| Finding::at(p.pos.line, format!("prove {}: {why}", p.display()));
        let (schema, own) = (self.s.definer_schema(), function(self.s, p));
        let proven = Proven { asked: asked(self.s, p), word: word(self.s, p) };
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
    use super::{parts_of, side_at, Side, Sql, Texts};
    use demesne_syntax::{parse, Spec};

    fn sides(sql: &str) -> Vec<Option<Side>> {
        let parts = parts_of(sql);
        sql.match_indices('@').map(|(at, _)| side_at(&parts, at)).collect()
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
            ("NOT EXISTS (SELECT 1 FROM t WHERE (a OR CASE WHEN s.r = 'must' THEN (@) ELSE (@) END) IS DISTINCT FROM (s.r = 'must'))", vec![admits, keeps_out]),
            ("NOT EXISTS (SELECT 1 FROM t WHERE (CASE WHEN s.r = 'must' THEN (@) ELSE (@) END) IS NOT DISTINCT FROM (s.r <> 'must'))", vec![admits, keeps_out]),
            ("NOT EXISTS (SELECT 1 FROM t WHERE (@) IS DISTINCT FROM (s.r = 'must'))", vec![None]),
            ("NOT EXISTS (SELECT 1 FROM t WHERE (CASE WHEN s.q = 'must' THEN (@) ELSE (@) END) IS DISTINCT FROM (s.r = 'must'))", vec![None, None]),
            ("CASE WHEN a = 'b' THEN (@) ELSE (@) END", vec![admits, admits]),
        ] {
            assert_eq!(sides(sql), want, "{sql}");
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
}
