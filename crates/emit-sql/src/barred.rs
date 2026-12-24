use crate::rls::{held_fn, keyed_edge_fn};
use crate::{Error, GenFn, Sql};
use demesne_gocompat::quote;
use demesne_model::SpecExt;
use demesne_model::analysis::{GRANT_TO_ROLE_OR_ANYONE, Rels, grant_relation, grant_role_or_anyone_definer_name, grant_selector, rels_of};
use demesne_runtime::quote_literal;
use demesne_syntax::{BarredClaim, Finding, Object, PermNode, Repr, Term, ViaGrant};

use std::collections::{BTreeMap, BTreeSet};

type R<T> = Result<T, String>;

/// How much of a name Postgres keeps.
const NAME_BYTES: usize = 63;

/// What marks a paired claim that a rule keeps a caller out by without its second. The check of the whole text refuses it.
const ALONE: &str = " /* asked without its second */";

/// What marks a place that asks a second claim, so the check can tell that it keeps callers out.
pub(crate) fn second_asked(b: &BarredClaim) -> String {
    format!("/* {} is asked only to keep out */", b.second)
}

/// The claim that a place of the text asks without its second, if it does.
pub(crate) fn asked_alone(text: &str) -> Option<&str> {
    let at = text.find(ALONE)?;
    text[..at].rsplit('\'').nth(1)
}

/// The grants of the relation that go by the claim, and no others.
pub(crate) fn grants_by(vg: &ViaGrant, claim: &str) -> Option<ViaGrant> {
    let mut by = vg.clone();
    by.role = by.role.filter(|role| role.claim == claim);
    by.anyone = None;
    by.held.retain(|held| held.claim == claim);
    (by.role.is_some() || !by.held.is_empty()).then_some(by)
}

/// The name of the function `base`, which reads a claim itself, where it reads the claim's second.
fn named_by_the_second(base: &str, b: &BarredClaim) -> String {
    match base.strip_suffix(GRANT_TO_ROLE_OR_ANYONE) {
        Some(grants) => format!("{grants}by_{}", b.second),
        None => format!("{base}_{}", b.second),
    }
}

/// What becomes of the seconds of the claims a rule names.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Seconds<'a> {
    /// Each is asked beside its first where that keeps a caller out.
    AskedBeside,
    /// Whoever asks has seen to them: the claims are read as they are named.
    SeenTo,
    /// This pair's second is read where the rule names its first.
    Read(&'a BarredClaim),
}

impl<'a> Sql<'a> {
    pub(crate) fn second(&self) -> Option<&'a BarredClaim> {
        if let Seconds::Read(b) = self.seconds { Some(b) } else { None }
    }

    pub(crate) fn barred_by(&self, claim: &str) -> Option<&'a BarredClaim> {
        self.s.barred.iter().find(|b| b.claim == claim)
    }

    /// The name, quoted, of the claim to read where a rule names `key`: its second where that is what is asked.
    pub(crate) fn key_read(&self, key: &str) -> String {
        match (self.barred_by(key), self.seconds) {
            (Some(b), Seconds::Read(second)) if b == second => quote_literal(&b.second),
            (Some(_), Seconds::AskedBeside) if self.keeps_out_here() => format!("{}{ALONE}", quote_literal(key)),
            _ => quote_literal(key),
        }
    }

    /// The rule being written with the claims as they are named: whoever asks has seen to their seconds.
    pub(crate) fn as_named(&self) -> Self {
        Sql { seconds: Seconds::SeenTo, ..*self }
    }

    pub(crate) fn asking_the_second(&self, b: &'a BarredClaim) -> Self {
        Sql { seconds: Seconds::Read(b), ..*self }
    }

    /// What the function `base`, which reads the claim itself, is called here: by another name where the claim's second is asked.
    pub(crate) fn named_here(&self, base: &str, claim: &str) -> String {
        self.second().filter(|b| b.claim == claim).map_or_else(|| base.to_owned(), |b| named_by_the_second(base, b))
    }

    fn asks_beside(&self) -> bool {
        matches!(self.seconds, Seconds::AskedBeside) && self.keeps_out_here()
    }

    /// Whether the claim's second must be asked beside it here.
    fn barred_here(&self, claim: &str) -> Option<&'a BarredClaim> {
        self.barred_by(claim).filter(|_| self.asks_beside())
    }

    /// Where the second isn't said, or says something else than the claim and `also` holds by it.
    fn by_the_second(&self, b: &'a BarredClaim, also: &str) -> String {
        let (first, second) = (self.as_named().claim(&b.claim), self.asking_the_second(b).claim(&b.claim));
        format!("({second} IS NULL {} OR ({first} IS DISTINCT FROM {second} AND ({also})))", second_asked(b))
    }

    /// The test `write` makes of one claim, and where it keeps a caller out, the same of the claim's second.
    pub(crate) fn of_the_claim(&self, claim: &str, write: impl Fn(&Self) -> String) -> String {
        match self.barred_here(claim) {
            None => write(self),
            Some(b) => format!("({} OR {})", write(&self.as_named()), self.by_the_second(b, &write(&self.asking_the_second(b)))),
        }
    }

    /// The ways a term holds, and where it keeps a caller out, the same of the second of each claim it goes by.
    pub(crate) fn of_its_claims(&self, (obj, t, rels): (&Object, &Term, &Rels), write: impl Fn(&Self) -> R<Vec<String>>) -> R<Vec<String>> {
        let barred: Vec<&'a BarredClaim> = if self.s.barred.is_empty() || !self.asks_beside() {
            Vec::new()
        } else {
            let claims = self.claims_gone_by(t, rels);
            self.s.barred.iter().filter(|b| claims.contains(&b.claim)).collect()
        };
        if barred.is_empty() {
            return write(self);
        }
        if barred.len() > 1 && !t.external_fn().is_empty() {
            let claims: Vec<String> = barred.iter().map(|b| quote(&b.claim)).collect();
            return Err(format!(
                "object {}: {} goes by claims {} at once, and one call can't be asked of the second of each: give it one of them",
                quote(&obj.name),
                t.display(),
                claims.join(" and ")
            ));
        }
        let named = write(&self.as_named())?;
        let mut ways = named.clone();
        for b in barred {
            let also: Vec<String> = write(&self.asking_the_second(b))?.into_iter().filter(|way| !named.contains(way)).collect();
            if also.is_empty() {
                return Err(format!(
                    "object {}: {} goes by claim {} in a way that can't be asked of {}, which bars beside it",
                    quote(&obj.name),
                    t.display(),
                    quote(&b.claim),
                    quote(&b.second)
                ));
            }
            ways.push(self.by_the_second(b, &also.join(" OR ")));
        }
        Ok(ways)
    }

    /// The claims a term goes by itself. A list an element or a declared row is looked for in sees to its second where it is written.
    fn claims_gone_by(&self, t: &Term, rels: &Rels) -> Vec<String> {
        if t.bracketed().is_some() || t.slot_held().is_some() || t.element_held().is_some() {
            return Vec::new();
        }
        let mut out: Vec<String> = [t.claim_key()]
            .into_iter()
            .chain(t.row_holds().map(|(_, claim)| claim))
            .chain(t.row_contains().map(|(_, claim)| claim))
            .chain(t.nearest().map(|(_, _, claim)| claim))
            .chain(t.external_args().iter().map(demesne_syntax::ExternalArg::claim))
            .filter(|claim| !claim.is_empty())
            .map(str::to_owned)
            .collect();
        if t.builtin() == "holds" {
            out.extend(self.s.holds_role_store(t.holds_perm()).ok().and_then(|rs| rs.held_claim.clone()));
        }
        let named = [grant_selector(t.ident(), rels).map_or(t.ident(), |(relation, _)| relation), t.session_rel()];
        for r in named.into_iter().filter_map(|name| rels.get(name)) {
            match &r.repr {
                Repr::Grant(vg) => out.extend(vg.role.iter().map(|role| role.claim.clone()).chain(vg.held.iter().map(|held| held.claim.clone()))),
                Repr::Conditions(c) => out.push(c.claim.clone()),
                Repr::Closure(c) => out.extend(c.claim.clone()),
                Repr::Column(_) | Repr::Edge(_) => out.push(self.s.relation_claim(Some(r), "").to_owned()),
                _ => {}
            }
        }
        out
    }

    /// Whether a rule goes by a claim that has a second, so a borrow of it under a `not` needs a function of its own.
    pub(crate) fn goes_by_a_barred_claim(&self, obj: &Object, rule: &PermNode) -> bool {
        let rels = rels_of(obj);
        !self.s.barred.is_empty()
            && rule.leaves_deep().into_iter().any(|t| {
                let lists = [t.slot_held().map(|(_, claim)| claim), t.element_held(), t.some_scope().and_then(|scope| scope.held.as_deref())];
                let itself = self.claims_gone_by(t, &rels);
                itself.iter().map(String::as_str).chain(lists.into_iter().flatten()).any(|claim| self.barred_by(claim).is_some())
            })
    }

    /// The functions that read a claim themselves, written of its second for the places that keep a caller out.
    pub(crate) fn for_each_second(&self, claim: &str) -> Option<Self> {
        self.barred_by(claim).map(|b| self.asking_the_second(b))
    }

    /// The functions that judge a relation's grants by the second of each claim they go by.
    pub(crate) fn grants_by_a_second(&self, obj: &Object, vg: &ViaGrant) -> Vec<GenFn> {
        let of = |b: &'a BarredClaim| {
            let sql = self.asking_the_second(b);
            let def = sql.grants_beyond_subjects(obj, &grants_by(vg, &b.claim)?)?;
            Some(GenFn { name: named_by_the_second(&def.name, b), body: sql.marked(&def.body), ..def })
        };
        self.s.barred.iter().filter_map(of).collect()
    }

    /// `body` marked as one that asks the second, for the check.
    pub(crate) fn marked(&self, body: &str) -> String {
        self.second().map_or_else(|| body.to_owned(), |b| format!("{} {body}", second_asked(b)))
    }

    /// The pairs that the text asks where they let a caller in, or not where they must keep one out.
    pub(crate) fn unsound_pairs(&self) -> Vec<Finding> {
        if self.s.barred.is_empty() {
            return Vec::new();
        }
        self.pairs_misasked().unwrap_or_else(|e: Error| vec![Finding::unplaced(format!("the claims with a second cannot be checked: {e}"))])
    }

    /// Each function a second claim can need: the function that reads the first, and the pair.
    fn seconds_of_functions(&self) -> Vec<(String, &'a BarredClaim)> {
        let stores = self.s.role_stores.iter().filter_map(|rs| Some((held_fn(&self.s.holds_perm_fn(rs)), self.barred_by(rs.held_claim.as_deref()?)?)));
        let grants = self.s.objects.iter().filter_map(|obj| Some((obj, grant_relation(obj)?.1))).flat_map(|(obj, vg)| {
            let by = self.s.barred.iter().filter(move |b| grants_by(vg, &b.claim).is_some());
            by.map(move |b| (grant_role_or_anyone_definer_name(obj, vg), b))
        });
        let edges = self.s.relations().filter(|(_, r)| matches!(&r.repr, Repr::Edge(e) if e.key.is_some()) && self.s.transient_set(Some(r)));
        let edges = edges.filter_map(|(obj, r)| Some((keyed_edge_fn(obj, r), self.barred_by(self.s.relation_claim(Some(r), ""))?)));
        stores.chain(grants).chain(edges).collect()
    }

    /// The names of the functions written of a second claim.
    pub(crate) fn seconds_functions(&self) -> BTreeSet<String> {
        self.seconds_of_functions().iter().map(|(base, b)| format!("{}.{}", self.s.definer_schema(), named_by_the_second(base, b))).collect()
    }

    /// The functions that Postgres could not call by their names: one it cuts, or one of a second claim whose name another has.
    pub(crate) fn misnamed(&self, fns: &[GenFn], chosen: &BTreeSet<String>) -> Vec<String> {
        let long = fns.iter().filter(|f| f.name.len() > NAME_BYTES).map(|f| {
            format!(
                "the name of {} is {} bytes, and Postgres cuts a name at {NAME_BYTES}: shorten the claim's, the table's or the permission's name",
                f.name,
                f.name.len()
            )
        });
        let mut of: BTreeMap<String, (String, &BarredClaim)> = BTreeMap::new();
        let mut shared = BTreeSet::new();
        for (base, b) in self.seconds_of_functions() {
            let name = named_by_the_second(&base, b);
            let mark = second_asked(b);
            let written = fns.iter().filter(|f| f.name == name);
            let taken = chosen.contains(&name) || written.clone().count() > 1 || written.clone().any(|f| !f.body.contains(&mark));
            let first = of.entry(name.clone()).or_insert_with(|| (base.clone(), b));
            if taken || *first != (base.clone(), b) {
                shared.insert(format!(
                    "{base} needs a second function, {name}, and another function of the spec has that name: rename claim {}",
                    quote(&b.second)
                ));
            }
        }
        long.chain(shared).collect()
    }
}
