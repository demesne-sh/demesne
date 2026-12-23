use crate::Sql;
use crate::chains::{RowRule, mapped};
use crate::rls::{Virtual, leaf};
use crate::shown::{Asked, Shown, TooLarge};
use crate::write_reach::{DNF_LIMIT, Expr, Implications, implications, parse};
use demesne_model::SpecExt;
use demesne_syntax::{Builtin, FarEndAsk, Finding, Object, PermNode, Relation, Repr, Term, TermKind, ViaComposition};
use std::collections::{BTreeMap, BTreeSet};

type OverOneTable<'a> = (&'a str, &'a str, &'a str, Option<&'a (String, String)>, Option<&'a (String, String)>, &'a str);

fn chain_of<'a>(obj: &'a Object, t: &Term, op: &'a str) -> Option<(OverOneTable<'a>, &'a str)> {
    let r = obj.relations.iter().find(|r| r.name == t.ident())?;
    let Repr::Composition(vc) = &r.repr else { return None };
    Some(((&vc.table, &vc.child_col, &vc.parent_col, vc.slot.as_ref(), vc.on.as_ref(), vc.followed_in(op)), &r.name))
}

fn chains_named<'a>(obj: &'a Object, trees: &[&PermNode], op: &'a str) -> BTreeMap<OverOneTable<'a>, BTreeSet<&'a str>> {
    let mut named: BTreeMap<_, BTreeSet<&str>> = BTreeMap::new();
    for (over, name) in trees.iter().flat_map(|tree| tree.leaves_deep()).filter_map(|t| chain_of(obj, t, op)) {
        named.entry(over).or_default().insert(name);
    }
    named
}

fn renamed(n: &PermNode, names: &BTreeMap<&str, &str>) -> PermNode {
    let all = |kids: &[PermNode]| kids.iter().map(|k| renamed(k, names)).collect();
    let leaf = |t: &Term, kind: TermKind| PermNode::Leaf(Term { kind, pos: t.pos });
    match n {
        PermNode::Not(k) => PermNode::Not(Box::new(renamed(k, names))),
        PermNode::And(kids) => PermNode::And(all(kids)),
        PermNode::Or(kids) => PermNode::Or(all(kids)),
        PermNode::Leaf(t) => {
            if let Some(scope) = t.some_scope() {
                return leaf(t, TermKind::Builtin(Builtin::Some(Box::new(scope.with_body(renamed(&scope.body, names))))));
            }
            if let Some(scope) = t.declared_scope() {
                return leaf(t, TermKind::Builtin(Builtin::Declared(Box::new(scope.with_body(renamed(&scope.body, names))))));
            }
            match names.get(t.ident()) {
                Some(name) => leaf(t, TermKind::Ref { ident: (*name).to_string(), walk_verb: None, on: None }),
                None => n.clone(),
            }
        }
    }
}

fn trees<'a>(obj: &'a Object, rule: RowRule<'_>) -> Vec<&'a PermNode> {
    let asked_with = |verb: &str| obj.require_for(verb).map(|rq| &rq.tree);
    match rule {
        RowRule::Require(op) => mapped(obj, op).and_then(|pm| asked_with(&pm.verb)).into_iter().collect(),
        RowRule::Passes { verb, .. } => obj.perms.iter().filter(|pm| pm.verb == verb).map(|pm| &pm.tree).chain(asked_with(verb)).collect(),
    }
}

fn with_the_chains_of(obj: &Object, held: RowRule<'_>, wanted: RowRule<'_>) -> Object {
    let (RowRule::Require(op) | RowRule::Passes { op, .. }) = wanted;
    let (ours, theirs) = (chains_named(obj, &trees(obj, held), op), chains_named(obj, &trees(obj, wanted), op));
    let only = |names: &BTreeSet<&'_ str>| names.iter().next().filter(|_| names.len() == 1).map(ToString::to_string);
    let pairs: Vec<(String, String)> = theirs.iter().filter_map(|(over, names)| Some((only(names)?, only(ours.get(over)?)?))).collect();
    let names: BTreeMap<&str, &str> = pairs.iter().map(|(from, to)| (from.as_str(), to.as_str())).collect();
    let mut same = obj.clone();
    for pm in &mut same.perms {
        pm.tree = renamed(&pm.tree, &names);
    }
    for rq in &mut same.requires {
        rq.tree = renamed(&rq.tree, &names);
    }
    same
}

fn far_end<'a>(vc: &'a ViaComposition, op: &'a str) -> RowRule<'a> {
    vc.asked_for(op).map_or(RowRule::Require(op), |verb| RowRule::Passes { verb, op })
}

fn refused(obj: &Object, r: &Relation, ask: &FarEndAsk, shown: Result<Asked, TooLarge>) -> Option<Finding> {
    let FarEndAsk { permission, op, .. } = ask;
    let require = mapped(obj, op).map_or(op.as_str(), |pm| pm.verb.as_str());
    let why = match shown {
        Ok(Asked::Shown) => return None,
        Ok(Asked::NotShown) => format!(
            "{permission} admits a caller whom `require {require}` refuses: write into {permission} what `require {require}` asks, following a chain only where it does, over the same table and slot"
        ),
        Err(TooLarge) => {
            format!(
                "the two expand past {DNF_LIMIT} conjunctions, too many to check that {permission} admits nobody whom `require {require}` refuses: write {permission} as one of the alternatives of `require {require}`, word for word but for the chains it follows, and it is compared as written"
            )
        }
    };
    Some(Finding::at(r.pos.line, format!("object {}: relation {} asks {permission} for {op} in place of `require {require}`, but {why}", obj.name, r.name)))
}

impl Sql<'_> {
    fn row_rule(&self, obj: &Object, rule: RowRule<'_>, virt: &Virtual) -> Result<Expr, String> {
        let text = match rule {
            RowRule::Passes { verb, op } => self.object_verb_predicate_for(obj, verb, op, virt)?,
            RowRule::Require(op) => match mapped(obj, op).and_then(|pm| Some((pm, obj.require_for(&pm.verb)?))) {
                Some((pm, rq)) => self.require_predicate(obj, pm, rq, self.s.owner_subject(leaf(obj)))?,
                None => String::new(),
            },
        };
        Ok(if text.is_empty() { Expr::And(Vec::new()) } else { parse(&text) })
    }

    fn shows(
        &self,
        imp: &Implications<'_>,
        obj: &Object,
        (held, wanted): (RowRule<'_>, RowRule<'_>),
        virt: &Virtual,
    ) -> Result<Result<Asked, TooLarge>, String> {
        let (held_by, wanted) = (self.row_rule(obj, held, virt)?, self.row_rule(&with_the_chains_of(obj, held, wanted), wanted, virt)?);
        Ok(Shown::by(imp, &wanted).every_way(&[&held_by]))
    }

    pub(crate) fn wider_far_ends(&self) -> Vec<Finding> {
        let asking = self.statement_asking();
        let Ok(virt) = asking.virtual_levels() else { return Vec::new() };
        let imp = implications(asking.s);
        let mut out = Vec::new();
        for (obj, r) in asking.s.relations() {
            let Repr::Composition(vc) = &r.repr else { continue };
            for ask in &vc.asks {
                let pair = (RowRule::Passes { verb: &ask.permission, op: &ask.op }, RowRule::Require(&ask.op));
                let unchecked = |e: String| format!("object {}: what relation {} asks for {} can't be checked: {e}", obj.name, r.name, ask.op);
                match asking.shows(&imp, obj, pair, &virt) {
                    Ok(shown) => out.extend(refused(obj, r, ask, shown)),
                    Err(e) => out.push(Finding::at(r.pos.line, unchecked(e))),
                }
            }
        }
        out
    }

    pub(crate) fn far_end_reads(&self, imp: &Implications<'_>, (obj, vc): (&Object, &ViaComposition), op: &str, virt: &Virtual) -> bool {
        matches!(self.shows(imp, obj, (far_end(vc, op), far_end(vc, "select")), virt), Ok(Ok(Asked::Shown)))
    }
}
