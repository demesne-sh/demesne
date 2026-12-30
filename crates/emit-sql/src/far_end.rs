use crate::Sql;
use crate::chains::{RowRule, mapped};
use crate::rls::{Virtual, leaf};
use crate::shown::{Asked, Shown, TooLarge};
use crate::write_reach::{DNF_LIMIT, Expr, Implications, implications, parse};
use demesne_model::SpecExt;
use demesne_model::analysis::asked_without;
use demesne_syntax::{Builtin, FarEndAsk, Finding, Object, PermNode, Relation, Repr, Term, TermKind, ViaComposition};
use std::borrow::Cow;
use std::collections::BTreeMap;

type OverOneTable<'a> = (&'a str, &'a str, &'a str, Option<&'a (String, String)>, Option<&'a (String, String)>, &'a str);

/// The chains over one table that a rule names: those asked of the far row as it stands, and those asked `without` something.
#[derive(Default)]
struct Named<'a> {
    whole: BTreeMap<&'a str, &'a ViaComposition>,
    cut: BTreeMap<&'a str, &'a ViaComposition>,
}

fn alone<'a>(named: &BTreeMap<&'a str, &'a ViaComposition>) -> Option<(&'a str, &'a ViaComposition)> {
    named.iter().next().filter(|_| named.len() == 1).map(|(name, vc)| (*name, *vc))
}

impl<'a> Named<'a> {
    fn names(&self) -> impl Iterator<Item = &'a str> {
        self.whole.keys().chain(self.cut.keys()).copied()
    }

    /// The names of `wanted` that a name here stands for, each with that one: the only chain of its sort over the table, and one asked
    /// `without` something for one asked without no more than it is.
    fn stands_for(&self, wanted: &Named<'a>) -> Vec<(&'a str, &'a str)> {
        let (whole, cut) = (alone(&self.whole), alone(&self.cut));
        let of_whole = alone(&wanted.whole).zip(whole).map(|((of, _), (name, _))| (of, name));
        let of_cut = alone(&wanted.cut).zip(cut).filter(|((_, of), (_, by))| of.without.iter().all(|left| by.without.contains(left)));
        of_whole.into_iter().chain(of_cut.map(|((of, _), (name, _))| (of, name))).collect()
    }
}

fn chain_of<'a>(obj: &'a Object, t: &Term, op: &'a str) -> Option<(OverOneTable<'a>, &'a str, &'a ViaComposition)> {
    let r = obj.relations.iter().find(|r| r.name == t.ident())?;
    let Repr::Composition(vc) = &r.repr else { return None };
    Some(((&vc.table, &vc.child_col, &vc.parent_col, vc.slot.as_ref(), vc.on.as_ref(), vc.followed_in(op)), &r.name, vc))
}

fn chains_named<'a>(obj: &'a Object, trees: &[&PermNode], op: &'a str) -> BTreeMap<OverOneTable<'a>, Named<'a>> {
    let mut named: BTreeMap<_, Named<'_>> = BTreeMap::new();
    for (over, name, vc) in trees.iter().flat_map(|tree| tree.leaves_deep()).filter_map(|t| chain_of(obj, t, op)) {
        let over: &mut Named<'_> = named.entry(over).or_default();
        if vc.without.is_empty() { &mut over.whole } else { &mut over.cut }.insert(name, vc);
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

/// The object `judged`, which `wanted` is a rule of, with each chain of that rule renamed to the one of `obj`'s rule `held` that
/// stands for it.
fn with_the_chains_of(obj: &Object, held: RowRule<'_>, (judged, wanted): (&Object, RowRule<'_>)) -> Object {
    let (RowRule::Require(op) | RowRule::Passes { op, .. }) = wanted;
    let (ours, theirs) = (chains_named(obj, &trees(obj, held), op), chains_named(judged, &trees(judged, wanted), op));
    rewritten(judged, &theirs.iter().filter_map(|(over, wanted)| Some(ours.get(over)?.stands_for(wanted))).flatten().collect())
}

/// Both rules as a chain that only exceptions follow compares them: over each table where `held` names a chain asked `without`
/// something, every chain of either is that one step. Which of them a rule names there only says how many it bars.
fn with_one_step(obj: &Object, held: RowRule<'_>, (judged, wanted): (&Object, RowRule<'_>)) -> (Object, Object) {
    let (RowRule::Require(op) | RowRule::Passes { op, .. }) = wanted;
    let (ours, theirs) = (chains_named(obj, &trees(obj, held), op), chains_named(judged, &trees(judged, wanted), op));
    let (mut to_ours, mut to_theirs) = (BTreeMap::new(), BTreeMap::new());
    for (over, named) in &ours {
        let wanted = theirs.get(over);
        if let Some((step, _)) = alone(&named.cut) {
            to_ours.extend(named.names().map(|name| (name, step)));
            to_theirs.extend(wanted.into_iter().flat_map(Named::names).map(|name| (name, step)));
        } else {
            to_theirs.extend(wanted.into_iter().flat_map(|wanted| named.stands_for(wanted)));
        }
    }
    (rewritten(obj, &to_ours), rewritten(judged, &to_theirs))
}

/// `n` where a way in that asks a chain and something else, beside one that asks the chain alone, is left out: it adds nobody.
fn folded(n: PermNode, steps: &BTreeMap<&str, &str>) -> PermNode {
    let step_of = |n: &PermNode| n.term().map(Term::ident).filter(|name| steps.contains_key(name)).map(str::to_string);
    match n {
        PermNode::Or(kids) => {
            let alone: Vec<String> = kids.iter().filter_map(step_of).collect();
            let adds = |kid: &PermNode| !matches!(kid, PermNode::And(all) if all.iter().filter_map(step_of).any(|name| alone.contains(&name)));
            let mut kept: Vec<PermNode> = Vec::new();
            for kid in kids.into_iter().filter(adds).map(|kid| folded(kid, steps)) {
                let again = step_of(&kid).is_some_and(|name| kept.iter().filter_map(step_of).any(|other| other == name));
                if !again {
                    kept.push(kid);
                }
            }
            if kept.len() == 1 { kept.remove(0) } else { PermNode::Or(kept) }
        }
        PermNode::And(kids) => PermNode::And(kids.into_iter().map(|kid| folded(kid, steps)).collect()),
        PermNode::Not(kid) => PermNode::Not(Box::new(folded(*kid, steps))),
        PermNode::Leaf(t) => {
            let kind = match (t.some_scope(), t.declared_scope()) {
                (Some(scope), _) => Builtin::Some(Box::new(scope.with_body(folded(scope.body.clone(), steps)))),
                (_, Some(scope)) => Builtin::Declared(Box::new(scope.with_body(folded(scope.body.clone(), steps)))),
                _ => return PermNode::Leaf(t),
            };
            PermNode::Leaf(Term { kind: TermKind::Builtin(kind), pos: t.pos })
        }
    }
}

fn rewritten(obj: &Object, names: &BTreeMap<&str, &str>) -> Object {
    let steps: BTreeMap<&str, &str> = names.values().map(|step| (*step, *step)).collect();
    let mut same = obj.clone();
    for pm in &mut same.perms {
        pm.tree = folded(renamed(&pm.tree, names), &steps);
    }
    for rq in &mut same.requires {
        rq.tree = folded(renamed(&rq.tree, names), &steps);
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
        (obj, r): (&Object, &Relation),
        (held, wanted): (RowRule<'_>, RowRule<'_>),
        virt: &Virtual,
    ) -> Result<Result<Asked, TooLarge>, String> {
        let left: Vec<&str> = if let Repr::Composition(vc) = &r.repr { vc.without.iter().map(String::as_str).collect() } else { Vec::new() };
        let (ours, theirs) = if left.is_empty() {
            (Cow::Borrowed(obj), with_the_chains_of(obj, held, (obj, wanted)))
        } else {
            let (ours, theirs) = with_one_step(obj, held, (&asked_without(obj, &left), wanted));
            (Cow::Owned(ours), theirs)
        };
        let (held_by, wanted) = (self.row_rule(&ours, held, virt)?, self.row_rule(&theirs, wanted, virt)?);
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
                match asking.shows(&imp, (obj, r), pair, &virt) {
                    Ok(shown) => out.extend(refused(obj, r, ask, shown)),
                    Err(e) => out.push(Finding::at(r.pos.line, unchecked(e))),
                }
            }
        }
        out
    }

    pub(crate) fn far_end_reads(&self, imp: &Implications<'_>, (obj, r, vc): (&Object, &Relation, &ViaComposition), op: &str, virt: &Virtual) -> bool {
        matches!(self.shows(imp, (obj, r), (far_end(vc, op), far_end(vc, "select")), virt), Ok(Ok(Asked::Shown)))
    }
}
