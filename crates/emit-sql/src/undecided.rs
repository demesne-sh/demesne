use crate::Sql;
use crate::chains::{ancestor_rule, judged_as};
use demesne_gocompat::quote;
use demesne_model::SpecExt;
use demesne_model::analysis::{access_for, as_borrowed};
use demesne_syntax::{Builtin, Finding, Object, Perm, PermNode, Quantifier, Relation, Repr, Term, TermKind, ViaClosure, ViaObject};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy)]
struct At {
    narrows: bool,
    holds: bool,
    opens: bool,
}

impl At {
    const TOP: At = At { narrows: false, holds: false, opens: false };
    const UPPER_BOUND: At = At { narrows: true, holds: true, opens: false };

    fn negated(self) -> At {
        At { narrows: !self.narrows, holds: false, opens: !self.narrows }
    }

    fn inside(self, quantifier: Option<Quantifier>) -> At {
        match quantifier {
            Some(Quantifier::None) => At { narrows: !self.narrows, holds: !self.narrows, opens: false },
            Some(Quantifier::Every) | None => At { narrows: self.narrows, holds: self.narrows, opens: false },
        }
    }
}

struct Asked {
    site: String,
    via: Option<(String, usize)>,
    /// The claims without which this way in, or the whole rule, lets nobody in, whatever its other terms say.
    needed: BTreeSet<String>,
}

#[derive(Clone, Copy)]
enum Reading {
    Refuses,
    Admits,
}

fn arm_op(access: &str) -> &'static str {
    match access {
        "read" => "select",
        "delete" => "delete",
        _ => "update",
    }
}

struct Walk<'w> {
    sql: &'w Sql<'w>,
    carried: &'w BTreeSet<String>,
    out: Vec<Finding>,
    lent: Lent,
}

/// What each borrowed rule needs, worked out once: rules borrow one another so often that asking each time takes minutes.
#[derive(Default)]
struct Lent {
    needed: RefCell<BTreeMap<String, BTreeSet<String>>>,
    /// The outermost borrow that a rule in hand came back to, whose answer inside that loop is only a part.
    back_to: Cell<Option<usize>>,
}

impl Sql<'_> {
    pub(crate) fn undecided(&self, carried: &BTreeSet<String>) -> Vec<Finding> {
        let mut walk = Walk { sql: self, carried, out: Vec::new(), lent: Lent::default() };
        for obj in &self.s.objects {
            for (site, access, tree) in enforced(obj) {
                let needed = walk.needed(obj, tree, &mut Vec::new());
                walk.node(obj, access, tree, At::TOP, &Asked { site, via: None, needed });
            }
        }
        walk.out
    }
}

impl Walk<'_> {
    fn node(&mut self, obj: &Object, access: &str, n: &PermNode, at: At, asked: &Asked) {
        match n {
            PermNode::Leaf(t) => self.leaf(obj, access, t, at, asked),
            PermNode::Not(k) => self.node(obj, access, k, at.negated(), asked),
            PermNode::And(kids) if at.narrows => self.each(obj, access, kids.iter(), at, asked),
            PermNode::And(kids) => {
                let mut needed = self.needed(obj, n, &mut Vec::new());
                needed.extend(asked.needed.iter().cloned());
                let asked = Asked { site: asked.site.clone(), via: asked.via.clone(), needed };
                self.each(obj, access, kids.iter(), at, &asked);
            }
            PermNode::Or(kids) if kids.iter().any(keeps) => self.each(obj, access, kids.iter().filter(|k| !is_another_purpose(k)), at, asked),
            PermNode::Or(kids) => self.each(obj, access, kids.iter(), at, asked),
        }
    }

    fn each<'k>(&mut self, obj: &Object, access: &str, kids: impl Iterator<Item = &'k PermNode>, at: At, asked: &Asked) {
        for k in kids {
            self.node(obj, access, k, at, asked);
        }
    }

    fn leaf(&mut self, obj: &Object, access: &str, t: &Term, at: At, asked: &Asked) {
        if let Some(scope) = t.some_scope() {
            return self.node(obj, access, &scope.body, at.inside(None), asked);
        }
        if let Some(scope) = t.declared_scope() {
            return self.node(obj, access, &scope.body, at.inside(Some(scope.quantifier)), asked);
        }
        if let Some(claim) = self.undecided_without(obj, t) {
            let reading = match (at.holds, at.opens) {
                (true, _) => Some(Reading::Refuses),
                (false, true) => Some(Reading::Admits),
                (false, false) => None,
            };
            self.name(asked, t, &claim, reading);
            return;
        }
        let relation = obj.relations.iter().find(|r| r.name == t.ident()).filter(|_| t.walk_verb().is_empty());
        if let Some(claim) = relation.and_then(|r| self.listed_by(r)) {
            self.name(asked, t, &claim, at.narrows.then_some(Reading::Refuses));
            return;
        }
        if let Some(Repr::Object(vo)) = relation.map(|r| &r.repr).filter(|_| at.narrows) {
            let mut lists = BTreeSet::new();
            self.lists_read(vo, &mut BTreeSet::new(), &mut lists);
            for claim in &lists {
                self.warn(asked, claim, borrowed_list(asked, t, claim));
            }
            for claim in self.needed_by_a_borrow(vo, &mut Vec::new()).difference(&lists) {
                self.warn(asked, claim, borrowed_claim(asked, t, claim));
            }
            return;
        }
        if asked.via.is_some() || !at.narrows {
            return;
        }
        let Some(r) = obj.relations.iter().find(|r| r.name == t.ident()) else { return };
        let Repr::Composition(vc) = &r.repr else { return };
        let follows = vc.path.is_some() && obj.nested.unwrap_or(0) > 0;
        let base = ancestor_rule(&judged_as(obj, r), r, true, follows);
        let op = vc.followed_in(arm_op(access));
        let access = access_for(op);
        let Some(pm) = base.perms.iter().find(|pm| pm.has_layer("rls") && pm.maps() == op) else { return };
        let inlined = Asked { site: asked.site.clone(), via: Some((t.display(), t.pos.line)), needed: asked.needed.clone() };
        self.node(&base, access, &pm.tree, At::UPPER_BOUND, &inlined);
    }

    fn name(&mut self, asked: &Asked, t: &Term, claim: &str, reading: Option<Reading>) {
        if let Some(reading) = reading {
            self.warn(asked, claim, finding(asked, t, claim, reading));
        }
    }

    fn warn(&mut self, asked: &Asked, claim: &str, f: Finding) {
        if !self.carried.contains(claim) && !asked.needed.contains(claim) && !self.out.contains(&f) {
            self.out.push(f);
        }
    }

    /// The claims without which a rule lets nobody in: each that all its ways in ask for.
    fn needed(&self, obj: &Object, n: &PermNode, within: &mut Vec<String>) -> BTreeSet<String> {
        match n {
            PermNode::Leaf(t) => self.needed_by_a_term(obj, t, within),
            PermNode::Not(k) => match k.as_ref() {
                PermNode::Leaf(Term { kind: TermKind::Builtin(Builtin::ClaimAbsent(key)), .. }) => BTreeSet::from([key.clone()]),
                _ => BTreeSet::new(),
            },
            PermNode::And(kids) => kids.iter().flat_map(|k| self.needed(obj, k, within)).collect(),
            PermNode::Or(kids) => in_each(kids.iter().map(|k| self.needed(obj, k, within))),
        }
    }

    fn needed_by_a_term(&self, obj: &Object, t: &Term, within: &mut Vec<String>) -> BTreeSet<String> {
        if let Some(scope) = t.some_scope() {
            return self.needed(obj, &scope.body, within);
        }
        if let Some(claim) = self.undecided_without(obj, t) {
            return BTreeSet::from([claim]);
        }
        let Some(r) = obj.relations.iter().find(|r| r.name == t.ident()).filter(|_| t.walk_verb().is_empty()) else { return BTreeSet::new() };
        match (&r.repr, self.listed_by(r)) {
            (_, Some(claim)) => BTreeSet::from([claim]),
            (Repr::Object(vo), None) => self.needed_by_a_borrow(vo, within),
            (Repr::Closure(vc), None) if vc.from_column.is_none() && vc.missing.as_deref() != Some("allow") => self.closed_over(r, vc),
            _ => BTreeSet::new(),
        }
    }

    fn closed_over(&self, r: &Relation, vc: &ViaClosure) -> BTreeSet<String> {
        let identifies =
            || r.types.first().filter(|_| r.types.len() == 1).and_then(|name| self.sql.s.subject_by_name(name)).map(|sub| sub.identifies().to_string());
        vc.claim.clone().or_else(identifies).into_iter().collect()
    }

    fn needed_by_a_borrow(&self, vo: &ViaObject, within: &mut Vec<String>) -> BTreeSet<String> {
        let borrowed = vo.borrowed();
        if let Some(needed) = self.lent.needed.borrow().get(&borrowed) {
            return needed.clone();
        }
        if let Some(at) = within.iter().position(|b| *b == borrowed) {
            self.lent.back_to.set(Some(self.lent.back_to.get().map_or(at, |outer| outer.min(at))));
            return BTreeSet::new();
        }
        let before = self.lent.back_to.take();
        within.push(borrowed.clone());
        let needed = self.needed_by_the_lender(vo, within);
        within.pop();
        let beyond = self.lent.back_to.get().filter(|at| *at < within.len());
        if beyond.is_none() {
            self.lent.needed.borrow_mut().insert(borrowed, needed.clone());
        }
        self.lent.back_to.set(before.into_iter().chain(beyond).min());
        needed
    }

    fn needed_by_the_lender(&self, vo: &ViaObject, within: &mut Vec<String>) -> BTreeSet<String> {
        let Some(other) = self.sql.s.object_by_name(&vo.object) else { return BTreeSet::new() };
        let other = &*as_borrowed(other, vo);
        let rules = other.perms.iter().filter(|pm| vo.admits.as_ref().map_or(pm.verb == vo.verb, |op| pm.has_layer("rls") && pm.maps() == op)).map(|pm| {
            let mut needed = self.needed(other, &pm.tree, within);
            needed.extend(other.require_for(&pm.verb).into_iter().flat_map(|rq| self.needed(other, &rq.tree, within)));
            needed
        });
        let rules: Vec<_> = rules.collect();
        let arms = other.admits.iter().filter(|a| vo.admits.as_ref().is_some_and(|op| a.ops.contains(op)));
        in_each(rules.into_iter().chain(arms.map(|a| self.needed(other, &a.tree, within))))
    }

    fn listed_by(&self, r: &Relation) -> Option<String> {
        let sub = self.sql.s.subject_by_name(r.types.first()?)?;
        (sub.transient_set && matches!(r.repr, Repr::Column(_) | Repr::Edge(_))).then(|| sub.identifies().to_string())
    }

    fn lists_read(&self, vo: &ViaObject, asked: &mut BTreeSet<String>, lists: &mut BTreeSet<String>) {
        let Some(other) = self.sql.s.object_by_name(&vo.object).filter(|_| asked.insert(vo.borrowed())) else { return };
        let asks = |pm: &Perm| vo.admits.as_ref().map_or(pm.verb == vo.verb, |op| pm.has_layer("rls") && pm.maps() == op);
        let arms = other.admits.iter().filter(|a| vo.admits.as_ref().is_some_and(|op| a.ops.contains(op))).map(|a| &a.tree);
        for pm in other.perms.iter().filter(|pm| asks(pm)) {
            for tree in [&pm.tree].into_iter().chain(other.require_for(&pm.verb).map(|rq| &rq.tree)) {
                self.lists_in(other, tree, asked, lists);
            }
        }
        for tree in arms {
            self.lists_in(other, tree, asked, lists);
        }
    }

    fn lists_in(&self, obj: &Object, tree: &PermNode, asked: &mut BTreeSet<String>, lists: &mut BTreeSet<String>) {
        for t in tree.leaves() {
            if let Some(body) = t.some_scope().map(|scope| &scope.body).or_else(|| t.declared_scope().map(|scope| &scope.body)) {
                self.lists_in(obj, body, asked, lists);
            }
            let Some(r) = obj.relations.iter().find(|r| r.name == t.ident()) else { continue };
            lists.extend(self.listed_by(r));
            if let Repr::Object(vo) = &r.repr {
                self.lists_read(vo, asked, lists);
            }
        }
    }

    fn undecided_without(&self, obj: &Object, t: &Term) -> Option<String> {
        match &t.kind {
            TermKind::Builtin(Builtin::Claim { key, .. }) => Some(key.clone()),
            TermKind::Ref { ident, walk_verb: None, .. } => {
                let r = obj.relations.iter().find(|r| &r.name == ident)?;
                let Repr::Column(_) = &r.repr else { return None };
                let sub = self.sql.s.subject_by_name(r.types.first()?)?;
                (sub.transient && !sub.transient_set && !sub.identifies().is_empty()).then(|| sub.identifies().to_string())
            }
            TermKind::Ref { .. } | TermKind::Mode { .. } | TermKind::Grant(_) | TermKind::Builtin(_) => None,
        }
    }
}

fn enforced(obj: &Object) -> Vec<(String, &'static str, &PermNode)> {
    let mut rules: Vec<(String, &'static str, &PermNode)> =
        obj.perms.iter().filter(|pm| pm.has_layer("rls")).map(|pm| (format!("permission {}.{}", obj.name, pm.verb), access_for(pm.maps()), &pm.tree)).collect();
    if let Some(rq) = obj.written_require() {
        rules.push((format!("require written {}.{}", obj.name, rq.verb), access_for("update"), &rq.tree));
    }
    for rq in obj.requires.iter().filter(|rq| !rq.written) {
        if let Some(pm) = obj.perms.iter().find(|pm| pm.has_layer("rls") && pm.verb == rq.verb) {
            rules.push((format!("require {}.{}", obj.name, rq.verb), access_for(pm.maps()), &rq.tree));
        }
    }
    for arm in &obj.admits {
        rules.extend(arm.ops.iter().map(|op| (format!("admit {} on {}", arm.ops.join(", "), obj.name), access_for(op), &arm.tree)));
    }
    rules.extend(obj.projections.iter().map(|p| (format!("projection {}.{}", obj.name, p.name), access_for("select"), &p.tree)));
    rules
}

/// Whether the term holds columns as they were stored.
fn keeps(n: &PermNode) -> bool {
    matches!(n, PermNode::Leaf(t) if !t.kept_cols().is_empty() || !t.kept_except().is_empty())
}

/// Whether the rule says only that the request is none of the claims' values: beside a `@kept`, the purposes it doesn't hold.
fn is_another_purpose(n: &PermNode) -> bool {
    match n {
        PermNode::Not(k) => matches!(k.as_ref(), PermNode::Leaf(Term { kind: TermKind::Builtin(Builtin::Claim { .. }), .. })),
        PermNode::And(kids) => kids.iter().all(is_another_purpose),
        PermNode::Leaf(_) | PermNode::Or(_) => false,
    }
}

fn in_each(ways: impl Iterator<Item = BTreeSet<String>>) -> BTreeSet<String> {
    ways.reduce(|a, b| a.intersection(&b).cloned().collect()).unwrap_or_default()
}

fn borrowed_claim(asked: &Asked, t: &Term, claim: &str) -> Finding {
    let message = format!(
        "{}: the rule {} borrows lets nobody in without the claim {}, and here the borrow narrows, so it admits a request that carries none where the claim's value could refuse it",
        asked.site,
        t.display(),
        quote(claim)
    );
    Finding::at(asked.via.as_ref().map_or(t.pos.line, |(_, line)| *line), message)
}

fn borrowed_list(asked: &Asked, t: &Term, claim: &str) -> Finding {
    let message = format!(
        "{}: the rule {} borrows reads the list claim {}, which is empty there for a request that carries none, and here the borrow narrows, so it admits such a request where a listed value would refuse it",
        asked.site,
        t.display(),
        quote(claim)
    );
    Finding::at(asked.via.as_ref().map_or(t.pos.line, |(_, line)| *line), message)
}

fn finding(asked: &Asked, t: &Term, claim: &str, reading: Reading) -> Finding {
    let what = format!("{} is undecided for a request that carries no {} claim", t.display(), quote(claim));
    let message = match (&asked.via, reading) {
        (None, Reading::Refuses) => format!("{}: {what}, and here an undecided term counts as holding, so it refuses such a request", asked.site),
        (None, Reading::Admits) => {
            format!("{}: {what}, and the `not` over it reads an undecided term as false, so it admits such a request as if the term were false", asked.site)
        }
        (Some((via, _)), Reading::Refuses) => format!(
            "{}: {via} is asked by its upper bound, and in the rule it follows, {what} (line {}): such a request counts as reaching every row it names, so it refuses the request",
            asked.site, t.pos.line
        ),
        (Some((via, _)), Reading::Admits) => format!(
            "{}: {via} is asked by its upper bound, and in the rule it follows, {what} (line {}): the `not` over it reads an undecided term as false, so it admits such a request",
            asked.site, t.pos.line
        ),
    };
    Finding::at(asked.via.as_ref().map_or(t.pos.line, |(_, line)| *line), message)
}
