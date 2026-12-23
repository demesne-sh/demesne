use crate::Sql;
use crate::chains::ancestor_rule;
use demesne_gocompat::quote;
use demesne_model::SpecExt;
use demesne_model::analysis::access_for;
use demesne_syntax::{Builtin, Finding, Object, Perm, PermNode, Quantifier, Relation, Repr, Term, TermKind, ViaObject};
use std::collections::BTreeSet;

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
}

impl Sql<'_> {
    pub(crate) fn undecided(&self, carried: &BTreeSet<String>) -> Vec<Finding> {
        let mut walk = Walk { sql: self, carried, out: Vec::new() };
        for obj in &self.s.objects {
            for (site, access, tree) in enforced(obj) {
                walk.node(obj, access, tree, At::TOP, &Asked { site, via: None });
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
            PermNode::And(kids) | PermNode::Or(kids) => {
                for k in kids {
                    self.node(obj, access, k, at, asked);
                }
            }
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
            for claim in lists {
                self.warn(&claim, borrowed_list(asked, t, &claim));
            }
            return;
        }
        if asked.via.is_some() || !at.narrows {
            return;
        }
        let Some(r) = obj.relations.iter().find(|r| r.name == t.ident()) else { return };
        let Repr::Composition(vc) = &r.repr else { return };
        let follows = vc.path.is_some() && obj.nested.unwrap_or(0) > 0;
        let base = ancestor_rule(obj, r, true, follows);
        let op = vc.followed_in(arm_op(access));
        let access = access_for(op);
        let Some(pm) = base.perms.iter().find(|pm| pm.has_layer("rls") && pm.maps() == op) else { return };
        let inlined = Asked { site: asked.site.clone(), via: Some((t.display(), t.pos.line)) };
        self.node(&base, access, &pm.tree, At::UPPER_BOUND, &inlined);
    }

    fn name(&mut self, asked: &Asked, t: &Term, claim: &str, reading: Option<Reading>) {
        if let Some(reading) = reading {
            self.warn(claim, finding(asked, t, claim, reading));
        }
    }

    fn warn(&mut self, claim: &str, f: Finding) {
        if !self.carried.contains(claim) && !self.out.contains(&f) {
            self.out.push(f);
        }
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
    rules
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
