use crate::Sql;
use crate::chains::{asked_by, statement_call, statement_call_prefix};
use crate::rls::{Virtual, leaf};
use crate::shown::{Asked, Shown, TooLarge};
use demesne_model::SpecExt;
use demesne_model::analysis::{as_a_hop_asks_it, grant_role_or_anyone_definer_name, never_passed_on};
use demesne_runtime::quote_literal;
use demesne_syntax::{Admit, Finding, Object, Perm, PermNode, Relation, Repr, Spec, Term, ViaGrant, ViaObject};
use std::collections::BTreeSet;

pub(crate) const DNF_LIMIT: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Expr {
    Atom(String),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
}

type Literals = Vec<(bool, Term)>;

fn within_limit<C>(out: Vec<C>) -> Result<Vec<C>, TooLarge> {
    if out.len() <= DNF_LIMIT { Ok(out) } else { Err(TooLarge) }
}

fn depths(s: &[u8]) -> Vec<Option<i32>> {
    let (mut depth, mut quoted) = (0i32, false);
    s.iter()
        .map(|&c| {
            if quoted || c == b'\'' {
                quoted ^= c == b'\'';
                return None;
            }
            let here = depth;
            depth += i32::from(c == b'(') - i32::from(c == b')');
            Some(here)
        })
        .collect()
}

pub(crate) fn wraps_whole(s: &str) -> bool {
    let b = s.as_bytes();
    if b.first() != Some(&b'(') {
        return false;
    }
    let (mut depth, mut quoted) = (0i32, false);
    let closed = b.iter().position(|&c| {
        quoted ^= c == b'\'';
        if !quoted {
            depth += i32::from(c == b'(') - i32::from(c == b')');
        }
        !quoted && c == b')' && depth == 0
    });
    closed == Some(b.len() - 1)
}

pub(crate) fn split_top<'a>(s: &'a str, kw: &str) -> Vec<&'a str> {
    if !s.contains(kw) {
        return vec![s];
    }
    let b = s.as_bytes();
    let d = depths(b);
    let mut parts = Vec::new();
    let (mut start, mut i) = (0usize, 0usize);
    while i < b.len() {
        if d[i] == Some(0) && b[i..].starts_with(kw.as_bytes()) {
            parts.push(&s[start..i]);
            i += kw.len();
            start = i;
        } else {
            i += 1;
        }
    }
    parts.push(&s[start..]);
    parts
}

pub(crate) fn parse(s: &str) -> Expr {
    let s = s.trim();
    let ors = split_top(s, " OR ");
    if ors.len() > 1 {
        return Expr::Or(ors.into_iter().map(parse).collect());
    }
    let ands = split_top(s, " AND ");
    if ands.len() > 1 {
        return Expr::And(ands.into_iter().map(parse).collect());
    }
    if let Some(inner) = s.strip_suffix(" IS NOT TRUE")
        && wraps_whole(inner)
    {
        return Expr::Not(Box::new(parse(&inner[1..inner.len() - 1])));
    }
    if let Some(inner) = s.strip_prefix("NOT ")
        && wraps_whole(inner)
    {
        return Expr::Not(Box::new(parse(&inner[1..inner.len() - 1])));
    }
    if wraps_whole(s) {
        return parse(&s[1..s.len() - 1]);
    }
    if let [x, y] = split_top(s, " IS NOT DISTINCT FROM ")[..] {
        let (x, y) = (x.trim(), y.trim());
        return Expr::Or(vec![Expr::Atom(format!("{x} = {y}")), Expr::And(vec![Expr::Atom(format!("{x} IS NULL")), Expr::Atom(format!("{y} IS NULL"))])]);
    }
    Expr::Atom(s.to_string())
}

fn product<C>(a: &[C], b: &[C], join: impl Fn(&C, &C) -> C) -> Result<Vec<C>, TooLarge> {
    within_limit(a.iter().flat_map(|x| b.iter().map(|y| join(x, y))).take(DNF_LIMIT + 1).collect())
}

fn spec_dnf(n: &PermNode, neg: bool) -> Result<Vec<Literals>, TooLarge> {
    let out = match (n, neg) {
        (PermNode::Leaf(t), _) => vec![vec![(neg, t.clone())]],
        (PermNode::Not(k), _) => spec_dnf(k, !neg)?,
        (PermNode::Or(kids), false) | (PermNode::And(kids), true) => kids.iter().map(|k| spec_dnf(k, neg)).collect::<Result<Vec<_>, _>>()?.concat(),
        (PermNode::And(kids), false) | (PermNode::Or(kids), true) => {
            let mut out: Vec<Literals> = vec![Vec::new()];
            for k in kids {
                out = product(&out, &spec_dnf(k, neg)?, |x, y| [x.as_slice(), y.as_slice()].concat())?;
            }
            out
        }
    };
    within_limit(out)
}

fn split_last_literal(a: &str) -> Option<(&str, &str, &str)> {
    let end = a.rfind('\'')?;
    let start = a[..end].rfind('\'')?;
    Some((&a[..start], &a[start + 1..end], &a[end..]))
}

fn perm_implies(s: &Spec, held: &str, needed: &str) -> bool {
    held.contains(':')
        && needed.contains(':')
        && s.vocabs.iter().any(|v| demesne_model::vocab::to_runtime(v).implied_permissions(held).is_ok_and(|implied| implied.iter().any(|p| p == needed)))
}

pub(crate) struct Implications<'a> {
    s: &'a Spec,
    pairs: BTreeSet<(String, String)>,
    admitted: BTreeSet<(String, String, String)>,
    followed: Vec<(String, String)>,
}

impl Implications<'_> {
    fn follow_the_read(&mut self, obj: &Object, rel: &str, reads: impl Fn(&str) -> bool) {
        let schema = self.s.definer_schema();
        self.pairs.extend(composition_calls(schema, obj, rel, true, &reads));
        self.followed.extend(composition_calls(schema, obj, rel, false, &reads));
    }

    pub(crate) fn atom(&self, have: &str, want: &str) -> bool {
        if have == want || want == "true" || self.pairs.contains(&(have.to_string(), want.to_string())) || self.some_followed_for_read(have, want) {
            return true;
        }
        match (split_last_literal(have), split_last_literal(want)) {
            (Some((hp, hl, hs)), Some((wp, wl, ws))) => hp == wp && hs == ws && (perm_implies(self.s, hl, wl) || self.admits(hp, wl, hl)),
            _ => false,
        }
    }

    fn some_followed_for_read(&self, have: &str, want: &str) -> bool {
        if !have.strip_prefix("CASE WHEN ").unwrap_or(have).starts_with("EXISTS (SELECT 1 FROM unnest(") {
            return false;
        }
        self.followed.iter().fold(have.to_string(), |text, (written, read)| text.replace(written, read)) == want
    }

    fn admits(&self, prefix: &str, access: &str, also: &str) -> bool {
        let call = prefix.trim_start_matches('(');
        self.admitted.iter().any(|(definer, a, o)| call.starts_with(definer.as_str()) && a == access && o == also)
    }
}

fn composition_calls(schema: &str, obj: &Object, rel: &str, whole: bool, reads: impl Fn(&str) -> bool) -> Vec<(String, String)> {
    let name = format!("{}_composition_{rel}", obj.name);
    let row = obj.relations.iter().find_map(|r| match &r.repr {
        Repr::Composition(vc) if r.name == rel => Some(asked_by(&obj.table, vc, obj.pk())),
        _ => None,
    });
    let row = row.unwrap_or_else(|| format!("{}.{}", obj.table, obj.pk()));
    let call = |access: &str| {
        let args = format!("{row}, {}", quote_literal(access));
        if whole { statement_call(schema, &name, &args) } else { statement_call_prefix(schema, &name, &args) }
    };
    [("update", "write"), ("delete", "delete")]
        .into_iter()
        .filter(|(op, _)| obj.perms.iter().find(|p| p.has_layer("rls") && p.maps() == *op).is_some_and(|p| !p.blind) && reads(op))
        .map(|(_, access)| (call(access), call("read")))
        .collect()
}

fn borrow_implications(s: &Spec, vo: &ViaObject) -> Vec<(String, String)> {
    let Some(other) = s.object_by_name(&vo.object).filter(|_| vo.op.is_none()) else { return Vec::new() };
    if let Some(op) = &vo.admits {
        return admission_implications(s, other, vo, op);
    }
    let Some(borrowed) = other.perms.iter().find(|p| p.verb == vo.verb) else { return Vec::new() };
    let call = |f: &str| format!("{}.{}_can_{f}({})", s.definer_schema(), vo.object, vo.col);
    if borrowed.maps.is_none() {
        return ["select", "insert", "update", "delete"].iter().map(|op| (call(&vo.verb), call(&format!("{}_for_{op}", vo.verb)))).collect();
    }
    match select_perm(other) {
        Some(sel) if write_op(borrowed).is_some() && !borrowed.blind => vec![(call(&vo.verb), call(&sel.verb))],
        _ => Vec::new(),
    }
}

fn admission_implications(s: &Spec, other: &Object, vo: &ViaObject, op: &str) -> Vec<(String, String)> {
    let call = |op: &str| format!("{}.{}_admission_for_{op}({})", s.definer_schema(), vo.object, vo.col);
    match other.perms.iter().find(|p| write_op(p) == Some(op)) {
        Some(write) if !write.blind && select_perm(other).is_some() => vec![(call(op), call("select"))],
        _ => Vec::new(),
    }
}

fn grant_admissions(s: &Spec, obj: &Object, r: &Relation, vg: &ViaGrant) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut names: Vec<String> = (0..r.types.len()).map(|i| s.grant_rel_binding(obj, vg, r, i).0).collect();
    if vg.goes_beyond_subjects() {
        names.push(grant_role_or_anyone_definer_name(obj, vg));
    }
    for name in names {
        let definer = format!("{}.{name}(", s.definer_schema());
        for rule in &vg.admits {
            out.extend(rule.also.iter().map(|also| (definer.clone(), rule.access.clone(), also.clone())));
        }
    }
    out
}

pub(crate) fn implications(s: &Spec) -> Implications<'_> {
    let mut imp = Implications { s, pairs: BTreeSet::new(), admitted: BTreeSet::new(), followed: Vec::new() };
    for (obj, r) in s.relations() {
        match &r.repr {
            Repr::Composition(vc) if vc.asks.is_empty() && vc.judged_by.is_none() => imp.follow_the_read(obj, &r.name, |_| true),
            Repr::Object(vo) => imp.pairs.extend(borrow_implications(s, vo)),
            Repr::Grant(vg) => imp.admitted.extend(grant_admissions(s, obj, r, vg)),
            _ => {}
        }
    }
    imp
}

fn disjunct_node(d: &[(bool, Term)]) -> PermNode {
    let mut lits: Vec<PermNode> =
        d.iter().map(|(neg, t)| if *neg { PermNode::Not(Box::new(PermNode::Leaf(t.clone()))) } else { PermNode::Leaf(t.clone()) }).collect();
    if lits.len() == 1 { lits.remove(0) } else { PermNode::And(lits) }
}

fn write_op(pm: &Perm) -> Option<&'static str> {
    if !pm.has_layer("rls") || pm.predicate_only {
        return None;
    }
    match pm.maps.as_deref() {
        Some("update") => Some("update"),
        Some("delete") => Some("delete"),
        _ => None,
    }
}

fn admit_write_ops(o: &Object) -> Vec<(&Admit, &'static str)> {
    o.admits
        .iter()
        .flat_map(|a| {
            a.ops.iter().filter_map(move |op| match op.as_str() {
                "update" => Some((a, "update")),
                "delete" => Some((a, "delete")),
                _ => None,
            })
        })
        .collect()
}

fn object_writes(o: &Object) -> Vec<(&Perm, &'static str)> {
    o.perms.iter().filter_map(|p| write_op(p).map(|op| (p, op))).collect()
}

fn select_perm(o: &Object) -> Option<&Perm> {
    o.perms.iter().find(|p| p.has_layer("rls") && !p.predicate_only && p.maps.as_deref() == Some("select"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Escape {
    Permission,
    Requirement,
}

struct Reach<'a> {
    line: usize,
    obj: &'a Object,
    verb: &'a str,
    op: &'a str,
    what: String,
    sel: Option<&'a Perm>,
    escape: Escape,
    blind: bool,
}

impl Reach<'_> {
    fn finding(&self) -> Finding {
        let Reach { line, obj, verb, op, what, sel, escape, blind } = self;
        let (why, remedy) = match (escape, sel) {
            (Escape::Permission, Some(p)) => {
                (format!("the select permission {}.{} does not reach", obj.name, p.verb), "reach them in the select permission".to_string())
            }
            (Escape::Permission, None) => (format!("no select permission on {} reaches", obj.name), "add a select permission that reaches them".to_string()),
            (Escape::Requirement, p) => {
                let sel_verb = p.map_or("", |p| p.verb.as_str());
                (
                    format!("that {}'s `require {sel_verb}` refuses", obj.name),
                    format!("make `require {verb}` imply `require {sel_verb}`, or widen `require {sel_verb}`"),
                )
            }
        };
        let tail = if *blind {
            "kept as a warning because the permission is marked `blind`".to_string()
        } else {
            format!("{remedy}, or mark the permission `blind` if it is meant to {op} without reading")
        };
        let statement = if *op == "update" { "an UPDATE" } else { "a DELETE" };
        let admits = if what.starts_with("its terms ") { "admit" } else { "admits" };
        Finding::at(
            *line,
            format!(
                "permission {}.{verb} maps {op}, and {what} {admits} callers {why}; Postgres applies {statement} only to rows the SELECT policy shows, so for those callers it changes nothing and reports success: {tail}",
                obj.name
            ),
        )
    }
}

struct Oversized<'a> {
    line: usize,
    obj: &'a Object,
    verb: &'a str,
    op: &'a str,
    what: String,
    blind: bool,
}

impl Oversized<'_> {
    fn finding(&self) -> Finding {
        let Oversized { line, obj, verb, op, what, blind } = self;
        let tail = if *blind {
            "kept as a warning because the permission is marked `blind`".to_string()
        } else {
            format!("write {what} with fewer alternatives, or mark the permission `blind` if it is meant to {op} without reading")
        };
        Finding::at(
            *line,
            format!(
                "permission {}.{verb} maps {op}, but {what} expands past {DNF_LIMIT} conjunctions, too many to check that the SELECT policy shows every row it lets a caller {op}: {tail}",
                obj.name
            ),
        )
    }
}

#[derive(Debug, Default)]
pub(crate) struct WriteReach {
    pub(crate) errors: Vec<Finding>,
    pub(crate) warnings: Vec<Finding>,
}

impl WriteReach {
    fn push(&mut self, f: Finding, blind: bool) {
        if blind {
            self.warnings.push(f);
        } else {
            self.errors.push(f);
        }
    }

    fn report(&mut self, f: &Reach<'_>) {
        self.push(f.finding(), f.blind);
    }

    fn oversized(&mut self, f: &Oversized<'_>) {
        self.push(f.finding(), f.blind);
    }
}

struct ObjectReach<'a> {
    obj: &'a Object,
    sel: Option<&'a Perm>,
    sel_permission: Shown<'a>,
    sel_requirement: Shown<'a>,
    requirements: [(&'static str, Expr); 2],
    writes: Vec<(&'a Perm, &'static str)>,
    admits: Vec<(&'a Admit, &'static str)>,
}

impl<'a> ObjectReach<'a> {
    fn escape(&self, write: &Expr, op: &str) -> Result<Option<Escape>, TooLarge> {
        let mut asked = vec![write];
        asked.extend(self.requirements.iter().filter(|(o, _)| *o == op).map(|(_, r)| r));
        for (part, escape) in [(&self.sel_permission, Escape::Permission), (&self.sel_requirement, Escape::Requirement)] {
            if part.every_way(&asked)? == Asked::NotShown {
                return Ok(Some(escape));
            }
        }
        Ok(None)
    }

    fn writes_op(&self, op: &str) -> bool {
        self.writes.iter().any(|(_, w)| *w == op) || self.admits.iter().any(|(_, w)| *w == op)
    }

    fn finding(&self, line: usize, verb: &'a str, op: &'a str, what: String, escape: Escape, blind: bool) -> Reach<'a> {
        Reach { line, obj: self.obj, verb, op, what, sel: self.sel, escape, blind }
    }

    fn oversized(&self, line: usize, verb: &'a str, op: &'a str, what: String, blind: bool) -> Oversized<'a> {
        Oversized { line, obj: self.obj, verb, op, what, blind }
    }
}

struct WriteTerm<'a> {
    pm: &'a Perm,
    op: &'static str,
    structural: BTreeSet<String>,
}

fn without_alone(e: Expr, structural: &BTreeSet<String>) -> Expr {
    match e {
        Expr::Atom(a) if structural.contains(&a) => Expr::Or(Vec::new()),
        Expr::Or(kids) => Expr::Or(kids.into_iter().map(|k| without_alone(k, structural)).collect()),
        other => other,
    }
}

fn quoted_terms(trees: &[PermNode]) -> String {
    let terms: Vec<String> = trees.iter().map(|t| format!("`{}`", PermNode::display(t))).collect();
    if let [one] = terms.as_slice() { format!("its term {one}") } else { format!("its terms {}", terms.join(", ")) }
}

impl Sql<'_> {
    fn requirement(&self, o: &Object, pm: Option<&Perm>) -> Option<Expr> {
        let Some(pm) = pm else { return Some(Expr::And(Vec::new())) };
        let req = self.perm_require_sql(o, pm, self.s.owner_subject(leaf(o))).ok()?;
        Some(if req.is_empty() { Expr::And(Vec::new()) } else { parse(&req) })
    }

    fn op_requirement(&self, o: &Object, op: &str) -> Option<Expr> {
        self.requirement(o, o.perms.iter().find(|p| p.has_layer("rls") && p.maps() == op))
    }

    fn select_permission(&self, o: &Object, sel: Option<&Perm>, virt: &Virtual) -> Option<Expr> {
        let Some(sel) = sel else { return Some(Expr::Or(Vec::new())) };
        self.admission_predicate(o, sel, self.s.owner_subject(leaf(o)), virt).ok().map(|pred| parse(&pred))
    }

    fn blind_misuse(&self) -> Vec<Finding> {
        self.s
            .objects
            .iter()
            .flat_map(|o| o.perms.iter().filter(|p| p.blind && write_op(p).is_none()).map(move |pm| (o, pm)))
            .map(|(o, pm)| {
                Finding::at(
                    pm.pos.line,
                    format!("permission {}.{} is marked `blind` but does not map update or delete under @rls; only a write can be blind", o.name, pm.verb),
                )
            })
            .collect()
    }

    fn object_reach<'a>(&self, imp: &'a Implications<'a>, o: &'a Object, virt: &Virtual) -> Option<ObjectReach<'a>> {
        let writes = object_writes(o);
        let admits = admit_write_ops(o);
        if writes.is_empty() && admits.is_empty() {
            return None;
        }
        let sel = select_perm(o);
        Some(ObjectReach {
            obj: o,
            sel,
            sel_permission: Shown::by(imp, &self.select_permission(o, sel, virt)?),
            sel_requirement: Shown::by(imp, &self.requirement(o, sel)?),
            requirements: [("update", self.op_requirement(o, "update")?), ("delete", self.op_requirement(o, "delete")?)],
            writes,
            admits,
        })
    }

    pub(crate) fn write_reach(&self) -> WriteReach {
        let asked = self.statement_asking();
        asked.write_reach_as_asked()
    }

    fn implications_of_far_ends(&self, virt: &Virtual) -> Implications<'_> {
        let mut imp = implications(self.s);
        for (obj, r) in self.s.relations() {
            let Repr::Composition(vc) = &r.repr else { continue };
            if vc.asks.is_empty() || vc.judged_by.is_some() {
                continue;
            }
            let reads: BTreeSet<&str> = ["update", "delete"].into_iter().filter(|op| self.far_end_reads(&imp, (obj, vc), op, virt)).collect();
            imp.follow_the_read(obj, &r.name, |op| reads.contains(op));
        }
        imp
    }

    fn write_reach_as_asked(&self) -> WriteReach {
        let mut out = WriteReach { errors: self.blind_misuse(), warnings: Vec::new() };
        let Ok(virt) = self.virtual_levels() else { return out };
        let imp = self.implications_of_far_ends(&virt);
        let marked = |o: &&Object| !never_passed_on(o).is_empty();
        let at_hops: Vec<Object> = self.s.objects.iter().filter(marked).map(as_a_hop_asks_it).collect();
        for o in self.s.objects.iter().chain(&at_hops) {
            if let Some(r) = self.object_reach(&imp, o, &virt) {
                self.check_structural_reach(&r, &virt, &mut out);
                self.check_write_terms(&r, &virt, &mut out);
                self.check_admit_arms(&r, &virt, &mut out);
            }
        }
        out
    }

    fn check_structural_reach(&self, r: &ObjectReach<'_>, virt: &Virtual, out: &mut WriteReach) {
        for op in ["update", "delete"].into_iter().filter(|op| r.writes_op(op)) {
            let structural = self.structural_branches(r.obj, virt, op);
            if structural.is_empty() {
                continue;
            }
            let write = r.writes.iter().find(|(_, w)| *w == op);
            let line = write.map_or(r.obj.pos.line, |(p, _)| p.pos.line);
            let verb = write.map_or("admit", |(p, _)| p.verb.as_str());
            let blind = write.is_some_and(|(p, _)| p.blind);
            let what = "a subject's own reach on this object".to_string();
            match r.escape(&parse(&structural.join(" OR ")), op) {
                Ok(Some(escape)) => out.report(&r.finding(line, verb, op, what, escape, blind)),
                Ok(None) => {}
                Err(TooLarge) => out.oversized(&r.oversized(line, verb, op, what, blind)),
            }
        }
    }

    fn check_write_terms(&self, r: &ObjectReach<'_>, virt: &Virtual, out: &mut WriteReach) {
        for &(pm, op) in &r.writes {
            let w = WriteTerm { pm, op, structural: self.structural_atoms(r.obj, virt, op) };
            if self.write_escape(r, &w, pm, virt) == Some(Ok(None)) {
                continue;
            }
            let found = spec_dnf(&pm.tree, false).and_then(|disjuncts| {
                disjuncts.iter().filter(|d| d.iter().any(|(neg, _)| !neg)).map(|d| self.disjunct_escape(r, &w, d, virt)).collect::<Result<Vec<_>, _>>()
            });
            let Ok(found) = found else {
                out.oversized(&r.oversized(pm.pos.line, &pm.verb, op, "its predicate".to_string(), pm.blind));
                continue;
            };
            let escapes: Vec<(PermNode, Escape)> = found.into_iter().flatten().collect();
            for (tree, _) in escapes.iter().filter(|(_, e)| *e == Escape::Permission) {
                let what = quoted_terms(std::slice::from_ref(tree));
                out.report(&r.finding(pm.pos.line, &pm.verb, op, what, Escape::Permission, pm.blind));
            }
            let refused: Vec<PermNode> = escapes.into_iter().filter(|(_, e)| *e == Escape::Requirement).map(|(t, _)| t).collect();
            if !refused.is_empty() {
                out.report(&r.finding(pm.pos.line, &pm.verb, op, quoted_terms(&refused), Escape::Requirement, pm.blind));
            }
        }
    }

    fn structural_atoms(&self, obj: &Object, virt: &Virtual, op: &str) -> BTreeSet<String> {
        self.structural_branches(obj, virt, op)
            .into_iter()
            .filter_map(|b| match parse(&b) {
                Expr::Atom(a) => Some(a),
                _ => None,
            })
            .collect()
    }

    fn disjunct_escape(&self, r: &ObjectReach<'_>, w: &WriteTerm<'_>, d: &[(bool, Term)], virt: &Virtual) -> Result<Option<(PermNode, Escape)>, TooLarge> {
        let mut part = w.pm.clone();
        part.tree = disjunct_node(d);
        Ok(self.write_escape(r, w, &part, virt).transpose()?.flatten().map(|escape| (part.tree, escape)))
    }

    fn write_escape(&self, r: &ObjectReach<'_>, w: &WriteTerm<'_>, pm: &Perm, virt: &Virtual) -> Option<Result<Option<Escape>, TooLarge>> {
        let pred = self.rls_predicate(r.obj, pm, self.s.owner_subject(leaf(r.obj)), virt).ok()?;
        Some(r.escape(&without_alone(parse(&pred), &w.structural), w.op))
    }

    fn check_admit_arms(&self, r: &ObjectReach<'_>, virt: &Virtual, out: &mut WriteReach) {
        let cust = self.s.owner_subject(leaf(r.obj));
        for &(a, op) in &r.admits {
            let Ok(pred) = self.admit_arm_predicate(r.obj, a, op, cust, virt) else { continue };
            let what = format!("its admit arm `{}`", PermNode::display(&a.tree));
            match r.escape(&parse(&pred), op) {
                Ok(Some(escape)) => out.report(&r.finding(a.pos.line, "admit", op, what, escape, false)),
                Ok(None) => {}
                Err(TooLarge) => out.oversized(&r.oversized(a.pos.line, "admit", op, what, false)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DNF_LIMIT, Expr, parse, product};
    use crate::shown::TooLarge;

    #[test]
    fn a_product_up_to_the_limit_is_kept_and_one_past_it_is_refused() {
        let (rows, cols) = ((0..16).collect::<Vec<usize>>(), (0..32).collect::<Vec<usize>>());
        assert_eq!(product(&rows, &cols, |r, c| r * 32 + c), Ok((0..DNF_LIMIT).collect()));
        let (rows, cols) = ((0..27).collect::<Vec<usize>>(), (0..19).collect::<Vec<usize>>());
        assert_eq!(product(&rows, &cols, |r, c| r * 19 + c), Err(TooLarge));
    }

    #[test]
    fn a_negated_condition_parses_to_that_condition_negated() {
        let atom = |a: &str| Expr::Atom(a.to_string());
        assert_eq!(parse("(a = 'x') IS NOT TRUE"), Expr::Not(Box::new(atom("a = 'x'"))));
        assert_eq!(parse("NOT (a IS NULL)"), Expr::Not(Box::new(atom("a IS NULL"))));
        assert_eq!(parse("(a = 'x' OR b = 'y') IS NOT TRUE"), Expr::Not(Box::new(Expr::Or(vec![atom("a = 'x'"), atom("b = 'y'")]))));
    }
}
