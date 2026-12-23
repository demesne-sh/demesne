use crate::analysis::rels_of;
use demesne_gocompat::quote;
use demesne_syntax::{Finding, Object, PermNode, Projection, Quantifier, Repr, Spec, Term};
use std::collections::HashSet;

/// Returns the projection of a name, and the object it reads.
#[must_use]
pub fn projection<'a>(s: &'a Spec, name: &str) -> Option<(&'a Object, &'a Projection)> {
    s.objects.iter().find_map(|o| o.projections.iter().find(|p| p.name == name).map(|p| (o, p)))
}

/// Returns the name under which a projection returns its object's key, `None` where it doesn't.
#[must_use]
pub fn key_returned<'a>(o: &Object, p: &'a Projection) -> Option<&'a str> {
    p.columns.iter().find(|c| c.column == o.pk()).map(|c| c.name.as_deref().unwrap_or(&c.column))
}

pub(crate) fn validate_listed(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    for o in &s.objects {
        for (whose, line, tree) in rules_of(o).into_iter().chain(projections_of(o)) {
            for t in under_a_not(tree, false).into_iter().filter(|t| borrows_a_listing(s, o, t, &mut HashSet::new())) {
                errs.push(Finding::at(
                    line,
                    format!(
                        "object {} {whose} asks {} under a `not` or in a `none`, and a rule of the object it borrows asks a listing: a listing says which rows the caller is shown, and not why another is missing from it",
                        quote(&o.name),
                        t.display()
                    ),
                ));
            }
            let outside = tree.leaves();
            let negated = under_a_not(tree, false);
            for t in tree.leaves_deep().into_iter().filter(|t| t.listed().is_some()) {
                let mut refuse = |why: &str| errs.push(Finding::at(line, format!("object {} {whose} uses {}, {why}", quote(&o.name), t.display())));
                if !outside.contains(&t) {
                    refuse("inside the brackets of a `some`, an `every` or a `none`, which are about an element or a declared row: write it outside them");
                }
                if negated.contains(&t) {
                    refuse("under a `not`: a listing says which rows the caller is shown, and not why another is missing from it");
                }
                if let Some(why) = t.listed().and_then(|(name, _)| fault_of(s, name)) {
                    refuse(&why);
                }
            }
        }
    }
    errs
}

fn rules_of(o: &Object) -> Vec<(String, usize, &PermNode)> {
    let perms = o.perms.iter().map(|p| (format!("permission {}", p.verb), p.pos.line, &p.tree));
    let admits = o.admits.iter().map(|a| (format!("admit {}", a.ops.join(", ")), a.pos.line, &a.tree));
    let requires = o.requires.iter().map(|r| (format!("require {}", r.verb), r.pos.line, &r.tree));
    perms.chain(admits).chain(requires).collect()
}

fn projections_of(o: &Object) -> impl Iterator<Item = (String, usize, &PermNode)> {
    o.projections.iter().map(|p| (format!("projection {}", p.name), p.pos.line, &p.tree))
}

fn under_a_not(n: &PermNode, negated: bool) -> Vec<&Term> {
    match n {
        PermNode::Leaf(t) => {
            let by_itself = t.declared_scope().is_some_and(|scope| scope.quantifier == Quantifier::None);
            let inside = t.bracketed().into_iter().flat_map(|body| under_a_not(body, negated || by_itself));
            negated.then_some(t).into_iter().chain(inside).collect()
        }
        PermNode::Not(k) => under_a_not(k, true),
        PermNode::And(kids) | PermNode::Or(kids) => kids.iter().flat_map(|k| under_a_not(k, negated)).collect(),
    }
}

fn fault_of(s: &Spec, name: &str) -> Option<String> {
    let Some((o, p)) = projection(s, name) else { return Some("which names no projection of the spec".into()) };
    if !p.given.is_empty() {
        return Some("whose projection takes values: only one that takes none answers the same for every row".into());
    }
    if key_returned(o, p).is_none() {
        return Some(format!("whose projection doesn't return {}, the key of {}", quote(o.pk()), quote(&o.name)));
    }
    asks_a_listing(s, o, &p.tree, &mut HashSet::new())
        .then(|| "whose projection asks a listing itself, by its own rule or by one it borrows: a listing may not ask another".into())
}

fn asks_a_listing<'a>(s: &'a Spec, o: &'a Object, tree: &'a PermNode, seen: &mut HashSet<(&'a str, &'a str)>) -> bool {
    tree.leaves_deep().into_iter().any(|t| t.listed().is_some() || borrows_a_listing(s, o, t, seen))
}

fn borrows_a_listing<'a>(s: &'a Spec, o: &'a Object, t: &Term, seen: &mut HashSet<(&'a str, &'a str)>) -> bool {
    let rels = rels_of(o);
    let Some(Repr::Object(vo)) = rels.get(t.ident()).map(|r| &r.repr) else { return false };
    let Some(other) = s.objects.iter().find(|x| x.name == vo.object) else { return false };
    let asked = vo.admits.as_deref().unwrap_or(&vo.verb);
    seen.insert((&other.name, asked)) && rules_of(other).into_iter().any(|(_, _, tree)| asks_a_listing(s, other, tree, seen))
}
