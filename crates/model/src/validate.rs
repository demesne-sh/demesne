use crate::SpecExt;
use crate::analysis::{
    GRANT_TO_ROLE_OR_ANYONE, ORDERED_TABLE_OPS, Rels, as_a_hop_asks_it, contains, go_type_name, grant_relation, grant_selector, is_perm_key_lit, mapped_perm,
    never_passed_on, object_grant_edge, object_uses_store_manage, op_to_cmd, rels_of,
};
use crate::closure;
use crate::conditional::{declared_columns, is_row_leaf};
use crate::error::Error;
use crate::schema::{exported_columns, exported_row};
use crate::topology;
use crate::vocab::to_runtime;
use demesne_gocompat::{fmt_slice, quote};
use demesne_syntax::{
    AbsentList, Admit, ArgSrc, Changelog, DeclaredScope, DeclaredSource, ExcludedBy, ExcludedScopes, Exclusion, Finding, Grant, GrantUse, Level, Marker,
    MarkerClosure, Matching, Object, PassedOn, Perm, PermNode, PermissionExport, PointCheck, ProbeAnswer, Projection, Quantifier, Relation, Repr, Require,
    RequiredOf, SomeScope, Spec, Subject, Taken, Term, TextLanguage, Through, TrackOwner, ViaClosure, ViaComposition, ViaGrant, ViaMemberIn, ViaObject,
    Vocabulary, WindowColumn,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const KNOWN_LAYERS: [&str; 4] = ["rls", "pdp", "kernel", "check"];
const KNOWN_BUILTINS: [&str; 30] = [
    "row_holds",
    "row_contains",
    "unexcluded",
    "excluded",
    "nearest",
    "clock",
    "app_scope",
    "scoped",
    "session",
    "open",
    "store_manage",
    "public",
    "kind",
    "self",
    "within",
    "holds",
    "holds_every",
    "claim",
    "row",
    "kept",
    "listed",
    "some",
    "element",
    "element_held",
    "declared",
    "slot",
    "slot_held",
    "holds_at",
    "required_at",
    "gone",
];
const EXPORT_PARAMETER_TYPES: [&str; 12] =
    ["text", "uuid", "smallint", "integer", "bigint", "boolean", "json", "jsonb", "numeric", "timestamptz", "timestamp", "date"];

fn table_op(s: &str) -> bool {
    matches!(s, "select" | "insert" | "update" | "delete")
}

#[derive(Debug)]
pub enum Structure {
    Fatal(Error),
    Errors(Vec<Finding>),
}

#[must_use]
pub fn validate_structure(s: &Spec) -> Structure {
    let chain = match topology::chain(s) {
        Ok(c) => c,
        Err(e) => return Structure::Fatal(e),
    };
    let level_names: HashSet<&str> = chain.iter().map(|l| l.name.as_str()).collect();
    let mut errs: Vec<Finding> = Vec::new();

    let (vocab_names, vocab_errs) = check_vocabs(s);
    errs.extend(vocab_errs);
    errs.extend(check_grants(s, &level_names));
    errs.extend(check_claims_block(s));
    for sub in &s.subjects {
        errs.extend(validate_subject(s, sub, &level_names, &vocab_names));
    }
    errs.extend(check_plane_bindings(s));
    errs.extend(check_admin_identity(s));
    errs.extend(check_role_store_planes(s, &chain));
    if let Err(e) = s.claims_contract() {
        errs.extend(e.into_findings());
    }
    for o in &s.objects {
        errs.extend(validate_object(s, o, &chain));
    }
    errs.extend(check_duplicate_maps(s));
    errs.extend(validate_cross_object_acyclic(s));
    errs.extend(validate_predicate_only_referenced(s));
    errs.extend(validate_anywhere(s));
    errs.extend(validate_grant_reach(s));
    errs.extend(validate_permission_exports(s));
    errs.extend(validate_probes(s));
    errs.extend(validate_nearests(s));
    errs.extend(validate_projections(s));
    errs.extend(validate_elements(s));
    errs.extend(crate::listed::validate_listed(s));
    errs.extend(validate_point_checks(s));
    errs.extend(validate_markers(s));
    errs.extend(validate_marker_lends(s));
    errs.extend(validate_exclusions(s));
    errs.extend(validate_proofs(s));
    errs.extend(validate_barred(s));
    errs.extend(validate_outline(s));
    errs.extend(validate_reads_of_excluded_tables(s));
    errs.extend(validate_never_passed_on(s));
    errs.extend(validate_borrows_of_the_marked(s));
    errs.extend(validate_what_the_marks_empty(s));
    errs.extend(validate_beneath(s));
    errs.extend(validate_chains(s));
    errs.extend(validate_role_forms(s));
    errs.extend(validate_grant_stores(s));
    errs.extend(validate_store_manage(s));
    errs.extend(check_emit_sites(s, &vocab_names));
    errs.extend(check_externals(s));
    errs.extend(check_closures(s));
    Structure::Errors(errs)
}

fn check_vocabs(s: &Spec) -> (HashSet<String>, Vec<Finding>) {
    let mut errs = Vec::new();
    let mut names = HashSet::new();
    for v in &s.vocabs {
        if names.contains(&v.name) {
            errs.push(Finding::at(v.pos.line, format!("duplicate vocabulary {}", quote(&v.name))));
        }
        names.insert(v.name.clone());
        errs.extend(validate_vocabulary(v));
    }
    (names, errs)
}

fn validate_vocabulary(v: &Vocabulary) -> Vec<Finding> {
    let mut errs = Vec::new();
    let perms: HashSet<&str> = v.permissions.iter().map(String::as_str).collect();
    let preset_names: HashSet<&str> = v.presets.iter().map(|p| p.name.as_str()).collect();
    for pr in &v.presets {
        if pr.star {
            continue;
        }
        for item in &pr.set {
            if perms.contains(item.as_str()) || preset_names.contains(item.as_str()) {
                continue;
            }
            errs.push(Finding::at(
                pr.pos.line,
                format!("preset {} references unknown permission/preset {} in vocabulary {}", quote(&pr.name), quote(item), quote(&v.name)),
            ));
        }
    }
    let rv = to_runtime(v);
    for im in &v.implications {
        if let Err(e) = rv.implied_permissions(&im.perm) {
            errs.push(Finding::at(im.pos.line, format!("{e}")));
        }
    }
    for r in &v.rank {
        if !preset_names.contains(r.as_str()) {
            errs.push(Finding::at(v.pos.line, format!("rank ladder names {} which is not a preset of vocabulary {}", quote(r), quote(&v.name))));
        }
    }
    errs
}

fn check_grants(s: &Spec, levels: &HashSet<&str>) -> Vec<Finding> {
    let mut errs = Vec::new();
    for g in &s.grants {
        if !levels.contains(g.level.as_str()) {
            errs.push(Finding::at(g.pos.line, format!("grant {} confers reach at unknown level {}", quote(&g.name), quote(&g.level))));
        }
        if g.claim_key.is_none() && (g.table.is_none() || g.grantee_col.is_none() || g.level_col.is_none()) {
            errs.push(Finding::at(g.pos.line, format!("grant {} must name an edge table, grantee column and level column", quote(&g.name))));
        }
        let mut seen = HashSet::new();
        for v in &g.verbs {
            if op_to_cmd(v).is_empty() {
                errs.push(Finding::at(
                    g.pos.line,
                    format!("grant {} confers unknown verb {} (expected select, insert, update or delete)", quote(&g.name), quote(v)),
                ));
            }
            if seen.contains(v) {
                errs.push(Finding::at(g.pos.line, format!("grant {} names verb {} twice", quote(&g.name), quote(v))));
            }
            seen.insert(v.clone());
        }
    }
    errs
}

fn check_claims_block(s: &Spec) -> Vec<Finding> {
    let Some(c) = &s.claims else { return Vec::new() };
    let mut errs = Vec::new();
    if c.setting.is_empty() {
        errs.push(Finding::at(c.pos.line, "claims block needs a setting name"));
    }
    if c.cast != "json" && c.cast != "jsonb" {
        errs.push(Finding::at(c.pos.line, format!("claims cast {} must be json or jsonb", quote(&c.cast))));
    }
    errs
}

fn validate_subject(s: &Spec, sub: &Subject, levels: &HashSet<&str>, vocabs: &HashSet<String>) -> Vec<Finding> {
    let mut errs = Vec::new();
    let line = sub.pos.line;
    let name = quote(&sub.name);
    if !matches!(sub.reach(), "self" | "descendants" | "grant") {
        errs.push(Finding::at(line, format!("subject {name} has reach {} — only self|descendants|grant are emittable (V2)", quote(sub.reach()))));
    }
    if !levels.contains(sub.anchor()) {
        errs.push(Finding::at(line, format!("subject {name} anchors at unknown level {} (V2)", quote(sub.anchor()))));
    }
    if sub.reach() == "grant" {
        errs.extend(check_subject_reach_grant(s, sub));
    }
    if !sub.roles().is_empty() && !vocabs.contains(sub.roles()) {
        errs.push(Finding::at(line, format!("subject {name} roles reference unknown vocabulary {}", quote(sub.roles()))));
    }
    if !matches!(sub.binds(), "" | "owner" | "admin") {
        errs.push(Finding::at(line, format!("subject {name} has unknown binding {} (binds owner|admin)", quote(sub.binds()))));
    }
    if levels.contains(sub.anchor()) {
        match s.pinned_columns(sub) {
            Err(e) => errs.extend(e.into_findings()),
            Ok((cols, is_virtual)) => {
                if cols.is_empty() && !is_virtual {
                    errs.push(Finding::at(line, format!("subject {name} pins no scope column yet does not anchor at a virtual level — unconditional reach is only allowed for a virtual-anchored operator (V7)")));
                }
            }
        }
    }
    if let Some(m) = &sub.membership
        && (m.table.is_empty() || m.id_col.is_empty() || m.flag_col.is_empty())
    {
        errs.push(Finding::at(line, format!("subject {name} membership must name a table, id column and flag column (V9)")));
    }
    if sub.transient {
        errs.extend(check_transient_subject(sub));
    }
    errs
}

fn check_subject_reach_grant(s: &Spec, sub: &Subject) -> Option<Finding> {
    let (line, name) = (sub.pos.line, quote(&sub.name));
    if sub.reach_grant().is_empty() {
        return Some(Finding::at(line, format!("subject {name} has `reach via grant` but names no grant")));
    }
    match s.grant_by_name(sub.reach_grant()) {
        None => Some(Finding::at(line, format!("subject {name} reaches via unknown grant {}", quote(sub.reach_grant())))),
        Some(g) if g.claim_key.is_some() => Some(Finding::at(line, format!("claim grant {} does not take a reaching subject", quote(&g.name)))),
        Some(_) => None,
    }
}

fn check_transient_subject(sub: &Subject) -> Vec<Finding> {
    let (line, name) = (sub.pos.line, quote(&sub.name));
    let mut errs = Vec::new();
    if sub.identifies().is_empty() {
        errs.push(Finding::at(line, format!("transient subject {name} must name the claim it is identified by (`identifies <claim>`)")));
    }
    if sub.reach() != "self" {
        errs.push(Finding::at(
            line,
            format!("transient subject {name} must `reach self`: it stands for one request, not a principal with descendants or grants"),
        ));
    }
    if !sub.roles_none || !sub.roles().is_empty() {
        errs.push(Finding::at(
            line,
            format!("transient subject {name} must be `roles none`: a role is held by a standing principal, and a transient subject is a claim on one request"),
        ));
    }
    if !sub.binds().is_empty() {
        errs.push(Finding::at(
            line,
            format!("transient subject {name} cannot bind a plane (`binds {}`): a plane's owner is a standing principal", sub.binds()),
        ));
    }
    if sub.membership.is_some() {
        errs.push(Finding::at(line, format!("transient subject {name} cannot be identified via a membership")));
    }
    errs
}

fn check_plane_bindings(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    let mut owner_at: HashMap<&str, &str> = HashMap::new();
    let mut admin_sub = "";
    for sub in &s.subjects {
        match sub.binds() {
            "owner" => {
                if let Some(prev) = owner_at.get(sub.anchor()).filter(|p| !p.is_empty()) {
                    errs.push(Finding::unplaced(format!(
                        "subjects {} and {} both `binds owner` at level {} — the owner plane must be unambiguous",
                        quote(prev),
                        quote(&sub.name),
                        quote(sub.anchor())
                    )));
                }
                owner_at.insert(sub.anchor(), &sub.name);
            }
            "admin" => {
                if !admin_sub.is_empty() {
                    errs.push(Finding::unplaced(format!(
                        "subjects {} and {} both `binds admin` — the admin plane must be unambiguous",
                        quote(admin_sub),
                        quote(&sub.name)
                    )));
                }
                admin_sub = &sub.name;
            }
            _ => {}
        }
    }
    errs
}

fn check_admin_identity(s: &Spec) -> Vec<Finding> {
    if s.subjects.iter().any(|sub| sub.binds() == "admin" || sub.identifies() == "sub") {
        return Vec::new();
    }
    let refuse = |line: usize, what: String| {
        Finding::at(
            line,
            format!(
                "{what} asks about the admin's identity, but no subject binds admin and none is identified by sub, so it would read the claim sub, which no subject declares; add `binds admin` to the subject it asks about"
            ),
        )
    };
    let mut errs = Vec::new();
    for o in &s.objects {
        let asks = |t: &&Term| asks_admin_identity(o, t);
        let paths = o.relations.iter().filter_map(|r| match &r.repr {
            Repr::Composition(ViaComposition { path: Some(p), .. }) => Some((r, p)),
            _ => None,
        });
        for (r, p) in paths {
            for t in p.along.leaves_deep().into_iter().filter(asks) {
                errs.push(refuse(r.pos.line, format!("object {} relation {} path term `{}`", quote(&o.name), quote(&r.name), t.display())));
            }
        }
        for pm in &o.perms {
            if let Some(col) = &pm.self_check {
                errs.push(refuse(pm.pos.line, format!("permission {}.{} `selfcheck {col}`", o.name, pm.verb)));
            }
            if !(pm.has_layer("rls") || pm.has_layer("check")) {
                continue;
            }
            for t in pm.tree.leaves_deep().into_iter().filter(asks) {
                errs.push(refuse(pm.pos.line, format!("permission {}.{} term `{}`", o.name, pm.verb, t.display())));
            }
        }
        for rq in &o.requires {
            for t in rq.tree.leaves_deep().into_iter().filter(asks) {
                errs.push(refuse(rq.pos.line, format!("object {} require {} term `{}`", quote(&o.name), quote(&rq.verb), t.display())));
            }
        }
        for a in &o.admits {
            for t in a.tree.leaves_deep().into_iter().filter(asks) {
                errs.push(refuse(a.pos.line, format!("object {} admit term `{}`", quote(&o.name), t.display())));
            }
        }
    }
    errs
}

fn asks_admin_identity(o: &Object, t: &Term) -> bool {
    if !t.walk_verb().is_empty() || t.holds_every().is_some() || matches!(t.builtin(), "holds" | "holds_every" | "self") {
        return true;
    }
    let name = match t.builtin() {
        "session" => t.session_rel(),
        "" => t.ident(),
        _ => return false,
    };
    o.relations.iter().find(|r| r.name == name).is_some_and(|r| match &r.repr {
        Repr::Role => true,
        Repr::MemberIn(mi) => mi.reached_by,
        _ => false,
    })
}

fn check_role_store_planes(s: &Spec, chain: &[&Level]) -> Vec<Finding> {
    let mut errs = Vec::new();
    let non_virtual = chain.iter().filter(|l| !l.is_virtual).count();
    let known: HashSet<&str> = chain.iter().map(|l| l.name.as_str()).collect();
    let mut by_fn: HashMap<String, &str> = HashMap::new();
    for rs in &s.role_stores {
        let f = s.holds_perm_fn(rs);
        match by_fn.get(&f).filter(|n| !n.is_empty()) {
            Some(prev) => errs.push(Finding::unplaced(format!(
                "rolestores {} and {} both compile their @holds check to {}() — rename one so each rolestore has its own definer",
                quote(prev),
                quote(&rs.name),
                f
            ))),
            None => {
                by_fn.insert(f, &rs.name);
            }
        }
        let Some(plane) = &rs.plane else { continue };
        if !known.contains(plane.as_str()) {
            errs.push(Finding::at(rs.pos.line, format!("rolestore {} declares `plane {}`, which is not a topology level", quote(&rs.name), plane)));
            continue;
        }
        if rs.scope_cols.len() < non_virtual {
            errs.push(Finding::at(rs.pos.line, format!("rolestore {} declares `plane {}` but names only {} of the {} non-virtual levels in `scope` — every level below the plane must be named so the floor can pin it NULL, or an assignment scoped there would satisfy the plane's check", quote(&rs.name), plane, rs.scope_cols.len(), non_virtual)));
        }
    }
    errs
}

fn check_emit_sites(s: &Spec, vocabs: &HashSet<String>) -> Vec<Finding> {
    let mut errs = Vec::new();
    for pr in &s.procedures {
        if !vocabs.contains(&pr.emit_site) {
            errs.push(Finding::at(pr.pos.line, format!("procedures block targets unknown vocabulary {} (V10)", quote(&pr.emit_site))));
        }
    }
    for u in &s.ungoverned {
        if !vocabs.contains(&u.emit_site) {
            errs.push(Finding::at(u.pos.line, format!("ungoverned block targets unknown vocabulary {} (V10)", quote(&u.emit_site))));
        }
    }
    errs
}

fn validate_predicate_only_referenced(s: &Spec) -> Vec<Finding> {
    let mut referenced: HashSet<String> = s.proofs.iter().map(|p| format!("{}.{}", p.object, p.verb)).collect();
    for obj in &s.objects {
        for r in &obj.relations {
            if let Repr::Object(vo) = &r.repr {
                referenced.insert(format!("{}.{}", vo.object, vo.verb));
            }
        }
        referenced.extend(required_at_hops(obj).filter_map(|(_, asked)| match asked {
            RequiredOf::Permission(verb) => Some(format!("{}.{verb}", obj.name)),
            RequiredOf::Operation(_) => None,
        }));
        referenced.extend(compositions(obj).flat_map(|(_, vc)| &vc.asks).map(|ask| format!("{}.{}", obj.name, ask.permission)));
        let judging = compositions(obj).filter_map(|(r, vc)| vc.judged_by.as_ref().map(|verb| (r, verb)));
        let asked_beside = |r: &Relation, verb: &str| {
            let trees = obj.perms.iter().filter(|pm| pm.verb != verb).map(|pm| &pm.tree).chain(obj.requires.iter().map(|rq| &rq.tree));
            trees.flat_map(PermNode::leaves_deep).any(|t| t.ident() == r.name)
        };
        referenced.extend(judging.filter(|(r, verb)| asked_beside(r, verb)).map(|(_, verb)| format!("{}.{verb}", obj.name)));
        referenced.extend(obj.point_checks.iter().map(|c| format!("{}.{}", obj.name, c.verb)));
        referenced.extend(obj.marker_lends.iter().map(|l| format!("{}.{}", obj.name, l.verb)));
    }
    let mut errs = Vec::new();
    for obj in &s.objects {
        for pm in &obj.perms {
            if pm.predicate_only && !referenced.contains(&format!("{}.{}", obj.name, pm.verb)) {
                errs.push(Finding::at(pm.pos.line, format!("permission {}.{} is `predicate` (predicate-only) but no `via object {}->{}` borrows it — a lent authority that is never borrowed is dead, unverified SQL", obj.name, pm.verb, obj.name, pm.verb)));
            }
        }
    }
    errs
}

/// The terms an `anywhere` predicate may hold: the roles, and what the row or the session says of itself.
const ASKED_ANYWHERE: [&str; 6] = ["holds", "holds_every", "row", "claim", "kind", "within"];

fn validate_anywhere(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    for (o, pm) in s.objects.iter().flat_map(|o| o.perms.iter().map(move |pm| (o, pm))) {
        let Some(anywhere) = pm.anywhere else { continue };
        let at = |why: String| Finding::at(pm.pos.line, format!("permission {}.{} is asked `anywhere`, {why}", o.name, pm.verb));
        errs.extend(misused_anywhere(s, o, pm).map(at));
        errs.extend(absent_list_unsaid(s, pm, anywhere.absent).map(at));
        errs.extend(asked_anywhere_otherwise(s, o, pm).into_iter().map(&at));
    }
    errs
}

fn asks_a_role(t: &Term) -> bool {
    matches!(t.builtin(), "holds" | "holds_every")
}

fn misused_anywhere(s: &Spec, o: &Object, pm: &Perm) -> Option<String> {
    let at_the_rows_place = pm.tree.leaves_deep().into_iter().find(|t| t.builtin() == "holds");
    if let Some(t) = at_the_rows_place.filter(|_| !o.is_level_entity() || s.level_is_virtual(o.level())) {
        return Some(format!(
            "but object {} isn't a level's own (`level <name>`): only that object's row says for itself what lies above it. Ask {} there, or `@holds(<permission> every <column> at <level>)`, which looks each place up",
            quote(&o.name),
            t.display()
        ));
    }
    if pm.layers != ["rls"] || pm.guard.is_some() || pm.self_check.is_some() {
        return Some("which goes with `@rls predicate` alone, and with no `guard` or `selfcheck`".into());
    }
    let strange = |t: &&Term| !t.walk_verb().is_empty() || !t.grant_ref().is_empty() || !ASKED_ANYWHERE.contains(&t.builtin());
    if let Some(t) = pm.tree.leaves_deep().into_iter().find(strange) {
        return Some(format!(
            "and {} may count on the caller's own place, which nothing holds the row to there: write only @holds, @row, @claim, @kind and @within",
            t.display()
        ));
    }
    if let Some(n) = role_under_a_not(&pm.tree) {
        return Some(format!("and `{n}` asks a role under a `not`: whoever has no role anywhere would pass it"));
    }
    unbound_branch(&pm.tree, &asks_a_role).map(|branch| format!("and its branch `{branch}` asks no @holds: it would hold wherever the row lies"))
}

fn role_under_a_not(n: &PermNode) -> Option<String> {
    match n {
        PermNode::Leaf(_) => None,
        PermNode::Not(k) => k.leaves_deep().into_iter().any(asks_a_role).then(|| n.display()),
        PermNode::And(kids) | PermNode::Or(kids) => kids.iter().find_map(role_under_a_not),
    }
}

fn absent_list_unsaid(s: &Spec, pm: &Perm, absent: Option<AbsentList>) -> Option<String> {
    let lists = crate::analysis::narrowing_claims(s, &pm.tree);
    match (lists.first(), absent) {
        (Some(list), None) => Some(format!(
            "and doesn't say what a session without claim {} means, whose roles nothing narrows: write `absent refuses`, or `absent counts` if they count whole",
            quote(list)
        )),
        (None, Some(_)) => Some("and says what an absent list means, but no role store it reads has a `within claim`: take the `absent` out".into()),
        _ => None,
    }
}

fn asked_anywhere_otherwise(s: &Spec, lender: &Object, pm: &Perm) -> Vec<String> {
    let mut errs = Vec::new();
    for (o, r) in s.relations() {
        let Repr::Object(vo) = &r.repr else { continue };
        if vo.object != lender.name || vo.verb != pm.verb {
            continue;
        }
        let borrow = format!("relation {} of object {}", quote(&r.name), quote(&o.name));
        if vo.op.is_some() {
            errs.push(format!("but {borrow} borrows it `for` an operation, whose arms are held to the caller's place"));
        }
        if negates_relation(o, &r.name) {
            errs.push(format!(
                "but {borrow} is negated, or inside the brackets of a `none`, so whoever has no role there would pass it: write it only positively"
            ));
        }
    }
    let asked_by_its_own = compositions(lender).any(|(_, vc)| vc.asks.iter().any(|ask| ask.permission == pm.verb) || vc.judged_by.as_ref() == Some(&pm.verb))
        || required_at_hops(lender).any(|(_, asked)| matches!(asked, RequiredOf::Permission(verb) if *verb == pm.verb))
        || lender.point_checks.iter().any(|c| c.verb == pm.verb)
        || lender.marker_lends.iter().any(|l| l.verb == pm.verb)
        || s.proofs.iter().any(|p| p.object == lender.name && p.verb == pm.verb);
    if asked_by_its_own {
        errs.push("but a chain, a proof, a point check or a lent marker asks it too: only a `via object` may".into());
    }
    errs
}

fn validate_object(s: &Spec, o: &Object, chain: &[&Level]) -> Vec<Finding> {
    let mut errs = Vec::new();
    errs.extend(check_scope_path(s, o, chain));
    errs.extend(check_level_entity(s, o, chain));
    let (rels, rel_errs) = check_object_relations(s, o);
    errs.extend(rel_errs);
    errs.extend(check_grant_rel_count(o));
    errs.extend(check_track_changelog(o));
    errs.extend(check_gates(s, o, &rels));
    for pm in &o.perms {
        errs.extend(validate_perm(s, o, pm, &rels));
    }
    errs.extend(check_requires(s, o, &rels));
    errs.extend(validate_admits(s, o, &rels));
    errs.extend(check_field_access(o));
    errs
}

fn check_scope_path(s: &Spec, o: &Object, chain: &[&Level]) -> Vec<Finding> {
    let leaf_level = o.scoped.last().map_or("", String::as_str);
    let leaf_is_virtual = s.level_by_name(leaf_level).is_some_and(|l| l.is_virtual);
    if o.scoped.is_empty() {
        return vec![Finding::at(o.pos.line, format!("object {} declares no scoped path (V6)", quote(&o.name)))];
    }
    if leaf_is_virtual {
        if o.scoped.len() != 1 {
            return vec![Finding::at(
                o.pos.line,
                format!(
                    "object {} is scoped at virtual level {} (a global object) but declares a multi-level path {} — a global object carries no containment columns (V6)",
                    quote(&o.name),
                    quote(leaf_level),
                    fmt_slice(&o.scoped)
                ),
            )];
        }
        return check_scope_wildcards(s, o);
    }
    let Ok(paths) = topology::ancestor_paths(s, leaf_level) else {
        return vec![Finding::at(o.pos.line, format!("object {} scoped leaf {} is not a topology level (V6)", quote(&o.name), quote(leaf_level)))];
    };
    let in_ancestry: HashSet<&str> = paths.iter().flatten().map(|l| l.name.as_str()).collect();
    let want: Vec<&str> = chain.iter().filter(|l| in_ancestry.contains(l.name.as_str()) && !l.is_virtual).map(|l| l.name.as_str()).collect();
    let ok = want.len() == o.scoped.len() && want.iter().zip(&o.scoped).all(|(w, s)| w == s);
    if !ok {
        return vec![Finding::at(
            o.pos.line,
            format!(
                "object {} scoped {} is not the non-virtual ancestry of {} in topological order (expected {}) (V6)",
                quote(&o.name),
                fmt_slice(&o.scoped),
                quote(leaf_level),
                fmt_slice(&want)
            ),
        )];
    }
    check_scope_wildcards(s, o)
}

fn check_scope_wildcards(s: &Spec, o: &Object) -> Vec<Finding> {
    let mut errs = Vec::new();
    for lvl in &o.scope_wildcards {
        if s.level_is_virtual(lvl) {
            errs.push(Finding::at(o.pos.line, format!("object {} declares `{} wildcard`, but {} is a virtual level — containment emits no conjunct for a virtual level, so the marker could never narrow or widen anything (V6)", quote(&o.name), lvl, quote(lvl))));
        } else if o.is_level_entity() && lvl == o.level() {
            errs.push(Finding::at(o.pos.line, format!("object {} declares `{} wildcard`, but {} is its own level, whose scope column is the primary key {} — a primary key is never NULL, so the marker could never match a row (V6)", quote(&o.name), lvl, quote(lvl), quote(o.pk()))));
        }
        let mut seen = HashSet::new();
        for v in o.scope_wildcard_verbs.get(lvl).map_or(&[][..], Vec::as_slice) {
            if op_to_cmd(v).is_empty() {
                errs.push(Finding::at(
                    o.pos.line,
                    format!(
                        "object {} wildcard at {} confers unknown verb {} (expected select, insert, update or delete)",
                        quote(&o.name),
                        quote(lvl),
                        quote(v)
                    ),
                ));
            }
            if seen.contains(v) {
                errs.push(Finding::at(o.pos.line, format!("object {} wildcard at {} names verb {} twice", quote(&o.name), quote(lvl), quote(v))));
            }
            seen.insert(v.clone());
        }
    }
    for lvl in &o.scope_exact {
        if s.level_is_virtual(lvl) {
            errs.push(Finding::at(
                o.pos.line,
                format!(
                    "object {} declares `{} exact`, but {} is a virtual level — containment emits no conjunct for a virtual level (V6)",
                    quote(&o.name),
                    lvl,
                    quote(lvl)
                ),
            ));
        } else if o.is_level_entity() && lvl == o.level() {
            errs.push(Finding::at(
                o.pos.line,
                format!(
                    "object {} declares `{} exact`, but {} is its own level, whose scope column is the primary key {} — a primary key is never NULL, so plain containment already is exact (V6)",
                    quote(&o.name),
                    lvl,
                    quote(lvl),
                    quote(o.pk())
                ),
            ));
        }
    }
    for lvl in o.scope_wildcard_verbs.keys() {
        if !o.scope_is_wildcard(lvl) {
            errs.push(Finding::at(o.pos.line, format!("object {} bounds a wildcard at level {} that it does not declare", quote(&o.name), quote(lvl))));
        }
    }
    errs
}

fn check_level_entity(s: &Spec, o: &Object, chain: &[&Level]) -> Vec<Finding> {
    let Some(level) = &o.level else { return Vec::new() };
    let mut errs = Vec::new();
    if !chain.iter().any(|l| &l.name == level) {
        errs.push(Finding::at(o.pos.line, format!("object {} declares level {} which is not a topology level", quote(&o.name), quote(level))));
    }
    if o.scoped.last() != Some(level) && !scoped_only_above(s, o, level, chain) {
        errs.push(Finding::at(
            o.pos.line,
            format!(
                "object {} level {} must be its deepest scoped level, or the object must be scoped at exactly the levels above {}",
                quote(&o.name),
                quote(level),
                quote(level)
            ),
        ));
    }
    if let Some(other) = s.levels().iter().find(|l| !l.is_virtual && l.name != *level && l.scope_column() == o.pk()) {
        errs.push(Finding::at(
            o.pos.line,
            format!(
                "object {} is level {level}'s own table, and its pk {} is the column of level {}: each {level} would be compared with the {} it is in, and never be the same: name the column that holds the {level}'s own id",
                quote(&o.name),
                quote(o.pk()),
                quote(&other.name),
                other.name
            ),
        ));
    }
    errs
}

fn scoped_only_above(s: &Spec, o: &Object, level: &str, chain: &[&Level]) -> bool {
    if s.level_is_virtual(level) || contains(&o.scoped, level) {
        return false;
    }
    let Ok(paths) = topology::ancestor_paths(s, level) else { return false };
    let above: HashSet<&str> = paths.iter().flatten().map(|l| l.name.as_str()).filter(|l| *l != level).collect();
    let want: Vec<&str> = chain.iter().filter(|l| above.contains(l.name.as_str()) && !l.is_virtual).map(|l| l.name.as_str()).collect();
    !want.is_empty() && want.iter().copied().eq(o.scoped.iter().map(String::as_str))
}

fn check_object_relations<'a>(s: &Spec, o: &'a Object) -> (Rels<'a>, Vec<Finding>) {
    let mut errs = Vec::new();
    let mut rels: Rels = HashMap::new();
    for r in &o.relations {
        if rels.contains_key(r.name.as_str()) {
            errs.push(Finding::at(r.pos.line, format!("object {} has duplicate relation {}", quote(&o.name), quote(&r.name))));
        }
        rels.insert(r.name.as_str(), r);
        match &r.repr {
            Repr::MemberIn(mi) if s.level_by_name(&mi.level).is_none() => errs.push(Finding::at(
                r.pos.line,
                format!("object {} relation {} via memberin references unknown level {}", quote(&o.name), quote(&r.name), quote(&mi.level)),
            )),
            Repr::MemberIn(ViaMemberIn { level, principal: ArgSrc::Col(principal), scope: ArgSrc::Col(scope), .. }) => errs.push(Finding::at(
                r.pos.line,
                format!(
                    "object {} relation {} via memberin takes both its principal ({principal}) and its scope ({scope}) from the row, but its function answers only about the caller, so it would admit no one but the row's own principal; name a claim on one side, as in `memberin {level}(@<claim>, {scope})` or `memberin {level}({principal}, @<claim>)`",
                    quote(&o.name),
                    quote(&r.name)
                ),
            )),
            Repr::Closure(c) => errs.extend(check_closure_relation(s, o, r, c)),
            Repr::Object(vo) => {
                errs.extend(validate_borrow_operation(s, r, vo));
                errs.extend(validate_admission_borrow(s, r, vo));
                errs.extend(validate_asked_once(o, r, vo));
                errs.extend(validate_named_function(s, r, vo));
            }
            Repr::Role => errs.extend(check_via_role(s, o, r)),
            _ => {}
        }
        if let Repr::Group(g) = &r.repr
            && g.materialized
            && r.types.len() > 1
        {
            errs.push(Finding::at(r.pos.line, format!("object {} relation {} is `via group ... materialized` with multiple kinds {} — a materialized via-group must be single-kind (the flat tags only one principal_kind and the floor matches the id alone)", quote(&o.name), quote(&r.name), fmt_slice(&r.types))));
        }
        if let Repr::Grant(g) = &r.repr
            && g.is_async
            && !g.tracked
        {
            errs.push(Finding::at(r.pos.line, format!("object {} relation {} is `via grant ... async` without `tracked` — the async affordance index is maintained off the changelog, which requires `tracked`", quote(&o.name), quote(&r.name))));
        }
        if let Repr::Grant(g) = &r.repr
            && g.is_async
            && s.changelog == Some(Changelog::Announced)
        {
            errs.push(Finding::at(r.pos.line, format!("object {} relation {} is `via grant ... async`, whose index is kept from the changelog's rows, and `changelog announced` keeps none: drop one of the two", quote(&o.name), quote(&r.name))));
        }
        if let Repr::Grant(g) = &r.repr {
            errs.extend(check_grant_admits(o, r, g));
            errs.extend(check_grant_principals(o, r, g));
        }
        errs.extend(check_transient_relation(s, o, r));
        errs.extend(check_one_claim(s, o, r));
    }
    (rels, errs)
}

fn check_grant_admits(o: &Object, r: &Relation, g: &ViaGrant) -> Vec<Finding> {
    let at = |msg: String| Finding::at(r.pos.line, format!("object {} relation {} {msg}", quote(&o.name), quote(&r.name)));
    let mut errs = Vec::new();
    for (i, rule) in g.admits.iter().enumerate() {
        if g.admits[..i].iter().any(|earlier| earlier.access == rule.access) {
            errs.push(at(format!("says what {} admits twice — list every class it admits on one `{} admits` clause", quote(&rule.access), rule.access)));
        }
        for (j, also) in rule.also.iter().enumerate() {
            if *also == rule.access {
                errs.push(at(format!("says {} admits itself — a grant term always admits its own class", quote(&rule.access))));
            } else if rule.also[..j].contains(also) {
                errs.push(at(format!("says {} admits {} twice", quote(&rule.access), quote(also))));
            } else if g.admits.iter().any(|other| other.access == *also) {
                errs.push(at(format!(
                    "says {} admits {}, which admits classes of its own — admitting is not transitive, so list on {}'s clause every class it admits",
                    quote(&rule.access),
                    quote(also),
                    rule.access
                )));
            }
        }
    }
    errs
}

fn check_grant_principals(o: &Object, r: &Relation, g: &ViaGrant) -> Vec<Finding> {
    let at = |msg: String| Finding::at(r.pos.line, format!("object {} relation {} {msg}", quote(&o.name), quote(&r.name)));
    let mut errs = Vec::new();
    let mut kinds: Vec<(&str, &str)> = r.types.iter().map(|t| (t.as_str(), "names a subject")).collect();
    kinds.extend(g.group_kind_val.as_deref().map(|k| (k, "marks a grant to a group")));
    let mut clauses = vec![
        ("role", g.role.as_ref().map(|role| role.kind.as_str()), "marks a grant to a role"),
        ("anyone", g.anyone.as_ref().map(|anyone| anyone.kind.as_str()), "marks a grant to anyone"),
    ];
    clauses.extend(g.held.iter().map(|held| ("held", Some(held.kind.as_str()), "marks a grant to who holds a word")));
    for (clause, kind, marks) in clauses {
        let Some(kind) = kind else { continue };
        if kind.is_empty() {
            errs.push(at(format!("gives its `{clause}` grants an empty kind — name the value of {} that marks them", quote(&g.kind_col))));
        } else if let Some((_, what)) = kinds.iter().find(|(taken, _)| *taken == kind) {
            errs.push(at(format!(
                "gives its `{clause}` grants the kind {}, which already {what} — each kind of grant needs its own value of {}",
                quote(kind),
                quote(&g.kind_col)
            )));
        }
        kinds.push((kind, marks));
    }
    if let Some(anyone) = &g.anyone {
        for (i, class) in anyone.at.iter().enumerate() {
            if anyone.at[..i].contains(class) {
                errs.push(at(format!("names {} twice in its `anyone ... at` list", quote(class))));
            }
        }
    }
    if g.goes_beyond_subjects() && r.types.iter().skip(1).any(|t| t == GRANT_TO_ROLE_OR_ANYONE) {
        errs.push(at(format!(
            "names the subject {} beside grants to a role, to anyone or to who holds a word — their functions would share a name; rename the subject",
            quote(GRANT_TO_ROLE_OR_ANYONE)
        )));
    }
    if g.is_async && g.goes_beyond_subjects() {
        errs.push(at(
            "is `async` with grants to a role, to anyone or to who holds a word — the async index answers one principal's rows, and these grants name none"
                .into(),
        ));
    }
    errs
}

fn check_closure_relation(s: &Spec, o: &Object, r: &Relation, c: &ViaClosure) -> Vec<Finding> {
    let at = |msg: String| Finding::at(r.pos.line, format!("object {} relation {}: {msg}", quote(&o.name), quote(&r.name)));
    let mut errs = Vec::new();
    let edge = closure::edge(s, &c.closure);
    if c.ancestor_col == c.descendant_col {
        errs.push(at(format!("closure {} names {} as both of its columns — an edge runs between two", c.closure, quote(&c.ancestor_col))));
    } else if let Some(edge) = &edge {
        if edge.relation_direction(c).is_none() {
            errs.push(at(format!(
                "closure {}({}, {}) matches no edge of the closure, which is ({}, {}) — name its columns ancestor first to reach beneath the caller, descendant first to reach above",
                c.closure, c.ancestor_col, c.descendant_col, edge.ancestor_col, edge.descendant_col
            )));
        }
        if let (Some(mine), Some(theirs)) = (c.base.as_deref(), edge.base)
            && (mine, c.base_id.as_deref().unwrap_or(""), c.base_parent.as_deref().unwrap_or("")) != (theirs.table, theirs.id_col, theirs.parent_col)
        {
            errs.push(at(format!(
                "closure {} is maintained from {}({}, {}), not {}({}, {}) — a closure has one base",
                c.closure,
                theirs.table,
                theirs.id_col,
                theirs.parent_col,
                mine,
                c.base_id.as_deref().unwrap_or(""),
                c.base_parent.as_deref().unwrap_or("")
            )));
        }
    }
    if let Some(other) = &c.from_column {
        errs.extend(check_closure_between(s, c, other, edge.as_ref()).into_iter().map(&at));
        if negates_relation(o, &r.name) {
            errs.push(at(format!(
                "it is negated, or inside the brackets of a `none`, and its lookup is false outside the caller's own part of the closure {}, so `not {}` would admit there: write it only positively, in a `require` or beside a term that grants",
                c.closure, r.name
            )));
        }
        return errs;
    }
    let Some(claim) = &c.claim else {
        let declared_base = edge.is_some_and(|e| e.declared.is_some() && e.base.is_some());
        if c.base.is_none() && !declared_base {
            errs.push(Finding::unplaced(format!(
                "object {} relation {}: a closure keyed on the owner needs `base <table>(id, parent)`",
                quote(&o.name),
                quote(&r.name)
            )));
        }
        return errs;
    };
    let missing = c.missing.as_deref().unwrap_or("");
    if missing != "allow" && missing != "deny" {
        errs.push(Finding::unplaced(format!(
            "object {} relation {}: closure claim {}: missing must be allow or deny, got {}",
            quote(&o.name),
            quote(&r.name),
            quote(claim),
            quote(missing)
        )));
    }
    errs
}

fn negates_relation(o: &Object, name: &str) -> bool {
    fn under_not(n: &PermNode, name: &str, negated: bool) -> bool {
        match n {
            PermNode::Leaf(t) => {
                let flips = t.declared_scope().is_some_and(|d| d.quantifier == Quantifier::None);
                (negated && t.ident() == name) || t.bracketed().is_some_and(|b| under_not(b, name, negated != flips))
            }
            PermNode::Not(k) => under_not(k, name, true),
            PermNode::And(kids) | PermNode::Or(kids) => kids.iter().any(|k| under_not(k, name, negated)),
        }
    }
    o.perms.iter().map(|p| &p.tree).chain(o.requires.iter().map(|r| &r.tree)).chain(o.admits.iter().map(|a| &a.tree)).any(|t| under_not(t, name, false))
}

fn check_closure_between(s: &Spec, c: &ViaClosure, other: &str, edge: Option<&closure::Edge<'_>>) -> Vec<String> {
    let mut errs = Vec::new();
    if other == c.col {
        errs.push(format!("closure {} compares {} with itself — `from column` names the row's other column", c.closure, quote(other)));
    }
    let missing = c.missing.as_deref().unwrap_or("");
    if missing != "allow" && missing != "deny" {
        errs.push(format!("closure {} from column {}: missing must be allow or deny, got {}", c.closure, quote(other), quote(missing)));
    }
    if edge.and_then(|e| closure::scope_level(s, e)).is_none() {
        errs.push(format!(
            "closure {} compares two of the row's columns, and its function answers only for pairs in the caller's own part of the closure: declare `closure {}(…)` with `base` and a `scope` column that the base object holds at one of its levels",
            c.closure, c.closure
        ));
    }
    errs
}

fn check_closures(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    for (i, c) in s.closures.iter().enumerate() {
        let at = |msg: String| Finding::at(c.pos.line, format!("closure {} {msg}", quote(&c.table)));
        if s.closures[..i].iter().any(|earlier| earlier.table == c.table) {
            errs.push(at("is declared more than once".into()));
        } else if let Some(earlier) = s.closures[..i].iter().find(|earlier| earlier.definer_base() == c.definer_base()) {
            errs.push(at(format!(
                "and closure {} both name their functions {}_… — give one its own name with `named`",
                quote(&earlier.table),
                c.definer_base()
            )));
        }
        if c.ancestor_col == c.descendant_col {
            errs.push(at(format!("names {} as both its ancestor and its descendant column", quote(&c.ancestor_col))));
        }
        let Some(base) = &c.base else {
            if c.scope_col.is_some() {
                errs.push(at(
                    "declares `scope` with no `base` — the scope column is what maintenance copies and locks on, and nothing maintains this closure".into()
                ));
            }
            continue;
        };
        if base.id_col == base.parent_col {
            errs.push(at(format!("base {} names {} as both its id and its parent column", quote(&base.table), quote(&base.id_col))));
        }
        if base.table == c.table {
            errs.push(at("names itself as its base".into()));
        }
    }
    errs
}

fn check_one_claim(s: &Spec, o: &Object, r: &Relation) -> Option<Finding> {
    let compares_one = matches!(&r.repr, Repr::Column(_)) || matches!(&r.repr, Repr::Edge(e) if e.key.is_some());
    let claim = |t: &String| s.subject_by_name(t).map(Subject::identifies);
    let first = r.types.first()?;
    let other = r.types.iter().find(|t| claim(t) != claim(first)).filter(|_| compares_one)?;
    Some(Finding::at(
        r.pos.line,
        format!(
            "object {} relation {} names {} beside {}, which another claim identifies: the row is compared with {}'s claim alone, so no {} is ever admitted by it. Give {} a relation of its own",
            quote(&o.name),
            quote(&r.name),
            quote(other),
            quote(first),
            quote(first),
            quote(other),
            quote(other)
        ),
    ))
}

fn check_transient_relation(s: &Spec, o: &Object, r: &Relation) -> Vec<Finding> {
    let transient = r.types.iter().filter(|t| s.subject_by_name(t).is_some_and(|st| st.transient)).count();
    if transient == 0 {
        return Vec::new();
    }
    let mut errs = Vec::new();
    if transient != r.types.len() {
        errs.push(Finding::at(r.pos.line, format!("object {} relation {} mixes a transient subject with standing ones {}: the listing names standing principals and reports a transient one as a claim, so they cannot share a relation", quote(&o.name), quote(&r.name), fmt_slice(&r.types))));
    }
    let listed_on_an_edge = matches!(&r.repr, Repr::Edge(e) if e.key.is_some()) && s.transient_set(Some(r));
    if !matches!(r.repr, Repr::Column(_)) && !listed_on_an_edge {
        errs.push(Finding::at(
            r.pos.line,
            format!(
                "object {} relation {} names a transient subject {}: a transient subject is a claim compared to a column of the row (`via <column>`), or for a transient set to the principal of a keyed edge (`via edge <table>(…) key <column>`)",
                quote(&o.name),
                quote(&r.name),
                go_type_name(&r.repr)
            ),
        ));
    }
    if r.types.len() > 1 {
        for t in &r.types {
            if s.subject_by_name(t).is_some_and(|st| st.transient_set) {
                errs.push(Finding::at(r.pos.line, format!("object {} relation {} names the transient set {} beside other subjects {}: a set's claim lists values and another subject's claim holds one, so they cannot share a relation", quote(&o.name), quote(&r.name), quote(t), fmt_slice(&r.types))));
                break;
            }
        }
    }
    errs
}

fn check_via_role(s: &Spec, o: &Object, r: &Relation) -> Vec<Finding> {
    if s.default_role_store().is_none() {
        return Vec::new();
    }
    let mut lvl = "";
    if let Some(first) = r.types.first()
        && let Some(st) = s.subject_by_name(first)
        && s.is_platform_role_subject(st)
    {
        lvl = st.anchor();
    }
    if lvl.is_empty()
        && let Some(last) = o.scoped.last()
    {
        lvl = last;
    }
    if lvl.is_empty() {
        return Vec::new();
    }
    if s.preset_level_map().get(lvl).is_none_or(std::vec::Vec::is_empty) {
        return vec![Finding::at(
            r.pos.line,
            format!(
                "object {} relation {} is `via role` at level {}, but no vocabulary declares a preset at that level — the check would compile to an empty key set that can never match",
                quote(&o.name),
                quote(&r.name),
                quote(lvl)
            ),
        )];
    }
    Vec::new()
}

fn check_grant_rel_count(o: &Object) -> Vec<Finding> {
    let n = o.relations.iter().filter(|r| matches!(r.repr, Repr::Grant(_))).count();
    if n > 1 {
        return vec![Finding::unplaced(format!("object {} declares {} `via grant` relations — at most one is allowed", quote(&o.name), n))];
    }
    Vec::new()
}

fn check_track_changelog(o: &Object) -> Vec<Finding> {
    if let Some(track) = &o.track_owner
        && o.owner_changelog().is_none()
    {
        return vec![Finding::at(o.pos.line, untracked_owner(o, track))];
    }
    if o.track_visibility && o.mode_changelog_col().is_none() {
        return vec![Finding::at(o.pos.line, format!("object {} declares `track visibility` but has no `mode <col>` term", quote(&o.name)))];
    }
    Vec::new()
}

fn untracked_owner(o: &Object, track: &TrackOwner) -> String {
    let TrackOwner::Relation(name) = track else {
        return format!("object {} declares `track owner` but has no owner column (a `via <id> where <kind> = ...` relation)", quote(&o.name));
    };
    let declared = format!("object {} declares `track owner via {name}`", quote(&o.name));
    match o.relations.iter().find(|r| r.name == *name) {
        None => format!("{declared}, but declares no relation {}", quote(name)),
        Some(r) if !matches!(r.repr, Repr::Column(_)) => format!("{declared}, but relation {} is not a `via <column>` relation", quote(name)),
        Some(r) => format!(
            "{declared}, but relation {} names {} subject types and no kind column, so the changelog cannot say which an owner is: name one subject type, or add `where <kind> = ...`",
            quote(name),
            r.types.len()
        ),
    }
}

fn check_gates(s: &Spec, o: &Object, rels: &Rels) -> Vec<Finding> {
    let has_verb = |obj: &Object, verb: &str| obj.perms.iter().any(|p| p.verb == verb);
    let mut errs = Vec::new();
    for g in &o.gates {
        if !has_verb(o, &g.verb) {
            errs.push(Finding::at(
                g.pos.line,
                format!(
                    "object {} gate `{} via {} -> {}` gates verb {}, which the object does not declare as a permission",
                    quote(&o.name),
                    g.verb,
                    g.relation,
                    g.perm,
                    quote(&g.verb)
                ),
            ));
        }
        let Some(r) = rels.get(g.relation.as_str()) else {
            errs.push(Finding::at(g.pos.line, format!("object {} gate references unknown relation {}", quote(&o.name), quote(&g.relation))));
            continue;
        };
        if r.types.is_empty() {
            errs.push(Finding::at(g.pos.line, format!("object {} gate relation {} resolves to no object type", quote(&o.name), quote(&g.relation))));
            continue;
        }
        for tname in &r.types {
            let Some(target) = s.object_by_name(tname) else {
                errs.push(Finding::at(
                    g.pos.line,
                    format!("object {} gate relation {} targets {}, which is not a governed object", quote(&o.name), quote(&g.relation), quote(tname)),
                ));
                continue;
            };
            if !has_verb(target, &g.perm) {
                errs.push(Finding::at(
                    g.pos.line,
                    format!(
                        "object {} gate `{} via {} -> {}`: target object {} has no permission {}",
                        quote(&o.name),
                        g.verb,
                        g.relation,
                        g.perm,
                        quote(tname),
                        quote(&g.perm)
                    ),
                ));
            }
        }
    }
    errs
}

fn perm_positive(n: &PermNode) -> bool {
    match n {
        PermNode::Leaf(_) => true,
        PermNode::Not(_) => false,
        PermNode::And(kids) => kids.iter().any(perm_positive),
        PermNode::Or(kids) => kids.iter().all(perm_positive) && !kids.is_empty(),
    }
}

fn keyed_relation(rels: &Rels, t: &Term) -> bool {
    rels.get(t.ident()).is_some_and(|r| match &r.repr {
        Repr::Edge(e) => e.key.is_some(),
        Repr::Conditions(c) => c.key.is_some(),
        _ => false,
    })
}

fn slot_bound_relation(rels: &Rels, t: &Term) -> bool {
    rels.get(t.ident()).is_some_and(|r| match &r.repr {
        Repr::Edge(e) => e.slot.is_some(),
        Repr::Composition(c) => c.slot.is_some(),
        _ => false,
    })
}

fn check_brackets(what: &str, body: &PermNode, rels: &Rels) -> Vec<String> {
    let mut errs = Vec::new();
    if let Some(t) = conditions_admitting(body, rels) {
        errs.push(format!("uses `{what}` in which {} would admit a caller by itself — {CONDITIONS_NARROW}", t.display()));
    }
    if body.is_nil() || !perm_positive(body) {
        errs.push(format!("uses `{what}` whose brackets hold no positive term — a `not` inside them must be combined with `and` with a positive term"));
    }
    if let Some(row) = row_term_admitting(body, rels) {
        errs.push(format!(
            "uses `{what}` in which {} would admit a caller by itself — a test of the row, the element or the declared row only narrows another term",
            row.display()
        ));
    }
    for inner in body.leaves() {
        if !inner.grant_ref().is_empty() || matches!(inner.builtin(), "scoped" | "public" | "open" | "self") {
            errs.push(format!("uses {} inside `{what}` — a term that is placed outside the object's containment cannot be bound there", inner.display()));
        }
    }
    errs
}

fn check_declared_scope(some: &str, t: &Term, rels: &Rels) -> Vec<String> {
    let Some(scope) = t.declared_scope() else { return Vec::new() };
    let what = format!("{} {}", if scope.quantifier == demesne_syntax::Quantifier::Every { "every" } else { "none" }, scope.var);
    let mut errs = check_brackets(&what, &scope.body, rels);
    let fields: BTreeSet<String> = declared_columns(scope, rels).into_iter().collect();
    if fields.is_empty() {
        errs.push(format!(
            "`{what}` in `some {some}` reads nothing of the rows declared for the element: test a field with `where` or `@slot`, or match one with a slot-bound relation"
        ));
    }
    if let DeclaredSource::Setting(name) = &scope.source {
        for field in fields.iter().filter(|f| f.chars().any(|c| c.is_ascii_uppercase())) {
            errs.push(format!(
                "`{what}` reads field {} of setting {}, a JSON key that Postgres would read in lower case: name the field in lower case",
                quote(field),
                quote(name)
            ));
        }
    }
    for inner in scope.body.leaves() {
        if matches!(inner.builtin(), "some" | "declared") {
            errs.push(format!("nests {} inside `{what}` in `some {some}` — one element and one declared row are bound at a time", inner.display()));
        } else if let Some(fault) = outside_a_path(inner) {
            errs.push(fault);
        } else if slot_bound_relation(rels, inner) && !keyed_relation(rels, inner) && rels.get(inner.ident()).is_some_and(|r| matches!(r.repr, Repr::Edge(_))) {
            errs.push(format!("uses relation {}, which binds a slot without a key", quote(inner.ident())));
        }
    }
    errs
}

fn outside_a_path(t: &Term) -> Option<String> {
    let does = match t.builtin() {
        "holds_at" => "judges an element at",
        "required_at" => "asks a rule of",
        _ => return None,
    };
    Some(format!("uses {} outside a composition's `path` — it {does} a row the path declares", t.display()))
}

#[derive(Clone, Copy)]
struct Bracket<'a> {
    scope: Option<&'a DeclaredScope>,
    bars: bool,
    counts_no_row: bool,
}

impl Bracket<'_> {
    fn leaves_out(self, n: &PermNode) -> bool {
        let counted = self.scope.and_then(|scope| scope.filter.as_ref());
        let tested = n.term().and_then(Term::slot_test);
        counted.zip(tested).is_some_and(|((col, val), (tested_col, tested_val))| col == tested_col && val != tested_val)
    }
}

fn outside_an_exception<'a>(n: &'a PermNode, at: Bracket<'a>, asked: &dyn Fn(&Term) -> bool) -> Vec<&'a Term> {
    match n {
        PermNode::Leaf(t) if asked(t) => {
            let excepts = at.counts_no_row || at.bars && at.scope.is_some_and(|scope| scope.quantifier == Quantifier::None);
            if excepts { Vec::new() } else { vec![t] }
        }
        PermNode::Leaf(t) => {
            if let Some(scope) = t.some_scope() {
                return outside_an_exception(&scope.body, at, asked);
            }
            let Some(scope) = t.declared_scope() else { return Vec::new() };
            outside_an_exception(
                &scope.body,
                Bracket { scope: Some(scope), bars: at.bars != (scope.quantifier == Quantifier::None), counts_no_row: false },
                asked,
            )
        }
        PermNode::Not(k) => outside_an_exception(k, Bracket { bars: !at.bars, ..at }, asked),
        PermNode::Or(kids) => kids.iter().flat_map(|k| outside_an_exception(k, at, asked)).collect(),
        PermNode::And(kids) => {
            let counts_no_row = at.counts_no_row || kids.iter().any(|k| at.leaves_out(k));
            kids.iter().flat_map(|k| outside_an_exception(k, Bracket { counts_no_row, ..at }, asked)).collect()
        }
    }
}

const NO_BRACKET: Bracket<'static> = Bracket { scope: None, bars: false, counts_no_row: false };

/// Whether the object's rules follow `relation` in exceptions and nowhere else, so whoever it holds for is kept out by it and never let in.
/// The predicates `to_bar` may follow it anywhere: only an exception asks them.
fn only_excepts(o: &Object, relation: &str, to_bar: &BTreeSet<&str>) -> bool {
    let names = |t: &Term| t.ident() == relation;
    let own = o.perms.iter().filter(|pm| !to_bar.contains(pm.verb.as_str())).map(|pm| &pm.tree);
    let rules = own.chain(o.requires.iter().filter(|rq| !to_bar.contains(rq.verb.as_str())).map(|rq| &rq.tree));
    let rules = rules.chain(o.admits.iter().map(|a| &a.tree)).chain(o.projections.iter().map(|p| &p.tree));
    let paths = o.relations.iter().filter_map(|r| if let Repr::Composition(vc) = &r.repr { vc.path.as_ref() } else { None });
    let given = paths.flat_map(|path| path.along.leaves_deep()).any(|t| t.holds_at_given() == Some(relation));
    let through = o.projections.iter().any(|p| p.through().is_some_and(|t| t.relation == relation));
    !given && !through && rules.into_iter().all(|tree| outside_an_exception(tree, NO_BRACKET, &names).is_empty())
}

/// The object's predicates that exceptions alone ask: each is asked by nothing but compositions with a `without`, at the far row or at
/// a hop, and relations that only such predicates ask. It is the largest set whose every asker is in it, so predicates that ask only
/// one another are in it too: nothing reaches them.
fn asked_only_to_bar<'a>(s: &Spec, o: &'a Object) -> BTreeSet<&'a str> {
    let lent = |verb: &str| o.perms.iter().filter(|pm| pm.verb == verb).all(|pm| pm.predicate_only && pm.maps().is_empty());
    let mut to_bar: BTreeSet<&str> = o.perms.iter().map(|pm| pm.verb.as_str()).filter(|verb| lent(verb)).collect();
    loop {
        let asked: Vec<&str> = to_bar.iter().copied().filter(|verb| asks_otherwise(s, o, verb, &to_bar).is_some()).collect();
        if asked.is_empty() {
            return to_bar;
        }
        to_bar.retain(|verb| !asked.contains(verb));
    }
}

/// What asks the object's predicate `verb` other than to bar somebody, where the predicates `to_bar` are asked for that alone.
fn asks_otherwise(s: &Spec, o: &Object, verb: &str, to_bar: &BTreeSet<&str>) -> Option<String> {
    let by_a_chain = compositions(o).find_map(|(r, vc)| {
        let at_a_hop = vc.path.iter().flat_map(|path| path.along.leaves_deep()).filter_map(Term::required_at);
        let asks = vc.asks.iter().any(|ask| ask.permission == verb)
            || at_a_hop.map(|(_, asked)| asked).any(|asked| matches!(asked, RequiredOf::Permission(named) if named == verb));
        (vc.without.is_empty() && (vc.judged_by.as_deref() == Some(verb) || asks)).then(|| format!("relation {}", quote(&r.name)))
    });
    let by_a_borrow = || {
        s.objects.iter().find_map(|from| {
            let borrows = |r: &&Relation| matches!(&r.repr, Repr::Object(vo) if vo.object == o.name && vo.verb == verb);
            let lets_in = |r: &&Relation| from.name != o.name || asked_outside(o, &r.name, to_bar);
            from.relations.iter().filter(borrows).find(lets_in).map(|r| format!("relation {} of object {}", quote(&r.name), quote(&from.name)))
        })
    };
    let otherwise = || {
        let walked = s.objects.iter().flat_map(every_tree).flat_map(PermNode::leaves_deep).any(|t| t.walk_verb() == verb);
        let named = walked
            || o.point_checks.iter().any(|check| check.verb == verb)
            || o.exports.iter().any(|export| export.verb == verb)
            || o.marker_lends.iter().any(|lend| lend.verb == verb)
            || o.gates.iter().any(|gate| gate.verb == verb || gate.perm == verb)
            || s.proofs.iter().any(|proof| proof.object == o.name && proof.verb == verb);
        named.then(|| "a check, a proof, an export, a gate, a walk or the markers".to_string())
    };
    by_a_chain.or_else(by_a_borrow).or_else(otherwise)
}

/// Whether anything of the object but the rules of the predicates `to_bar` asks `relation`.
fn asked_outside(o: &Object, relation: &str, to_bar: &BTreeSet<&str>) -> bool {
    let names = |tree: &PermNode| tree.leaves_deep().iter().any(|t| t.ident() == relation || t.session_rel() == relation);
    let paths = compositions(o).filter_map(|(_, vc)| vc.path.as_ref()).any(|path| names(&path.along));
    paths
        || o.perms.iter().any(|pm| !to_bar.contains(pm.verb.as_str()) && names(&pm.tree))
        || o.requires.iter().any(|rq| (rq.written || !to_bar.contains(rq.verb.as_str())) && names(&rq.tree))
        || o.admits.iter().any(|a| names(&a.tree))
        || o.projections.iter().any(|p| names(&p.tree) || p.through().is_some_and(|t| t.relation == relation))
}

fn gone_names_a_fault(relation: &str, table: &str, rels: &Rels) -> Option<String> {
    let Some(r) = rels.get(relation) else { return Some(format!("{} is no relation of the object", quote(relation))) };
    match &r.repr {
        Repr::Composition(vc) if vc.path.is_some() => {
            Some(format!("{} has a `path`: name a composition over the table that says which rows this one names", quote(relation)))
        }
        Repr::Composition(vc) if vc.table == table => {
            Some(format!("{} is over the object's own table, where a row that names nothing and one that names what is gone look the same", quote(relation)))
        }
        Repr::Composition(_) => None,
        _ => Some(format!("{} is not a `via composition`", quote(relation))),
    }
}

fn check_gone(table: &str, tree: &PermNode, rels: &Rels) -> Vec<String> {
    let outside = outside_an_exception(tree, NO_BRACKET, &|t| t.gone().is_some()).into_iter().map(|t| {
        format!(
            "uses {} outside an exception — it asks nothing of the caller, so there it would admit everybody or leave a bar out: write it in a `none`, or beside a `@slot` whose value the `where` of its `every` leaves out",
            t.display()
        )
    });
    let named = tree.leaves_deep().into_iter().filter_map(|t| gone_names_a_fault(t.gone()?, table, rels).map(|why| format!("uses {}, but {why}", t.display())));
    outside.chain(named).collect()
}

fn check_some_scopes(tree: &PermNode, rels: &Rels) -> Vec<String> {
    let mut errs = Vec::new();
    for t in tree.leaves() {
        if matches!(t.builtin(), "element" | "element_held") {
            errs.push(format!("uses {} outside a `some` — it tests the element a `some` has bound", t.display()));
        } else if let Some(fault) = outside_a_path(t) {
            errs.push(fault);
        } else if matches!(t.builtin(), "declared" | "slot" | "slot_held") {
            errs.push(format!("uses {} outside a `some` — `every`, `none` and `@slot` read the rows declared for the element a `some` has bound", t.display()));
        } else if keyed_relation(rels, t) {
            errs.push(format!("uses keyed relation {} outside a `some` — its `key` column is matched against the element a `some` binds", quote(t.ident())));
        }
        let Some(scope) = t.some_scope() else { continue };
        errs.extend(check_brackets(&format!("some {}", scope.var), &scope.body, rels));
        for inner in scope.body.leaves() {
            if inner.builtin() == "some" {
                errs.push(format!("nests a `some` inside `some {}` — one element is bound at a time", scope.var));
            } else if let Some(fault) = outside_a_path(inner) {
                errs.push(fault);
            } else if matches!(inner.builtin(), "slot" | "slot_held") {
                errs.push(format!("uses {} outside an `every` or `none` — it tests the declared row one of them has bound", inner.display()));
            } else if slot_bound_relation(rels, inner) {
                errs.push(format!(
                    "uses slot-bound relation {} outside an `every` or `none` — its `slot` column is matched against the declared row one of them binds",
                    quote(inner.ident())
                ));
            }
            errs.extend(check_declared_scope(&scope.var, inner, rels));
        }
    }
    errs
}

fn check_holds_every(s: &Spec, o: &Object, t: &Term) -> Vec<String> {
    let Some((_, _, level)) = t.holds_every() else { return Vec::new() };
    let Some(lvl) = s.level_by_name(level).filter(|l| !l.is_virtual) else {
        return vec![format!("uses {}, but {} is not a level that carries a scope column", t.display(), quote(level))];
    };
    let Some(entity) = s.objects.iter().find(|e| e.level() == lvl.name) else {
        return vec![format!("uses {}, but no object declares `level {level}`, so nothing says which values exist there", t.display())];
    };
    entity
        .scoped
        .iter()
        .filter(|l| *l != level && !s.level_is_virtual(l) && !contains(&o.scoped, l))
        .map(|l| {
            format!(
                "uses {}, but object {} is not scoped at {}, so a value's place there cannot be checked against the row's",
                t.display(),
                quote(&o.name),
                quote(l)
            )
        })
        .collect()
}

fn require_positive(n: &PermNode) -> bool {
    match n {
        PermNode::Leaf(_) => true,
        PermNode::Not(k) => is_row_leaf(k) || k.term().is_some_and(|t| t.excluded().is_some()),
        PermNode::And(kids) => kids.iter().any(require_positive),
        PermNode::Or(kids) => kids.iter().all(require_positive) && !kids.is_empty(),
    }
}

fn narrows_only(n: &PermNode, rels: &Rels) -> bool {
    is_row_leaf(n) || matches!(n, PermNode::Leaf(t) if matches!(t.builtin(), "slot_held" | "element_held") || t.claim_absent() || compares_row_columns(t, rels))
}

fn compares_row_columns(t: &Term, rels: &Rels) -> bool {
    t.walk_verb().is_empty() && rels.get(t.ident()).is_some_and(|r| matches!(&r.repr, Repr::Closure(c) if c.from_column.is_some()))
}

fn narrowing_tree(n: &PermNode, rels: &Rels) -> bool {
    match n {
        PermNode::Leaf(_) => narrows_only(n, rels) || conditions_leaf(n, rels).is_some(),
        PermNode::Not(k) => narrowing_tree(k, rels),
        PermNode::And(kids) | PermNode::Or(kids) => !kids.is_empty() && kids.iter().all(|k| narrowing_tree(k, rels)),
    }
}

fn first_test<'a>(n: &'a PermNode, rels: &Rels) -> Option<&'a Term> {
    match n {
        PermNode::Leaf(t) => narrows_only(n, rels).then_some(t),
        PermNode::Not(k) => first_test(k, rels),
        PermNode::And(kids) | PermNode::Or(kids) => kids.iter().find_map(|k| first_test(k, rels)),
    }
}

fn row_term_admitting<'a>(n: &'a PermNode, rels: &Rels) -> Option<&'a Term> {
    match n {
        PermNode::Leaf(t) => narrows_only(n, rels).then_some(t),
        PermNode::Not(k) => {
            if narrows_only(k, rels) {
                return k.term();
            }
            row_term_admitting(k, rels)
        }
        PermNode::And(kids) => row_term_admitting_conjunction(kids, rels),
        PermNode::Or(kids) => kids.iter().find_map(|k| row_term_admitting(k, rels)),
    }
}

fn row_term_admitting_conjunction<'a>(kids: &'a [PermNode], rels: &Rels) -> Option<&'a Term> {
    let mut row_term: Option<&Term> = None;
    let mut grants = false;
    for k in kids {
        if let Some(leaf) = first_test(k, rels).filter(|_| narrowing_tree(k, rels)) {
            row_term = Some(leaf);
            continue;
        }
        if let Some(t) = row_term_admitting(k, rels) {
            return Some(t);
        }
        grants |= perm_positive(k);
    }
    if row_term.is_some() && !grants { row_term } else { None }
}

fn conditions_leaf<'a>(n: &'a PermNode, rels: &Rels) -> Option<&'a Term> {
    let leaf = match n {
        PermNode::Not(inner) => inner.as_ref(),
        other => other,
    };
    leaf.term().filter(|t| rels.get(t.ident()).is_some_and(|r| matches!(r.repr, Repr::Conditions(_))))
}

fn conditions_admitting<'a>(n: &'a PermNode, rels: &Rels) -> Option<&'a Term> {
    if let Some(t) = conditions_leaf(n, rels) {
        return Some(t);
    }
    match n {
        PermNode::Leaf(_) => None,
        PermNode::Not(k) => conditions_admitting(k, rels),
        PermNode::Or(kids) => kids.iter().find_map(|k| conditions_admitting(k, rels)),
        PermNode::And(kids) => {
            let mut narrowing = None;
            let mut grants = false;
            for k in kids {
                if let Some(t) = conditions_leaf(k, rels) {
                    narrowing = Some(t);
                } else if narrowing_tree(k, rels) {
                    narrowing = narrowing.or_else(|| conditions_in(k, rels));
                } else if let Some(t) = conditions_admitting(k, rels) {
                    return Some(t);
                } else {
                    grants |= perm_positive(k) && !is_row_leaf(k);
                }
            }
            narrowing.filter(|_| !grants)
        }
    }
}

fn conditions_in<'a>(n: &'a PermNode, rels: &Rels) -> Option<&'a Term> {
    match n {
        PermNode::Leaf(_) => conditions_leaf(n, rels),
        PermNode::Not(k) => conditions_in(k, rels),
        PermNode::And(kids) | PermNode::Or(kids) => kids.iter().find_map(|k| conditions_in(k, rels)),
    }
}

const CONDITIONS_NARROW: &str =
    "stored conditions hold for a row that stores none, so they only narrow another term: write the relation inside an `and`, beside a term that grants";

fn check_perm_polarity(o: &Object, pm: &Perm) -> Option<Finding> {
    if !pm.tree.is_nil() && !perm_positive(&pm.tree) {
        return Some(Finding::at(
            pm.pos.line,
            format!(
                "permission {}.{} is not positively gated — a `not` (exclusion) must be combined with `and` with a positive grant, never used alone or as a union (`+`/`or`) branch",
                o.name, pm.verb
            ),
        ));
    }
    if let Some(t) = conditions_admitting(&pm.tree, &crate::analysis::rels_of(o)) {
        return Some(Finding::at(
            pm.pos.line,
            format!("permission {}.{} uses {} where it would admit a caller by itself — {CONDITIONS_NARROW}", o.name, pm.verb, t.display()),
        ));
    }
    if let Some(t) = row_term_admitting(&pm.tree, &crate::analysis::rels_of(o)) {
        let what = if t.claim_absent() { "a test that a claim is absent names nobody" } else { "a row term tests the row and names nobody" };
        return Some(Finding::at(
            pm.pos.line,
            format!(
                "permission {}.{} uses {} where it would admit a caller by itself — {what}, so it only narrows another term: write it inside an `and`, beside a term that grants",
                o.name,
                pm.verb,
                t.display()
            ),
        ));
    }
    None
}

fn admits_alone(n: &PermNode) -> bool {
    matches!(n, PermNode::Leaf(t) if !t.grant_ref().is_empty() || matches!(t.builtin(), "self" | "public"))
}

fn is_scoped(n: &PermNode) -> bool {
    matches!(n, PermNode::Leaf(t) if t.builtin() == "scoped")
}

fn alternatives(tree: &PermNode) -> &[PermNode] {
    match tree {
        PermNode::Or(kids) => kids,
        n => std::slice::from_ref(n),
    }
}

fn lone_admitters<'a>(n: &'a PermNode, out: &mut Vec<&'a PermNode>) {
    match n {
        _ if admits_alone(n) => out.push(n),
        PermNode::Leaf(_) => {}
        PermNode::Not(k) => lone_admitters(k, out),
        PermNode::And(kids) | PermNode::Or(kids) => kids.iter().for_each(|k| lone_admitters(k, out)),
    }
}

fn without_lone_admitters(n: &PermNode) -> Option<PermNode> {
    match n {
        _ if admits_alone(n) => None,
        PermNode::Leaf(_) => Some(n.clone()),
        PermNode::Not(k) => without_lone_admitters(k).map(|k| PermNode::Not(Box::new(k))),
        PermNode::And(kids) | PermNode::Or(kids) => {
            let mut rest: Vec<PermNode> = kids.iter().filter_map(without_lone_admitters).collect();
            match rest.len() {
                0 => None,
                1 => rest.pop(),
                _ if matches!(n, PermNode::And(_)) => Some(PermNode::And(rest)),
                _ => Some(PermNode::Or(rest)),
            }
        }
    }
}

fn check_nested_lone_admitters(o: &Object, pm: &Perm) -> Option<Finding> {
    let alts = alternatives(&pm.tree);
    let mut nested = Vec::new();
    let mut inside = None;
    for alt in alts.iter().filter(|a| !admits_alone(a)) {
        let before = nested.len();
        lone_admitters(alt, &mut nested);
        if inside.is_none() && nested.len() > before {
            inside = Some(alt);
        }
    }
    let inside = inside?;
    let mut compiled: Vec<String> = Vec::new();
    for n in alts.iter().filter_map(|a| if admits_alone(a) { Some(a.clone()) } else { without_lone_admitters(a) }).chain(nested.iter().map(|n| (*n).clone())) {
        let text = n.display();
        if !compiled.contains(&text) {
            compiled.push(text);
        }
    }
    let terms: Vec<String> = nested.iter().map(|n| format!("`{}`", n.display())).collect();
    Some(Finding::at(
        pm.pos.line,
        format!(
            "permission {}.{} writes {} inside `{}`, but a @self, @public or `via grant` term admits its callers on its own wherever it is written, so the permission compiles as `{}`, wider than it reads: write each such term as its own alternative",
            o.name,
            pm.verb,
            terms.join(", "),
            inside.display(),
            compiled.join(" + ")
        ),
    ))
}

fn scoped_union(n: &PermNode) -> Option<&[PermNode]> {
    match n {
        PermNode::Leaf(_) => None,
        PermNode::Or(kids) if kids.iter().any(is_scoped) && kids.iter().any(|k| !is_scoped(k) && !admits_alone(k)) => Some(kids),
        PermNode::Or(kids) | PermNode::And(kids) => kids.iter().find_map(scoped_union),
        PermNode::Not(k) => scoped_union(k),
    }
}

fn check_absorbed_scoped(o: &Object, pm: &Perm) -> Option<Finding> {
    let union = scoped_union(&pm.tree)?;
    let rest: Vec<String> = union.iter().filter(|k| !is_scoped(k)).map(PermNode::display).collect();
    let ordinary: Vec<String> = union.iter().filter(|k| !is_scoped(k) && !admits_alone(k)).map(|k| format!("`{}`", k.display())).collect();
    Some(Finding::at(
        pm.pos.line,
        format!(
            "permission {}.{} writes `{}`, which compiles as `{}`: every term is already held to the row's scope, so `@scoped` beside {} adds no one; write `@scoped` alone to admit every caller in scope, or drop it",
            o.name,
            pm.verb,
            PermNode::Or(union.to_vec()).display(),
            rest.join(" + "),
            ordinary.join(" and ")
        ),
    ))
}

fn validate_perm(s: &Spec, o: &Object, pm: &Perm, rels: &Rels) -> Vec<Finding> {
    let mut errs = Vec::new();
    errs.extend(check_perm_polarity(o, pm));
    errs.extend(check_nested_lone_admitters(o, pm));
    errs.extend(check_absorbed_scoped(o, pm));
    let mut has = HashSet::new();
    for l in &pm.layers {
        if !KNOWN_LAYERS.contains(&l.as_str()) {
            errs.push(Finding::at(pm.pos.line, format!("permission {}.{} has unknown layer {}", o.name, pm.verb, quote(l))));
        }
        has.insert(l.as_str());
    }
    if pm.layers.is_empty() {
        errs.push(Finding::at(pm.pos.line, format!("permission {}.{} has no layer tag", o.name, pm.verb)));
    }
    let (has_rls, has_kernel, has_check) = (has.contains("rls"), has.contains("kernel"), has.contains("check"));
    if pm.guard.is_some() && !has_rls {
        errs.push(Finding::at(pm.pos.line, format!("permission {}.{} has a guard but is not @rls", o.name, pm.verb)));
    }
    errs.extend(check_perm_maps(o, pm, has_rls, has_kernel, has_check));
    errs.extend(check_perm_terms(s, o, pm, rels));
    errs
}

fn check_perm_maps(o: &Object, pm: &Perm, has_rls: bool, has_kernel: bool, has_check: bool) -> Vec<Finding> {
    let mut errs = Vec::new();
    let maps = pm.maps();
    if is_perm_key_lit(maps) && (has_rls || has_kernel) {
        errs.push(Finding::at(
            pm.pos.line,
            format!(
                "permission {}.{} maps to capability {} but is tagged @rls/@kernel — a row layer cannot distinguish a verb; use @pdp (V4)",
                o.name,
                pm.verb,
                quote(maps)
            ),
        ));
    }
    if has_rls && !maps.is_empty() && !table_op(maps) {
        errs.push(Finding::at(
            pm.pos.line,
            format!("permission {}.{} is @rls but maps to {}, not a table op (select|insert|update|delete) (V4)", o.name, pm.verb, quote(maps)),
        ));
    }
    if pm.predicate_only {
        if !has_rls {
            errs.push(Finding::at(
                pm.pos.line,
                format!("permission {}.{} is `predicate` but not @rls — a predicate-only permission lends an @rls authority to other objects", o.name, pm.verb),
            ));
        }
        if !maps.is_empty() {
            errs.push(Finding::at(
                pm.pos.line,
                format!("permission {}.{} is both `predicate` and `maps {}` — a predicate-only permission emits no policy of its own", o.name, pm.verb, maps),
            ));
        }
    }
    if has_check && !maps.is_empty() {
        errs.push(Finding::at(
            pm.pos.line,
            format!("permission {}.{} is @check but also `maps {}` — a @check permission emits a callable point-check, not a policy", o.name, pm.verb, maps),
        ));
    }
    errs
}

fn check_perm_terms(s: &Spec, o: &Object, pm: &Perm, rels: &Rels) -> Vec<Finding> {
    let (has_rls, has_kernel, has_pdp, has_check) = (pm.has_layer("rls"), pm.has_layer("kernel"), pm.has_layer("pdp"), pm.has_layer("check"));
    let mut errs = Vec::new();
    let has_pred = has_rls || has_check;
    let at = |what: &str| Finding::at(pm.pos.line, format!("permission {}.{} {what}", o.name, pm.verb));
    errs.extend(check_some_scopes(&pm.tree, rels).iter().map(|e| at(e)));
    errs.extend(check_gone(&o.table, &pm.tree, rels).iter().map(|e| at(e)));
    for t in pm.tree.leaves_deep() {
        if matches!(t.builtin(), "some" | "element" | "element_held" | "declared" | "slot" | "slot_held" | "holds_at" | "required_at" | "gone") {
            continue;
        }
        if !t.grant_ref().is_empty() {
            match s.grant_by_name(t.grant_ref()) {
                None => errs.push(at(&format!("references unknown grant {} (via grant)", quote(t.grant_ref())))),
                Some(g) if g.claim_key.is_some() => {
                    errs.push(Finding::at(pm.pos.line, format!("claim grant {} is containment reach and cannot be an authority term", quote(&g.name))));
                }
                Some(_) => {}
            }
            if !has_pred {
                errs.push(at(&format!("uses `via grant {}` but is not @rls", t.grant_ref())));
            }
        } else if t.mode_col().is_some() {
            if !has_pred {
                errs.push(at("uses a mode term but is not @rls"));
            }
            if !t.mode_scope().is_empty() && s.subject_by_name(t.mode_scope()).is_none() {
                errs.push(at(&format!("mode term scope `for {}` names no subject", t.mode_scope())));
            }
        } else if t.builtin() == "row" {
            if t.row_col().is_empty() || (t.row_val().is_empty() && !t.row_null()) {
                errs.push(at("uses @row with an empty column or value — `@row(<column>, \"<value>\")`"));
            }
            if !has_pred {
                errs.push(at("uses @row but compiles no row predicate — a row term is a test of the row and the decision point cannot read it"));
            }
        } else if t.holds_every().is_some() {
            errs.extend(check_holds_every(s, o, t).iter().map(|e| at(e)));
            if !has_pred {
                errs.push(at("uses @holds … every but compiles no row predicate — it reads an array column of the row, which the decision point cannot"));
            }
        } else if !t.builtin().is_empty() {
            errs.extend(check_builtin_term(s, o, pm, t, rels, has_pred, has_pdp));
        } else if let Some((_, access)) = grant_selector(t.ident(), rels) {
            if access.is_empty() {
                errs.push(at(&format!("grant term {} has an empty access class (use grantee:read|write|delete)", quote(t.ident()))));
            }
            if !has_pred {
                errs.push(at(&format!("uses grant term {} but is not @rls (V3/V4)", quote(t.ident()))));
            }
        } else if is_perm_key_lit(t.ident()) {
            if !has_pdp || has_rls || has_kernel {
                errs.push(at(&format!("uses capability term {} outside a @pdp-only permission (V3/V4)", quote(t.ident()))));
            }
        } else if !rels.contains_key(t.ident()) {
            errs.push(at(&format!("references unknown relation {} (V3)", quote(t.ident()))));
        }
    }
    errs
}

fn require_only(t: &Term) -> Option<String> {
    match t.builtin() {
        "external" => Some(format!(
            "uses @external({}) — an adopter-supplied predicate may appear only in a `require` clause, so it can subtract authority and never add it (V14)",
            t.external_fn()
        )),
        "excluded" => Some(format!("uses {} — an exclusion only takes access away, so it may appear only in a `require` clause, as `not {0}`", t.display())),
        "unexcluded" => Some(format!(
            "uses {} — it says why an alternative asks no exclusion, so it may appear only in a `require` clause or a projection's rule",
            t.display()
        )),
        "kept" => Some(format!(
            "uses {} — only the row an update writes can be held to the stored one, so it may appear only in a `require written update`",
            t.display()
        )),
        "nearest" => Some(format!("uses {} — a comparison with a nearest value names nobody, so it may appear only in a `require` clause", t.display())),
        _ => None,
    }
}

fn claim_term_faults(t: &Term, has_rls: bool) -> Vec<&'static str> {
    let mut faults = Vec::new();
    if t.claim_absent() {
        if t.claim_key().is_empty() {
            faults.push("uses @claim with an empty key — `@claim(\"<key>\", null)`");
        }
    } else if t.claim_key().is_empty() || t.claim_val().is_empty() {
        faults.push("uses @claim with an empty key or value — `@claim(\"<key>\", \"<value>\")`");
    }
    if !has_rls {
        faults.push("uses @claim but is not @rls — a claim is a row-layer test and the decision point cannot read it");
    }
    faults
}

#[expect(clippy::many_single_char_names, reason = "s, o, t, g and u name the spec, object, term, grant and grant use throughout this crate")]
fn check_builtin_term(s: &Spec, o: &Object, pm: &Perm, t: &Term, rels: &Rels, has_rls: bool, has_pdp: bool) -> Vec<Finding> {
    let mut errs = Vec::new();
    let at = |what: &str| Finding::at(pm.pos.line, format!("permission {}.{} {what}", o.name, pm.verb));
    let b = t.builtin();
    if let Some(refusal) = require_only(t) {
        errs.push(at(&refusal));
    } else if !KNOWN_BUILTINS.contains(&b) {
        errs.push(at(&format!("uses unknown builtin @{b} (app_scope|scoped|session|open|store_manage|public|kind|self|within|holds)")));
    }
    for ex in t.exclude_rels() {
        match rels.get(ex.as_str()) {
            None => errs.push(at(&format!("@app_scope(exclude {}) names no relation", quote(ex)))),
            Some(r) if !matches!(r.repr, Repr::Column(_)) => {
                errs.push(at(&format!("@app_scope(exclude {}) must exclude an owner column relation", quote(ex))));
            }
            Some(_) => {}
        }
    }
    if b == "open" && pm.maps() != "insert" {
        errs.push(at(&format!(
            "uses @open but maps to {} — @open is only valid on an insert (a bootstrap write the row engine cannot gate)",
            quote(pm.maps())
        )));
    }
    if b == "public" && pm.maps() != "select" {
        errs.push(at(&format!("uses @public but maps to {} — @public is a world-read grant, valid only on select", quote(pm.maps()))));
    }
    match b {
        "kind" => {
            if t.kind_val().is_empty() {
                errs.push(at("uses @kind with an empty value — `@kind(\"<value>\")`"));
            }
            if !has_rls {
                errs.push(at("uses @kind but is not @rls"));
            }
        }
        "claim" => errs.extend(claim_term_faults(t, has_rls).iter().map(|e| at(e))),
        "row_holds" | "row_contains" | "listed" => {
            if !has_rls {
                errs.push(at(&format!("uses {} but is not @rls — it reads a column of the row", t.display())));
            }
        }
        "self" => {
            if t.self_col().is_empty() {
                errs.push(at("uses @self with no column — `@self(<column>)`"));
            }
            if !has_rls {
                errs.push(at("uses @self but is not @rls"));
            }
        }
        "within" if t.within_exact() => {
            errs.push(at(&format!(
                "uses {} — an exact level test admits a request that names no {}, so it may appear only in a `require` clause; scope the object `{} exact` to contain it that way",
                t.display(),
                t.within_level(),
                t.within_level()
            )));
        }
        "within" => {
            if s.level_by_name(t.within_level()).is_none() {
                errs.push(at(&format!("uses @within({}) which is not a topology level", quote(t.within_level()))));
            }
            if !has_rls {
                errs.push(at("uses @within but is not @rls"));
            }
        }
        "holds" => errs.extend(check_holds_term(s, o, pm, t, has_rls, has_pdp)),
        _ => {}
    }
    errs
}

fn check_holds_term(s: &Spec, o: &Object, pm: &Perm, t: &Term, has_pred: bool, has_pdp: bool) -> Vec<Finding> {
    let mut errs = Vec::new();
    let at = |what: &str| Finding::at(pm.pos.line, format!("permission {}.{} {what}", o.name, pm.verb));
    let perm = t.holds_perm();
    if perm.is_empty() {
        errs.push(at("uses @holds with an empty verb — `@holds(<domain>:<verb>)`"));
    }
    if has_pdp {
        errs.push(at(&format!(
            "uses @holds inside a @pdp permission — a @pdp permission already checks held capabilities; write the permission key {} as a bare term",
            quote(perm)
        )));
    } else if !has_pred {
        errs.push(at("uses @holds but is not @rls or @check"));
    }
    let rs = match s.holds_role_store(perm) {
        Ok(rs) => rs,
        Err(e) => {
            errs.push(at(&format!("uses @holds({}): {e}", quote(perm))));
            return errs;
        }
    };
    if o.scoped.last().is_some_and(|l| s.level_is_virtual(l)) && s.rolestore_plane_depth(rs) > 0 {
        errs.push(at(&format!(
            "uses @holds on a global object against rolestore {}, whose assignments are scoped — the check keys on the row's scope columns, which a global object does not carry; give the rolestore a `plane` at or above the object's level",
            quote(&rs.name)
        )));
    }
    if rs.perms_col.is_none() {
        errs.push(at(&format!(
            "uses @holds but rolestore {} declares no `permissions` column — the floor matches `p_perm = ANY(<perms>)` and cannot expand preset keys at runtime",
            quote(&rs.name)
        )));
    }
    let v = match s.rolestore_vocab(rs) {
        Ok(v) => v,
        Err(e) => {
            errs.push(at(&format!("uses @holds: {e}")));
            return errs;
        }
    };
    if !perm.is_empty() && !v.permissions.iter().any(|p| p == perm) {
        errs.push(at(&format!("uses @holds({}), which is not a permission of vocabulary {}", quote(perm), quote(&v.name))));
    }
    errs
}

fn check_requires(s: &Spec, o: &Object, rels: &Rels) -> Vec<Finding> {
    let mut errs = Vec::new();
    let mut seen = HashSet::new();
    errs.extend(check_written_require(s, o, rels));
    for rq in o.requires.iter().filter(|rq| !rq.written) {
        if seen.contains(&rq.verb) {
            errs.push(Finding::at(
                rq.pos.line,
                format!("object {} declares `require {}` more than once — a permission carries at most one restrictive clause", quote(&o.name), rq.verb),
            ));
            continue;
        }
        seen.insert(rq.verb.clone());
        let Some(pm) = o.perms.iter().find(|p| p.verb == rq.verb) else {
            errs.push(Finding::at(
                rq.pos.line,
                format!(
                    "object {} requires {} but declares no permission {} — a RESTRICTIVE policy with no permissive policy beside it denies every caller (V13)",
                    quote(&o.name),
                    quote(&rq.verb),
                    quote(&rq.verb)
                ),
            ));
            continue;
        };
        if !pm.has_layer("rls") && !pm.has_layer("check") {
            errs.push(Finding::at(rq.pos.line, format!("object {} requires {}, but permission {} compiles no row predicate (layers {}) — a `require` narrows a predicate and has nothing to narrow here (V13)", quote(&o.name), quote(&rq.verb), quote(&rq.verb), fmt_slice(&pm.layers))));
        }
        if pm.has_layer("rls") && pm.maps().is_empty() && !pm.predicate_only {
            errs.push(Finding::at(
                rq.pos.line,
                format!(
                    "object {} requires {}, but permission {} is @rls with no `maps` table-op — there is no policy to restrict (V13)",
                    quote(&o.name),
                    quote(&rq.verb),
                    quote(&rq.verb)
                ),
            ));
        }
        errs.extend(check_require_terms(s, o, rq, rels));
    }
    errs
}

const NAME_BYTES: usize = 63;

fn check_written_require(s: &Spec, o: &Object, rels: &Rels) -> Vec<Finding> {
    let mut written = o.requires.iter().filter(|rq| rq.written);
    let Some(rq) = written.next() else { return Vec::new() };
    let at = |line: usize, why: String| Finding::at(line, format!("object {} require written {}: {why}", quote(&o.name), rq.verb));
    let mut errs: Vec<Finding> = written.map(|again| at(again.pos.line, "is declared more than once; join the rules with `and`".into())).collect();
    let refused = match rq.verb.as_str() {
        "update" if !o.perms.iter().any(|pm| pm.has_layer("rls") && !pm.predicate_only && pm.maps() == "update") => {
            Some("no @rls permission maps update, so there is no policy to restrict (V13)".to_string())
        }
        "update" => None,
        "insert" => Some("an insert has no stored row to tell apart from the written one; `require` its permission instead".to_string()),
        "delete" => Some("a delete writes no row, so nothing would ever ask this; `require` its permission instead".to_string()),
        _ => Some("names no operation that writes over a stored row; only `update` does".to_string()),
    };
    errs.extend(refused.map(|why| at(rq.pos.line, why)));
    let policy = written_policy(o);
    if policy.len() > NAME_BYTES {
        errs.push(at(rq.pos.line, format!("its policy {} is {} bytes, and Postgres cuts a name at {NAME_BYTES}", quote(&policy), policy.len())));
    }
    if let Some(t) = rq.tree.leaves_deep().into_iter().find(|t| rels.get(t.ident()).is_some_and(|r| matches!(r.repr, Repr::Composition(_)))) {
        errs.push(at(rq.pos.line, format!("names composition relation {}, which this clause does not take", quote(t.ident()))));
    }
    if let Some(t) = rq.tree.leaves_deep().into_iter().find(|t| t.gone().is_some()) {
        errs.push(at(rq.pos.line, format!("uses {}, which this clause does not take", t.display())));
    }
    errs.extend(check_require_terms(s, o, rq, rels));
    errs
}

/// Returns the name of the policy that asks an object's `require written update`.
#[must_use]
pub fn written_policy(o: &Object) -> String {
    format!("{}_update_written", o.table)
}

/// Warns of each `require written update` on a table whose rows no policy shows, since an update or a lock then finds none.
///
/// A policy shows them that any object of the table says, by a permission or an `admit` arm.
#[must_use]
pub fn unshown_written_requires(s: &Spec) -> Vec<Finding> {
    let shows = |o: &Object| {
        o.perms.iter().any(|pm| pm.has_layer("rls") && !pm.predicate_only && pm.maps() == "select")
            || o.admits.iter().any(|a| a.ops.iter().any(|op| op == "select"))
    };
    let table_shows = |o: &Object| s.objects.iter().any(|other| other.table == o.table && shows(other));
    let unshown = s.objects.iter().filter(|o| !table_shows(o)).filter_map(|o| o.written_require().map(|rq| (o, rq)));
    unshown
        .map(|(o, rq)| {
            let why = "no @rls permission maps select, so an update or a row lock finds no row and this clause is never asked";
            Finding::at(rq.pos.line, format!("object {} require written {}: {why}", quote(&o.name), rq.verb))
        })
        .collect()
}

fn asked_empty<'a>(n: &'a PermNode, out: &mut Vec<&'a Term>) {
    match n {
        PermNode::Leaf(t) => match t.some_scope() {
            Some(scope) => asked_empty(&scope.body, out),
            None if t.row_null() || t.claim_absent() => out.push(t),
            None => {}
        },
        PermNode::And(kids) | PermNode::Or(kids) => kids.iter().for_each(|k| asked_empty(k, out)),
        PermNode::Not(_) => {}
    }
}

fn pins_every_row(s: &Spec, o: &Object, l: &Level) -> bool {
    let own_level = o.is_level_entity() && o.level() == l.name;
    let opened = l.is_virtual || own_level || o.scope_is_wildcard(&l.name) || s.grants.iter().any(|g| g.level == l.name);
    !opened
}

fn shut_by(s: &Spec, o: &Object, l: &Level, t: &Term) -> bool {
    if t.row_null() {
        return t.row_col() == s.scope_col(o, &l.name);
    }
    t.claim_key() == l.claim_key()
}

fn shut_terms(s: &Spec, o: &Object, levels: &[&Level], rule: &str, tree: &PermNode) -> Vec<Finding> {
    let mut empty = Vec::new();
    asked_empty(tree, &mut empty);
    let shut = empty.into_iter().filter_map(|t| levels.iter().find(|l| shut_by(s, o, l, t)).map(|l| (t, *l)));
    shut.map(|(t, l)| {
        let (object, term, scoped) = (quote(&o.name), t.display(), o.scoped.join(" > "));
        let (level, column, claim) = (&l.name, s.scope_col(o, &l.name), l.claim_key());
        let what = format!(
            "object {object} {rule}: {term} never holds: `scoped {scoped}` compares {column} with the claim {claim} before every rule of the object, so a row or a request without a {level} is refused first. Leave {level} out of `scoped` and ask @within({level}) where a rule needs it, make the level `wildcard` or `exact`, or take the term out"
        );
        Finding::at(t.pos.line, what)
    })
    .collect()
}

/// Returns a warning for each `@row(<column>, null)` and `@claim("<key>", null)` that the object's own scope keeps from ever holding.
///
/// A level of `scoped` that is neither `wildcard` nor `exact`, and that no grant widens, compares its column with the
/// caller's claim before every rule of the object, an `@rls predicate` another object borrows included. Neither a row
/// without the column nor a caller without the claim gets past it.
///
/// A `require` is not read: it is asked of an `admit` arm that drops the level with `at` too, where such a term can hold.
/// A level that is `wildcard` for some operations alone is taken as open for all of them.
#[must_use]
pub fn never_open(s: &Spec) -> Vec<Finding> {
    s.objects.iter().flat_map(|o| never_open_on(s, o)).collect()
}

fn never_open_on(s: &Spec, o: &Object) -> Vec<Finding> {
    let levels: Vec<&Level> = o.scoped.iter().filter_map(|name| s.level_by_name(name)).filter(|l| pins_every_row(s, o, l)).collect();
    let mut out = Vec::new();
    for pm in o.perms.iter().filter(|pm| pm.has_layer("rls")) {
        out.extend(shut_terms(s, o, &levels, &format!("permission {}", pm.verb), &pm.tree));
    }
    for a in &o.admits {
        let dropped = a.at.as_deref().map_or(&[][..], |at| o.scope_from(at));
        let kept: Vec<&Level> = levels.iter().copied().filter(|l| !dropped.contains(&l.name)).collect();
        out.extend(shut_terms(s, o, &kept, &format!("admit {}", a.ops.join(", ")), &a.tree));
    }
    for p in &o.projections {
        out.extend(shut_terms(s, o, &levels, &format!("projection {}", p.name), &p.tree));
    }
    out
}

/// The objects that ask a level's own table for its scope column without saying the table is the level's.
///
/// Another object says so. The table's key is what tells the level apart there, so the SQL most likely names a column it lacks.
#[must_use]
pub fn unsaid_levels(s: &Spec) -> Vec<Finding> {
    let of_a_level = |e: &&Object| e.is_level_entity();
    let pairs = s.objects.iter().filter(|o| !o.is_level_entity()).flat_map(|o| s.objects.iter().filter(of_a_level).map(move |e| (o, e)));
    pairs.filter(|(o, e)| o.table == e.table).filter_map(|(o, e)| unsaid_level(s, o, e)).collect()
}

fn unsaid_level(s: &Spec, o: &Object, entity: &Object) -> Option<Finding> {
    let (level, column) = (entity.level(), s.scope_col(o, entity.level()));
    if s.level_is_virtual(level) || column == entity.pk() || !contains(&o.scoped, level) {
        return None;
    }
    let why = format!(
        "object {} asks table {} for a column {} at level {level}, and object {} says that table is the level's own, told apart by {}: write `level {level}` here too, unless the table has both columns",
        quote(&o.name),
        quote(&o.table),
        quote(&column),
        quote(&entity.name),
        quote(entity.pk())
    );
    Some(Finding::at(o.pos.line, why))
}

fn names_nobody(n: &PermNode) -> bool {
    n.leaves_deep().into_iter().all(|t| matches!(t.builtin(), "kind" | "claim" | "kept") || is_row_leaf(&PermNode::Leaf(t.clone())))
}

fn check_kept(o: &Object, rq: &Require) -> Vec<String> {
    let mut errs = Vec::new();
    let (outside, all) = (rq.tree.leaves(), rq.tree.leaves_deep());
    let negated = kept_under_a_not(&rq.tree, false);
    for t in all.iter().filter(|t| t.builtin() == "kept") {
        let mut refuse = |why: &str| errs.push(format!("uses {}, {why}", t.display()));
        if !rq.written {
            refuse("which holds the written row to the stored one: write it in a `require written update`, the one clause asked of the written row alone");
        }
        if !outside.contains(t) {
            refuse("inside the brackets of a `some`, an `every` or a `none`, which are about an element or a declared row: write it outside them");
        }
        let free = t.kept_except();
        let cols = if free.is_empty() { t.kept_cols() } else { free };
        if (1..cols.len()).any(|i| cols[..i].contains(&cols[i])) {
            refuse("which names a column twice");
        }
        if free.iter().any(|c| o.pk_cols.contains(c)) || (o.pk_cols.is_empty() && cols.iter().any(|c| c == o.pk())) {
            refuse("which names the object's key: the stored row is found by its key, so a changed key is refused already");
        }
    }
    errs.extend(negated.map(|t| {
        format!("uses {} under a `not`, which would demand that a column changes: name the callers who may change it beside it instead", t.display())
    }));
    errs
}

fn kept_under_a_not(n: &PermNode, negated: bool) -> Option<&Term> {
    match n {
        PermNode::Leaf(t) => (negated && t.builtin() == "kept").then_some(t),
        PermNode::Not(k) => kept_under_a_not(k, true),
        PermNode::And(kids) | PermNode::Or(kids) => kids.iter().find_map(|k| kept_under_a_not(k, negated)),
    }
}

fn check_require_terms(s: &Spec, o: &Object, rq: &Require, rels: &Rels) -> Vec<Finding> {
    let mut errs = Vec::new();
    let written = if rq.written { "written " } else { "" };
    let at = |what: String| Finding::at(rq.pos.line, format!("require {written}{}.{} {what}", o.name, rq.verb));
    let gated = rq.tree.is_nil() || require_positive(&rq.tree) || (rq.written && names_nobody(&rq.tree));
    if !gated {
        errs.push(at("is not positively gated — a `not` must be combined with `and` with a positive term".into()));
    }
    errs.extend(check_some_scopes(&rq.tree, rels).into_iter().map(&at));
    errs.extend(check_gone(&o.table, &rq.tree, rels).into_iter().map(&at));
    errs.extend(excluded_faults(s, o, &rq.tree, false, false).into_iter().map(&at));
    errs.extend(check_kept(o, rq).into_iter().map(&at));
    if reasons_alone(&rq.tree) {
        errs.push(at("has an `@unexcluded` that stands alone: it says why the alternative it is in asks no exclusion, so write it inside an `and`, beside that alternative's own terms".into()));
    }
    for t in rq.tree.leaves_deep() {
        let b = t.builtin();
        if matches!(b, "some" | "element" | "element_held" | "declared" | "slot" | "slot_held" | "holds_at" | "required_at" | "gone") {
            continue;
        }
        errs.extend(check_holds_every(s, o, t).into_iter().map(&at));
        if b == "within" && s.level_by_name(t.within_level()).is_none() {
            errs.push(at(format!("uses @within({}) which is not a topology level", quote(t.within_level()))));
        }
        if let Some((lookup, _, _)) = t.nearest()
            && !s.objects.iter().flat_map(|other| &other.nearests).any(|n| n.name == lookup)
        {
            errs.push(at(format!("uses {}, which names no `nearest {lookup}(…)` lookup of the spec", t.display())));
        }
        if b == "external" {
            let f = t.external_fn();
            match s.external_by_name(f) {
                None => errs.push(at(format!("calls @external({f}) with no `external predicate {f}(...)` declaration (V14)"))),
                Some(ext) if ext.arg_types.len() != t.external_args().len() => errs.push(at(format!(
                    "calls @external({f}) with {} argument(s); it is declared with {} (V14)",
                    t.external_args().len(),
                    ext.arg_types.len()
                ))),
                Some(_) => {}
            }
        } else if !t.grant_ref().is_empty() || matches!(b, "scoped" | "public" | "open") {
            errs.push(at(format!("uses widening term {} — a `require` compiles to a RESTRICTIVE policy, which can only narrow (V13)", t.display())));
        } else if !b.is_empty() && !KNOWN_BUILTINS.contains(&b) {
            errs.push(at(format!("has unknown builtin @{b}")));
        } else if b.is_empty() && t.mode_col().is_none() {
            match rels.get(t.ident()) {
                None => errs.push(at(format!("references unknown relation {}", quote(t.ident())))),
                Some(r) if matches!(&r.repr, Repr::Composition(vc) if vc.child_col == vc.parent_col) => errs.push(at(format!(
                    "names composition relation {}, which reads one column for both the row and the row it reaches, so it can reach only the row itself: a requirement asks a composition of another row (V13)",
                    quote(t.ident())
                ))),
                Some(_) => {}
            }
        }
    }
    errs
}

fn validate_admits(s: &Spec, o: &Object, rels: &Rels) -> Vec<Finding> {
    let mut errs = Vec::new();
    let mapped: HashSet<&str> = o.perms.iter().filter(|pm| pm.has_layer("rls") && !pm.predicate_only).map(demesne_syntax::Perm::maps).collect();
    for a in &o.admits {
        for op in &a.ops {
            if op_to_cmd(op).is_empty() {
                errs.push(Finding::at(a.pos.line, format!("object {} admits unknown operation {}", quote(&o.name), quote(op))));
            } else if !mapped.contains(op.as_str()) {
                errs.push(Finding::at(
                    a.pos.line,
                    format!("object {} admits {}, but no @rls permission maps {}, so there is no policy to join", quote(&o.name), op, op),
                ));
            }
        }
        let pm = a.perm("");
        errs.extend(check_perm_polarity(o, &pm));
        errs.extend(check_perm_terms(s, o, &pm, rels));
        if let Some(level) = &a.at {
            let what = format!("admit {}", a.ops.join(", "));
            errs.extend(
                check_dropped_level(s, o, &a.tree, level, rels)
                    .into_iter()
                    .chain(writes_no_read_shows(o, a, level))
                    .map(|why| Finding::at(a.pos.line, format!("object {} {what} at {}: {why}", quote(&o.name), quote(level)))),
            );
        }
    }
    errs
}

fn check_dropped_level(s: &Spec, o: &Object, tree: &PermNode, level: &str, rels: &Rels) -> Option<String> {
    let refuse = |why: String| Some(why);
    let dropped = o.scope_from(level);
    if dropped.is_empty() {
        return refuse(format!("an arm may name only a level of the object's scope {}, whose containment it drops", fmt_slice(&o.scoped)));
    }
    if o.is_level_entity() && contains(dropped, o.level()) {
        return refuse("the object is the level's own entity, whose containment holds no column at it".to_string());
    }
    let real = |l: &&String| s.level_by_name(l).is_some_and(|lvl| !lvl.is_virtual);
    if !o.scoped.iter().take(o.scoped.len() - dropped.len()).any(|l| real(&l)) {
        return refuse("the object is scoped at no level above it, so the arm would hold the row to no scope at all".to_string());
    }
    let Some(entity) = level_entity(s, level) else {
        return refuse(format!("no object is the level's own entity (`level {level}`), so no borrow can bind it"));
    };
    let col = s.scope_col(o, level);
    if let Some(branch) = unbound_branch(tree, &|t: &Term| borrows_the_level(rels, t, entity, &col).is_some()) {
        return refuse(format!("the branch `{branch}` binds no {level}: each branch must borrow, unpinned, from {} on {col}", quote(&entity.name)));
    }
    borrows_a_level_naming_nobody(s, tree, rels, entity, level, &col)
        .or_else(|| dropped[1..].iter().filter(real).find_map(|beneath| check_level_beneath(s, o, tree, (level, beneath.as_str()), rels)))
}

fn writes_no_read_shows(o: &Object, a: &Admit, level: &str) -> Option<String> {
    let op = a.ops.iter().find(|op| matches!(op.as_str(), "update" | "delete"))?;
    let shown = o.admits.iter().filter(|arm| arm.ops.iter().any(|op| op == "select")).filter_map(|arm| arm.at.as_deref());
    if shown.into_iter().any(|at| o.scope_from(at).iter().any(|l| l == level)) {
        return None;
    }
    Some(format!(
        "no select arm at {level} shows the rows it writes: Postgres applies the {op} only to rows the SELECT policy shows, so it would change nothing and report success; add `admit select at {level}` with the same terms"
    ))
}

fn check_level_beneath(s: &Spec, o: &Object, tree: &PermNode, (named, level): (&str, &str), rels: &Rels) -> Option<String> {
    let col = s.scope_col(o, level);
    let entity = level_entity(s, level);
    let binds = |t: &Term| {
        (t.row_null() && t.row_col() == col)
            || entity.is_some_and(|entity| borrows_the_level(rels, t, entity, &col).is_some())
            || is_the_requests_own(s, rels, t, &col)
    };
    if let Some(branch) = unbound_branch(tree, &binds) {
        let borrow = entity.map_or_else(String::new, |entity| format!("borrow, unpinned, from {} on {col}, ", quote(&entity.name)));
        return Some(format!(
            "the branch `{branch}` binds no {level}, whose containment an arm at {named} drops too: each branch must {borrow}hold `@row({col}, null)`, or name a transient subject via {col}"
        ));
    }
    entity.and_then(|entity| borrows_a_level_naming_nobody(s, tree, rels, entity, level, &col))
}

fn level_entity<'a>(s: &'a Spec, level: &str) -> Option<&'a Object> {
    s.objects.iter().find(|x| x.is_level_entity() && x.level() == level)
}

fn borrows_the_level<'a>(rels: &Rels<'a>, t: &Term, entity: &Object, col: &str) -> Option<&'a ViaObject> {
    match rels.get(t.ident()).map(|r| &r.repr) {
        Some(Repr::Object(vo)) if t.walk_verb().is_empty() && vo.object == entity.name && vo.col == col && !vo.pinned => {
            let held_nowhere = vo.admits.is_none() && entity.perms.iter().any(|pm| pm.verb == vo.verb && pm.anywhere.is_some());
            (!held_nowhere).then_some(vo)
        }
        _ => None,
    }
}

fn is_the_requests_own(s: &Spec, rels: &Rels, t: &Term, col: &str) -> bool {
    t.walk_verb().is_empty()
        && rels.get(t.ident()).is_some_and(|r| {
            matches!(&r.repr, Repr::Column(c) if c.column == col)
                && !r.types.is_empty()
                && r.types.iter().all(|kind| s.subject_by_name(kind).is_some_and(|sub| sub.transient && !sub.transient_set))
        })
}

fn borrows_a_level_naming_nobody(s: &Spec, tree: &PermNode, rels: &Rels, entity: &Object, level: &str, col: &str) -> Option<String> {
    let bound = bound_level(s, entity, level);
    tree.leaves().into_iter().filter_map(|t| borrows_the_level(rels, t, entity, col).map(|vo| (t, vo))).find_map(|(t, vo)| {
        borrowed_nameless(s, vo, 0, bound.as_ref()).map(|branch| {
            let claim = bound.as_ref().map_or_else(|| format!("{level}_id"), |b| b.claim.clone());
            format!(
                "the borrow `{}` asks {}, whose branch `{branch}` names nobody, so it holds at every {level} the request's other claims reach: a borrow binds the level only where every branch of what it asks names the caller, through a relation to a principal, a grant, @holds or @self, or through a closure from the caller's own claim {} on {}'s key or the parent edge its closure walks down, beside @within for every level above {level}, within {MAX_BORROW_DEPTH} borrows",
                t.display(),
                vo.borrowed(),
                quote(&claim),
                quote(&entity.name)
            )
        })
    })
}

const MAX_BORROW_DEPTH: usize = 16;

struct BoundLevel<'a> {
    claim: String,
    entity: &'a Object,
    above: Vec<&'a str>,
}

impl BoundLevel<'_> {
    fn bound_by(&self, s: &Spec, c: &ViaClosure, held: &[&str]) -> bool {
        if c.from_column.is_some() || c.claim.as_deref() != Some(self.claim.as_str()) || !self.above.iter().all(|l| held.contains(l)) {
            return false;
        }
        let Some(edge) = closure::edge(s, &c.closure) else {
            return false;
        };
        let Some(direction) = edge.relation_direction(c) else {
            return false;
        };
        let key = self.entity.pk();
        c.col == key
            || (direction == closure::Direction::Down && edge.base.is_some_and(|b| b.table == self.entity.table && b.id_col == key && b.parent_col == c.col))
    }
}

fn bound_level<'a>(s: &'a Spec, entity: &'a Object, level: &str) -> Option<BoundLevel<'a>> {
    let lvl = s.level_by_name(level)?;
    let mut seen = vec![lvl.name.as_str()];
    let mut todo: Vec<&str> = lvl.parents.iter().map(String::as_str).collect();
    let mut above = Vec::new();
    while let Some(name) = todo.pop() {
        if seen.contains(&name) {
            continue;
        }
        seen.push(name);
        let parent = s.level_by_name(name)?;
        if !parent.is_virtual {
            above.push(parent.name.as_str());
        }
        todo.extend(parent.parents.iter().map(String::as_str));
    }
    Some(BoundLevel { claim: lvl.claim_key(), entity, above })
}

fn borrowed_nameless(s: &Spec, vo: &ViaObject, depth: usize, bound: Option<&BoundLevel>) -> Option<String> {
    let other = s.objects.iter().find(|x| x.name == vo.object)?;
    if depth >= MAX_BORROW_DEPTH {
        return Some(vo.borrowed());
    }
    let theirs = crate::analysis::rels_of(other);
    let asked: Vec<&PermNode> = match &vo.admits {
        None => other.perms.iter().filter(|p| p.verb == vo.verb).map(|p| &p.tree).collect(),
        Some(op) => other
            .perms
            .iter()
            .filter(|p| p.has_layer("rls") && p.maps() == op)
            .map(|p| &p.tree)
            .chain(other.admits.iter().filter(|a| a.ops.contains(op)).map(|a| &a.tree))
            .collect(),
    };
    let bound = bound.filter(|b| b.entity.name == other.name);
    asked.into_iter().find_map(|tree| unbound_branch_held(tree, &[], &|t: &Term, held: &[&str]| names_the_caller(s, &theirs, t, held, depth, bound)))
}

fn listed_nameless(s: &Spec, name: &str, depth: usize) -> Option<String> {
    let Some((obj, p)) = crate::listed::projection(s, name) else { return Some(name.to_owned()) };
    let rels = crate::analysis::rels_of(obj);
    unbound_branch_held(&p.tree, &[], &|t: &Term, held: &[&str]| names_the_caller(s, &rels, t, held, depth, None))
}

fn names_the_caller(s: &Spec, rels: &Rels, t: &Term, held: &[&str], depth: usize, bound: Option<&BoundLevel>) -> bool {
    if matches!(t.builtin(), "self" | "holds" | "holds_every") || !t.grant_ref().is_empty() || grant_selector(t.ident(), rels).is_some() {
        return true;
    }
    if !t.walk_verb().is_empty() {
        return false;
    }
    if let Some((name, _)) = t.listed() {
        return depth < MAX_BORROW_DEPTH && listed_nameless(s, name, depth + 1).is_none();
    }
    rels.get(t.ident()).is_some_and(|r| match &r.repr {
        Repr::Closure(c) => (c.claim.is_none() && c.from_column.is_none()) || bound.is_some_and(|b| b.bound_by(s, c, held)),
        Repr::Conditions(_) => false,
        Repr::Object(vo) => borrowed_nameless(s, vo, depth + 1, None).is_none(),
        Repr::Column(_) | Repr::Edge(_) | Repr::Role | Repr::Composition(_) | Repr::Group(_) | Repr::MemberIn(_) | Repr::Grant(_) => true,
    })
}

fn unbound_branch(n: &PermNode, binds: &dyn Fn(&Term) -> bool) -> Option<String> {
    unbound_branch_held(n, &[], &|t: &Term, _: &[&str]| binds(t))
}

fn unbound_branch_held(n: &PermNode, held: &[&str], binds: &dyn Fn(&Term, &[&str]) -> bool) -> Option<String> {
    match n {
        PermNode::Leaf(t) => (!binds(t, held)).then(|| t.display()),
        PermNode::Not(_) => Some(n.display()),
        PermNode::Or(kids) => kids.iter().find_map(|k| unbound_branch_held(k, held, binds)),
        PermNode::And(kids) => {
            let mut inner = held.to_vec();
            inner.extend(kids.iter().flat_map(held_levels));
            kids.iter().map(|k| unbound_branch_held(k, &inner, binds)).collect::<Option<Vec<String>>>().map(|parts| parts.join(" and "))
        }
    }
}

fn held_levels(n: &PermNode) -> Vec<&str> {
    match n {
        PermNode::Leaf(t) if t.builtin() == "within" && !t.within_nullable() && !t.within_exact() => vec![t.within_level()],
        PermNode::And(kids) => kids.iter().flat_map(held_levels).collect(),
        PermNode::Leaf(_) | PermNode::Or(_) | PermNode::Not(_) => Vec::new(),
    }
}

fn check_field_access(o: &Object) -> Vec<Finding> {
    if o.field_principals.is_empty() {
        if let Some(f) = o.fields.first() {
            return vec![Finding::at(f.pos.line, format!("object {} declares field rules but no `fields {{ ... }}` principal set", quote(&o.name)))];
        }
        return Vec::new();
    }
    let mut errs = Vec::new();
    let mut declared = HashSet::new();
    for p in &o.field_principals {
        if declared.contains(p) {
            errs.push(Finding::at(o.pos.line, format!("object {} declares field principal {} more than once", quote(&o.name), quote(p))));
        }
        declared.insert(p.clone());
    }
    let mut seen = HashSet::new();
    for f in &o.fields {
        if seen.contains(&f.name) {
            errs.push(Finding::at(f.pos.line, format!("object {} declares field {} more than once", quote(&o.name), quote(&f.name))));
        }
        seen.insert(f.name.clone());
        for tok in f.read.iter().chain(&f.write) {
            if !declared.contains(tok) {
                errs.push(Finding::at(
                    f.pos.line,
                    format!(
                        "object {} field {} references {}, which is not a declared field principal (fields {{ ... }})",
                        quote(&o.name),
                        quote(&f.name),
                        quote(tok)
                    ),
                ));
            }
        }
    }
    errs
}

fn check_duplicate_maps(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    for o in &s.objects {
        let mut first_verb: HashMap<&str, &str> = HashMap::new();
        for pm in &o.perms {
            if !pm.has_layer("rls") || pm.predicate_only || op_to_cmd(pm.maps()).is_empty() {
                continue;
            }
            if let Some(prev) = first_verb.get(pm.maps()) {
                errs.push(Finding::at(
                    pm.pos.line,
                    format!(
                        "object {} maps {} from both {} and {} — each emits a policy named {}_{} and the second silently replaces the first (V15)",
                        quote(&o.name),
                        quote(pm.maps()),
                        quote(prev),
                        quote(&pm.verb),
                        o.table,
                        pm.maps()
                    ),
                ));
                continue;
            }
            first_verb.insert(pm.maps(), &pm.verb);
        }
    }
    errs
}

fn check_externals(s: &Spec) -> Vec<Finding> {
    let mut used = HashSet::new();
    for t in s.objects.iter().flat_map(|o| &o.requires).flat_map(|rq| rq.tree.leaves()) {
        if t.builtin() == "external" {
            used.insert(t.external_fn().to_string());
        }
    }
    for m in s.objects.iter().flat_map(|o| &o.projections).flat_map(|p| &p.matching).flat_map(Matching::tests) {
        if let Matching::External { func, .. } = m {
            used.insert(func.clone());
        }
    }
    s.externals
        .iter()
        .filter(|e| !used.contains(&e.name))
        .map(|e| {
            Finding::at(
                e.pos.line,
                format!("external predicate {} is declared but never required — an unused escape hatch is an unaudited one (V14)", quote(&e.name)),
            )
        })
        .collect()
}

fn validate_grant_stores(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    let mut by_table: BTreeMap<&str, Vec<(&Object, &ViaGrant)>> = BTreeMap::new();
    let mut table_order: Vec<&str> = Vec::new();
    for o in &s.objects {
        let Some((rel, g)) = grant_relation(o) else { continue };
        if g.discrim_col.is_some() != g.discrim_val.is_some() {
            errs.push(Finding::unplaced(format!(
                "object {} grant relation: a discriminator needs both a column and a value (`where <col> = \"<val>\"`)",
                quote(&o.name)
            )));
        }
        for k in &rel.types {
            if s.subject_by_name(k).is_none_or(|sub| sub.identifies().is_empty()) {
                errs.push(Finding::unplaced(format!(
                    "object {} grant relation kind {} is not a claim-bearing subject (no `subject {} {{ ... identifies <claim> }}`)",
                    quote(&o.name),
                    quote(k),
                    k
                )));
            }
        }
        if !by_table.contains_key(g.table.as_str()) {
            table_order.push(&g.table);
        }
        by_table.entry(&g.table).or_default().push((o, g));
    }
    for table in table_order {
        let refs = &by_table[table];
        if refs.len() < 2 {
            continue;
        }
        let col = refs[0].1.discrim_col.as_deref().unwrap_or("");
        let mut seen: HashMap<&str, &str> = HashMap::new();
        for (obj, g) in refs {
            let Some(dc) = g.discrim_col.as_deref() else {
                errs.push(Finding::unplaced(format!(
                    "object {} shares grant store {} with another grant relation but is not discriminated — add `where <col> = \"<val>\"`",
                    quote(&obj.name),
                    quote(table)
                )));
                continue;
            };
            if dc != col {
                errs.push(Finding::unplaced(format!(
                    "grant relations sharing store {} must discriminate on the SAME column ({} vs {})",
                    quote(table),
                    quote(col),
                    quote(dc)
                )));
            }
            let dv = g.discrim_val.as_deref().unwrap_or("");
            if let Some(prev) = seen.get(dv) {
                errs.push(Finding::unplaced(format!(
                    "objects {} and {} share grant store {} with the SAME discriminator value {} — values must be distinct",
                    quote(prev),
                    quote(&obj.name),
                    quote(table),
                    quote(dv)
                )));
            }
            seen.insert(dv, &obj.name);
        }
    }
    errs
}

fn validate_store_manage(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    for o in &s.objects {
        if !object_uses_store_manage(o) {
            continue;
        }
        let descs = s.store_descriptors(&o.table);
        if descs.is_empty() {
            errs.push(Finding::unplaced(format!(
                "object {} uses @store_manage but no object uses its table {} as a grant store",
                quote(&o.name),
                quote(&o.table)
            )));
            continue;
        }
        for d in descs {
            if object_grant_edge(d).is_some_and(|e| e.discrim_col.is_none()) {
                errs.push(Finding::unplaced(format!(
                    "object {} uses @store_manage but grant store {} on object {} is not discriminated (`where <col> = \"<val>\"`)",
                    quote(&o.name),
                    quote(&o.table),
                    quote(&d.name)
                )));
            }
        }
    }
    errs
}

fn validate_cross_object_acyclic(s: &Spec) -> Vec<Finding> {
    let mut settled = HashSet::new();
    for (o, r) in s.relations() {
        let Repr::Object(vo) = &r.repr else { continue };
        if s.object_by_name(&vo.object).is_none() {
            return vec![Finding::unplaced(format!(
                "object {} relation {} references unknown object {} (via object)",
                quote(&o.name),
                quote(&r.name),
                quote(&vo.object)
            ))];
        }
    }
    for (_, r) in s.relations() {
        let Repr::Object(vo) = &r.repr else { continue };
        if let Some(way) = way_round(s, vo, &mut Vec::new(), &mut settled) {
            return vec![Finding::unplaced(format!(
                "cross-object `via object` references form a cycle through {}: {} — this would generate mutually-recursive definers",
                quote(&vo.object),
                way.join(", which asks ")
            ))];
        }
    }
    Vec::new()
}

/// The way from a borrowed permission back to itself, through what each asks, if there is one.
///
/// Two permissions of one object are asked by two functions, so a borrow of one that comes back to the other is no circle.
fn way_round(s: &Spec, vo: &ViaObject, way: &mut Vec<String>, settled: &mut HashSet<String>) -> Option<Vec<String>> {
    let step = vo.function_name();
    if let Some(from) = way.iter().position(|passed| *passed == step) {
        return Some(way[from..].iter().cloned().chain([step]).collect());
    }
    let of = s.object_by_name(&vo.object).filter(|_| !settled.contains(&step))?;
    way.push(step.clone());
    let asked = trees_of_a_borrow(of, vo).into_iter().flat_map(PermNode::leaves_deep);
    let round = asked.filter_map(|t| of.relations.iter().find(|r| r.name == t.ident())).find_map(|r| match &r.repr {
        Repr::Object(next) => way_round(s, next, way, settled),
        _ => None,
    });
    way.pop();
    settled.insert(step);
    round
}

fn validate_proofs(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    let contract = s.claims_contract().unwrap_or_default();
    for (i, p) in s.proofs.iter().enumerate() {
        let mut refuse = |why: String| errs.push(Finding::at(p.pos.line, format!("prove {}: {why}", p.display())));
        if p.value.is_empty() {
            refuse("it names no value".into());
        }
        if s.proofs[..i].iter().any(|earlier| earlier.claim == p.claim && earlier.value == p.value) {
            refuse("it is proved twice; say in one permission what proves it".into());
        }
        if p.claim == "kind" || contract.contains(&p.claim) {
            refuse(format!(
                "claim {} says who or where the caller is, which rules read without `@claim`, so a proof of it would not be asked there",
                quote(&p.claim)
            ));
        }
        if !contract.contains(&p.at) {
            refuse(format!("claim {} is neither a level's nor a subject's, so it names no row to ask the proof of", quote(&p.at)));
        }
        let Some(obj) = s.object_by_name(&p.object) else {
            refuse(format!("there is no object {}", quote(&p.object)));
            continue;
        };
        match obj.perms.iter().find(|pm| pm.verb == p.verb) {
            None => refuse(format!("object {} has no permission {}", quote(&p.object), quote(&p.verb))),
            Some(pm) if !pm.predicate_only || !pm.has_layer("rls") => {
                refuse(format!("permission {}.{} is not an `@rls predicate`, and a proof is lent, never a command's own rule", p.object, p.verb));
            }
            Some(_) => {}
        }
    }
    errs
}

/// The claims that say who or where a caller is, or that something goes by which asks no second, each with why.
fn claims_with_no_second(s: &Spec) -> BTreeMap<String, &'static str> {
    let mut out = BTreeMap::from([("kind".to_owned(), "it says what kind of caller asks")]);
    let mut add = |claim: &str, why: &'static str| {
        if !claim.is_empty() {
            out.entry(claim.to_owned()).or_insert(why);
        }
    };
    s.levels().iter().for_each(|level| add(&level.claim_key(), "it says where the caller is"));
    s.subjects.iter().filter(|sub| !sub.transient).for_each(|sub| add(sub.identifies(), "it says who the caller is"));
    s.grants.iter().for_each(|g| add(g.claim_key(), "a `grant` goes by it, and asks no second"));
    s.proofs.iter().for_each(|p| add(&p.claim, "it is proven, and a proven claim is taken at its word where it keeps a caller out"));
    s.role_stores.iter().for_each(|rs| add(rs.within_claim.as_deref().unwrap_or_default(), "a role store counts roles only within it, and asks no second"));
    let grants = s.objects.iter().flat_map(|o| &o.relations).filter_map(|r| if let Repr::Grant(vg) = &r.repr { Some(vg) } else { None });
    grants.flat_map(|vg| &vg.held).for_each(|held| add(&held.within_claim, "a `held` grant counts only within it, and asks no second"));
    s.objects.iter().flat_map(|o| &o.markers).for_each(|m| add(&m.claim, "a `marker` goes by it, and asks no second"));
    for kind in s.exclusions.iter().flat_map(|x| &x.kinds) {
        if let ExcludedBy::Held { claim, .. } = &kind.by {
            add(claim, "an exclusion keeps out whom it names by it: name the fuller list there");
        }
    }
    out
}

fn claims_rules_go_by(s: &Spec) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = s.subjects.iter().map(|sub| sub.identifies().to_owned()).collect();
    out.extend(s.role_stores.iter().filter_map(|rs| rs.held_claim.clone()));
    for obj in &s.objects {
        let paths = obj.relations.iter().filter_map(|r| if let Repr::Composition(vc) = &r.repr { vc.path.as_ref() } else { None });
        for t in every_tree(obj).chain(paths.map(|path| &path.along)).flat_map(PermNode::leaves_deep) {
            let some = t.some_scope();
            let named = [Some(t.claim_key()), t.element_held(), some.and_then(|scope| scope.held.as_deref()), some.and_then(|scope| scope.clear_of.as_deref())];
            let beside = [t.row_holds(), t.row_contains(), t.slot_held()].into_iter().flatten().map(|(_, claim)| claim);
            out.extend(named.into_iter().flatten().chain(beside).chain(t.nearest().map(|(_, _, claim)| claim)).map(str::to_owned));
            out.extend(t.external_args().iter().map(|arg| arg.claim().to_owned()));
        }
        for r in &obj.relations {
            match &r.repr {
                Repr::Grant(vg) => {
                    out.extend(vg.role.iter().map(|role| role.claim.clone()));
                    out.extend(vg.held.iter().flat_map(|held| [held.claim.clone(), held.within_claim.clone()]));
                }
                Repr::Conditions(c) => out.extend([c.claim.clone()]),
                Repr::Closure(c) => out.extend(c.claim.clone()),
                _ => {}
            }
        }
    }
    out
}

fn validate_barred(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    if s.barred.is_empty() {
        return errs;
    }
    let (apart, named) = (claims_with_no_second(s), claims_rules_go_by(s));
    for (i, b) in s.barred.iter().enumerate() {
        let (earlier, mut refuse) =
            (&s.barred[..i], |why: String| errs.push(Finding::at(b.pos.line, format!("claim {} barred by {}: {why}", b.claim, b.second))));
        if b.claim == b.second {
            refuse("a claim is no second to itself".into());
            continue;
        }
        if earlier.iter().any(|e| e.claim == b.claim) {
            refuse(format!("claim {} has a second already", quote(&b.claim)));
        }
        if earlier.iter().any(|e| e.second == b.second) || s.barred.iter().any(|other| other.claim == b.second) {
            refuse(format!("claim {} stands in another pair", quote(&b.second)));
        }
        if let Some(why) = apart.get(&b.claim) {
            refuse((*why).to_owned());
        } else if !named.contains(&b.claim) {
            refuse(format!("no rule goes by claim {}: is it spelt as the rules spell it?", quote(&b.claim)));
        }
        if apart.contains_key(&b.second) || named.contains(&b.second) {
            refuse(format!("the spec names claim {} elsewhere, and a second is asked only where its first keeps a caller out", quote(&b.second)));
        }
    }
    errs
}

fn validate_outline(s: &Spec) -> Vec<Finding> {
    let Some(line) = &s.outline else { return Vec::new() };
    let refuse = |why: String| Finding::at(line.pos.line, format!("outline claim {}: {why}", line.claim));
    let mut errs = Vec::new();
    if line.claim == "kind" || s.claims_contract().unwrap_or_default().contains(&line.claim) {
        errs.push(refuse("it says who or where the caller is, so every caller carries it and no way in is set apart by it".into()));
    }
    for (i, value) in line.except.iter().enumerate() {
        if value.is_empty() || line.except[..i].contains(value) {
            errs.push(refuse(format!("{} is {}", quote(value), if value.is_empty() { "no value" } else { "named twice" })));
        }
    }
    errs
}

fn validate_grant_reach(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    let mut bases: HashMap<String, &Grant> = HashMap::new();
    let mut names = HashSet::new();
    for g in &s.grants {
        if names.contains(&g.name) {
            errs.push(Finding::at(g.pos.line, format!("grant {} is declared twice", quote(&g.name))));
        }
        names.insert(g.name.clone());
        if g.claim_key.is_some() {
            errs.extend(validate_claim_grant(s, g));
            continue;
        }
        errs.extend(validate_grant_scopes(s, g));
        let base = g.definer_base().to_string();
        match bases.get(&base) {
            Some(prior) if !same_grant_emission(prior, g) => errs.push(Finding::at(
                g.pos.line,
                format!(
                    "grants {} and {} both emit {}_reach from different edges; give one its own definer name with `named`",
                    quote(&prior.name),
                    quote(&g.name),
                    base
                ),
            )),
            Some(_) => {}
            None => {
                bases.insert(base, g);
            }
        }
    }
    for o in &s.objects {
        errs.extend(validate_grant_uses(s, o));
    }
    errs
}

fn same_grant_emission(a: &Grant, b: &Grant) -> bool {
    a.table == b.table
        && a.grantee_col == b.grantee_col
        && a.level_col == b.level_col
        && a.active_col == b.active_col
        && a.expires_col == b.expires_col
        && a.scopes == b.scopes
}

fn validate_claim_grant(s: &Spec, g: &Grant) -> Vec<Finding> {
    let mut errs = Vec::new();
    if s.level_is_virtual(&g.level) {
        errs.push(Finding::at(g.pos.line, format!("claim grant {} reaches virtual level {}, which has no column to lift", quote(&g.name), quote(&g.level))));
    }
    if g.verbs.is_empty() {
        errs.push(Finding::at(g.pos.line, format!("claim grant {} must name the operations it confers", quote(&g.name))));
    }
    if g.active_col.is_some()
        || g.expires_col.is_some()
        || g.id_col.is_some()
        || g.granted_by_col.is_some()
        || g.revoked_by_col.is_some()
        || g.created_at_col.is_some()
        || !g.extra_cols.is_empty()
        || g.named.is_some()
        || !g.scopes.is_empty()
    {
        errs.push(Finding::at(g.pos.line, format!("claim grant {} has no edge, so it takes no edge options", quote(&g.name))));
    }
    errs
}

fn validate_grant_scopes(s: &Spec, g: &Grant) -> Vec<Finding> {
    let mut errs = Vec::new();
    let mut previous = g.level.as_str();
    let mut seen_cols: HashSet<&str> = [g.grantee_col(), g.level_col()].into_iter().collect();
    for scope in &g.scopes {
        if !s.level_descends_from(&scope.level, previous) || s.level_is_virtual(&scope.level) {
            errs.push(Finding::at(
                g.pos.line,
                format!("grant {} scope {} must be a non-virtual level below {}", quote(&g.name), quote(&scope.level), quote(previous)),
            ));
        }
        if scope.missing != "allow" && scope.missing != "deny" {
            errs.push(Finding::at(
                g.pos.line,
                format!("grant {} scope {}: missing must be allow or deny, got {}", quote(&g.name), quote(&scope.level), quote(&scope.missing)),
            ));
        }
        if seen_cols.contains(scope.column.as_str()) {
            errs.push(Finding::at(g.pos.line, format!("grant {} scope {} reuses column {}", quote(&g.name), quote(&scope.level), quote(&scope.column))));
        }
        seen_cols.insert(&scope.column);
        previous = &scope.level;
    }
    errs
}

fn validate_grant_uses(s: &Spec, o: &Object) -> Vec<Finding> {
    let mut errs = Vec::new();
    let mut claimed = HashSet::new();
    for u in &o.reach_uses {
        let g = match s.grant_by_name(&u.grant) {
            Some(g) if g.claim_key.is_none() => g,
            _ => {
                errs.push(Finding::at(u.pos.line, format!("object {} selects the reach of {}, which is not an edge grant", quote(&o.name), quote(&u.grant))));
                continue;
            }
        };
        errs.extend(validate_grant_use_target(s, o, g, u));
        let ops: Vec<&str> = if u.ops.is_empty() { ORDERED_TABLE_OPS.to_vec() } else { u.ops.iter().map(String::as_str).collect() };
        for op in ops {
            if op_to_cmd(op).is_empty() {
                errs.push(Finding::at(u.pos.line, format!("object {} reach {} names unknown operation {}", quote(&o.name), g.name, quote(op))));
                continue;
            }
            if !u.ops.is_empty() && !g.confers(op) {
                errs.push(Finding::at(
                    u.pos.line,
                    format!("object {} reach {} selects {}, which grant {} does not confer", quote(&o.name), g.name, op, quote(&g.name)),
                ));
            }
            let key = format!("{}:{}", g.name, op);
            if claimed.contains(&key) {
                errs.push(Finding::at(u.pos.line, format!("object {} selects the reach of {} for {} twice", quote(&o.name), quote(&g.name), op)));
            }
            claimed.insert(key);
        }
    }
    errs
}

fn validate_grant_use_target(s: &Spec, o: &Object, g: &Grant, u: &GrantUse) -> Vec<Finding> {
    let mut errs = Vec::new();
    if !contains(&o.scoped, &g.level) {
        errs.push(Finding::at(
            u.pos.line,
            format!("object {} selects the reach of {} at {}, which is outside its scope", quote(&o.name), quote(&g.name), quote(&g.level)),
        ));
    }
    if !s.grant_reached_by_subject(&g.name) {
        errs.push(Finding::at(u.pos.line, format!("object {} selects the reach of {}, which no subject reaches through", quote(&o.name), quote(&g.name))));
    }
    if !u.via.is_empty() {
        errs.extend(validate_grant_use_via(s, o, g, u));
    } else if g.scopes.is_empty() {
        errs.push(Finding::at(u.pos.line, format!("object {} reach {}: unscoped and bound need a grant with scope levels", quote(&o.name), g.name)));
    } else if let Some(bound) = &u.bound
        && !g.has_scope(bound)
    {
        errs.push(Finding::at(u.pos.line, format!("object {} reach {} bound {}: the level must be one of the grant's scopes", quote(&o.name), g.name, bound)));
    }
    errs
}

fn validate_grant_use_via(s: &Spec, o: &Object, g: &Grant, u: &GrantUse) -> Vec<Finding> {
    let ops: Vec<&str> = if u.ops.is_empty() { ORDERED_TABLE_OPS.to_vec() } else { u.ops.iter().map(String::as_str).collect() };
    let alone = u.via.len() == 1;
    let mut errs = Vec::new();
    for (i, via_name) in u.via.iter().enumerate() {
        if u.via[..i].contains(via_name) {
            errs.push(Finding::at(u.pos.line, format!("object {} reach {} names {} twice after `via`", quote(&o.name), g.name, via_name)));
            continue;
        }
        let Some(via) = s.grant_by_name(via_name).filter(|v| v.claim_key.is_none() && !(alone && std::ptr::eq(*v, g)) && v.level == g.level) else {
            let what = if alone { "the replacement must be another edge grant" } else { "each grant it reads through must be an edge grant" };
            errs.push(Finding::at(u.pos.line, format!("object {} reach {} via {}: {what} at {}", quote(&o.name), g.name, via_name, quote(&g.level))));
            continue;
        };
        errs.extend(ops.iter().filter(|op| g.confers(op) && !via.confers(op)).map(|op| {
            Finding::at(u.pos.line, format!("object {} reach {} via {}: {} does not confer {}", quote(&o.name), g.name, via_name, quote(via_name), op))
        }));
    }
    errs
}

fn validate_borrow_operation(s: &Spec, r: &Relation, vo: &ViaObject) -> Vec<Finding> {
    let Some(op) = &vo.op else { return Vec::new() };
    if op_to_cmd(op).is_empty() {
        return vec![Finding::at(r.pos.line, format!("relation {} borrows for unknown operation {}", quote(&r.name), quote(op)))];
    }
    let Some(other) = s.object_by_name(&vo.object) else { return Vec::new() };
    for pm in &other.perms {
        if pm.verb == vo.verb && !pm.predicate_only {
            return vec![Finding::at(
                r.pos.line,
                format!(
                    "relation {} borrows {}->{} for {}, but that permission already maps {}; `for` selects the operation of a predicate-only permission",
                    quote(&r.name),
                    vo.object,
                    vo.verb,
                    op,
                    pm.maps()
                ),
            )];
        }
    }
    Vec::new()
}

fn validate_asked_once(o: &Object, r: &Relation, vo: &ViaObject) -> Option<Finding> {
    let asked = vo.asked()?;
    if vo.pinned {
        let why = "`pinned` asks it at a claim already, the one its level is held to, so drop one of the two";
        return Some(Finding::at(r.pos.line, format!("relation {} is `pinned` and `{asked}`: {why}", quote(&r.name))));
    }
    let (earlier, other) = o.relations.iter().take_while(|e| e.name != r.name).find_map(|e| match &e.repr {
        Repr::Object(b) if b.function_name() == vo.function_name() && b.col == vo.col => b.asked().filter(|other| *other != asked).map(|other| (e, other)),
        _ => None,
    })?;
    Some(Finding::at(
        r.pos.line,
        format!(
            "relation {} is `{asked}`, and relation {} asks the same borrow on the same column `{other}`: a borrow on a column is asked in one way, so write the same words on both, which may name a claim and a setting: `asked once at claim <key> and together in setting <name>`",
            quote(&r.name),
            quote(&earlier.name)
        ),
    ))
}

fn validate_named_function(s: &Spec, r: &Relation, vo: &ViaObject) -> Option<Finding> {
    let name = vo.named_function_name()?;
    let refuse = |why: String| Some(Finding::at(r.pos.line, format!("relation {} is asked together by the function {}, {why}", quote(&r.name), quote(&name))));
    if name.len() > NAME_BYTES {
        return refuse(format!("which is {} bytes, and Postgres cuts a name at {NAME_BYTES}: give the setting a shorter name", name.len()));
    }
    let borrows = || s.relations().filter_map(|(_, other)| if let Repr::Object(b) = &other.repr { Some(b) } else { None });
    let same = |b: &ViaObject| b.function_name() == vo.function_name() && b.asked_in == vo.asked_in;
    let taken = s.objects.iter().any(|o| {
        let chosen = o.exports.iter().map(|e| &e.name).chain(o.probes.iter().map(|p| &p.name)).chain(o.nearests.iter().map(|n| &n.name));
        o.perms.iter().any(|pm| format!("{}_can_{}", o.name, pm.verb) == name) || chosen.chain(o.projections.iter().map(|p| &p.name)).any(|n| *n == name)
    }) || borrows().any(|b| b.function_name() == name || (!same(b) && b.named_function_name().as_ref() == Some(&name)));
    if taken { refuse("and another function of the spec has that name: rename the setting".into()) } else { None }
}

fn validate_admission_borrow(s: &Spec, r: &Relation, vo: &ViaObject) -> Vec<Finding> {
    let Some(op) = &vo.admits else { return Vec::new() };
    let refuse = |why: String| vec![Finding::at(r.pos.line, format!("relation {} borrows {}: {why}", quote(&r.name), vo.borrowed()))];
    if op_to_cmd(op).is_empty() {
        return refuse(format!("{} is not an operation; name select, insert, update or delete", quote(op)));
    }
    if vo.pinned {
        return refuse("an admission is asked of the row the column names, so it cannot be `pinned` to a claim".to_string());
    }
    if vo.op.is_some() {
        return refuse("`for` picks the operation of a predicate-only permission, and `admits` names its operation itself".to_string());
    }
    let Some(other) = s.object_by_name(&vo.object) else { return Vec::new() };
    if !other.perms.iter().any(|pm| pm.has_layer("rls") && !pm.predicate_only && pm.maps() == op) {
        return refuse(format!("no @rls permission of {} maps {op}, so it has no policy to ask", quote(&vo.object)));
    }
    Vec::new()
}

fn validate_permission_exports(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    let mut names = HashSet::new();
    for obj in &s.objects {
        for export in &obj.exports {
            if names.contains(&export.name) {
                errs.push(Finding::at(export.pos.line, format!("permission export {} is declared twice", quote(&export.name))));
            }
            names.insert(export.name.clone());
            errs.extend(validate_permission_export(s, obj, export));
        }
    }
    errs
}

fn validate_projections(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    let taken = |o: &'_ Object| -> Vec<String> {
        o.exports.iter().map(|e| e.name.clone()).chain(o.probes.iter().map(|p| p.name.clone())).chain(o.nearests.iter().map(|n| n.name.clone())).collect()
    };
    let mut names: HashSet<String> = s.objects.iter().flat_map(taken).collect();
    for (obj, p) in s.objects.iter().flat_map(|o| o.projections.iter().map(move |p| (o, p))) {
        let at = |msg: String| Finding::at(p.pos.line, format!("projection {} {msg}", quote(&p.name)));
        if !names.insert(p.name.clone()) {
            errs.push(at("shares its name with another generated function of the spec".into()));
        }
        for name in p.functions().iter().filter(|name| name.len() > NAME_BYTES) {
            errs.push(at(format!("makes {}, whose name is {} bytes, and Postgres cuts one at {NAME_BYTES}", quote(name), name.len())));
        }
        let mut returned = HashSet::new();
        for c in &p.columns {
            if !returned.insert(c.name.as_deref().unwrap_or(&c.column)) {
                errs.push(at(format!("returns {} twice", quote(c.name.as_deref().unwrap_or(&c.column)))));
            }
            if !EXPORT_PARAMETER_TYPES.contains(&c.ty.as_str()) {
                errs.push(at(format!("column {} has unsupported type {}", quote(&c.column), quote(&c.ty))));
            }
        }
        errs.extend(projection_value_faults(s, p).into_iter().map(at));
        if p.one_plan && (!p.given.is_empty() || !p.matching.is_empty()) {
            errs.push(at(
                "`keeps one plan` and takes a value, or goes through a relation: a plan kept for every value is right for none of them, so leave the words out"
                    .into(),
            ));
        }
        if let Some(through) = p.through() {
            for name in p.functions().into_iter().skip(1).filter(|name| !names.insert(name.clone())) {
                errs.push(at(format!("makes {} for its window's other order, a name another generated function of the spec has", quote(&name))));
            }
            errs.extend(through_faults(obj, p, through).into_iter().map(at));
        }
        let pm = p.admit().perm("select");
        errs.extend(check_perm_polarity(obj, &pm));
        errs.extend(excluded_faults(s, obj, &p.tree, false, true).into_iter().map(at));
        if admits_by_an_exclusion_alone(&p.tree) {
            errs.push(at(
                "has an alternative that would admit a caller by itself, asking only exclusions: write them inside an `and`, beside a term that grants".into(),
            ));
            continue;
        }
        let narrowed = Perm { tree: without_exclusions(&p.tree), ..pm };
        errs.extend(check_perm_terms(s, obj, &narrowed, &crate::analysis::rels_of(obj)));
    }
    errs
}

fn without_exclusions(n: &PermNode) -> PermNode {
    let excludes = |k: &&PermNode| match k {
        PermNode::Not(inner) => inner.term().is_none_or(|t| t.excluded().is_none()),
        kid => kid.term().is_none_or(|t| !t.excluded_for_anyone() && t.unexcluded().is_none()),
    };
    match n {
        PermNode::And(kids) => PermNode::And(kids.iter().filter(excludes).map(without_exclusions).collect()),
        PermNode::Or(kids) => PermNode::Or(kids.iter().map(without_exclusions).collect()),
        PermNode::Leaf(_) | PermNode::Not(_) => n.clone(),
    }
}

fn admits_by_an_exclusion_alone(n: &PermNode) -> bool {
    match n {
        PermNode::Leaf(t) => t.excluded().is_some() || t.unexcluded().is_some(),
        PermNode::Not(k) => k.term().is_some_and(|t| t.excluded().is_some()),
        PermNode::And(kids) => kids.iter().all(admits_by_an_exclusion_alone),
        PermNode::Or(kids) => kids.iter().any(admits_by_an_exclusion_alone),
    }
}

fn reasons_alone(n: &PermNode) -> bool {
    match n {
        PermNode::Leaf(t) => t.unexcluded().is_some(),
        PermNode::Not(k) => k.leaves_deep().into_iter().any(|t| t.unexcluded().is_some()),
        PermNode::And(kids) => kids.iter().all(reasons_alone) || kids.iter().any(|k| k.term().is_none() && reasons_alone(k)),
        PermNode::Or(kids) => kids.iter().any(reasons_alone),
    }
}

fn validate_elements(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    let taken = |o: &Object| -> Vec<String> {
        let named = o.exports.iter().map(|e| &e.name).chain(o.probes.iter().map(|p| &p.name)).chain(o.nearests.iter().map(|n| &n.name));
        named.chain(o.point_checks.iter().map(|c| &c.name)).cloned().chain(o.projections.iter().flat_map(Projection::functions)).collect()
    };
    let mut names: HashSet<String> = s.objects.iter().flat_map(taken).collect();
    for (obj, e) in s.objects.iter().flat_map(|o| o.elements.iter().map(move |e| (o, e))) {
        let mut at = |msg: String| errs.push(Finding::at(e.pos.line, format!("elements {} {msg}", quote(&e.name))));
        if !names.insert(e.name.clone()) {
            at("shares its name with another generated function of the spec".into());
        }
        if e.name.len() > NAME_BYTES {
            at(format!("has a name of {} bytes, and Postgres cuts one at {NAME_BYTES}", e.name.len()));
        }
        let trees = obj.perms.iter().map(|p| &p.tree).chain(obj.requires.iter().map(|r| &r.tree)).chain(obj.admits.iter().map(|a| &a.tree));
        let reads = |scope: &SomeScope| scope.col == e.col && scope.prefix.as_ref() == Some(&e.prefix);
        if !trees.flat_map(PermNode::leaves_deep).filter_map(Term::some_scope).any(reads) {
            at(format!("looks at the elements of {} that start with {}, and no `some` of the object binds those", quote(&e.col), quote(&e.prefix)));
        }
        for except in e.except.iter().filter(|x| !x.text().starts_with(&e.prefix)) {
            at(format!("passes over {}, which doesn't start with {}", quote(except.text()), quote(&e.prefix)));
        }
    }
    errs
}

/// Faults of a projection through a borrow, whose rows must each stand for one row of the object borrowed.
fn borrowed_window_faults(obj: &Object, p: &Projection, through: &Through, on: &str) -> Vec<String> {
    let mut faults = Vec::new();
    if !matches!(through.taken, Taken::Window { .. }) {
        faults.push(format!("goes through {}, a borrow, which only a window is taken through", quote(&through.relation)));
    }
    let key: Vec<&str> = if obj.pk_cols.is_empty() { vec![obj.pk()] } else { obj.pk_cols.iter().map(String::as_str).collect() };
    if !key.contains(&on) {
        faults.push(format!("goes through {}, and {} is no column of the object's key: two rows could stand for one", quote(&through.relation), quote(on)));
    }
    let one_value = |c: &str| p.matching.iter().any(|m| matches!(m, Matching::Equals { col, .. } if col == c));
    for open in key.into_iter().filter(|c| *c != on && !one_value(c)) {
        faults.push(format!("goes through {} with the key's {} open: hold it to a value, `where {open} = <value>`", quote(&through.relation), quote(open)));
    }
    faults
}

fn through_faults(obj: &Object, p: &Projection, through: &Through) -> Vec<String> {
    let (mut faults, mut pk) = (Vec::new(), obj.pk());
    match obj.relations.iter().find(|r| r.name == through.relation).map(|r| &r.repr) {
        Some(Repr::Composition(_)) => {}
        Some(Repr::Object(borrowed)) => {
            pk = &borrowed.col;
            faults.extend(borrowed_window_faults(obj, p, through, pk));
        }
        Some(_) => faults.push(format!("goes through {}, which is no `via composition` or `via object` of the object", quote(&through.relation))),
        None => faults.push(format!("goes through {}, which the object doesn't declare", quote(&through.relation))),
    }
    let key = match p.columns.as_slice() {
        [key] if key.column == pk && key.name.is_none() => Some(key),
        _ => {
            faults.push(format!("goes through {}, so it returns {} and nothing else", quote(&through.relation), quote(pk)));
            None
        }
    };
    match &through.taken {
        Taken::Window { by } => {
            if by.last().is_none_or(|last| last.column != pk || key.is_some_and(|key| key.ty != last.ty)) {
                faults.push(format!("takes a window that doesn't end by {} as it returns it: rows alike in the rest would be passed over", quote(pk)));
            }
            let mut ordered = HashSet::new();
            for c in by {
                if !ordered.insert(&c.column) {
                    faults.push(format!("takes its window by {} twice", quote(&c.column)));
                }
                if !EXPORT_PARAMETER_TYPES.contains(&c.ty.as_str()) && c.ty != "bytea" {
                    faults.push(format!("takes its window by {} of unsupported type {}", quote(&c.column), quote(&c.ty)));
                }
            }
            let own: Vec<String> = by.iter().map(WindowColumn::parameter).chain(["p_most".to_string()]).collect();
            faults.extend(
                p.given.iter().filter(|g| own.contains(&g.parameter())).map(|g| format!("takes {}, the name of a parameter its window has", quote(&g.name))),
            );
        }
        Taken::Sample { rows: 0 } => faults.push("looks at a sample of no rows".into()),
        _ => {}
    }
    faults
}

fn projection_value_faults(s: &Spec, p: &Projection) -> Vec<String> {
    let mut faults = Vec::new();
    let mut given: HashSet<&str> = HashSet::new();
    for g in &p.given {
        if !given.insert(&g.name) {
            faults.push(format!("takes {} twice", quote(&g.name)));
        }
        if !EXPORT_PARAMETER_TYPES.contains(&g.ty.strip_suffix("[]").unwrap_or(&g.ty)) {
            faults.push(format!("takes {} of unsupported type {}", quote(&g.name), quote(&g.ty)));
        }
    }
    let mut used: HashSet<&str> = HashSet::new();
    for m in p.matching.iter().flat_map(Matching::tests) {
        text_match_faults(s, p, m, &mut faults);
        match m {
            Matching::Equals { col, value }
            | Matching::Compares { col, value, .. }
            | Matching::Holds { col, value }
            | Matching::Starts { col, value, .. }
            | Matching::Near { col, value } => {
                if let Matching::Starts { language: TextLanguage::Given(language), .. } = m {
                    used.insert(language);
                }
                if given.contains(value.as_str()) {
                    used.insert(value);
                } else {
                    faults.push(format!("matches {} with {}, which it does not take: name it in `given`", quote(col), quote(value)));
                }
            }
            Matching::External { func, args } => {
                used.extend(args.iter().map(String::as_str).filter(|a| given.contains(a)));
                if args.iter().all(|a| given.contains(a.as_str())) {
                    faults.push(format!("calls {func} with no column of the row: a name it takes as a value is the value, so give the value another name"));
                }
                faults.extend(
                    args.iter()
                        .enumerate()
                        .filter(|(i, a)| given.contains(a.as_str()) && args[..*i].contains(a))
                        .map(|(_, a)| format!("calls {func} with {} twice, and both are the value: give the value a name no column has", quote(a))),
                );
                match s.external_by_name(func) {
                    None => faults.push(format!("calls {func} with no `external predicate {func}(...)` declaration")),
                    Some(ext) if ext.arg_types.len() != args.len() => {
                        faults.push(format!("calls {func} with {} argument(s); it is declared with {}", args.len(), ext.arg_types.len()));
                    }
                    Some(_) => {}
                }
            }
            _ => {}
        }
    }
    faults.extend(p.given.iter().filter(|g| !used.contains(g.name.as_str())).map(|g| format!("takes {}, which its `where` never reads", quote(&g.name))));
    faults
}

fn text_match_faults(s: &Spec, p: &Projection, m: &Matching, faults: &mut Vec<String>) {
    let mut wants_text = |name: &str, what: &str| {
        if let Some(g) = p.given.iter().find(|g| g.name == name && g.ty != "text") {
            faults.push(format!("takes {} of type {}, and {what} is text", quote(name), quote(&g.ty)));
        }
    };
    match m {
        Matching::Starts { value, language, .. } => {
            wants_text(value, "the value of a `starts` test");
            if let TextLanguage::Given(language) = language {
                wants_text(language, "the language of a `starts` test");
                if !p.given.iter().any(|g| &g.name == language) {
                    faults.push(format!("reads its words in {}, which it does not take: name it in `given`, or quote a configuration's name", quote(language)));
                }
            }
        }
        Matching::Near { value, .. } => {
            wants_text(value, "the value of a `near` test");
            if !s.extensions.iter().any(|e| e.name == "pg_trgm") {
                faults.push("has a `near` test, which needs the trigram extension: declare `extension pg_trgm`".to_string());
            }
        }
        _ => {}
    }
}

fn validate_point_checks(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    let taken = |o: &'_ Object| -> Vec<String> {
        let named = o.exports.iter().map(|e| e.name.clone()).chain(o.probes.iter().map(|p| p.name.clone()));
        named.chain(o.nearests.iter().map(|n| n.name.clone())).chain(o.projections.iter().map(|p| p.name.clone())).collect()
    };
    let mut names: HashSet<String> = s.objects.iter().flat_map(taken).collect();
    for (obj, c) in s.objects.iter().flat_map(|o| o.point_checks.iter().map(move |c| (o, c))) {
        let at = |msg: String| Finding::at(c.pos.line, format!("check {}{msg}", quote(&c.name)));
        if !names.insert(c.name.clone()) {
            errs.push(at(" shares its name with another generated function of the spec".into()));
        }
        match obj.perms.iter().find(|pm| pm.verb == c.verb) {
            None => errs.push(at(format!(": object {} has no permission {}", quote(&obj.name), quote(&c.verb)))),
            Some(pm) if pm.predicate_only => {}
            Some(pm) if !pm.maps().is_empty() => errs.push(at(format!(
                ": permission {} maps {}, and a check answers a predicate-only permission; an export answers a mapped one",
                quote(&c.verb),
                pm.maps()
            ))),
            Some(_) => errs.push(at(format!(": permission {} is not predicate-only, and a check answers a permission lent with `predicate`", quote(&c.verb)))),
        }
        if let Some(op) = c.op.as_deref().filter(|op| !table_op(op)) {
            errs.push(at(format!(" is for unknown operation {}", quote(op))));
        }
        errs.extend(check_point_check_key(obj, c).map(at));
    }
    errs
}

fn check_point_check_key(obj: &Object, c: &PointCheck) -> Option<String> {
    if !obj.point_checkable() {
        return Some(format!(" is on object {}, which has a composite key", quote(&obj.name)));
    }
    let [key] = c.params.as_slice() else {
        return Some(format!(" takes one argument, the key {}", quote(obj.pk())));
    };
    if key.column != obj.pk() {
        return Some(format!(" takes the key {}, not {}", quote(obj.pk()), quote(&key.column)));
    }
    if !EXPORT_PARAMETER_TYPES.contains(&key.ty.as_str()) {
        return Some(format!(" argument {} has unsupported type {}", quote(&key.name()), quote(&key.ty)));
    }
    None
}

fn validate_role_forms(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    for rs in &s.role_stores {
        let at = |msg: String| Finding::at(rs.pos.line, format!("rolestore {} {msg}", quote(&rs.name)));
        if rs.roles_table.is_none() && !(rs.forms.is_empty() && rs.unversioned.is_empty() && rs.active.is_empty()) {
            errs.push(at("declares `form`, `unversioned` or `active` but no `rolejoin` naming the roles they read".into()));
        }
        if rs.within_claim.is_some() && rs.perms_col.is_none() {
            errs.push(at("declares `within claim` but no `permissions` column for the claim to narrow".into()));
        }
        let Some(first) = rs.forms.first() else {
            if !rs.unversioned.is_empty() {
                errs.push(at("declares `unversioned` but no `form` for a role to have more than one of".into()));
            }
            if rs.absent_form.is_some() {
                errs.push(at("declares `absent claim reads` but no `form` to read".into()));
            }
            continue;
        };
        if rs.perms_col.is_none() {
            errs.push(at("declares a `form` but no `permissions` column for the base form".into()));
        }
        if rs.forms.iter().any(|f| f.claim != first.claim) {
            errs.push(at("reads its forms from two claims — every `form` line names one claim".into()));
        }
        let mut values: HashSet<&str> = HashSet::new();
        for form in &rs.forms {
            if !values.insert(&form.value) {
                errs.push(at(format!("names form {} twice", quote(&form.value))));
            }
        }
        match &rs.absent_form {
            None => errs.push(at(format!(
                "names no form for a session with no {} claim — write `absent claim reads \"<value>\"`, so no session is left to a default",
                quote(&first.claim)
            ))),
            Some(value) if !values.contains(value.as_str()) => errs.push(at(format!("reads {} for an absent claim, which no `form` line names", quote(value)))),
            Some(_) => {}
        }
    }
    errs
}

const CHAIN_OPS: [&str; 3] = ["select", "update", "delete"];

fn widens_by_an_element(n: &PermNode) -> bool {
    match n {
        PermNode::Leaf(t) => t.some_scope().is_some(),
        PermNode::Not(_) => false,
        PermNode::And(kids) | PermNode::Or(kids) => kids.iter().any(widens_by_an_element),
    }
}

fn judges_elements(o: &Object, op: &str) -> bool {
    o.perms.iter().any(|pm| pm.has_layer("rls") && pm.maps() == op && widens_by_an_element(&pm.tree))
}

fn validate_chains(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    for o in &s.objects {
        let paths: Vec<(&Relation, &ViaComposition)> = o
            .relations
            .iter()
            .filter_map(|r| match &r.repr {
                Repr::Composition(vc) => vc.path.as_ref().map(|_| (r, vc)),
                _ => None,
            })
            .collect();
        if o.nested.is_some() && !CHAIN_OPS.iter().any(|op| judges_elements(o, op)) {
            errs.push(Finding::at(
                o.pos.line,
                format!("object {} declares `nested`, but no permission of it holds a `some` whose elements could be judged at another row", quote(&o.name)),
            ));
        }
        errs.extend(o.relations.iter().filter_map(|r| {
            let fault = asked_by_fault(o, r)?;
            Some(Finding::at(r.pos.line, format!("object {}: relation {} {fault}", quote(&o.name), quote(&r.name))))
        }));
        let rels = rels_of(o);
        let rules = o.perms.iter().map(|pm| (pm.pos.line, &pm.tree)).chain(o.requires.iter().map(|rq| (rq.pos.line, &rq.tree)));
        let others = o.admits.iter().map(|a| &a.tree).chain(o.projections.iter().map(|p| &p.tree)).map(|tree| (o.pos.line, tree));
        for (line, tree) in rules.chain(others) {
            let faults = grants_asked_on_faults(o, tree, &rels);
            errs.extend(faults.into_iter().map(|fault| Finding::at(line, format!("object {} {fault}", quote(&o.name)))));
        }
        for (r, vc) in compositions(o) {
            errs.extend(
                far_end_faults(s, o, vc)
                    .into_iter()
                    .chain(judged_by_faults(s, o, r, vc))
                    .chain(without_faults(s, o, r, vc))
                    .map(|fault| Finding::at(r.pos.line, format!("object {}: relation {} {fault}", quote(&o.name), quote(&r.name)))),
            );
        }
        for (r, vc) in paths {
            let at = |msg: String| Finding::at(r.pos.line, format!("object {}: relation {} {msg}", quote(&o.name), quote(&r.name)));
            if o.nested.is_none() {
                errs.push(at("declares a `path`, but the object declares no `nested <n>` to say how many compositions deep a hop is judged".into()));
            }
            errs.extend(path_faults(o, vc).into_iter().chain(required_at_faults(s, o, vc)).map(at));
        }
    }
    errs
}

fn path_faults(o: &Object, vc: &ViaComposition) -> Vec<String> {
    let mut faults = Vec::new();
    let Some(path) = &vc.path else { return faults };
    let mut ops: HashSet<&str> = HashSet::new();
    for (op, col) in &path.cols {
        if op.is_empty() {
            continue;
        }
        if !CHAIN_OPS.contains(&op.as_str()) {
            faults.push(format!("names path column {} for {}, which is not select, update or delete", quote(col), quote(op)));
        } else if !ops.insert(op) {
            faults.push(format!("names two path columns for {}", quote(op)));
        }
    }
    for op in CHAIN_OPS {
        if vc.may_follow_for(op) && path.col_for(op).is_none() && o.perms.iter().any(|pm| pm.has_layer("rls") && pm.maps() == op) {
            faults.push(format!("names no path column for {op}, which a permission of the object maps"));
        }
    }
    if path.along.is_nil() {
        faults.push("declares a `path` whose brackets are empty".into());
    }
    if let Some(rows) = &path.rows {
        let read: HashSet<(&str, &str)> = path.along.leaves().into_iter().filter_map(|t| t.declared_scope()?.table()).collect();
        if read.len() > 1 {
            faults.push(format!("counts its path's rows by {}, but the path reads rows from {} tables, and the count is of one", quote(&rows.col), read.len()));
        }
    }
    for t in path.along.leaves() {
        let Some(scope) = t.declared_scope() else {
            faults.push(format!("uses {} in its `path` — a path holds `every` and `none` terms over the rows declared for its key", t.display()));
            continue;
        };
        if scope.table().is_none() {
            faults.push(format!("uses {} in its `path` — a path reads the rows a table declares for its key, not a setting", t.display()));
        }
        if scope.body.is_nil() {
            faults.push(format!("uses {} whose brackets are empty", t.display()));
        }
        faults.extend(scope.body.leaves().into_iter().filter_map(|hop| hop_fault(o, vc, hop)));
    }
    faults
}

fn hop_fault(o: &Object, vc: &ViaComposition, hop: &Term) -> Option<String> {
    let followed = vc;
    if matches!(hop.builtin(), "slot" | "slot_held" | "required_at") {
        return None;
    }
    let Some((_, _, op)) = hop.holds_at() else {
        return Some(format!("uses {} in its `path` — a hop is tested with `@slot`, `@holds_at` and `@required_at`", hop.display()));
    };
    let (vc, which) = match hop.holds_at_given() {
        None => (vc, "the composition".to_string()),
        Some(given) => match o.relations.iter().find(|r| r.name == given).map(|r| &r.repr) {
            Some(Repr::Composition(given_vc)) if given_vc.path.is_some() => (given_vc, format!("composition {}", quote(given))),
            Some(Repr::Composition(_)) => {
                return Some(format!(
                    "uses {}, but composition {} declares no `path`, so no closure row proves it followed at the hop",
                    hop.display(),
                    quote(given)
                ));
            }
            Some(_) => return Some(format!("uses {}, but relation {} is not a composition", hop.display(), quote(given))),
            None => return Some(format!("uses {}, but object {} has no relation {}", hop.display(), quote(&o.name), quote(given))),
        },
    };
    match (&vc.slot, hop.holds_at_slot()) {
        (Some((col, _)), None) => {
            return Some(format!("uses {} without `slot <column>` — {which} binds slot {}, so a hop says which slot it follows", hop.display(), quote(col)));
        }
        (None, Some(_)) => return Some(format!("uses {}, but {which} binds no slot for a hop to name", hop.display())),
        _ => {}
    }
    match op {
        Some(op) if !CHAIN_OPS.contains(&op) => Some(format!("uses {}, but {} is not select, update or delete", hop.display(), quote(op))),
        Some(op) if !judges_elements(o, op) => Some(format!("uses {}, but no permission that maps {op} holds a `some` to judge the element by", hop.display())),
        Some(_) => None,
        None => CHAIN_OPS
            .iter()
            .filter(|op| followed.may_follow_for(op))
            .find(|op| o.perms.iter().any(|pm| pm.has_layer("rls") && pm.maps() == **op) && !judges_elements(o, op))
            .map(|op| {
                format!(
                    "uses {}, but the permission that maps {op} holds no `some` to judge the element by — write `for <operation>` to judge every hop by one",
                    hop.display()
                )
            }),
    }
}

fn compositions(o: &Object) -> impl Iterator<Item = (&Relation, &ViaComposition)> {
    o.relations.iter().filter_map(|r| match &r.repr {
        Repr::Composition(vc) => Some((r, vc)),
        _ => None,
    })
}

fn asked_by_column_fault(o: &Object, column: &str, key: &str) -> Option<String> {
    let holds = key == o.pk() && column != o.pk();
    let pk = o.pk();
    let what = "only another column and the object's own key can be written there";
    (!holds).then(|| format!("is asked `on {column} or {key}`, but {what}: `on <column> or {pk}`"))
}

fn grants_asked_on_faults(o: &Object, tree: &PermNode, rels: &Rels) -> Vec<String> {
    let bare = tree.leaves().into_iter().filter(|t| t.asked_on().is_some());
    let outside = bare.map(|t| {
        format!(
            "uses {} outside the brackets of a `some` — a term by itself is asked of the row's own grants, and only a rule's can be asked by another key",
            t.display()
        )
    });
    let inside = tree.leaves_deep().into_iter().filter_map(|t| {
        let (column, key) = t.asked_on()?;
        let name = grant_selector(t.ident(), rels).map_or(t.ident(), |(name, _)| name);
        let of_a_grant = rels.get(name).is_some_and(|r| matches!(r.repr, Repr::Grant(_)));
        if !of_a_grant {
            return Some(format!("uses {}, but {} is not a `via grant`: another relation says `on` where it is declared", t.display(), quote(name)));
        }
        asked_by_column_fault(o, column, key).map(|fault| format!("uses {}, which {fault}", t.display()))
    });
    outside.chain(inside).collect()
}

fn asked_by_fault(o: &Object, r: &Relation) -> Option<String> {
    let (column, key) = match &r.repr {
        Repr::Composition(vc) => vc.on.as_ref().map(|(column, key)| (column, key))?,
        Repr::Edge(e) => e.on.as_ref().zip(e.or_key.as_ref())?,
        _ => return None,
    };
    asked_by_column_fault(o, column, key)
}

fn far_end_faults(s: &Spec, o: &Object, vc: &ViaComposition) -> Vec<String> {
    let mut faults = Vec::new();
    if !vc.asks.is_empty() && vc.path.is_none() {
        faults.push("has `asks`, but no `path`: only a chain with a `path` asks its far end a permission of its own".into());
    }
    if let Some(op) = vc.followed_for.as_deref().filter(|op| *op != "select" && vc.judged_by.is_none()) {
        faults.push(format!("is followed for {}, but only `followed for select` can be written: it asks reading in every rule", quote(op)));
    }
    let mut ops: HashSet<&str> = HashSet::new();
    for ask in &vc.asks {
        let (verb, op) = (&ask.permission, ask.op.as_str());
        if !ops.insert(op) {
            faults.push(format!("asks two permissions for {op}"));
        }
        if !vc.may_follow_for(op) {
            faults.push(format!("asks {verb} for {op}, but is followed for {} alone, so nothing would ask it", vc.followed_in(op)));
        }
        let lent = || {
            let (mut way, mut seen) = (Vec::new(), HashSet::new());
            let follows = trees_the_markers_are_lent_to(o, op).into_iter().any(|tree| way_to_a_chain(s, o, tree, &mut way, &mut seen));
            follows.then(|| format!("what the markers for {op} are lent to follows a chain, through {}", way.join(" -> ")))
        };
        let fault = far_end_require_fault(o, op).or_else(|| required_at_fault(s, o, &RequiredOf::Permission(verb.clone()))).or_else(lent);
        faults.extend(fault.map(|fault| format!("asks {verb} for {op}, but {fault}")));
    }
    faults
}

/// Whether a rule of the object's own, a predicate's among them, asks `relation` where it lets somebody in, and not under a `not`.
fn lets_in_by(o: &Object, relation: &str) -> bool {
    fn asked(n: &PermNode, relation: &str, lets_in: bool) -> bool {
        match n {
            PermNode::Leaf(t) => {
                let flips = t.declared_scope().is_some_and(|d| d.quantifier == Quantifier::None);
                (lets_in && t.ident() == relation) || t.bracketed().is_some_and(|b| asked(b, relation, lets_in != flips))
            }
            PermNode::Not(k) => asked(k, relation, !lets_in),
            PermNode::And(kids) | PermNode::Or(kids) => kids.iter().any(|k| asked(k, relation, lets_in)),
        }
    }
    every_tree(o).any(|tree| asked(tree, relation, true))
}

/// Whether a rule of the object's own asks `relation` inside brackets, where leaving it out may leave nothing to judge an element by, or
/// in `@session`, which asks it all the same.
fn asked_inside(o: &Object, relation: &str) -> bool {
    let names = |b: &PermNode| b.leaves_deep().iter().any(|t| t.ident() == relation);
    every_tree(o).flat_map(PermNode::leaves_deep).any(|t| t.session_rel() == relation || t.bracketed().is_some_and(names))
}

/// Whether a rule of the object's own asks the grant `relation` by one of its accesses, `<relation>:<access>`.
fn asked_by_an_access(o: &Object, relation: &str) -> bool {
    every_tree(o).flat_map(PermNode::leaves_deep).any(|t| t.ident().split_once(':').is_some_and(|(grant, _)| grant == relation))
}

/// Whether `tree` asks the relation or the exclusion `name`.
fn tree_names(tree: &PermNode, name: &str) -> bool {
    tree.leaves_deep().iter().any(|t| t.ident() == name || t.excluded().is_some_and(|(exclusion, _)| exclusion == name))
}

/// The rules a composition judges a far row or a hop by with what it is `without` left out: for each operation it is followed for,
/// the permission it is `judged by` or the one mapped to it, its `require`, the one that what the composition `asks` is held to, and
/// what the markers are lent to.
fn trees_a_composition_judges_by<'a>(o: &'a Object, vc: &ViaComposition) -> Vec<&'a PermNode> {
    let ops = CHAIN_OPS.into_iter().filter(|op| vc.may_follow_for(op));
    ops.flat_map(|op| {
        let mapped = o.perms.iter().find(|pm| pm.has_layer("rls") && pm.maps() == op);
        let judge = match &vc.judged_by {
            Some(verb) => o.perms.iter().find(|pm| pm.verb == *verb),
            None => mapped,
        };
        let held_to = mapped.filter(|_| vc.asked_for(op).is_some());
        let requires = judge.into_iter().chain(held_to).filter_map(|pm| o.require_for(&pm.verb));
        let own = judge.map(|pm| &pm.tree).into_iter().chain(requires.map(|rq| &rq.tree));
        own.chain(trees_the_markers_are_lent_to(o, op)).collect::<Vec<_>>()
    })
    .collect()
}

/// What is wrong with a composition's `without`: it may only keep more callers out, so an exception alone follows it, and what it
/// leaves out lets nobody in and is asked by a rule the composition judges by.
fn without_faults(s: &Spec, o: &Object, r: &Relation, vc: &ViaComposition) -> Vec<String> {
    let mut faults = Vec::new();
    for left in &vc.without {
        let excludes = o.excluded.iter().any(|used| used.exclusion == *left);
        match o.relations.iter().find(|other| other.name == *left) {
            Some(_) if excludes => {
                faults.push(format!("is asked without {}, which is a relation of the object and an exclusion it is `excluded by`: rename one", quote(left)));
            }
            None if !excludes => {
                faults.push(format!("is asked without {}, which is no relation of the object and no exclusion it is `excluded by`", quote(left)));
            }
            Some(other) if matches!(other.repr, Repr::Composition(_)) => {
                faults.push(format!("is asked without {}, a composition: the far row's are cut already", quote(left)));
            }
            Some(other) if matches!(other.repr, Repr::Grant(_)) && asked_by_an_access(o, left) => {
                faults.push(format!(
                    "is asked without {}, a grant that a rule asks by its access, which would go on being asked: name the exception as a relation of its own",
                    quote(left)
                ));
            }
            Some(_) if lets_in_by(o, left) => {
                faults.push(format!("is asked without {}, which lets somebody in: whom it alone lets in would no longer be kept out", quote(left)));
            }
            Some(_) if asked_inside(o, left) => {
                faults.push(format!("is asked without {}, which a rule asks inside brackets or in `@session`: ask it beside them, under a `not`", quote(left)));
            }
            _ if !trees_a_composition_judges_by(o, vc).into_iter().any(|tree| tree_names(tree, left)) => {
                let asked = vc.asks.iter().find(|ask| trees_of_a_permission(o, &ask.permission).into_iter().any(|tree| tree_names(tree, left)));
                faults.push(match asked {
                    Some(ask) => format!(
                        "is asked without {}, which {} alone asks: what a composition `asks` is asked as it is written, so leave it out there",
                        quote(left),
                        ask.permission
                    ),
                    None => format!("is asked without {}, which no rule it judges a row by asks, so it would leave nothing out", quote(left)),
                });
            }
            _ => {}
        }
    }
    if !vc.without.is_empty() {
        let to_bar = asked_only_to_bar(s, o);
        if !only_excepts(o, &r.name, &to_bar) {
            let follows = |pm: &&Perm| pm.predicate_only && trees_of_a_permission(o, &pm.verb).into_iter().any(|tree| tree_names(tree, &r.name));
            let asked = o.perms.iter().filter(follows).find_map(|pm| asks_otherwise(s, o, &pm.verb, &to_bar).map(|by| (&pm.verb, by)));
            let through = asked.map_or_else(String::new, |(verb, by)| format!(": {verb} follows it, and {by} asks {verb}"));
            faults.push(format!(
                "is asked `without` a relation or an exclusion, but a rule follows it outside an exception, where it would let in whom that keeps out{through}"
            ));
        }
    }
    faults
}

/// What is wrong with a composition's `judged by`: a chain of its own that lets in, for a write, and is asked by predicates alone, or
/// one that exceptions alone follow, for any operation, by a predicate that they alone ask.
fn judged_by_faults(s: &Spec, o: &Object, r: &Relation, vc: &ViaComposition) -> Vec<String> {
    let Some(verb) = &vc.judged_by else { return Vec::new() };
    let mut faults = Vec::new();
    let to_bar = !vc.without.is_empty();
    if vc.followed_for.as_deref() == Some("select") && !to_bar {
        faults.push(format!("is judged by {verb} for reading, but is asked `without` nothing: only a chain for exceptions reads by a permission of its own"));
    }
    if !matches!(vc.followed_for.as_deref(), Some("select" | "update" | "delete")) || vc.path.is_none() {
        faults.push(format!("is judged by {verb}, but has no `path` with `followed for update` or `followed for delete` to judge by it"));
    }
    if to_bar && let Some(by) = asks_otherwise(s, o, verb, &asked_only_to_bar(s, o)) {
        faults.push(format!("is judged by {verb} and asked `without` something, but {by} asks {verb} too: only what an exception follows may"));
    }
    match o.perms.iter().find(|pm| pm.verb == *verb) {
        None => faults.push(format!("is judged by {verb}, but object {} has no such permission", quote(&o.name))),
        Some(pm) if !pm.predicate_only => faults.push(format!("is judged by {verb}, which isn't an `@rls predicate`")),
        Some(pm) if !widens_by_an_element(&pm.tree) => faults.push(format!("is judged by {verb}, which holds no `some` to judge an element by")),
        Some(_) => {}
    }
    if to_bar {
        return faults;
    }
    let rules = o.perms.iter().filter(|pm| !pm.predicate_only).map(|pm| &pm.tree);
    let rules = rules.chain(o.requires.iter().map(|rq| &rq.tree)).chain(o.admits.iter().map(|a| &a.tree)).chain(o.projections.iter().map(|p| &p.tree));
    if rules.flat_map(PermNode::leaves_deep).any(|t| t.ident() == r.name) || o.projections.iter().any(|p| p.through().is_some_and(|t| t.relation == r.name)) {
        faults.push(format!("is judged by {verb}, so it can be asked by an `@rls predicate` alone"));
    }
    faults
}

fn far_end_require_fault(o: &Object, op: &str) -> Option<String> {
    if !CHAIN_OPS.contains(&op) {
        return Some(format!("{} is not select, update or delete", quote(op)));
    }
    let required = o.perms.iter().find(|pm| pm.has_layer("rls") && pm.maps() == op).and_then(|pm| o.require_for(&pm.verb));
    required.is_none().then(|| format!("object {} has no `require` for {op} for it to stand in place of", quote(&o.name)))
}

/// Every `@required_at` in the paths of the object's compositions.
fn required_at_hops(o: &Object) -> impl Iterator<Item = (&Term, &RequiredOf)> {
    o.relations
        .iter()
        .filter_map(|r| if let Repr::Composition(vc) = &r.repr { vc.path.as_ref() } else { None })
        .flat_map(|path| path.along.leaves_deep())
        .filter_map(|t| t.required_at().map(|(_, asked)| (t, asked)))
}

fn required_at_faults(s: &Spec, o: &Object, vc: &ViaComposition) -> Vec<String> {
    let hops = vc.path.iter().flat_map(|path| path.along.leaves_deep()).filter_map(|t| t.required_at().map(|(_, asked)| (t, asked)));
    hops.filter_map(|(t, asked)| required_at_fault(s, o, asked).map(|fault| format!("uses {}, but {fault}", t.display()))).collect()
}

fn required_at_fault(s: &Spec, o: &Object, asked: &RequiredOf) -> Option<String> {
    let trees = match asked {
        RequiredOf::Operation(op) if !CHAIN_OPS.contains(&op.as_str()) => return Some(format!("{} is not select, update or delete", quote(op))),
        RequiredOf::Operation(op) => {
            let require = o.perms.iter().find(|pm| pm.has_layer("rls") && pm.maps() == op).and_then(|pm| o.require_for(&pm.verb));
            let Some(require) = require else {
                return Some(format!("object {} has no `require` for {op}, so the hop would ask nothing", quote(&o.name)));
            };
            [&require.tree].into_iter().chain(trees_the_markers_are_lent_to(o, op)).collect()
        }
        RequiredOf::Permission(verb) => match o.perms.iter().find(|pm| pm.verb == *verb) {
            None => return Some(format!("object {} has no permission {}", quote(&o.name), quote(verb))),
            Some(pm) if !pm.predicate_only || !pm.has_layer("rls") => {
                return Some(format!("permission {}.{verb} is not marked `@rls predicate`: a hop is asked one written for it", o.name));
            }
            Some(_) => trees_of_a_permission(o, verb),
        },
    };
    let (mut way, mut seen) = (Vec::new(), HashSet::new());
    trees.into_iter().any(|tree| way_to_a_chain(s, o, tree, &mut way, &mut seen)).then(|| {
        format!(
            "what it asks follows a chain itself, through {}: a chain is followed by its closure rows, not by asking each hop for another",
            way.join(" -> ")
        )
    })
}

fn trees_of_a_permission<'a>(o: &'a Object, verb: &str) -> Vec<&'a PermNode> {
    let own = o.perms.iter().filter(|pm| pm.verb == verb).map(|pm| &pm.tree);
    own.chain(o.require_for(verb).map(|rq| &rq.tree)).collect()
}

fn trees_the_markers_are_lent_to<'a>(o: &'a Object, op: &str) -> Vec<&'a PermNode> {
    o.marker_lends_for(op).flat_map(|lend| trees_of_a_permission(o, &lend.verb)).collect()
}

/// Every tree a borrow of the object asks: the permission it names, or all that admits a row for the operation, and what the object's
/// markers for the operation are lent to.
fn trees_of_a_borrow<'a>(o: &'a Object, vo: &ViaObject) -> Vec<&'a PermNode> {
    if let Some(op) = vo.admits.as_deref() {
        let perms = o.perms.iter().filter(|pm| pm.maps() == op).map(|pm| &pm.tree);
        let admits = o.admits.iter().filter(|a| a.ops.iter().any(|of| of == op)).map(|a| &a.tree);
        return perms.chain(admits).chain(o.requires.iter().map(|rq| &rq.tree)).chain(trees_the_markers_are_lent_to(o, op)).collect();
    }
    let mapped = o.perms.iter().find(|pm| pm.verb == vo.verb).map_or("", Perm::maps);
    let op = vo.op.as_deref().unwrap_or(mapped);
    trees_of_a_permission(o, &vo.verb).into_iter().chain(trees_the_markers_are_lent_to(o, op)).collect()
}

/// Refuses a relation marked `never passed on` where dropping it would let somebody in, or where a hop would ask it all the same.
fn validate_never_passed_on(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    for o in &s.objects {
        for r in o.relations.iter().filter(|r| r.passed_on == PassedOn::Never) {
            let fault = |why: &str| Finding::at(r.pos.line, format!("object {}: relation {} is `never passed on`, but {why}", quote(&o.name), quote(&r.name)));
            if matches!(r.repr, Repr::Composition(_)) {
                errs.push(fault("it is a composition, which no hop follows on but by its closure"));
            }
            if compositions(o).next().is_none() && !s.relations().any(|(_, r)| matches!(&r.repr, Repr::Object(vo) if vo.object == o.name)) {
                errs.push(fault("no hop reaches the object: it has no `via composition`, and nothing borrows it `via object`"));
            }
            if every_tree(o).flat_map(PermNode::leaves_deep).any(|t| t.session_rel() == r.name) {
                errs.push(fault("a rule names it in `@session`, which a hop would ask all the same: ask it beside `@session`, or in its place"));
            }
            let rules = o.perms.iter().map(|pm| &pm.tree).chain(o.requires.iter().map(|rq| &rq.tree)).chain(o.admits.iter().map(|a| &a.tree));
            for why in rules.filter_map(|tree| misplaced(tree, &r.name)).collect::<BTreeSet<_>>() {
                errs.push(fault(why));
            }
            if let Some(verb) = asked_by_name_at_a_hop(o).into_iter().find(|verb| {
                let trees = trees_of_a_permission(o, verb);
                trees.into_iter().flat_map(PermNode::leaves_deep).any(|t| t.ident() == r.name)
            }) {
                errs.push(fault(&format!("{verb} asks it, and a hop asks {verb} by name: leave it out of {verb}")));
            }
        }
    }
    errs
}

/// The first permission `asked` picks that nobody gets, by its rule or its `require`, once the marked relations are left out.
fn emptied_by_the_marks(o: &Object, asked: impl Fn(&Perm) -> bool) -> Option<&str> {
    let at_a_hop = as_a_hop_asks_it(o);
    let emptied = o.perms.iter().zip(&at_a_hop.perms).find(|(own, cut)| asked(own) && !own.tree.is_nil() && cut.tree.is_nil());
    emptied.map(|(own, _)| own.verb.as_str())
}

/// Refuses a borrow, or a grant table's question of who may edit the row, of a permission that only a marked relation gives: left
/// out, it would leave no rule to ask.
fn validate_what_the_marks_empty(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    for (o, r) in s.relations() {
        let Repr::Object(vo) = &r.repr else { continue };
        let Some(lender) = s.object_by_name(&vo.object).filter(|_| !vo.with_the_marked) else { continue };
        let op = vo.admits.as_deref().or(vo.op.as_deref()).or_else(|| lender.perms.iter().find(|pm| pm.verb == vo.verb).map(Perm::maps)).unwrap_or_default();
        let lent = |verb: &str| lender.marker_lends_for(op).any(|lend| lend.verb == verb);
        let asked = |pm: &Perm| lent(&pm.verb) || if vo.admits.is_some() { pm.maps() == op } else { pm.verb == vo.verb };
        if let Some(verb) = emptied_by_the_marks(lender, asked) {
            errs.push(Finding::at(
                r.pos.line,
                format!(
                    "object {}: relation {} borrows {}, and nobody gets {} of {} but by what is marked `never passed on`: say `with the marked`, or give it another way in",
                    quote(&o.name),
                    quote(&r.name),
                    vo.borrowed(),
                    quote(verb),
                    quote(&lender.name)
                ),
            ));
        }
    }
    for o in s.objects.iter().filter(|o| object_uses_store_manage(o)) {
        for lender in s.store_descriptors(&o.table) {
            if emptied_by_the_marks(lender, |pm| pm.verb == "edit").is_some() {
                errs.push(Finding::at(
                    lender.pos.line,
                    format!(
                        "object {}: nobody gets \"edit\" but by what is marked `never passed on`, and @store_manage on {} asks who may edit the row: give it another way in",
                        quote(&lender.name),
                        quote(&o.name)
                    ),
                ));
            }
        }
    }
    errs
}

/// Refuses `with the marked` where nothing is marked, and a borrow under a `not` that leaves the marked out without saying so.
fn validate_borrows_of_the_marked(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    for o in &s.objects {
        let mut barred = BTreeSet::new();
        for tree in every_tree(o) {
            barred_relations(tree, false, &mut barred);
        }
        for r in &o.relations {
            let Repr::Object(vo) = &r.repr else { continue };
            let Some(lender) = s.object_by_name(&vo.object) else { continue };
            let marked = never_passed_on(lender);
            let mut refuse = |why: String| {
                errs.push(Finding::at(r.pos.line, format!("object {}: relation {} borrows {}, {why}", quote(&o.name), quote(&r.name), vo.borrowed())));
            };
            if vo.with_the_marked && marked.is_empty() {
                refuse(format!("and {} marks no relation `never passed on`", quote(&lender.name)));
            }
            let asked = || trees_of_a_borrow(lender, vo).into_iter().flat_map(PermNode::leaves_deep).any(|t| marked.contains(&t.ident()));
            if !vo.with_the_marked && barred.contains(r.name.as_str()) && asked() {
                refuse("which leaves out what is marked `never passed on`, and a rule asks it under a `not`: whom only a marked relation lets in would not be kept out. Say `with the marked`".into());
            }
        }
    }
    errs
}

/// Returns a warning for each borrow `with the marked`: together, every object that passes a marked relation on.
#[must_use]
pub fn passed_on(s: &Spec) -> Vec<Finding> {
    let borrows = s.relations().filter_map(|(o, r)| if let Repr::Object(vo) = &r.repr { Some((o, r, vo)) } else { None });
    borrows
        .filter(|(_, _, vo)| vo.with_the_marked)
        .filter_map(|(o, r, vo)| {
            let marked = never_passed_on(s.object_by_name(&vo.object)?).join(", ");
            let told = format!(
                "object {}: relation {} borrows {}, so it passes on what {} marks `never passed on`: {marked}",
                quote(&o.name),
                quote(&r.name),
                vo.borrowed(),
                quote(&vo.object)
            );
            Some(Finding::at(r.pos.line, told))
        })
        .collect()
}

fn every_tree(o: &Object) -> impl Iterator<Item = &PermNode> {
    let rules = o.perms.iter().map(|pm| &pm.tree).chain(o.requires.iter().map(|rq| &rq.tree));
    rules.chain(o.admits.iter().map(|a| &a.tree)).chain(o.projections.iter().map(|p| &p.tree))
}

fn barred_relations<'a>(n: &'a PermNode, barred: bool, out: &mut BTreeSet<&'a str>) {
    match n {
        PermNode::Leaf(t) => {
            if barred {
                out.insert(t.ident());
            }
            if let Some(scope) = t.some_scope() {
                barred_relations(&scope.body, barred, out);
            }
            if let Some(scope) = t.declared_scope() {
                barred_relations(&scope.body, barred != (scope.quantifier == Quantifier::None), out);
            }
        }
        PermNode::Not(k) => barred_relations(k, !barred, out),
        PermNode::And(kids) | PermNode::Or(kids) => kids.iter().for_each(|k| barred_relations(k, barred, out)),
    }
}

fn misplaced(n: &PermNode, relation: &str) -> Option<&'static str> {
    let names_it = |n: &PermNode| n.leaves_deep().into_iter().any(|t| t.ident() == relation);
    match n {
        PermNode::Leaf(t) if t.ident() == relation => None,
        PermNode::Leaf(_) => names_it(n).then_some("a rule asks it inside brackets, where a hop judges each element by itself: ask it beside them"),
        PermNode::Not(k) => names_it(k).then_some("a rule asks it under a `not`, where leaving it out at a hop would let in whom it keeps out"),
        PermNode::And(kids) | PermNode::Or(kids) => kids.iter().find_map(|k| misplaced(k, relation)),
    }
}

/// The permissions of the object that a hop asks by name, or by the operation whose `require` it asks.
fn asked_by_name_at_a_hop(o: &Object) -> BTreeSet<&str> {
    let far = compositions(o).flat_map(|(_, vc)| &vc.asks).map(|ask| ask.permission.as_str());
    let hops = required_at_hops(o).flat_map(|(_, asked)| match asked {
        RequiredOf::Permission(verb) => vec![verb.as_str()],
        RequiredOf::Operation(op) => o.perms.iter().filter(|pm| pm.has_layer("rls") && pm.maps() == op).map(|pm| pm.verb.as_str()).collect(),
    });
    far.chain(hops).collect()
}

/// Whether the tree asks a composition that has a `path`, itself or through a borrow or a listed projection, and the way there.
fn way_to_a_chain<'a>(s: &'a Spec, o: &'a Object, tree: &'a PermNode, way: &mut Vec<String>, seen: &mut HashSet<(&'a str, String)>) -> bool {
    for t in tree.leaves_deep() {
        let (step, asked) = if let Some((name, _)) = t.listed() {
            let listed = s.objects.iter().find_map(|of| of.projections.iter().find(|p| p.name == name).map(|p| (of, p)));
            (format!("@listed({name})"), listed.map(|(of, p)| (of, p.name.clone(), vec![&p.tree])))
        } else {
            let Some(r) = o.relations.iter().find(|r| r.name == t.ident()) else { continue };
            let step = format!("{}.{}", o.name, r.name);
            match &r.repr {
                Repr::Composition(vc) if vc.path.is_some() => {
                    way.push(step);
                    return true;
                }
                Repr::Object(vo) => (step, s.object_by_name(&vo.object).map(|of| (of, vo.function_name(), trees_of_a_borrow(of, vo)))),
                _ => continue,
            }
        };
        let Some((of, function, trees)) = asked else { continue };
        if !seen.insert((&of.name, function)) {
            continue;
        }
        way.push(step);
        if trees.into_iter().any(|tree| way_to_a_chain(s, of, tree, way, seen)) {
            return true;
        }
        way.pop();
    }
    false
}

fn validate_markers(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    for o in &s.objects {
        let mut cols: HashSet<&str> = HashSet::new();
        let mut nearest: Option<&str> = None;
        for m in &o.markers {
            let at = |msg: String| Finding::at(m.pos.line, format!("object {}: marker {} {msg}", quote(&o.name), quote(&m.col)));
            if !o.is_level_entity() {
                errs.push(at("is on an object that declares no `level`, so no other object's rows sit beneath its rows".into()));
            }
            if !cols.insert(&m.col) {
                errs.push(at("is declared twice".into()));
            }
            errs.extend(marker_faults(s, o, m).into_iter().map(at));
            if let Some(MarkerClosure::Nearest(table)) = &m.closure {
                match nearest {
                    Some(first) if first != table => errs.push(at(format!(
                        "reads closure {} through its nearest marked container, and another marker of the object reads closure {}: one closure says which container is nearest",
                        quote(table),
                        quote(first)
                    ))),
                    _ => nearest = Some(table),
                }
            }
        }
    }
    errs
}

fn validate_exclusions(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    let mut names: HashSet<&str> = HashSet::new();
    for x in &s.exclusions {
        let at = |msg: String| Finding::at(x.pos.line, format!("exclusion {} {msg}", quote(&x.name)));
        if !names.insert(&x.name) {
            errs.push(at("is declared more than once".into()));
        }
        errs.extend(exclusion_faults(s, x).into_iter().map(at));
    }
    for o in &s.objects {
        let mut used: HashSet<&str> = HashSet::new();
        for u in &o.excluded {
            let at = |msg: String| Finding::at(u.pos.line, format!("object {}: excluded by {} {msg}", quote(&o.name), quote(&u.exclusion)));
            if !used.insert(&u.exclusion) {
                errs.push(at("is declared twice".into()));
            }
            let Some(x) = s.exclusions.iter().find(|x| x.name == u.exclusion) else {
                errs.push(at("names no `exclusion` of the spec".into()));
                continue;
            };
            for lvl in x.scoped.iter().filter(|lvl| !u.within_claims && !contains(&o.scoped, lvl)) {
                errs.push(at(format!("compares level {}, which the object is not scoped at", quote(lvl))));
            }
            for table in u.covers.iter().filter_map(|c| c.closure.as_ref()).filter(|table| s.closure_by_table(table).is_none()) {
                errs.push(at(format!("reads closure {}, which the spec does not declare", quote(table))));
            }
            if u.narrowed.is_some() && x.narrowed.is_none() {
                errs.push(at("names a `narrowed` column, but the exclusion has none".into()));
            }
            errs.extend(u.scopes.iter().flat_map(|scopes| excluded_scopes_faults(s, x, scopes)).map(at));
            if !asked_of(o).any(|(name, _)| name == u.exclusion) {
                errs.push(at("is asked by no `require` and no projection of the object, so it keeps nobody from anything".into()));
            }
        }
    }
    for x in s.exclusions.iter().filter(|x| s.objects.iter().any(|o| o.excluded.iter().any(|u| u.exclusion == x.name))) {
        for (access, _) in &x.access {
            if !s.objects.iter().flat_map(asked_of).any(|(name, asked)| name == x.name && asked == access) {
                errs.push(Finding::at(
                    x.pos.line,
                    format!(
                        "exclusion {} takes away {}, which nothing in the spec asks, so a row that takes only that keeps nobody from anything",
                        quote(&x.name),
                        quote(access)
                    ),
                ));
            }
        }
    }
    errs
}

fn excluded_scopes_faults(s: &Spec, x: &Exclusion, scopes: &ExcludedScopes) -> Vec<String> {
    let mut faults = Vec::new();
    let name = &scopes.name;
    if !x.access.iter().any(|(access, _)| *access == scopes.access) {
        faults.push(format!("lists its scopes for {}, but the exclusion takes away no {}", quote(&scopes.access), quote(&scopes.access)));
    }
    if name.len() > NAME_BYTES {
        faults.push(format!("lists its scopes as {}, which is {} bytes, and Postgres cuts a name at {NAME_BYTES}", quote(name), name.len()));
    }
    let chosen = |o: &Object| {
        let functions = o.exports.iter().map(|e| &e.name).chain(o.probes.iter().map(|p| &p.name)).chain(o.nearests.iter().map(|n| &n.name));
        functions.chain(o.projections.iter().map(|p| &p.name)).chain(o.point_checks.iter().map(|c| &c.name)).any(|n| n == name)
    };
    let listed = s.objects.iter().flat_map(|o| &o.excluded).filter_map(|u| u.scopes.as_ref()).filter(|other| other.name == *name).count();
    if listed > 1 || s.objects.iter().any(chosen) {
        faults.push(format!("lists its scopes as {}, and another function of the spec has that name", quote(name)));
    }
    faults
}

fn asked_of(o: &Object) -> impl Iterator<Item = (&str, &str)> {
    o.requires.iter().map(|rq| &rq.tree).chain(o.projections.iter().map(|p| &p.tree)).flat_map(PermNode::leaves_deep).filter_map(Term::excluded)
}

fn validate_reads_of_excluded_tables(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    for o in &s.objects {
        errs.extend(accesses_forgotten(s, o));
        errs.extend(writes_the_read_would_hide(o));
        let asked = exclusions_of_the_tables_read(s, &o.table);
        let reads: Vec<&Perm> = o.perms.iter().filter(|pm| pm.has_layer("rls") && (pm.predicate_only || pm.maps() == "select")).collect();
        for (name, access) in &asked {
            let unasked = |pm: &&&Perm| !permission_asks(s, o, pm, (name, access), 0);
            for pm in reads.iter().filter(unasked).filter(|pm| !speaks_for(o, name, &pm.verb)) {
                errs.push(Finding::at(
                    pm.pos.line,
                    format!(
                        "permission {}.{} reads table {}, whose rows exclusion {} keeps people from, and does not ask it: write `require {} = not @excluded({name}, {access})`, or say why not with `unexcluded {name} for {} \"<why>\"`",
                        o.name,
                        pm.verb,
                        quote(&o.table),
                        quote(name),
                        pm.verb,
                        pm.verb
                    ),
                ));
            }
            for p in o
                .projections
                .iter()
                .filter(|p| !tree_asks(s, o, &p.tree, (name, access), 0) && !p.unexcluded.iter().any(|u| u.exclusion == *name) && !speaks_for(o, name, &p.name))
            {
                errs.push(Finding::at(
                    p.pos.line,
                    format!(
                        "projection {} reads table {}, whose rows exclusion {} keeps people from, and does not ask it: add `and not @excluded({name}, {access})` to its rule, or say why not with `unexcluded {name} \"<why>\"` before the `=`",
                        quote(&p.name),
                        quote(&o.table),
                        quote(name)
                    ),
                ));
            }
        }
        errs.extend(arm_reason_faults(o, &asked));
        let of_object = o.unexcluded.iter().map(|u| (u, format!("object {}", quote(&o.name))));
        let of_projections = o.projections.iter().flat_map(|p| p.unexcluded.iter().map(move |u| (u, format!("projection {}", quote(&p.name)))));
        for (u, whose) in of_object.chain(of_projections) {
            let at = |msg: String| Finding::at(u.pos.line, format!("{whose}: unexcluded {} {msg}", quote(&u.exclusion)));
            if u.why.trim().is_empty() {
                errs.push(at("gives no reason".into()));
            }
            if !asked.iter().any(|(name, _)| *name == u.exclusion) {
                errs.push(at(format!("speaks of table {}, whose read asks no such exclusion", quote(&o.table))));
            }
            let takes = |verb: &str| s.exclusions.iter().any(|x| x.name == u.exclusion && x.access.iter().any(|(access, _)| access == verb));
            for verb in
                u.verbs.iter().filter(|verb| !takes(verb) && !reads.iter().any(|pm| pm.verb == **verb) && !o.projections.iter().any(|p| p.name == **verb))
            {
                errs.push(at(format!(
                    "speaks for {}, which is no permission of the object that reads, no projection of it and no access of the exclusion",
                    quote(verb)
                )));
            }
        }
    }
    errs
}

fn arm_reason_faults(o: &Object, asked: &[(&str, &str)]) -> Vec<Finding> {
    let rules = o.requires.iter().map(|rq| (&rq.verb, rq.pos.line, &rq.tree)).chain(o.projections.iter().map(|p| (&p.name, p.pos.line, &p.tree)));
    let reasons =
        rules.flat_map(|(rule, line, tree)| tree.leaves_deep().into_iter().filter_map(Term::unexcluded).map(move |(name, why)| (rule, line, name, why)));
    reasons
        .filter_map(|(rule, line, name, why)| {
            let fault = if why.trim().is_empty() {
                "gives no reason"
            } else if asked.iter().any(|(asked, _)| *asked == name) {
                return None;
            } else {
                "the table's read does not ask"
            };
            Some(Finding::at(line, format!("{}.{rule} says @unexcluded({name}), which {fault}", o.name)))
        })
        .collect()
}

fn accesses_forgotten(s: &Spec, o: &Object) -> Vec<Finding> {
    if !o.perms.iter().any(|pm| pm.has_layer("rls") && !pm.predicate_only && matches!(pm.maps(), "insert" | "update" | "delete")) {
        return Vec::new();
    }
    let mut errs = Vec::new();
    for u in &o.excluded {
        let Some(x) = s.exclusions.iter().find(|x| x.name == u.exclusion) else { continue };
        for (access, _) in &x.access {
            let asks = |other: &Object| asked_of(other).any(|asked| asked == (x.name.as_str(), access.as_str()));
            if !asks(o) && s.objects.iter().any(asks) && !speaks_for(o, &x.name, access) {
                errs.push(Finding::at(
                    u.pos.line,
                    format!(
                        "object {}: excluded by {} never asks {}, which another object does, so an exclusion of it alone keeps nobody from this object's rows: ask it in the `require` it belongs to, or say why not with `unexcluded {} for {access} \"<why>\"`",
                        quote(&o.name),
                        quote(&x.name),
                        quote(access),
                        x.name
                    ),
                ));
            }
        }
    }
    errs
}

/// Each write that leaves out the exclusions kept beneath the caller while the read never does: Postgres changes only rows
/// the read shows, so it would change nothing and report success.
fn writes_the_read_would_hide(o: &Object) -> Vec<Finding> {
    let shows = |asked: (&str, &str)| {
        let read = crate::analysis::object_select_policy_perm(o).and_then(|pm| o.require_for(&pm.verb));
        read.is_none_or(|rq| {
            let leaves = rq.tree.leaves_deep();
            let of_it = |t: &&Term| t.excluded() == Some(asked);
            !leaves.iter().any(of_it)
                || leaves.iter().any(|t| of_it(t) && t.excluded_except_beneath() || t.unexcluded().is_some_and(|(spared, _)| spared == asked.0))
        })
    };
    let writes = o.perms.iter().filter(|pm| pm.has_layer("rls") && !pm.predicate_only && matches!(pm.maps(), "update" | "delete"));
    let rules = writes.filter_map(|pm| o.require_for(&pm.verb));
    rules
        .filter_map(|rq| {
            let hidden = rq.tree.leaves_deep().into_iter().find(|t| t.excluded_except_beneath() && t.excluded().is_some_and(|asked| !shows(asked)))?;
            Some(Finding::at(
                rq.pos.line,
                format!(
                    "{}.{} uses {}, but the object's read counts every exclusion: Postgres changes only rows the read shows, so a write of a row excluded beneath the caller would change nothing and report success. Write `except beneath` in the read too, or let the read show the row and say why with `@unexcluded`",
                    o.name,
                    rq.verb,
                    hidden.display()
                ),
            ))
        })
        .collect()
}

fn speaks_for(o: &Object, exclusion: &str, name: &str) -> bool {
    o.unexcluded.iter().any(|u| u.exclusion == exclusion && (u.verbs.is_empty() || u.verbs.iter().any(|v| v == name)))
}

fn exclusions_of_the_tables_read<'a>(s: &'a Spec, table: &str) -> Vec<(&'a str, &'a str)> {
    let mut asked: Vec<(&str, &str)> = Vec::new();
    for o in s.objects.iter().filter(|o| o.table == table) {
        let read = crate::analysis::object_select_policy_perm(o).and_then(|pm| o.require_for(&pm.verb));
        for term in read.into_iter().flat_map(|rq| rq.tree.leaves_deep()).filter_map(Term::excluded) {
            if !asked.contains(&term) {
                asked.push(term);
            }
        }
    }
    asked
}

const BORROWS_FOLLOWED: usize = 8;

fn permission_asks(s: &Spec, o: &Object, pm: &Perm, asked: (&str, &str), depth: usize) -> bool {
    o.require_for(&pm.verb).is_some_and(|rq| tree_asks(s, o, &rq.tree, asked, depth)) || tree_asks(s, o, &pm.tree, asked, depth)
}

fn tree_asks(s: &Spec, o: &Object, n: &PermNode, asked: (&str, &str), depth: usize) -> bool {
    match n {
        PermNode::Not(k) => k.term().is_some_and(|t| t.excluded() == Some(asked)),
        PermNode::And(kids) => kids.iter().any(|k| tree_asks(s, o, k, asked, depth)),
        PermNode::Or(kids) => !kids.is_empty() && kids.iter().all(|k| tree_asks(s, o, k, asked, depth)),
        PermNode::Leaf(t) if t.unexcluded().is_some_and(|(name, _)| name == asked.0) => true,
        PermNode::Leaf(t) => {
            let Some(Repr::Object(vo)) = o.relations.iter().find(|r| r.name == t.ident()).map(|r| &r.repr) else { return false };
            let Some(row) = s.objects.iter().find(|other| other.name == vo.object) else { return false };
            if depth == BORROWS_FOLLOWED || !t.walk_verb().is_empty() || row.table != o.table || vo.col != o.pk() || row.pk() != o.pk() {
                return false;
            }
            row.perms
                .iter()
                .filter(|pm| match &vo.admits {
                    Some(op) => !pm.predicate_only && pm.maps() == op,
                    None => pm.verb == vo.verb,
                })
                .any(|pm| permission_asks(s, row, pm, asked, depth + 1))
        }
    }
}

fn exclusion_faults(s: &Spec, x: &Exclusion) -> Vec<String> {
    let mut faults = Vec::new();
    if s.subject_by_name(&x.person).is_none_or(|sub| sub.identifies().is_empty()) {
        faults.push(format!("judges person {}, which is no subject with an identity claim", quote(&x.person)));
    }
    faults.extend(
        x.scoped
            .iter()
            .filter(|lvl| s.level_by_name(lvl).is_none_or(|l| l.is_virtual))
            .map(|lvl| format!("is scoped at {}, which is no level with a column", quote(lvl))),
    );
    faults.extend(
        x.kept
            .iter()
            .filter(|kept| s.closure_by_table(&kept.closure).is_none())
            .map(|kept| format!("is kept through closure {}, which the spec does not declare", quote(&kept.closure))),
    );
    let mut accesses: HashSet<&str> = HashSet::new();
    faults.extend(x.access.iter().filter(|(name, _)| !accesses.insert(name)).map(|(name, _)| format!("names access {} twice", quote(name))));
    if x.kinds.is_empty() {
        faults.push("names no `kind` of principal, so it keeps nobody from anything".into());
    }
    let mut kinds: HashSet<&str> = HashSet::new();
    for k in &x.kinds {
        if !kinds.insert(&k.kind) {
            faults.push(format!("names kind {} twice", quote(&k.kind)));
        }
        match &k.by {
            ExcludedBy::Member { closure: Some(table), .. } if s.closure_by_table(table).is_none() => {
                faults.push(format!("reads closure {}, which the spec does not declare", quote(table)));
            }
            ExcludedBy::Held { store: Some(store), .. } => match s.role_stores.iter().find(|rs| &rs.name == store) {
                None => faults.push(format!("reads who holds {} from rolestore {}, which the spec does not declare", quote(&k.kind), quote(store))),
                Some(rs) if [&rs.assignments, &rs.subject_col, &rs.role_col, &rs.roles_table, &rs.roles_id].into_iter().any(Option::is_none) => {
                    faults.push(format!(
                        "reads who holds {} from rolestore {}, which declares no `assignments`, `subject` or `rolejoin`",
                        quote(&k.kind),
                        quote(store)
                    ));
                }
                Some(_) => {}
            },
            ExcludedBy::Named | ExcludedBy::Held { store: None, .. } | ExcludedBy::Member { .. } => {}
        }
    }
    faults
}

fn excluded_faults(s: &Spec, o: &Object, n: &PermNode, negated: bool, projected: bool) -> Vec<String> {
    match n {
        PermNode::Not(k) => excluded_faults(s, o, k, !negated, projected),
        PermNode::And(kids) | PermNode::Or(kids) => kids.iter().flat_map(|k| excluded_faults(s, o, k, negated, projected)).collect(),
        PermNode::Leaf(t) => {
            let Some((name, access)) = t.excluded() else {
                return n
                    .leaves_deep()
                    .into_iter()
                    .filter(|t| t.excluded().is_some())
                    .map(|t| format!("uses {} inside brackets: an exclusion covers the row, not an element of it", t.display()))
                    .collect();
            };
            let mut faults = Vec::new();
            if !(negated || projected && t.excluded_for_anyone()) {
                faults.push(format!("uses {} without `not`, which would admit only whom an exclusion names", t.display()));
            }
            if !o.excluded.iter().any(|u| u.exclusion == name) {
                faults.push(format!("uses {}, but the object says no `excluded by {name}`", t.display()));
            }
            if s.exclusions.iter().find(|x| x.name == name).is_some_and(|x| !x.access.iter().any(|(a, _)| a == access)) {
                faults.push(format!("uses {}, but exclusion {} takes away no {}", t.display(), quote(name), quote(access)));
            }
            if t.excluded_except_beneath() && s.exclusions.iter().any(|x| x.name == name && x.kept.is_none()) {
                faults.push(format!("uses {}, but exclusion {} does not say where it is kept: write `kept at` in it", t.display(), quote(name)));
            }
            faults
        }
    }
}

fn validate_marker_lends(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    for o in &s.objects {
        let mut lent: HashSet<(&str, bool)> = HashSet::new();
        for l in &o.marker_lends {
            let at = |msg: String| Finding::at(l.pos.line, format!("object {}: lending markers to {} {msg}", quote(&o.name), quote(&l.verb)));
            errs.extend(lent_permission_fault(o, &l.verb).map(at));
            errs.extend(l.ops.iter().filter_map(|op| lent_op_fault(s, o, op, !lent.insert((op.as_str(), l.at.is_some())))).map(at));
            if let (Some(level), Some(pm)) = (&l.at, o.perms.iter().find(|pm| pm.verb == l.verb)) {
                errs.extend(check_dropped_level(s, o, &pm.tree, level, &rels_of(o)).map(|why| at(format!("at {}: {why}", quote(level)))));
            }
        }
    }
    errs
}

fn lent_permission_fault(o: &Object, verb: &str) -> Option<String> {
    match o.perms.iter().find(|pm| pm.verb == verb) {
        None => Some("names no permission of the object".into()),
        Some(pm) if !pm.predicate_only => Some("names a permission that is not predicate-only: markers are lent to one marked `@rls predicate`".into()),
        Some(_) => None,
    }
}

fn lent_op_fault(s: &Spec, o: &Object, op: &str, already: bool) -> Option<String> {
    if !ORDERED_TABLE_OPS.contains(&op) {
        return Some(format!("is for {}, which is no table operation", quote(op)));
    }
    if already {
        return Some(format!("is for {}, whose markers the object already lends", quote(op)));
    }
    (!confined_by_a_marker(s, o, op)).then(|| format!("is for {}, which no marker confines on this object", quote(op)))
}

fn confined_by_a_marker(s: &Spec, o: &Object, op: &str) -> bool {
    let beneath = |level: &str| contains(&o.scoped, level) || o.beneath.as_ref().is_some_and(|b| b.level == level);
    s.objects.iter().filter(|c| c.is_level_entity() && c.table != o.table && beneath(c.level())).any(|c| c.markers.iter().any(|m| contains(&m.ops, op)))
}

fn marker_faults(s: &Spec, o: &Object, m: &Marker) -> Vec<String> {
    let mut faults = Vec::new();
    let mut ops: HashSet<&str> = HashSet::new();
    for op in &m.ops {
        if !ORDERED_TABLE_OPS.contains(&op.as_str()) {
            faults.push(format!("confines {}, which is no table operation", quote(op)));
        } else if !ops.insert(op) {
            faults.push(format!("confines {} twice", quote(op)));
        }
    }
    let Some(closure) = &m.closure else { return faults };
    let name = closure.table();
    match s.closure_by_table(name) {
        None => faults.push(format!("reads closure {}, which the spec does not declare", quote(name))),
        Some(c) if c.base.as_ref().is_none_or(|b| b.table != o.table) => {
            faults.push(format!("reads closure {}, whose base is not table {}", quote(name), quote(&o.table)));
        }
        Some(c) if matches!(closure, MarkerClosure::Nearest(_)) && c.depth_col.is_none() => faults.push(format!(
            "reads closure {} through its nearest marked container, which declares no `depth` column to say which container is nearest",
            quote(name)
        )),
        Some(_) => {}
    }
    faults
}

fn validate_beneath(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    let Ok(chain) = topology::chain(s) else { return errs };
    for o in &s.objects {
        let Some(b) = &o.beneath else { continue };
        let at = |msg: String| Finding::at(b.pos.line, format!("object {} beneath level {} {msg}", quote(&o.name), quote(&b.level)));
        let Some(level) = s.level_by_name(&b.level) else {
            errs.push(at("names no topology level".into()));
            continue;
        };
        if level.is_virtual {
            errs.push(at("names a virtual level, which has no column for a row to name a container by".into()));
            continue;
        }
        if contains(&o.scoped, &b.level) {
            errs.push(at("is a level the object is scoped at, whose containers' markers already confine its rows".into()));
            continue;
        }
        if !scoped_only_above(s, o, &b.level, &chain) {
            errs.push(at("needs the object scoped at exactly the levels above it".into()));
        }
        if !s.objects.iter().any(|c| c.level.as_deref() == Some(b.level.as_str())) {
            errs.push(at("names a level no object declares, so no container's markers reach the rows".into()));
        }
    }
    errs
}

fn validate_nearests(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    let mut names: HashSet<&str> =
        s.objects.iter().flat_map(|o| o.exports.iter().map(|e| e.name.as_str()).chain(o.probes.iter().map(|p| p.name.as_str()))).collect();
    for n in s.objects.iter().flat_map(|o| &o.nearests) {
        let at = |msg: String| Finding::at(n.pos.line, format!("nearest {} {msg}", quote(&n.name)));
        if !names.insert(&n.name) {
            errs.push(at("shares its name with another generated function of the spec".into()));
        }
        if !EXPORT_PARAMETER_TYPES.contains(&n.ty.as_str()) {
            errs.push(at(format!("returns unsupported type {}", quote(&n.ty))));
        }
        let closure = s.closure_by_table(&n.closure);
        if closure.is_none() {
            errs.push(at(format!(
                "reads closure {}, which the spec does not declare — declare it with `closure {}(…) depth <column>`",
                quote(&n.closure),
                n.closure
            )));
        } else if closure.is_some_and(|c| c.depth_col.is_none()) {
            errs.push(at(format!("reads closure {}, which declares no `depth` column to say which row is nearest", quote(&n.closure))));
        }
        if n.value_col == n.node_col {
            errs.push(at(format!("names {} as both its value and its node column", quote(&n.value_col))));
        }
    }
    errs
}

fn validate_probes(s: &Spec) -> Vec<Finding> {
    let mut errs = Vec::new();
    let mut names: HashSet<&str> = s.objects.iter().flat_map(|o| o.exports.iter().map(|e| e.name.as_str())).collect();
    for (obj, probe) in s.objects.iter().flat_map(|o| o.probes.iter().map(move |p| (o, p))) {
        let at = |msg: String| Finding::at(probe.pos.line, format!("probe {} {msg}", quote(&probe.name)));
        if !names.insert(&probe.name) {
            errs.push(at("shares its name with another probe or an export".into()));
        }
        if obj.scoped.iter().all(|l| s.level_is_virtual(l) || (obj.is_level_entity() && l == obj.level())) {
            errs.push(at(format!(
                "is on object {}, which no claim contains — a probe answers inside the caller's containment and never for the whole table",
                quote(&obj.name)
            )));
        }
        if probe.answer == ProbeAnswer::Key && !obj.point_checkable() {
            errs.push(at(format!("answers with a key, but object {} has a composite key", quote(&obj.name))));
        }
        let mut columns = HashSet::new();
        let mut params = HashSet::new();
        for param in &probe.params {
            if !columns.insert(param.column.as_str()) || !params.insert(param.name()) {
                errs.push(at(format!("binds column {} or parameter {} twice", quote(&param.column), quote(&param.name()))));
            }
            if !EXPORT_PARAMETER_TYPES.contains(&param.ty.as_str()) {
                errs.push(at(format!("parameter {} has unsupported type {}", quote(&param.name()), quote(&param.ty))));
            }
        }
    }
    errs
}

fn validate_permission_export(s: &Spec, obj: &Object, export: &PermissionExport) -> Vec<Finding> {
    let Some(pm) = mapped_perm(obj, &export.verb) else {
        return vec![Finding::at(export.pos.line, format!("export {}.{} needs a permission that maps a table operation under @rls", obj.name, export.verb))];
    };
    let mut errs = Vec::new();
    let mut params = HashSet::new();
    let mut names = HashSet::new();
    for param in &export.params {
        let pname = param.name();
        if names.contains(&pname) || params.contains(&param.column) {
            errs.push(Finding::at(
                export.pos.line,
                format!("export {} binds column {} or parameter {} twice", quote(&export.name), quote(&param.column), quote(&pname)),
            ));
        }
        names.insert(pname.clone());
        params.insert(param.column.clone());
        if !EXPORT_PARAMETER_TYPES.contains(&param.ty.as_str()) {
            errs.push(Finding::at(
                export.pos.line,
                format!("export {} parameter {} has unsupported type {}", quote(&export.name), quote(&pname), quote(&param.ty)),
            ));
        }
    }
    for column in exported_columns(s, &exported_row(s, obj, pm)) {
        if !params.contains(&column) {
            errs.push(Finding::at(export.pos.line, format!("export {} reads row column {}, which no parameter binds", quote(&export.name), quote(&column))));
        }
    }
    errs
}
