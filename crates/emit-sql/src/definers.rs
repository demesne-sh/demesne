use crate::Sql;
use crate::chains::asked_by;
use crate::error::Error;
use crate::genfn::{
    Arg, Before, Bound, Calls, Execute, GenFn, Language, Param, Security, Volatility, binds_every, definer_call, grant_edge_exists, order_by_calls, render,
};
use crate::one_plan::{self, WalkedFromTheClaims};
use crate::own_key::OwnKey;
use crate::rls::{
    Virtual, along_fn, declared_fn, grants_asked_of, held_fn, kept_conditions_fn, keyed_edge_fn, membership_fn, nearest_own_fn, owner_col_present_pub,
    platform_role_fn, scopes_its_level,
};
use crate::rules_beside::RulesBeside;
use crate::stops::Stops;
use crate::through::LOOKED_AT;
use demesne_gocompat::quote;
use demesne_model::analysis::{
    Rels, access_for, as_another_asks_it, as_borrowed, contains, go_type_name, grant_relation, grant_role_or_anyone_definer_name, grant_selector, mapped_perm,
    object_grant_edge, object_select_perm, object_select_policy_perm, object_uses_store_manage, reads_except_beneath, rels_of, store_manage_name,
};
use demesne_model::closure;
use demesne_model::conditional::{
    accessor_tree_op, declared_columns, is_composition_leaf, narrowing_accessor_leaf, on_the_request, row_condition, some_row_sql, turns_on_a_claim,
};
use demesne_model::topology;
use demesne_model::vocab::to_runtime;
use demesne_model::{ClaimMatch, ClaimValue, ConditionalAdmission, ConditionalExt};
use demesne_model::{ListedBorrow, SomeListing, SpecExt};
use demesne_runtime::quote_literal;
use demesne_syntax::{
    ArgSrc, ClaimProof, Closure, DeclaredScope, Grant, GrantHeld, MarkerClosure, Matching, Nearest, Object, Perm, PermNode, ProbeAnswer, Projection, Relation,
    Repr, RoleStore, Subject, Taken, Term, TextLanguage, ViaClosure, ViaColumn, ViaComposition, ViaGrant, ViaGroup, ViaObject, Vocabulary, WindowColumn,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

type R<T> = Result<T, String>;
#[derive(Debug)]
pub(crate) struct Definers {
    pub(crate) fns: Vec<GenFn>,
    named: HashSet<String>,
}

impl Definers {
    pub(crate) fn claim(&mut self, name: &str) -> bool {
        self.named.insert(name.to_owned())
    }

    pub(crate) fn is_named(&self, name: &str) -> bool {
        self.named.contains(name)
    }

    fn add_once(&mut self, f: GenFn) {
        if self.claim(&f.name) {
            self.fns.push(f);
        }
    }

    fn add_each_once(&mut self, fns: impl IntoIterator<Item = GenFn>) {
        for f in fns {
            self.add_once(f);
        }
    }
}

const OWN_ROW: &str = "= p_id";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Listed,
    Barred,
}

impl Side {
    fn under_not(self) -> Self {
        match self {
            Side::Listed => Side::Barred,
            Side::Barred => Side::Listed,
        }
    }
}

enum AndKid<'a> {
    Positive(&'a PermNode),
    Negative(&'a PermNode),
    Row(String),
    Holds(&'a str),
    Request,
}

fn classify_and_kid(k: &PermNode) -> AndKid<'_> {
    if let Some(cond) = row_condition(k) {
        return AndKid::Row(cond);
    }
    match k {
        _ if on_the_request(k) => AndKid::Request,
        PermNode::Not(inner) => AndKid::Negative(inner),
        _ => match k.term() {
            Some(t) if t.builtin() == "holds" => AndKid::Holds(t.holds_perm()),
            Some(_) if narrowing_accessor_leaf(k) => AndKid::Request,
            _ => AndKid::Positive(k),
        },
    }
}

/// The test of the row under which `n` lets in everybody who stands where the row is, or `None` where no part of `n` does
/// that by the row alone.
fn lets_in_everybody(n: &PermNode) -> Option<String> {
    let of_the_row = |t: &Term| matches!(t.builtin(), "row" | "clock") || t.mode_scope().is_empty();
    if let Some(cond) = row_condition(n) {
        return n.leaves().into_iter().all(|t| of_the_row(t) && t.slot_test().is_none() && t.element_prefix().is_none()).then_some(cond);
    }
    match n {
        PermNode::Leaf(t) => matches!(t.builtin(), "within" | "scoped" | "public").then(|| "true".to_string()),
        PermNode::Not(_) => None,
        PermNode::Or(kids) => {
            let open: Vec<String> = kids.iter().filter_map(lets_in_everybody).map(|cond| format!("({cond})")).collect();
            (!open.is_empty()).then(|| open.join(" OR "))
        }
        PermNode::And(kids) => {
            let open = kids.iter().map(lets_in_everybody).collect::<Option<Vec<String>>>()?;
            Some(open.iter().map(|cond| format!("({cond})")).collect::<Vec<_>>().join(" AND "))
        }
    }
}

/// Whether each way in through `n` goes by a borrow, whose own conditional rows the listing takes.
fn takes_a_borrows_rows(n: &PermNode, rels: &Rels) -> bool {
    match n {
        PermNode::Leaf(t) => rels.get(t.ident()).is_some_and(|r| matches!(r.repr, Repr::Object(_))),
        PermNode::Not(_) => false,
        PermNode::And(kids) => kids.iter().any(|k| takes_a_borrows_rows(k, rels)),
        PermNode::Or(kids) => kids.iter().all(|k| takes_a_borrows_rows(k, rels)),
    }
}

fn on_the_row(obj: &Object, cond: &str) -> String {
    format!("EXISTS (SELECT 1 FROM {} WHERE {} = p_id AND {cond})", obj.table, obj.pk())
}

fn among(listing: &str) -> String {
    format!("(a.principal_kind, a.principal_id) IN (SELECT b.principal_kind, b.principal_id FROM ({listing}) b(source, principal_kind, principal_id, access))")
}

/// Whom `listing` doesn't name. A row of it with no principal names nobody, and beside one no name would be known to be left out.
fn not_among(listing: &str) -> String {
    format!(
        "(a.principal_kind, a.principal_id) NOT IN (SELECT b.principal_kind, b.principal_id FROM ({listing}) b(source, principal_kind, principal_id, access) WHERE b.principal_kind IS NOT NULL AND b.principal_id IS NOT NULL)"
    )
}

fn kept_where(listing: &str, filters: &[String]) -> String {
    if filters.is_empty() {
        return listing.to_string();
    }
    format!("SELECT a.* FROM ({listing}) a(source, principal_kind, principal_id, access)\n    WHERE {}", filters.join("\n      AND "))
}

fn narrowing_names(kids: &[PermNode]) -> String {
    kids.iter().filter(|k| !matches!(classify_and_kid(k), AndKid::Positive(_) | AndKid::Negative(_))).map(PermNode::display).collect::<Vec<_>>().join(", ")
}

fn kind_cond(rs: &RoleStore, alias: &str) -> Vec<String> {
    match &rs.kind_col {
        None => Vec::new(),
        Some(k) => vec![format!("{alias}{k} = {}", quote_literal(rs.kind_val.as_deref().unwrap_or("")))],
    }
}

fn revoked_cond(rs: &RoleStore, alias: &str) -> Vec<String> {
    match &rs.revoked_col {
        None => Vec::new(),
        Some(r) => vec![format!("{alias}{r} IS NULL")],
    }
}

fn or(o: Option<&str>) -> &str {
    o.unwrap_or("")
}

fn claimed(side: &ArgSrc) -> Option<&str> {
    match side {
        ArgSrc::Claim(key) => Some(key.as_str()),
        ArgSrc::Col(_) => None,
    }
}

fn caller_parameter(f: &GenFn) -> Option<(String, String)> {
    let principal = f.principal.as_deref()?;
    let sig = f.sig();
    let found = sig.split(',').map(|p| p.split_whitespace().collect::<Vec<_>>()).find(|p| p.first() == Some(&principal))?;
    Some((principal.to_string(), found.get(1..)?.join(" ")))
}

fn keys_once<'k>(keys: impl Iterator<Item = &'k str>) -> Vec<&'k str> {
    let mut once: Vec<&str> = Vec::new();
    for key in keys.filter(|key| !key.is_empty()) {
        if !once.contains(&key) {
            once.push(key);
        }
    }
    once
}

fn is_the_callers(arg: &str, callers: &[String]) -> String {
    match callers {
        [] => "false".to_string(),
        [only] => format!("{arg} = {only}"),
        _ => format!("{arg} IN ({})", callers.join(", ")),
    }
}

fn leaf(obj: &Object) -> &str {
    obj.scoped.last().map_or("", String::as_str)
}

fn claim_arrays(claims: &[ClaimMatch]) -> (String, String) {
    if claims.is_empty() {
        return ("NULL::text[]".into(), "NULL::text[]".into());
    }
    let keys: Vec<String> = claims.iter().map(|c| quote_literal(&c.key)).collect();
    let values: Vec<String> = claims
        .iter()
        .map(|c| match &c.value {
            ClaimValue::Literal(v) => quote_literal(v),
            ClaimValue::Column(col) => format!("{col}::text"),
        })
        .collect();
    (format!("ARRAY[{}]::text[]", keys.join(", ")), format!("ARRAY[{}]::text[]", values.join(", ")))
}

fn sql_text_or_null(v: &str) -> String {
    if v.is_empty() { "NULL::text".into() } else { format!("{}::text", quote_literal(v)) }
}

fn accessor_repr_covered(r: &Repr) -> bool {
    match r {
        Repr::Closure(c) => c.claim.is_none() && c.from_column.is_none(),
        Repr::Column(_) | Repr::Grant(_) | Repr::Role | Repr::Group(_) | Repr::Composition(_) => true,
        _ => false,
    }
}

/// The functions that hold a written row's columns to the stored row's, for the object's `@kept` terms.
///
/// They are `VOLATILE`: an update that waited for another's write of the row is judged again, and must then be held to
/// what that write left and not to what the statement first saw.
///
/// A key of several columns comes as one anonymous record, whose fields `f1`, `f2` and so on keep each column's type.
/// A column of it may be NULL, and the row is found by that: written so and not as `IS NOT DISTINCT FROM`, which no
/// index serves.
/// Where a term names the columns left free, the whole written row comes, those columns are set aside and the rest is
/// compared, so a column the table gains later is held too.
fn kept_definers(obj: &Object) -> Vec<GenFn> {
    let table = &obj.table;
    let (key, found) = if obj.pk_cols.is_empty() {
        (Param::id("demesne_key".to_string()), format!("{table}.{} = demesne_key", obj.pk()))
    } else {
        let asked = obj.pk_cols.iter().enumerate().map(|(at, c)| {
            let (stored, given) = (format!("{table}.{c}"), format!("demesne_key.f{}", at + 1));
            format!("({stored} = {given} OR ({stored} IS NULL AND {given} IS NULL))")
        });
        (Param::typed("demesne_key", "record"), asked.collect::<Vec<_>>().join(" AND "))
    };
    let definer = |t: &Term| {
        let stored: Vec<String> = t.kept_cols().iter().map(|c| format!("{table}.{c}")).collect();
        let held = GenFn {
            name: crate::rls::kept_fn(obj, t),
            params: vec![key.clone(), Param::typed("demesne_kept", "record")],
            body: format!("EXISTS (SELECT 1 FROM {table} WHERE {found} AND ROW({}) *= demesne_kept)", stored.join(", ")),
            volatility: Volatility::Volatile,
            ..Default::default()
        };
        if t.kept_except().is_empty() {
            return held;
        }
        let aside = t.kept_except().iter().fold(String::new(), |set, c| set + &format!("  demesne_kept.{c} := demesne_stored.{c};\n"));
        let body = format!(
            "#variable_conflict use_column\nDECLARE\n  demesne_stored record;\nBEGIN\n  SELECT {table}.* INTO demesne_stored FROM {table} WHERE {found};\n  IF NOT FOUND THEN\n    RETURN false;\n  END IF;\n{aside}  RETURN demesne_stored *= demesne_kept;\nEND"
        );
        GenFn { body, raw_body: true, language: Language::Plpgsql, ..held }
    };
    crate::rls::kept_terms(obj).into_iter().map(definer).collect()
}

fn accessor_gen_fn_named(name: String, id_t: &str, branches: &[String]) -> GenFn {
    GenFn {
        name,
        params: vec![Param::id("p_id")],
        returns: format!("TABLE(source text, principal_kind text, principal_id {id_t}, access text)"),
        raw_body: true,
        body: format!("  {}", branches.join("\n  UNION ALL\n  ")),
        execute: Execute::Grantable,
        ..Default::default()
    }
}

fn accessor_gen_fn(table: &str, id_t: &str, branches: &[String]) -> GenFn {
    accessor_gen_fn_named(format!("{table}_accessors"), id_t, branches)
}

fn owner_accessor_branch(table: &str, pk: &str, kind: &str, vc: &ViaColumn, first: bool) -> String {
    let kind = quote_literal(kind);
    if first {
        return format!(
            "SELECT 'owner'::text AS source, {kind}::text AS principal_kind, {} AS principal_id, 'write'::text AS access\n    FROM {table} WHERE {pk} = p_id AND {}",
            vc.column,
            owner_col_present_pub(vc)
        );
    }
    format!("SELECT 'owner'::text, {kind}::text, {}, 'write'::text\n    FROM {table} WHERE {pk} = p_id AND {}", vc.column, owner_col_present_pub(vc))
}

fn owner_excl_cond(vc: &ViaColumn) -> String {
    match &vc.discrim_col {
        Some(d) => format!("r.{d} IS DISTINCT FROM {}", quote_literal(vc.discrim_val.as_deref().unwrap_or(""))),
        None => format!("r.{} IS NULL", vc.column),
    }
}

fn grant_accessor_branch(g: &ViaGrant, row: &str) -> String {
    let mut conds = vec![format!("{} = {row}", g.record_col)];
    if let Some(d) = &g.discrim_col {
        conds.push(format!("{d} = {}", quote_literal(g.discrim_val.as_deref().unwrap_or(""))));
    }
    format!("SELECT 'grant'::text, {}, {}, {}\n    FROM {} WHERE {}", g.kind_col, g.principal_col, g.access_col, g.table, conds.join(" AND "))
}

fn group_accessor_branch(table: &str, pk: &str, kind: &str, g: &ViaGroup, flat: &str) -> String {
    let kind = quote_literal(kind);
    if !flat.is_empty() {
        return format!("SELECT 'group'::text, {kind}::text, f.principal_id, 'read'::text\n    FROM {flat} f\n    WHERE f.resource_id = p_id");
    }
    format!(
        "SELECT 'group'::text, {kind}::text, c.{}, 'read'::text\n    FROM {table} t\n    JOIN {} c ON c.{} = t.{}\n    WHERE t.{pk} = p_id",
        g.member_col, g.closure, g.group_col, g.col
    )
}

fn closure_accessor_branch(table: &str, pk: &str, kind: &str, c: &ViaClosure) -> String {
    let kind = quote_literal(kind);
    format!(
        "SELECT 'closure'::text, {kind}::text, x.{}, 'read'::text\n    FROM {table} t\n    JOIN {} x ON x.{} = t.{}\n    WHERE t.{pk} = p_id",
        c.ancestor_col, c.closure, c.descendant_col, c.col
    )
}

fn object_accessor_branch(table: &str, pk: &str, vo: &ViaObject, other_fn: &str, schema: &str) -> String {
    format!(
        "SELECT a.source, a.principal_kind, a.principal_id, a.access\n    FROM {table} t\n    JOIN LATERAL {schema}.{other_fn}(t.{}) a ON true\n    WHERE t.{pk} = p_id",
        vo.col
    )
}

fn composition_accessor_branch(obj: &Object, schema: &str, vc: &ViaComposition) -> String {
    let table = &obj.table;
    let mut conds = vec![match &vc.on {
        Some(_) => format!("e.{} = (SELECT {} FROM {table} WHERE {table}.{} = p_id)", vc.child_col, asked_by(table, vc, obj.pk()), obj.pk()),
        None => format!("e.{} = p_id", vc.child_col),
    }];
    if let Some(k) = &vc.kind_col {
        conds.push(format!("e.{k} = {}", quote_literal(vc.kind_val.as_deref().unwrap_or(""))));
    }
    format!(
        "SELECT a.source, a.principal_kind, a.principal_id, a.access\n    FROM {} e\n    JOIN LATERAL {schema}.{table}_direct_accessors(e.{}) a ON true\n    WHERE {}",
        vc.table,
        vc.parent_col,
        conds.join(" AND ")
    )
}

fn def_admin_excl_cond(sel: &Perm, rels: &Rels) -> String {
    for t in sel.tree.leaves() {
        if t.builtin() != "app_scope" {
            continue;
        }
        let mut conds = Vec::new();
        for ex in t.exclude_rels() {
            if let Some(r) = rels.get(ex.as_str())
                && let Repr::Column(vc) = &r.repr
            {
                conds.push(owner_excl_cond(vc));
            }
        }
        if !conds.is_empty() {
            return conds.join(" AND ");
        }
    }
    String::new()
}

fn structural_accessor_coverage(obj: &Object) -> (bool, String) {
    let rels = rels_of(obj);
    let Some(sel) = object_select_perm(obj) else { return (true, String::new()) };
    let op = accessor_tree_op(&sel.tree);
    if !op.is_empty() {
        return (false, format!("its SELECT permission uses {}, which the union enumerator cannot represent", quote(op)));
    }
    for t in sel.tree.leaves() {
        if !t.builtin().is_empty() || !t.walk_verb().is_empty() || t.ident().is_empty() {
            continue;
        }
        let Some(r) = rels.get(t.ident()) else { continue };
        match &r.repr {
            Repr::Role => {}
            Repr::MemberIn(mi) => {
                if mi.reached_by {
                    return (
                        false,
                        format!(
                            "relation {} is `memberin ... reachedby` — the caller-reach gate is not expressible in the structural enumerator, so reverse queries over it are unsupported (the RLS floor still enforces it)",
                            quote(t.ident())
                        ),
                    );
                }
            }
            other => {
                return (
                    false,
                    format!(
                        "relation {} ({}) is not enumerable by the structural accessor path (only via-role / via-memberin)",
                        quote(t.ident()),
                        go_type_name(other)
                    ),
                );
            }
        }
    }
    (true, String::new())
}

fn grant_access(g: &Grant) -> &'static str {
    if g.verbs.is_empty() {
        return "write";
    }
    for op in ["update", "insert", "delete", "select"] {
        if contains(&g.verbs, op) {
            return access_for(op);
        }
    }
    "read"
}

fn hold_perm_cond(perms: &str, implied_by: &str) -> String {
    if implied_by.is_empty() {
        return format!("p_perm = ANY({perms})");
    }
    format!("{perms}::text[] && {implied_by}(p_perm)")
}

fn within_cond(list: &str, implied_by: &str) -> String {
    let confers = if implied_by.is_empty() { "w.list ? p_perm".to_string() } else { format!("w.list ?| {implied_by}(p_perm)") };
    format!("(SELECT w.list IS NULL OR (jsonb_typeof(w.list) = 'array' AND {confers}) FROM (SELECT {list} AS list OFFSET 0) w)")
}

fn role_row_tests(tests: &[(String, Option<String>)], alias: &str) -> Vec<String> {
    tests
        .iter()
        .map(|(col, val)| match val {
            Some(val) => format!("{alias}.{col} = {}", quote_literal(val)),
            None => format!("{alias}.{col} IS NULL"),
        })
        .collect()
}

fn role_in_force(rs: &RoleStore, alias: &str) -> Vec<String> {
    role_row_tests(&rs.active, alias)
}

pub(crate) fn assignment_in_force(rs: &RoleStore, assignment: &str, role: &str) -> Vec<String> {
    let at = format!("{assignment}.");
    let mut conds = kind_cond(rs, &at);
    conds.extend(revoked_cond(rs, &at));
    conds.extend(role_in_force(rs, role));
    conds
}

impl Sql<'_> {
    fn role_form_value(&self, rs: &RoleStore, alias: &str, base: &str, of: impl Fn(&demesne_syntax::RoleForm) -> String) -> String {
        let Some(first) = rs.forms.first() else { return format!("{alias}.{base}") };
        let mut picked = format!("CASE COALESCE({}, {})", self.claim(&first.claim), quote_literal(rs.absent_form.as_deref().unwrap_or("")));
        for form in &rs.forms {
            write!(picked, " WHEN {} THEN {}", quote_literal(&form.value), of(form)).expect("fmt::Write for String never fails");
        }
        picked.push_str(" END");
        let unversioned = role_row_tests(&rs.unversioned, alias);
        if unversioned.is_empty() {
            return format!("({picked})");
        }
        format!("(CASE WHEN {} THEN {alias}.{base} ELSE {picked} END)", unversioned.join(" OR "))
    }

    fn role_permissions(&self, rs: &RoleStore, alias: &str) -> String {
        let base = or(rs.perms_col.as_deref());
        self.role_form_value(rs, alias, base, |form| format!("{alias}.{}", form.perms_col.as_deref().unwrap_or(base)))
    }

    fn role_name(&self, rs: &RoleStore, alias: &str) -> String {
        let base = or(rs.key_col.as_deref());
        self.role_form_value(rs, alias, base, |form| match &form.perms_col {
            Some(perms) => format!("CASE WHEN {alias}.{perms} IS NOT NULL THEN {alias}.{} END", form.key_col.as_deref().unwrap_or(base)),
            None => format!("{alias}.{base}"),
        })
    }

    /// Compiles the `SECURITY DEFINER` functions the policies and surfaces call.
    ///
    /// # Errors
    ///
    /// A permission, grant or closure the compiler cannot express in SQL.
    pub fn emit_definers(&self) -> Result<Vec<GenFn>, Error> {
        self.definer_fns().map_err(Error::unplaced)
    }

    fn definer_fns(&self) -> R<Vec<GenFn>> {
        let mut fns = self.definers_as_said()?;
        self.rows_asked_in_parts(&mut fns);
        self.claims_told_once(&mut fns);
        Ok(fns)
    }

    /// The functions before a large question of one row is taken apart, each rule in one text as the spec says it.
    pub(crate) fn definers_as_said(&self) -> R<Vec<GenFn>> {
        let d = Sql { definer_body: true, ..*self };
        d.emit_definers_inner()
    }

    /// Returns the qualified names of the functions the spec's generators make that no policy, generated check,
    /// other kept function or spec line uses. Emission leaves them out, and a migration drops them.
    ///
    /// # Errors
    ///
    /// Returns the error emitting the definers would.
    pub fn unused_definers(&self) -> Result<Vec<String>, Error> {
        let d = Sql { definer_body: true, ..*self };
        let all = d.generated().map_err(Error::unplaced)?;
        let made: Vec<String> = all.iter().map(|f| format!("{}.{}", f.schema(), f.name)).collect();
        let kept: BTreeSet<String> = d
            .with_askers(|asked, callable| Ok(only_what_is_used(all, asked, callable)))
            .map_err(Error::unplaced)?
            .iter()
            .map(|f| format!("{}.{}", f.schema(), f.name))
            .collect();
        Ok(made.into_iter().filter(|f| !kept.contains(f)).collect())
    }

    fn emit_definers_inner(&self) -> R<Vec<GenFn>> {
        let fns = self.generated()?;
        self.who_runs(fns)
    }

    fn generated(&self) -> R<Vec<GenFn>> {
        let mut out: Vec<GenFn> = Vec::new();
        let virt: Virtual = topology::chain(self.s).map(|c| c.into_iter().filter(|l| l.is_virtual).map(|l| l.name.clone()).collect()).unwrap_or_default();
        self.def_emit_membership(&mut out)?;
        self.def_emit_grant_reach(&mut out);
        let rs = self.s.default_role_store();
        let preset_levels = self.s.preset_level_map();
        let mut defs = Definers { fns: out, named: HashSet::new() };
        self.def_emit_role_definers(&mut defs, rs, &preset_levels)?;
        self.def_emit_platform_roles(&mut defs, rs, &preset_levels);
        self.def_emit_scoped_memberin(&mut defs, rs, &preset_levels);
        self.def_emit_holds_perm(&mut defs)?;
        self.def_emit_kernel(&mut defs)?;
        self.def_emit_grant_relations(&mut defs);
        self.def_emit_accessors(&mut defs)?;
        self.def_emit_structural_accessors(&mut defs)?;
        self.def_emit_closure(&mut defs);
        self.def_emit_closure_between(&mut defs);
        self.def_emit_group(&mut defs);
        self.def_emit_keyed_edges(&mut defs);
        self.def_emit_declared(&mut defs);
        defs.add_each_once(self.conditions_definers());
        defs.add_each_once(self.exclusion_definers()?);
        self.def_emit_cross_object(&mut defs, &virt)?;
        self.def_emit_gone(&mut defs)?;
        self.def_emit_required(&mut defs, &virt)?;
        self.def_emit_asked_of_a_set(&mut defs, &virt)?;
        self.def_emit_composition(&mut defs, &virt)?;
        self.def_emit_evaluators(&mut defs, &virt)?;
        self.def_emit_store_manage(&mut defs, &virt)?;
        self.def_emit_materialized_flat_members(&mut defs);
        let mut out = defs.fns;
        self.def_emit_permission_exports(&mut out, &virt)?;
        self.def_emit_probes(&mut out)?;
        self.def_emit_nearests(&mut out)?;
        self.def_emit_markers(&mut out)?;
        self.def_emit_projections(&mut out, &virt)?;
        self.def_emit_elements(&mut out)?;
        out.extend(self.s.objects.iter().flat_map(kept_definers));
        self.def_emit_point_checks(&mut out, &virt)?;
        if self.s.outline.is_some() {
            out.extend(Sql { definer_body: false, ..*self }.outlined_policies()?.1);
        }
        self.def_emit_excluded_scopes(&mut out)?;
        self.bind_callers(&mut out);
        self.tell_of_proofs(&mut out);
        for f in &mut out {
            f.schema = self.s.definer_schema().to_string();
            f.table_schema = self.s.table_schema().to_string();
            f.id_type = self.s.id_type().to_string();
        }
        Ok(order_by_calls(crate::chains::memo_heads(crate::chains::plans_kept(out, &self.chain_fns()), self.s.definer_schema())))
    }

    pub(crate) fn adopter_callable(&self) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        for obj in &self.s.objects {
            names.extend(obj.exports.iter().map(|e| e.name.clone()));
            names.extend(obj.probes.iter().map(|p| p.name.clone()));
            names.extend(obj.projections.iter().flat_map(demesne_syntax::Projection::functions));
            names.extend(obj.elements.iter().map(|e| e.name.clone()));
            names.extend(obj.point_checks.iter().map(|c| c.name.clone()));
            names.extend(obj.excluded.iter().filter_map(|used| used.scopes.as_ref()).map(|scopes| scopes.name.clone()));
            names.extend(obj.relations.iter().filter(|r| matches!(&r.repr, Repr::Conditions(c) if c.kept)).map(|r| kept_conditions_fn(obj, r)));
            if obj.perms.iter().any(|pm| pm.has_layer("kernel")) {
                names.insert(format!("{}_can_access_{}", self.s.owner_principal_name(obj), obj.name));
            }
            let listed = self.flat_list_fn(obj);
            if let Some((_, name)) = listed.rsplit_once('.') {
                names.insert(name.to_string());
            }
        }
        for g in self.s.grants.iter().filter(|g| !self.grant_keys(g).is_empty()) {
            names.extend(g.scopes.iter().map(|scope| format!("{}_reach_in_{}", g.definer_base(), scope.level)));
        }
        names
    }

    fn who_runs(&self, fns: Vec<GenFn>) -> R<Vec<GenFn>> {
        self.with_askers(|asked, callable| {
            let mut fns = only_what_is_used(fns, asked, callable);
            who_may_run(&mut fns, asked, callable)?;
            Ok(fns)
        })
    }

    fn with_askers<T>(&self, then: impl FnOnce(&[(String, &str)], &BTreeSet<String>) -> R<T>) -> R<T> {
        let caller = Sql { definer_body: false, ..*self };
        let mut policies = caller.whole_policies()?;
        if self.s.outline.is_some() {
            policies.policies.extend(caller.outlined_policies()?.0.policies);
        }
        let surface = caller.app_surface().unwrap_or_default();
        let mut asked: Vec<(String, &str)> = Vec::new();
        for p in &policies.policies {
            let who = format!("policy {} on {}", quote(&p.name), quote(&p.table));
            asked.extend([(who.clone(), p.using.as_str()), (who, p.check.as_str())]);
        }
        for o in surface.objects.iter() {
            let who = format!("the generated check of object {}", quote(&o.object));
            asked.extend([(who.clone(), o.edit_check_sql.as_ref()), (who.clone(), o.async_check_sql.as_ref())]);
            asked.extend(o.checks.iter().map(|c| (who.clone(), c.check_sql.as_ref())));
        }
        let callable = self.adopter_callable();
        then(&asked, &callable)
    }

    fn def_emit_membership(&self, out: &mut Vec<GenFn>) -> R<()> {
        for sub in &self.s.subjects {
            let Some(m) = &sub.membership else { continue };
            if m.id_col.is_empty() || m.flag_col.is_empty() {
                return Err(format!("subject {} membership needs (idcol, flagcol)", quote(&sub.name)));
            }
            let mut conj = vec![format!("{} = user_id", m.id_col), m.flag_col.clone()];
            if let Some(ac) = &m.active_col {
                conj.push(format!("{ac} = {}", quote_literal(or(m.active_val.as_deref()))));
            }
            let params = vec![Param::id("user_id")];
            let sig = render(&params, self.s.id_type());
            let strict = binds_every(&sig, &[&conj]);
            out.push(GenFn {
                name: m.flag_col.clone(),
                body: grant_edge_exists(&m.table, &conj),
                params,
                strict,
                principal: Some("user_id".into()),
                principal_claims: vec![sub.identifies().to_string()],
                ..Default::default()
            });
        }
        Ok(())
    }

    fn grant_session_scope_conjuncts(&self, g: &Grant) -> Vec<String> {
        g.scopes
            .iter()
            .map(|scope| {
                let claim = self.session_claim(&self.s.claim_key_for_level(&scope.level));
                let mut terms = vec![format!("{} IS NULL", scope.column)];
                if scope.missing == "allow" {
                    terms.push(format!("{claim} IS NULL"));
                }
                terms.push(format!("{} = {}", scope.column, claim));
                format!("({})", terms.join(" OR "))
            })
            .collect()
    }

    fn grant_scope_definers(&self, g: &Grant, conj: &[String]) -> Vec<GenFn> {
        if g.scopes.is_empty() {
            return Vec::new();
        }
        let id_t = self.s.id_type();
        let base = format!("{}_reach", g.definer_base());
        let mut unscoped = conj.to_vec();
        for scope in &g.scopes {
            unscoped.push(format!("{} IS NULL", scope.column));
        }
        let mut set_conj = vec![conj[0].clone()];
        set_conj.extend(unscoped[2..].iter().cloned());
        set_conj.push(is_the_callers("user_id", &self.grant_claims(g)));
        let unscoped_params = vec![Param::id("user_id"), Param::id(format!("check_{}_id", g.level))];
        let unscoped_sig = render(&unscoped_params, id_t);
        let set_params = vec![Param::id("user_id")];
        let set_sig = render(&set_params, id_t);
        let mut out = vec![
            GenFn {
                name: format!("{base}_unscoped"),
                strict: binds_every(&unscoped_sig, &[&unscoped]),
                params: unscoped_params,
                body: grant_edge_exists(g.table(), &unscoped),
                principal: Some("user_id".into()),
                principal_claims: self.grant_keys(g),
                ..Default::default()
            },
            GenFn {
                name: format!("{base}_unscoped_set"),
                strict: binds_every(&set_sig, &[&set_conj]),
                params: set_params.clone(),
                principal: Some("user_id".into()),
                principal_claims: self.grant_keys(g),
                returns: format!("SETOF {id_t}"),
                body: format!("{} FROM {} WHERE {}", g.level_col(), g.table(), set_conj.join(" AND ")),
                ..Default::default()
            },
        ];
        let mut explicit = conj.to_vec();
        let mut args = vec![Param::id("user_id"), Param::id(format!("check_{}_id", g.level))];
        for (at, scope) in g.scopes.iter().enumerate() {
            let param = format!("check_{}_id", scope.level);
            explicit.push(if id_t == "text" { format!("{param} <> ''") } else { format!("{param} IS NOT NULL") });
            explicit.push(format!("({c} IS NULL OR {c} = {param})", c = scope.column));
            args.push(Param::id(param.clone()));
            let sig = render(&args, id_t);
            let not_pinned_deeper = g.scopes[at + 1..].iter().filter(|s| s.missing != "allow").map(|s| format!("{} IS NULL", s.column));
            let admitted: Vec<String> = explicit.iter().cloned().chain(not_pinned_deeper).collect();
            out.push(GenFn {
                name: format!("{base}_in_{}", scope.level),
                strict: binds_every(&sig, &[&admitted]),
                params: args.clone(),
                principal: Some("user_id".into()),
                principal_claims: self.grant_keys(g),
                body: grant_edge_exists(g.table(), &admitted),
                ..Default::default()
            });
        }
        out
    }

    fn bind_callers(&self, fns: &mut [GenFn]) {
        let id_t = self.s.id_type();
        for f in fns.iter_mut() {
            f.id_type = id_t.to_string();
        }
        for f in fns.iter_mut().filter(|f| f.execute == Execute::Public && f.returns.is_empty() && !f.raw_body && f.arms.is_empty()) {
            let Some((parameter, ty)) = caller_parameter(f) else { continue };
            let keys = keys_once(f.principal_claims.iter().map(String::as_str));
            let cast = if ty == id_t { "" } else { "::text" };
            let read = |claim: fn(&Self, &str) -> String| -> Vec<String> { keys.iter().map(|key| format!("{}{cast}", claim(self, key))).collect() };
            let membership = f.name.strip_prefix(&format!("{}_memberin_", self.s.admin_name())).map(|level| self.membership_callers(level));
            let asked_by_scope = membership.is_some();
            let own = membership.unwrap_or_else(|| is_the_callers(&parameter, &read(Self::session_claim)));
            if !asked_by_scope {
                f.bound = self.bound_on(f, &parameter, &own, &is_the_callers(&parameter, &read(Self::session_claim_inline)));
            }
            f.body = format!("{own} AND ({})", f.body);
        }
    }

    fn bound_on(&self, f: &GenFn, parameter: &str, own: &str, own_inline: &str) -> Option<Bound> {
        let argument = f.params.iter().position(|p| p.name == parameter)?;
        let mut claims = Vec::new();
        for key in f.principal_claims.iter().filter(|key| !key.is_empty()) {
            for read in [self.claim(key), self.id_claim(key), self.session_claim(key)] {
                claims.extend([format!("{read}::text"), read]);
            }
        }
        let (first, body) = f.kept.as_ref().map_or((String::new(), &f.body), |kept| (format!("  {}\n", kept.first), &kept.body));
        let given = format!("{parameter} = {parameter} AND ({body})");
        let remembered = self.remembered(&f.name).map(|kept| {
            let as_text = format!("{parameter}::text");
            format!(
                "#variable_conflict use_column\nBEGIN\n{first}  IF {} THEN\n    RETURN {given};\n  END IF;\n  IF {own_inline} THEN\n    {}\n    RETURN {given};\n  END IF;\n  RETURN {own} AND ({body});\nEND",
                kept.holds_for(&as_text),
                kept.keep(&as_text)
            )
        });
        let inside = format!("#variable_conflict use_column\nBEGIN\n{first}  RETURN {given};\nEND");
        Some(Bound { argument, claims, inside, remembered })
    }

    fn membership_callers(&self, level: &str) -> String {
        let asked = || {
            self.s.relations().filter_map(move |(_, r)| match &r.repr {
                Repr::MemberIn(mi) if mi.level == level => Some(mi),
                _ => None,
            })
        };
        let principals = self.claims_once(asked().filter_map(|mi| claimed(&mi.principal)).chain([self.s.admin_identify()]));
        let scopes = self.claims_once(asked().filter(|mi| claimed(&mi.principal).is_none()).filter_map(|mi| claimed(&mi.scope)));
        let principal = is_the_callers("p_principal", &principals);
        if scopes.is_empty() {
            return principal;
        }
        format!("({principal} OR {})", is_the_callers(&format!("p_{level}"), &scopes))
    }

    fn grant_keys(&self, g: &Grant) -> Vec<String> {
        let routed = self.s.objects.iter().flat_map(|o| &o.reach_uses).filter(|u| u.via.contains(&g.name)).map(|u| u.grant.as_str());
        let grants: BTreeSet<&str> = routed.chain([g.name.as_str()]).collect();
        let reaching = self.s.subjects.iter().filter(|sub| sub.reach() == "grant" && grants.contains(sub.reach_grant()));
        let mut keys: Vec<String> = Vec::new();
        for key in reaching.map(Subject::identifies).filter(|key| !key.is_empty()) {
            if !keys.iter().any(|k| k == key) {
                keys.push(key.to_string());
            }
        }
        keys
    }

    fn grant_claims(&self, g: &Grant) -> Vec<String> {
        self.claims_once(self.grant_keys(g).iter().map(String::as_str))
    }

    pub(crate) fn identities_of(&self, subjects: &[String]) -> Vec<String> {
        let mut keys: Vec<String> = Vec::new();
        for key in subjects.iter().filter_map(|name| self.s.subject_by_name(name)).map(Subject::identifies).filter(|key| !key.is_empty()) {
            if !keys.iter().any(|k| k == key) {
                keys.push(key.to_string());
            }
        }
        keys
    }

    fn def_emit_grant_reach(&self, out: &mut Vec<GenFn>) {
        let mut gseen = HashSet::new();
        let id_t = self.s.id_type();
        for g in &self.s.grants {
            if g.claim_key.is_some() {
                continue;
            }
            let name = format!("{}_reach", g.definer_base());
            if !gseen.insert(name.clone()) {
                continue;
            }
            let mut conj = vec![format!("{} = user_id", g.grantee_col()), format!("{} = check_{}_id", g.level_col(), g.level)];
            if let Some(a) = &g.active_col {
                conj.push(format!("{a} IS NULL"));
            }
            if let Some(e) = &g.expires_col {
                conj.push(format!("{e} > now()"));
            }
            let mut scoped = conj.clone();
            scoped.extend(self.grant_session_scope_conjuncts(g));
            let params = vec![Param::id("user_id"), Param::id(format!("check_{}_id", g.level))];
            let sig = render(&params, id_t);
            out.push(GenFn {
                name: name.clone(),
                strict: binds_every(&sig, &[&scoped]),
                params,
                body: grant_edge_exists(g.table(), &scoped),
                principal: Some("user_id".into()),
                principal_claims: self.grant_keys(g),
                ..Default::default()
            });
            let mut set_conj = vec![format!("{} = user_id", g.grantee_col())];
            set_conj.extend(scoped[2..].iter().cloned());
            set_conj.push(is_the_callers("user_id", &self.grant_claims(g)));
            let set_params = vec![Param::id("user_id")];
            let set_sig = render(&set_params, id_t);
            out.push(GenFn {
                name: format!("{name}_set"),
                strict: binds_every(&set_sig, &[&set_conj]),
                params: set_params.clone(),
                principal: Some("user_id".into()),
                principal_claims: self.grant_keys(g),
                returns: format!("SETOF {id_t}"),
                body: format!("{} FROM {} WHERE {}", g.level_col(), g.table(), set_conj.join(" AND ")),
                ..Default::default()
            });
            out.extend(self.grant_scope_definers(g, &conj));
        }
    }

    fn def_emit_role_definers(&self, defs: &mut Definers, rs: Option<&RoleStore>, preset_levels: &HashMap<String, Vec<String>>) -> R<()> {
        for obj in &self.s.objects {
            let rels = rels_of(obj);
            for (_, t) in obj.perm_terms() {
                defs.add_each_once(self.role_definer_for_term(obj, t, &rels, rs, preset_levels)?);
            }
        }
        Ok(())
    }

    fn def_emit_platform_roles(&self, defs: &mut Definers, rs: Option<&RoleStore>, preset_levels: &HashMap<String, Vec<String>>) {
        for sub in &self.s.subjects {
            let Some(rs) = rs.filter(|_| self.s.is_platform_role_subject(sub)) else { continue };
            let name = platform_role_fn(sub.anchor());
            if !defs.claim(&name) {
                continue;
            }
            defs.fns.push(self.role_definer(&name, rs, sub.anchor(), preset_levels.get(sub.anchor()), ""));
        }
    }

    fn def_emit_scoped_memberin(&self, defs: &mut Definers, rs: Option<&RoleStore>, preset_levels: &HashMap<String, Vec<String>>) {
        let Some(rs) = rs else { return };
        for (_, r) in self.s.relations() {
            let Repr::MemberIn(mi) = &r.repr else { continue };
            let name = format!("{}_memberin_{}", self.s.admin_name(), mi.level);
            if defs.claim(&name) {
                defs.fns.push(self.memberin_definer(name, rs, &mi.level));
            }
            if mi.reached_by && !mi.reach_member {
                self.def_emit_reach_chain(defs, rs, preset_levels, &mi.level);
            }
        }
    }

    fn memberin_definer(&self, name: String, rs: &RoleStore, level: &str) -> GenFn {
        let s_col = self.scope_col_for_level(rs, level);
        let mut conds = vec![format!("{} = p_principal", or(rs.subject_col.as_deref())), format!("{} = p_{}", s_col, level)];
        conds.extend(kind_cond(rs, ""));
        conds.extend(revoked_cond(rs, ""));
        let body = format!("EXISTS (SELECT 1 FROM {} WHERE {})", or(rs.assignments.as_deref()), conds.join(" AND "));
        GenFn {
            name,
            params: vec![Param::id("p_principal"), Param::id(format!("p_{level}"))],
            body,
            principal: Some("p_principal".into()),
            principal_claims: vec![self.s.admin_identify().to_string()],
            ..Default::default()
        }
    }

    fn def_emit_holds_perm(&self, defs: &mut Definers) -> R<()> {
        for (obj, pm) in self.s.objects.iter().flat_map(|o| o.perms.iter().map(move |pm| (o, pm))) {
            for t in pm.tree.leaves_deep().into_iter().filter(|t| t.builtin() == "holds") {
                self.def_add_holds_perm(defs, obj, pm, t)?;
            }
        }
        for obj in &self.s.objects {
            let trees = obj.perms.iter().map(|pm| &pm.tree).chain(obj.requires.iter().map(|rq| &rq.tree)).chain(obj.admits.iter().map(|a| &a.tree));
            for t in trees.flat_map(PermNode::leaves_deep).filter(|t| t.holds_every().is_some()) {
                self.def_add_holds_every(defs, obj, t)?;
            }
        }
        Ok(())
    }

    fn def_add_holds_every(&self, defs: &mut Definers, obj: &Object, t: &Term) -> R<()> {
        let (rs, levels) = self.holds_every_levels(obj, t)?;
        let (_, _, level) = t.holds_every().expect("holds_every_levels accepted the term");
        let holds = self.s.holds_perm_fn(rs);
        if defs.claim(&holds) {
            let mut implied_by = String::new();
            if let Ok(vocab) = self.s.rolestore_vocab(rs)
                && !vocab.implications.is_empty()
            {
                let f = self.perm_implied_by_definer(rs, vocab)?;
                implied_by = format!("{}.{}", self.s.definer_schema(), f.name);
                defs.add_once(f);
            }
            defs.fns.push(self.holds_perm_definer(&holds, rs, &implied_by));
        }
        let name = self.holds_every_fn(rs, level);
        if !defs.claim(&name) {
            return Ok(());
        }
        let Some(entity) = self.s.objects.iter().find(|o| o.level() == level) else {
            return Err(format!("{} on {}: no object declares `level {level}`, so nothing says which values exist there", t.display(), quote(&obj.name)));
        };
        let mut sig = vec![Param::id("user_id")];
        let mut held = vec!["user_id".to_string()];
        let mut inside = vec![format!("e.{} = v.id", entity.pk())];
        for l in &levels {
            if l == level {
                sig.push(Param::ids(format!("check_{l}_ids")));
                held.push("v.id".into());
                continue;
            }
            sig.push(Param::id(format!("check_{l}_id")));
            held.push(format!("check_{l}_id"));
            if contains(&entity.scoped, l) {
                inside.push(format!("e.{} = check_{l}_id", self.s.scope_col(entity, l)));
            }
        }
        sig.push(Param::typed("p_perm", "text"));
        held.push("p_perm".into());
        let schema = self.s.definer_schema();
        let body = format!(
            "cardinality(check_{level}_ids) > 0 AND NOT EXISTS (SELECT 1 FROM unnest(check_{level}_ids) AS v(id) WHERE NOT EXISTS (SELECT 1 FROM {} e WHERE {}) OR {schema}.{holds}({}) IS NOT TRUE)",
            entity.table,
            inside.join(" AND "),
            held.join(", ")
        );
        defs.fns.push(GenFn {
            name,
            params: sig,
            body,
            principal: Some("user_id".into()),
            principal_claims: vec![self.s.admin_identify().to_string()],
            ..Default::default()
        });
        Ok(())
    }

    fn def_add_holds_perm(&self, defs: &mut Definers, obj: &Object, pm: &Perm, t: &Term) -> R<()> {
        let perm = t.holds_perm();
        let rs = self
            .s
            .holds_role_store(perm)
            .map_err(|e| format!("object {} permission {} uses @holds({}): {e}", quote(&obj.name), quote(&pm.verb), quote(perm)))?;
        if rs.perms_col.is_none() {
            return Err(format!(
                "object {} permission {} uses @holds({}) but rolestore {} declares no `permissions` column",
                quote(&obj.name),
                quote(&pm.verb),
                quote(perm),
                quote(&rs.name)
            ));
        }
        let name = self.s.holds_perm_fn(rs);
        if !defs.claim(&name) {
            return Ok(());
        }
        let mut implied_by = String::new();
        if let Ok(vocab) = self.s.rolestore_vocab(rs)
            && !vocab.implications.is_empty()
        {
            let f = self.perm_implied_by_definer(rs, vocab)?;
            implied_by = format!("{}.{}", self.s.definer_schema(), f.name);
            defs.fns.push(f);
        }
        if let Some(held) = &rs.held_claim {
            defs.fns.push(self.held_definer(&name, held, &implied_by));
            defs.fns.extend(self.for_each_second(held).map(|sql| sql.held_definer(&name, held, &implied_by)));
        }
        defs.fns.push(self.holds_perm_definer(&name, rs, &implied_by));
        Ok(())
    }

    fn held_definer(&self, holds_fn: &str, held_claim: &str, implied_by: &str) -> GenFn {
        let carried = self.claim_object_inline(held_claim);
        let confers = if implied_by.is_empty() { "held ? p_perm".to_string() } else { format!("held ?| {implied_by}(p_perm)") };
        GenFn {
            name: self.named_here(&held_fn(holds_fn), held_claim),
            params: vec![Param::typed("p_perm", "text")],
            strict: true,
            raw_body: true,
            language: Language::Plpgsql,
            body: format!(
                "#variable_conflict use_column\nDECLARE\n  held jsonb := {carried};\nBEGIN\n  RETURN {};\nEND",
                self.marked(&format!("CASE WHEN jsonb_typeof(held) = 'array' THEN {confers} ELSE false END"))
            ),
            ..Default::default()
        }
    }

    fn holds_perm_definer(&self, name: &str, rs: &RoleStore, implied_by: &str) -> GenFn {
        let chain = topology::chain(self.s).unwrap_or_default();
        let plane_depth = self.s.rolestore_plane_depth(rs);
        let mut args = vec![Param::id("user_id")];
        let mut scope = Vec::new();
        let mut i = 0;
        for l in chain {
            if l.is_virtual {
                continue;
            }
            if i >= rs.scope_cols.len() {
                break;
            }
            let col = &rs.scope_cols[i];
            if i < plane_depth {
                let arg = format!("check_{}_id", l.name);
                args.push(Param::id(arg.clone()));
                scope.push(format!("(ra.{col} IS NULL OR ra.{col} = {arg})"));
            } else {
                scope.push(format!("ra.{col} IS NULL"));
            }
            i += 1;
        }
        args.push(Param::typed("p_perm", "text"));
        let mut conds = kind_cond(rs, "ra.");
        conds.push(format!("ra.{} = user_id", or(rs.subject_col.as_deref())));
        conds.extend(scope);
        conds.extend(revoked_cond(rs, "ra."));
        conds.extend(role_in_force(rs, "r"));
        conds.push(hold_perm_cond(&self.role_permissions(rs, "r"), implied_by));
        let assigned = format!(
            "EXISTS (SELECT 1 FROM {} ra JOIN {} r ON r.{} = ra.{} WHERE {})",
            or(rs.assignments.as_deref()),
            or(rs.roles_table.as_deref()),
            or(rs.roles_id.as_deref()),
            or(rs.role_col.as_deref()),
            conds.join(" AND ")
        );
        let narrowed = |list: &str| format!("{} AND {assigned}", within_cond(list, implied_by));
        GenFn {
            name: name.to_string(),
            params: args,
            body: rs.within_claim.as_ref().map_or_else(|| assigned.clone(), |key| narrowed(&self.session_claim_object_inline(key))),
            kept: rs.within_claim.as_ref().and_then(|key| self.kept_claim(name, key, narrowed)),
            principal: Some("user_id".into()),
            principal_claims: vec![self.s.admin_identify().to_string()],
            ..Default::default()
        }
    }

    fn perm_implied_by_definer(&self, rs: &RoleStore, vocab: &Vocabulary) -> R<GenFn> {
        let rv = to_runtime(vocab);
        let mut impliers: HashMap<String, Vec<String>> = HashMap::new();
        for p in &vocab.permissions {
            for target in rv.implied_permissions(p).map_err(|e| e.to_string())? {
                impliers.entry(target).or_default().push(p.clone());
            }
        }
        let mut rows = Vec::new();
        for p in &vocab.permissions {
            let mut set = impliers.get(p).cloned().unwrap_or_default();
            set.sort();
            let lits: Vec<String> = set.iter().map(|q| quote_literal(q)).collect();
            rows.push(format!("WHEN {} THEN ARRAY[{}]::text[]", quote_literal(p), lits.join(", ")));
        }
        Ok(GenFn {
            name: self.s.perm_implied_by_fn(rs),
            params: vec![Param::typed("p_perm", "text")],
            returns: "text[]".into(),
            body: format!("CASE p_perm {} ELSE ARRAY[p_perm]::text[] END", rows.join(" ")),
            ..Default::default()
        })
    }

    fn def_emit_reach_chain(&self, defs: &mut Definers, rs: &RoleStore, preset_levels: &HashMap<String, Vec<String>>, level: &str) {
        let Ok(path) = topology::ancestor_path(self.s, level) else { return };
        for lvl in path {
            if lvl.is_virtual {
                continue;
            }
            let f = format!("is_{}_{}", lvl.name, self.s.admin_name());
            if !defs.claim(&f) {
                continue;
            }
            defs.fns.push(self.role_definer(&f, rs, &lvl.name, preset_levels.get(&lvl.name), &self.operator_reach()));
        }
    }

    fn def_emit_kernel(&self, defs: &mut Definers) -> R<()> {
        for obj in &self.s.objects {
            for _ in obj.perms.iter().filter(|pm| pm.has_layer("kernel")) {
                defs.add_once(self.kernel_definer(obj)?);
            }
        }
        Ok(())
    }

    fn def_emit_grant_relations(&self, defs: &mut Definers) {
        for obj in &self.s.objects {
            let Some((r, vg)) = grant_relation(obj) else { continue };
            for i in 0..r.types.len() {
                let (name, kind, param, _) = self.s.grant_rel_binding(obj, vg, r, i);
                defs.add_once(grant_relation_definer(name, obj, vg, (&kind, &param, self.s.id_type()), self.identities_of(&r.types[i..=i])));
            }
            if let Some(def) = self.grants_beyond_subjects(obj, vg) {
                defs.add_once(def);
            }
            self.grants_by_a_second(obj, vg).into_iter().for_each(|def| defs.add_once(def));
        }
    }

    pub(crate) fn grants_beyond_subjects(&self, obj: &Object, vg: &ViaGrant) -> Option<GenFn> {
        let held = vg.role.as_ref().map(|role| self.held_set(&role.claim));
        let worded: Vec<String> = vg.held.iter().map(|h| self.held_grant_arm(obj, vg, h)).collect();
        grant_role_or_anyone_definer(obj, vg, held.as_deref(), worded, self.s.id_type())
    }

    fn held_grant_arm(&self, obj: &Object, vg: &ViaGrant, held: &GrantHeld) -> String {
        let kind = quote_literal(&held.kind);
        format!(
            "({} = {kind} AND {} IS NULL AND {kind} = ANY({}) AND EXISTS (SELECT 1 FROM {} thing WHERE thing.{} = p_{}_id AND (thing.{col} IS NULL OR thing.{col} = {})))",
            vg.kind_col,
            vg.principal_col,
            self.held_list(&held.claim, ""),
            obj.table,
            obj.pk(),
            obj.name,
            self.session_claim(&held.within_claim),
            col = held.within_col,
        )
    }

    fn held_set(&self, key: &str) -> String {
        self.held_list(key, &self.s.id_cast())
    }

    fn held_list(&self, key: &str, cast_to: &str) -> String {
        let (setting, cast) = self.claims_setting();
        format!(
            "ARRAY(SELECT e{cast_to} FROM jsonb_array_elements_text((SELECT (NULLIF(current_setting({}, true), '')::{cast} -> {})::jsonb)) e)",
            quote_literal(setting),
            self.key_read(key)
        )
    }

    fn def_emit_accessors(&self, defs: &mut Definers) -> R<()> {
        let stops = Stops::new(self.s);
        for obj in &self.s.objects {
            if grant_relation(obj).is_none() {
                continue;
            }
            let conditional = !self.s.conditional_accessors(obj).is_empty() || reads_except_beneath(obj);
            let name = if conditional { format!("{}_accessors_conditional", obj.table) } else { format!("{}_accessors", obj.table) };
            if defs.named.contains(&name) {
                continue;
            }
            let (ok, reason) = match self.readers_above_lost(obj) {
                Some(lost) => (false, lost),
                None => self.accessor_coverage(obj),
            };
            if !ok {
                return Err(format!(
                    "object {}: cannot soundly enumerate accessors ({}.{} would under-report) — {}",
                    quote(&obj.name),
                    self.s.definer_schema(),
                    name,
                    reason
                ));
            }
            defs.named.insert(name);
            defs.fns.extend(self.accessor_definers(obj, conditional));
            defs.add_each_once(self.admits_definer(&stops, obj)?);
            defs.add_each_once(self.shown_accessors_definer(&stops, obj, conditional)?);
        }
        Ok(())
    }

    fn shown_accessors_definer(&self, stops: &Stops<'_>, obj: &Object, conditional: bool) -> R<Option<GenFn>> {
        let Some(read) = object_select_policy_perm(obj) else { return Ok(None) };
        let policy = Sql { definer_body: false, ..self.statement_asking() };
        let virt = policy.virtual_levels()?;
        let row = |pred: &str| format!("EXISTS (SELECT 1 FROM {} WHERE {} = p_id AND ({}))", obj.table, obj.pk(), stops.before_calls(&policy, pred));
        let reads = row(&policy.admission_with_require(obj, read, self.s.owner_subject(leaf(obj)), &virt)?);
        let edits = policy.object_admission_for(obj, "update", &virt).map_or_else(|_| "false".to_string(), |pred| row(&pred));
        let named: Vec<String> = self
            .s
            .subjects
            .iter()
            .filter(|s| !s.identifies().is_empty() && !s.transient)
            .map(|s| format!("(l.principal_kind = {} AND l.principal_id = {})", quote_literal(&s.name), policy.session_claim(s.identifies())))
            .collect();
        let shown: Vec<String> = std::iter::once("everyone".to_string()).chain(named).collect();
        let (listing, claims) = if conditional {
            (format!("{}_accessors_conditional", obj.table), ", via_claim_keys text[], via_claim_values text[]")
        } else {
            (format!("{}_accessors", obj.table), "")
        };
        Ok(Some(GenFn {
            name: format!("{listing}_shown"),
            params: vec![Param::id("p_id")],
            returns: format!("TABLE(source text, principal_kind text, principal_id {}, access text{claims})", self.s.id_type()),
            raw_body: true,
            language: Language::Plpgsql,
            execute: Execute::Grantable,
            body: format!(
                "#variable_conflict use_column\nDECLARE\n  everyone boolean;\nBEGIN\n  IF NOT {reads} THEN\n    RETURN;\n  END IF;\n  everyone := {edits};\n  RETURN QUERY SELECT l.* FROM {}.{listing}(p_id) l WHERE {};\nEND",
                self.s.definer_schema(),
                shown.join(" OR ")
            ),
            ..Default::default()
        }))
    }

    fn admits_definer(&self, stops: &Stops<'_>, obj: &Object) -> R<Option<GenFn>> {
        let Some(sel) = object_select_policy_perm(obj) else { return Ok(None) };
        let policy = Sql { definer_body: false, ..self.statement_asking() };
        let virt = policy.virtual_levels()?;
        let pred = stops.before_calls(&policy, &policy.admission_with_require(obj, sel, self.s.owner_subject(leaf(obj)), &virt)?);
        let setting = quote_literal(self.claims_setting().0);
        Ok(Some(GenFn {
            name: format!("{}_admits", obj.table),
            params: vec![Param::id("p_id"), Param::typed("p_claims", "jsonb")],
            raw_body: true,
            strict: true,
            language: Language::Plpgsql,
            execute: Execute::Grantable,
            body: format!(
                "#variable_conflict use_column\nDECLARE\n  prior text := current_setting({setting}, true);\n  admitted boolean;\nBEGIN\n  PERFORM set_config({setting}, p_claims::text, true);\n  admitted := EXISTS (SELECT 1 FROM {} WHERE {} = p_id AND ({pred}));\n  PERFORM set_config({setting}, coalesce(prior, ''), true);\n  RETURN admitted;\nEND",
                obj.table,
                obj.pk()
            ),
            ..Default::default()
        }))
    }

    fn accessor_coverage(&self, obj: &Object) -> (bool, String) {
        self.accessor_coverage_seen(obj, &mut HashSet::new())
    }

    fn accessor_coverage_seen(&self, obj: &Object, seen: &mut HashSet<String>) -> (bool, String) {
        if !seen.insert(obj.name.clone()) {
            return (true, String::new());
        }
        let rels = rels_of(obj);
        let Some(sel) = object_select_perm(obj) else { return (true, String::new()) };
        if !accessor_tree_op(&sel.tree).is_empty() {
            if let Err(e) = self.accessor_tree_sql(obj, &sel.tree, &rels, Side::Listed) {
                return (false, e);
            }
            return (true, String::new());
        }
        if let Err(e) = self.listed_some_branches(obj, Some(sel), &rels) {
            return (false, e);
        }
        for t in sel.tree.leaves() {
            if t.ident().is_empty() {
                continue;
            }
            let Some(r) = rels.get(t.ident()) else { continue };
            let (cov, reason) = self.relation_accessor_coverage(t.ident(), r, seen);
            if !cov {
                return (false, reason);
            }
        }
        (true, String::new())
    }

    fn relation_accessor_coverage(&self, ident: &str, r: &Relation, seen: &mut HashSet<String>) -> (bool, String) {
        if let Repr::Object(vo) = &r.repr {
            let (cov, reason) = self.via_object_covered(vo, seen);
            if cov {
                return (true, String::new());
            }
            return (false, format!("relation {} borrows {}, not soundly enumerable ({})", quote(ident), vo.borrowed(), reason));
        }
        if !accessor_repr_covered(&r.repr) {
            return (false, format!("relation {} ({}) has no accessor branch yet (reverse builder is WS1)", quote(ident), go_type_name(&r.repr)));
        }
        (true, String::new())
    }

    fn via_object_covered(&self, vo: &ViaObject, seen: &mut HashSet<String>) -> (bool, String) {
        let Some(other) = self.s.object_by_name(&vo.object) else {
            return (false, format!("borrowed object {} not found", quote(&vo.object)));
        };
        let read_verb = object_select_perm(other).map_or("", |p| p.verb.as_str());
        if vo.admits.is_some() {
            return (
                false,
                format!(
                    "an admission takes in {}'s admit arms and its requires, which name no readers to list; a listed permission borrows {}->{}",
                    quote(&vo.object),
                    vo.object,
                    if read_verb.is_empty() { "<its select verb>" } else { read_verb }
                ),
            );
        }
        if read_verb.is_empty() || vo.verb != read_verb {
            return (false, format!("only a read borrow is reversible ({} is not {}'s select verb)", quote(&vo.verb), quote(&vo.object)));
        }
        if grant_relation(other).is_none() {
            return (false, format!("borrowed object {} has no accessor enumerator", quote(&vo.object)));
        }
        self.accessor_coverage_seen(other, seen)
    }

    fn permission_accessors_name(&self, obj: &Object) -> Option<String> {
        let readers = format!("{}_{}_accessors", obj.table, object_select_perm(obj)?.verb);
        if self.permission_lists_conditionally(obj) {
            return self.lends_to_a_listing(obj).then(|| format!("{readers}_named"));
        }
        (!self.s.admit_admissions(obj, &rels_of(obj)).is_empty()).then_some(readers)
    }

    fn permission_lists_conditionally(&self, obj: &Object) -> bool {
        !self.s.permission_admissions(obj).is_empty() || !self.s.borrowed_admissions(obj).is_empty()
    }

    fn lends_to_a_listing(&self, obj: &Object) -> bool {
        self.s.objects.iter().filter(|o| grant_relation(o).is_some()).any(|o| self.s.listed_borrows(o).iter().any(|b| b.object.name == obj.name))
    }

    fn borrowed_accessors_fn(&self, other: &Object) -> String {
        self.permission_accessors_name(other).unwrap_or_else(|| format!("{}_accessors", other.table))
    }

    fn def_emit_structural_accessors(&self, defs: &mut Definers) -> R<()> {
        let stops = Stops::new(self.s);
        for obj in self.s.objects.iter().filter(|o| scopes_its_level(o)) {
            let name = format!("{}_accessors", obj.table);
            if defs.named.contains(&name) {
                continue;
            }
            let Some(d) = self.structural_accessor_definer(obj)? else { continue };
            let (cov, reason) = structural_accessor_coverage(obj);
            if !cov {
                return Err(format!(
                    "object {}: cannot soundly enumerate structural accessors ({}.{} would under-report) — {}",
                    quote(&obj.name),
                    self.s.definer_schema(),
                    name,
                    reason
                ));
            }
            defs.named.insert(name);
            defs.fns.push(d);
            defs.add_each_once(self.admits_definer(&stops, obj)?);
            defs.add_each_once(self.shown_accessors_definer(&stops, obj, false)?);
        }
        Ok(())
    }

    fn def_emit_closure(&self, defs: &mut Definers) {
        for edge in closure::edges(self.s) {
            let base = edge.definer_base();
            let name = format!("{base}_reachable");
            if !defs.claim(&name) {
                continue;
            }
            let params = vec![Param::id("p_ancestor"), Param::id("p_descendant")];
            let sig = render(&params, self.s.id_type());
            let callers = self.closure_callers(edge.table);
            let conj = vec![
                format!("{} = p_ancestor", edge.ancestor_col),
                format!("{} = p_descendant", edge.descendant_col),
                format!("({} OR {})", is_the_callers("p_ancestor", &callers), is_the_callers("p_descendant", &callers)),
            ];
            defs.fns.push(GenFn { name, strict: binds_every(&sig, &[&conj]), params, body: grant_edge_exists(edge.table, &conj), ..Default::default() });
            if let Some(declared) = edge.declared {
                defs.add_each_once(self.closure_set_definers(declared, &callers));
            }
        }
    }

    fn def_emit_closure_between(&self, defs: &mut Definers) {
        for edge in closure::edges(self.s) {
            if !closure::relations_over(self.s, edge.table).any(|c| c.from_column.is_some()) {
                continue;
            }
            let (Some(level), Some(scope)) = (closure::scope_level(self.s, &edge), edge.declared.and_then(|d| d.scope_col.as_deref())) else { continue };
            let name = format!("{}_descends", edge.definer_base());
            if !defs.claim(&name) {
                continue;
            }
            let conj = [
                format!("{} = p_ancestor", edge.ancestor_col),
                format!("{} = p_descendant", edge.descendant_col),
                format!("(NOT p_strict OR {} <> {})", edge.ancestor_col, edge.descendant_col),
                format!("{scope} = {}", self.session_claim(&level.claim_key())),
            ];
            defs.fns.push(GenFn {
                name,
                strict: true,
                params: vec![Param::id("p_ancestor"), Param::id("p_descendant"), Param::typed("p_strict", "boolean")],
                body: grant_edge_exists(edge.table, &conj),
                ..Default::default()
            });
        }
    }

    fn closure_callers(&self, table: &str) -> Vec<String> {
        let owner = |obj: &Object| obj.scoped.last().and_then(|level| self.s.owner_subject(level)).map(|sub| sub.identifies().to_string()).unwrap_or_default();
        let named: Vec<String> = self
            .s
            .relations()
            .filter_map(|(obj, r)| match &r.repr {
                Repr::Closure(c) if c.closure == table && c.from_column.is_none() => Some(c.claim.clone().unwrap_or_else(|| owner(obj))),
                _ => None,
            })
            .collect();
        self.claims_once(named.iter().map(String::as_str))
    }

    fn claims_once<'k>(&self, keys: impl Iterator<Item = &'k str>) -> Vec<String> {
        keys_once(keys).into_iter().map(|key| self.session_claim(key)).collect()
    }

    fn closure_set_definers(&self, c: &Closure, callers: &[String]) -> Vec<GenFn> {
        let id_t = self.s.id_type();
        let base = c.definer_base();
        let params = vec![Param::id("p_node")];
        let set = |name: String, returned: &str, bound: &str| GenFn {
            name,
            strict: true,
            params: params.clone(),
            returns: format!("SETOF {id_t}"),
            body: format!("{returned} FROM {} WHERE {bound} = p_node AND {}", c.table, is_the_callers("p_node", callers)),
            ..Default::default()
        };
        let mut out =
            vec![set(format!("{base}_descendants"), &c.descendant_col, &c.ancestor_col), set(format!("{base}_ancestors"), &c.ancestor_col, &c.descendant_col)];
        if let Some(depth) = &c.depth_col {
            out.push(GenFn {
                name: format!("{base}_path"),
                execute: Execute::Grantable,
                strict: true,
                params: params.clone(),
                returns: format!("TABLE(node {id_t}, depth integer)"),
                raw_body: true,
                body: format!(
                    "  SELECT {anc}, {depth}::integer FROM {} WHERE {} = p_node ORDER BY {depth} DESC, {anc};",
                    c.table,
                    c.descendant_col,
                    anc = c.ancestor_col
                ),
                ..Default::default()
            });
        }
        out
    }

    fn def_emit_declared(&self, defs: &mut Definers) {
        let mut read: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();
        for obj in &self.s.objects {
            let rels = rels_of(obj);
            let trees = obj.perms.iter().map(|pm| &pm.tree).chain(obj.requires.iter().map(|rq| &rq.tree)).chain(obj.admits.iter().map(|a| &a.tree));
            let paths = obj.relations.iter().filter_map(|r| match &r.repr {
                Repr::Composition(vc) => vc.path.as_ref().map(|path| &path.along),
                _ => None,
            });
            let policies = trees.flat_map(table_scopes).map(|((table, key), scope)| (table, key, declared_fn(table, key), scope));
            let chains = paths.flat_map(table_scopes).map(|((table, key), scope)| (table, key, along_fn(table, key), scope));
            for (table, key, name, scope) in policies.chain(chains) {
                read.entry((table.to_string(), key.to_string(), name)).or_default().extend(declared_columns(scope, &rels));
            }
        }
        for ((table, key_col, name), cols) in read {
            let returned: Vec<String> = cols.iter().map(|c| format!("{c} text")).collect();
            let selected: Vec<String> = cols.iter().map(|c| format!("{table}.{c}::text")).collect();
            defs.add_once(GenFn {
                name,
                params: vec![Param::typed("p_key", "text")],
                strict: true,
                returns: format!("TABLE({})", returned.join(", ")),
                raw_body: true,
                body: format!("  SELECT {} FROM {table} WHERE {table}.{key_col} = p_key;", selected.join(", ")),
                ..Default::default()
            });
        }
    }

    fn def_emit_keyed_edges(&self, defs: &mut Definers) {
        for (obj, r) in self.s.relations() {
            let Repr::Edge(e) = &r.repr else { continue };
            let (Some(key), [principal, object]) = (&e.key, e.cols.as_slice()) else { continue };
            let listed = self.s.transient_set(Some(r)).then(|| self.identities_of(&r.types)).and_then(|claims| claims.into_iter().next());
            for sql in [Some(*self), listed.as_ref().and_then(|claim| self.for_each_second(claim))].into_iter().flatten() {
                defs.add_once(sql.keyed_edge_definer((obj, r, e), (key, principal, object), listed.as_deref()));
            }
        }
    }

    fn keyed_edge_definer(
        &self,
        (obj, r, e): (&Object, &Relation, &demesne_syntax::ViaEdge),
        (key, principal, object): (&str, &str, &str),
        listed: Option<&str>,
    ) -> GenFn {
        let asked = listed.map_or_else(|| "p_principal".into(), |claim| format!("ANY({})", self.id_claim_set(claim)));
        let mut conds = vec![format!("{principal} = {asked}"), format!("{object} = p_object"), format!("{key} = p_key")];
        if let Some((col, val)) = &e.filter {
            conds.push(format!("{col} = {}", quote_literal(val)));
        }
        let mut slot_arg = Vec::new();
        if let Some((col, _)) = &e.slot {
            conds.push(format!("{col}::text = p_slot"));
            slot_arg.push(Param::typed("p_slot", "text"));
        }
        GenFn {
            name: self.named_here(&keyed_edge_fn(obj, r), listed.unwrap_or_default()),
            params: listed
                .is_none()
                .then(|| Param::id("p_principal"))
                .into_iter()
                .chain([Param::id("p_object"), Param::typed("p_key", "text")])
                .chain(slot_arg)
                .collect(),
            principal: listed.is_none().then(|| "p_principal".into()),
            principal_claims: if listed.is_none() { self.identities_of(&r.types) } else { Vec::new() },
            strict: true,
            body: self.marked(&grant_edge_exists(&e.table, &conds)),
            ..Default::default()
        }
    }

    fn def_emit_group(&self, defs: &mut Definers) {
        for (_, r) in self.s.relations() {
            let Repr::Group(g) = &r.repr else { continue };
            let name = format!("{}_member", g.closure);
            if !defs.claim(&name) {
                continue;
            }
            let members: Vec<String> = self
                .s
                .relations()
                .filter_map(|(_, other)| match &other.repr {
                    Repr::Group(o) if o.closure == g.closure => Some(other.types.iter().cloned()),
                    _ => None,
                })
                .flatten()
                .collect();
            defs.fns.push(GenFn {
                name,
                params: vec![Param::id("p_group"), Param::id("p_member")],
                principal: Some("p_member".into()),
                principal_claims: self.identities_of(&members),
                body: format!("EXISTS (SELECT 1 FROM {} WHERE {} = p_group AND {} = p_member)", g.closure, g.group_col, g.member_col),
                ..Default::default()
            });
        }
    }

    fn def_emit_materialized_flat_members(&self, defs: &mut Definers) {
        for f in self.emit_materialized_flats() {
            if defs.claim(&format!("{}_member", f.flat)) {
                defs.fns.push(f.member_definer());
            }
            if f.has_reverse() && defs.claim(&format!("{}_resources", f.flat)) {
                defs.fns.push(f.resources_definer());
            }
        }
    }

    fn def_emit_cross_object(&self, defs: &mut Definers, virt: &Virtual) -> R<()> {
        let stops = Stops::new(self.s);
        let proofs: Vec<ViaObject> = self.s.proofs.iter().map(ClaimProof::borrow).collect();
        let related = self.s.relations().filter_map(|(_, r)| match &r.repr {
            Repr::Object(vo) => Some(vo),
            _ => None,
        });
        for vo in related.chain(&proofs) {
            if self.needs_a_twin(vo) {
                self.def_emit_borrow(
                    defs,
                    &stops,
                    (vo, crate::proofs::twin_of(&vo.function_name())),
                    Sql { proof: crate::Proof::AskedUnderANot, ..self.per_call() },
                    virt,
                )?;
            }
            if let Some((setting, name)) = vo.asked_in.as_ref().zip(vo.named_function_name()) {
                self.def_emit_named(defs, &stops, vo, (setting, name), virt)?;
            }
            self.def_emit_borrow(defs, &stops, (vo, vo.function_name()), self.per_call(), virt)?;
        }
        Ok(())
    }

    fn def_emit_borrow(&self, defs: &mut Definers, stops: &Stops<'_>, (vo, name): (&ViaObject, String), call: Sql<'_>, virt: &Virtual) -> R<()> {
        if !defs.claim(&name) {
            return Ok(());
        }
        let Some(other) = self.s.object_by_name(&vo.object) else {
            return Err(format!("{} is borrowed of an unknown object {}", quote(&vo.verb), quote(&vo.object)));
        };
        let other = &*as_borrowed(other, vo);
        let params = vec![Param::id(format!("p_{}_id", vo.object))];
        let sig = render(&params, self.s.id_type());
        let key = format!("{}.{} = p_{}_id", other.table, other.pk(), vo.object);
        let strict = binds_every(&sig, &[std::slice::from_ref(&key)]);
        if vo.admits.is_none()
            && let Some(body) = self.dispatched_borrow((stops, &call), other, (&vo.verb, vo.op.as_deref()), &key, virt)?
        {
            defs.fns.push(GenFn { name, params, body, strict, language: Language::Plpgsql, raw_body: true, ..Default::default() });
            return Ok(());
        }
        let rule = match &vo.admits {
            Some(op) => call.object_admission_for(other, op, virt)?,
            None => call.object_verb_predicate_for(other, &vo.verb, vo.op.as_deref().unwrap_or(""), virt)?,
        };
        let body = call.call_body(&grant_edge_exists(&other.table, &[key, format!("({})", stops.before_calls(&call, &rule))]), None);
        defs.fns.push(GenFn { name, params, body, strict, ..Default::default() });
        Ok(())
    }

    fn borrowed_rule_of(&self, other: &Object, vo: &ViaObject, virt: &Virtual) -> R<String> {
        let other = &*as_borrowed(other, vo);
        match &vo.admits {
            Some(op) => self.object_admission_for(other, op, virt),
            None => self.object_verb_predicate_for(other, &vo.verb, vo.op.as_deref().unwrap_or(""), virt),
        }
    }

    /// Emits each borrow that `rule` asks of a set of `obj`'s rows, and returns what is written before the rule so that
    /// each is asked once, of each row borrowed once.
    fn def_emit_borrows_asked_of_a_set(
        &self,
        defs: &mut Definers,
        stops: &Stops<'_>,
        (obj, named): (&Object, &str),
        rule: &str,
        virt: &Virtual,
    ) -> R<Vec<String>> {
        let (table, call, mut before) = (&obj.table, self.per_call(), BTreeMap::new());
        for r in &obj.relations {
            let Repr::Object(vo) = &r.repr else { continue };
            let name = crate::chains::among_fn(&vo.function_name());
            let asked = format!("{table}.{} IN (SELECT s.demesne_row FROM {name} s)", vo.col);
            let Some(other) = self.s.object_by_name(&vo.object).filter(|_| rule.contains(&asked)) else { continue };
            let columns: &mut BTreeSet<&str> = before.entry(name.clone()).or_default();
            columns.insert(&vo.col);
            if defs.fns.iter().any(|f| f.name == name) {
                continue;
            }
            self.refuse_the_name(defs, obj, &name)?;
            let asked = call.borrowed_rule_of(other, vo, virt)?;
            defs.fns.push(call.set_fn(other, &stops.before_calls(&call, &asked), name));
        }
        let (schema, pk) = (self.s.definer_schema(), obj.pk());
        let of = |col: &str| format!("SELECT {table}.{col} FROM {table} WHERE {table}.{pk} = ANY(ARRAY({named})) AND {table}.{col} IS NOT NULL");
        Ok(before
            .into_iter()
            .map(|(name, columns)| {
                let borrowed: Vec<String> = columns.into_iter().map(of).collect();
                format!(
                    "{name}(demesne_row) AS MATERIALIZED (SELECT {schema}.{name}(ARRAY(SELECT DISTINCT b.id FROM ({}) AS b(id))))",
                    borrowed.join(" UNION ")
                )
            })
            .collect())
    }

    fn def_emit_named(&self, defs: &mut Definers, stops: &Stops<'_>, vo: &ViaObject, (setting, name): (&str, String), virt: &Virtual) -> R<()> {
        let Some(other) = self.s.object_by_name(&vo.object).filter(|_| defs.claim(&name)) else { return Ok(()) };
        let admitted = self.def_emit_rows_admitted(defs, stops, (vo, other), &self.named_in(setting), virt)?;
        defs.fns.push(GenFn {
            name,
            body: format!("BEGIN\n  RETURN QUERY {admitted};\nEND"),
            returns: format!("SETOF {}", self.s.id_type()),
            raw_body: true,
            language: Language::Plpgsql,
            ..Default::default()
        });
        Ok(())
    }

    /// Returns the query for those of `other`'s rows, among the ids the query `named` gives, that the borrow lets in, and
    /// emits the functions it asks of the whole set.
    fn def_emit_rows_admitted(&self, defs: &mut Definers, stops: &Stops<'_>, (vo, other): (&ViaObject, &Object), named: &str, virt: &Virtual) -> R<String> {
        let each = self.per_call();
        let call = each.of_the_named(&other.name);
        let rule = call.borrowed_rule_of(other, vo, virt)?;
        let mut before = self.def_emit_chains_asked_of_a_set(defs, (other, named), &rule, virt)?;
        before.extend(self.def_emit_borrows_asked_of_a_set(defs, stops, (other, named), &rule, virt)?);
        let before = if before.is_empty() { String::new() } else { format!("WITH {} ", before.join(", ")) };
        let (table, pk) = (&other.table, other.pk());
        let rows = format!(
            "{before}SELECT {table}.{pk} AS id FROM {table} WHERE {table}.{pk} = ANY(ARRAY({named})) AND ({}) OFFSET 0",
            stops.before_calls(&call, &rule)
        );
        Ok(format!("SELECT demesne_admitted.id FROM {}, LATERAL ({rows}) AS demesne_admitted", self.call_claims()))
    }

    /// Emits the window of a projection through a borrow of another object, in both its orders.
    fn def_emit_borrowed_window(
        &self,
        out: &mut Vec<GenFn>,
        (obj, p): (&Object, &Projection),
        (vo, by): (&ViaObject, &[WindowColumn]),
        virt: &Virtual,
    ) -> R<()> {
        let other = self.s.object_by_name(&vo.object).ok_or_else(|| format!("projection {}: no object {}", quote(&p.name), quote(&vo.object)))?;
        let mut defs = Definers { named: out.iter().map(|f| f.name.clone()).collect(), fns: std::mem::take(out) };
        let admitted = self.def_emit_rows_admitted(&mut defs, &Stops::new(self.s), (vo, other), LOOKED_AT, virt);
        *out = defs.fns;
        out.extend(self.borrowed_window((obj, p), (vo, by), &self.matched_by_the_values(obj, p), &admitted?, virt)?);
        Ok(())
    }

    fn dispatched_borrow(
        &self,
        (stops, call): (&Stops<'_>, &Sql<'_>),
        other: &Object,
        (verb, op): (&str, Option<&str>),
        key: &str,
        virt: &Virtual,
    ) -> R<Option<String>> {
        let Some(pm) = other.perms.iter().find(|pm| pm.verb == verb && pm.has_layer("rls")) else {
            return Err(format!("object {} has no @rls permission {} for a cross-object reference", quote(&other.name), quote(verb)));
        };
        let families = crate::dispatch::families(&pm.tree);
        if !crate::dispatch::dispatched(&pm.tree) {
            return Ok(None);
        }
        let query = |tree: Option<demesne_syntax::PermNode>| -> R<String> {
            let Some(tree) = tree else { return Ok("false".to_owned()) };
            let mut borrowed = pm.clone();
            borrowed.tree = tree;
            if let Some(op) = op.filter(|op| !op.is_empty()) {
                borrowed.maps = Some(op.to_owned());
            }
            let pred = stops.before_calls(call, &call.perm_predicate(other, &borrowed, self.s.owner_subject(leaf(other)), virt)?);
            Ok(format!("(SELECT {})", call.call_body(&grant_edge_exists(&other.table, &[key.to_owned(), format!("({pred})")]), None)))
        };
        let full = query(Some(pm.tree.clone()))?;
        if self.is_asked_in_parts(&full) {
            return Ok(None);
        }
        let queries = crate::dispatch::Queries {
            single: if families.len() == 1 {
                Vec::new()
            } else {
                families.iter().map(|f| query(crate::dispatch::pruned(&pm.tree, Some(f)))).collect::<R<Vec<_>>>()?
            },
            none: query(crate::dispatch::pruned(&pm.tree, None))?,
            full,
        };
        Ok(Some(crate::dispatch::body(&other.table, key, &families, &queries)))
    }

    pub(crate) fn op_predicate(&self, obj: &Object, op: &str, virt: &Virtual) -> R<String> {
        for pm in &obj.perms {
            if pm.has_layer("rls") && pm.maps() == op {
                let cust = self.s.owner_subject(leaf(obj));
                return self.perm_predicate(obj, pm, cust, virt);
            }
        }
        Ok(String::new())
    }

    fn def_emit_store_manage(&self, defs: &mut Definers, virt: &Virtual) -> R<()> {
        let stores: BTreeSet<&str> = self.s.objects.iter().filter(|o| object_uses_store_manage(o)).map(|o| o.table.as_str()).collect();
        for store in stores {
            let whens = self.def_store_manage_whens(defs, virt, store)?;
            let name = store_manage_name(store);
            if !defs.claim(&name) {
                continue;
            }
            defs.fns.push(GenFn {
                name,
                params: vec![Param::typed("p_type", "text"), Param::id("p_id")],
                body: format!("(CASE p_type {} ELSE false END)", whens.join(" ")),
                ..Default::default()
            });
        }
        Ok(())
    }

    fn def_store_manage_whens(&self, defs: &mut Definers, virt: &Virtual, store: &str) -> R<Vec<String>> {
        let mut whens = Vec::new();
        for o in self.s.store_descriptors(store) {
            let can_edit = format!("{}_can_edit", o.name);
            if defs.claim(&can_edit) {
                defs.fns.push(self.store_can_edit_definer(&can_edit, o, virt, store)?);
            }
            let dv = object_grant_edge(o).and_then(|e| e.discrim_val.clone()).unwrap_or_default();
            let call = definer_call(&format!("{}.{can_edit}", self.s.definer_schema()), &[Arg::Fixed("p_id".into())]);
            whens.push(format!("WHEN {} THEN {call}", quote_literal(&dv)));
        }
        Ok(whens)
    }

    fn store_can_edit_definer(&self, name: &str, o: &Object, virt: &Virtual, store: &str) -> R<GenFn> {
        let call = self.per_call();
        let pred = call.object_verb_predicate(&as_another_asks_it(o), "edit", virt).map_err(|e| format!("@store_manage dispatch for {}: {e}", quote(store)))?;
        let param = format!("p_{}_id", o.name);
        let params = vec![Param::id(param.clone())];
        let sig = render(&params, self.s.id_type());
        let key = format!("{}.{} = {param}", o.table, o.pk());
        let strict = binds_every(&sig, &[std::slice::from_ref(&key)]);
        let body = call.call_body(&grant_edge_exists(&o.table, &[key, format!("({pred})")]), None);
        Ok(GenFn { name: name.to_string(), params, body, strict, before: Before::DropRenamed, ..Default::default() })
    }

    fn role_definer_for_term(
        &self,
        obj: &Object,
        t: &Term,
        rels: &Rels,
        rs: Option<&RoleStore>,
        preset_levels: &HashMap<String, Vec<String>>,
    ) -> R<Option<GenFn>> {
        let Some(rs) = rs else { return Ok(None) };
        if !t.walk_verb().is_empty() {
            let Some(parent) = rels.get(t.ident()) else {
                return Err(format!("walk references unknown relation {}", quote(t.ident())));
            };
            let lvl = &parent.types[0];
            let f = format!("is_{}_{}", lvl, self.s.admin_name());
            return Ok(Some(self.role_definer(&f, rs, lvl, preset_levels.get(lvl), &self.operator_reach())));
        }
        let rel_name = if t.builtin() == "session" && !t.session_rel().is_empty() { t.session_rel() } else { t.ident() };
        let Some(r) = rels.get(rel_name) else { return Ok(None) };
        if !matches!(r.repr, Repr::Role) {
            return Ok(None);
        }
        if let Some(first) = r.types.first()
            && let Some(st) = self.s.subject_by_name(first)
            && self.s.is_platform_role_subject(st)
        {
            return Ok(None);
        }
        let obj_level = leaf(obj);
        Ok(Some(self.role_definer(&format!("{}_has_{}_role", self.s.admin_name(), obj.name), rs, obj_level, preset_levels.get(obj_level), "")))
    }

    fn role_definer(&self, name: &str, rs: &RoleStore, level: &str, keys: Option<&Vec<String>>, recurse: &str) -> GenFn {
        let chain = topology::chain(self.s).unwrap_or_default();
        let non_virtual: Vec<&str> = chain.iter().filter(|l| !l.is_virtual).map(|l| l.name.as_str()).collect();
        let on_path: HashSet<String> = topology::ancestor_path(self.s, level).map(|p| p.into_iter().map(|l| l.name.clone()).collect()).unwrap_or_default();
        let mut args = vec![Param::id("user_id")];
        let mut scope = Vec::new();
        for (i, lvl) in non_virtual.iter().enumerate() {
            if i >= rs.scope_cols.len() {
                break;
            }
            let col = &rs.scope_cols[i];
            if on_path.contains(*lvl) {
                let arg = format!("check_{lvl}_id");
                args.push(Param::id(arg.clone()));
                scope.push(format!("ra.{col} = {arg}"));
            } else {
                scope.push(format!("ra.{col} IS NULL"));
            }
        }
        let mut keys: Vec<String> = keys.cloned().unwrap_or_default();
        keys.sort();
        let quoted: Vec<String> = keys.iter().map(|k| quote_literal(k)).collect();
        let mut conds = kind_cond(rs, "ra.");
        conds.push(format!("ra.{} = user_id", or(rs.subject_col.as_deref())));
        conds.extend(scope);
        conds.extend(revoked_cond(rs, "ra."));
        conds.extend(role_in_force(rs, "r"));
        conds.push(format!("{} IN ({})", self.role_name(rs, "r"), quoted.join(", ")));
        let exists = format!(
            "EXISTS (SELECT 1 FROM {} ra JOIN {} r ON r.{} = ra.{} WHERE {})",
            or(rs.assignments.as_deref()),
            or(rs.roles_table.as_deref()),
            or(rs.roles_id.as_deref()),
            or(rs.role_col.as_deref()),
            conds.join(" AND ")
        );
        let body = if recurse.is_empty() { exists } else { format!("{recurse} OR {exists}") };
        GenFn {
            name: name.to_string(),
            params: args,
            body,
            principal: Some("user_id".into()),
            principal_claims: vec![self.s.admin_identify().to_string()],
            ..Default::default()
        }
    }

    fn operator_reach(&self) -> String {
        let schema = self.s.definer_schema();
        self.s
            .subjects
            .iter()
            .filter(|sub| sub.identifies() == self.s.admin_identify())
            .find_map(|sub| sub.membership.as_ref())
            .map(|m| definer_call(&format!("{schema}.{}", membership_fn(m)), &[Arg::Fixed("user_id".into())]))
            .unwrap_or_default()
    }

    fn pure_accessor_definers(&self, obj: &Object) -> Vec<GenFn> {
        let rels = rels_of(obj);
        let sel = object_select_perm(obj);
        let mut branches: Vec<String> = Vec::new();
        let mut admin_excl = String::new();
        let mut composed_tree = false;
        if let Some(sel) = sel
            && !accessor_tree_op(&sel.tree).is_empty()
            && let Ok(composed) = self.accessor_tree_sql(obj, &sel.tree, &rels, Side::Listed)
        {
            branches.push(composed);
            composed_tree = true;
        }
        if let Some(sel) = sel {
            admin_excl = def_admin_excl_cond(sel, &rels);
            if !composed_tree {
                branches.extend(self.def_owner_accessor_branches(obj, sel, &rels));
            }
        }
        if !composed_tree && let Some((_, vg)) = grant_relation(obj) {
            branches.push(grant_accessor_branch(vg, "p_id"));
        }
        if let Some(rb) = self.role_accessor_branch(obj, &admin_excl) {
            branches.push(rb);
        }
        if !composed_tree {
            branches.extend(self.listed_some_branches(obj, sel, &rels).expect("the coverage check compiled every listed some's branch"));
            branches.extend(Self::sel_leaves(sel).into_iter().filter_map(|t| self.reach_accessor_branch(obj, t, &rels)));
            branches.extend(self.def_group_accessor_branches(obj, sel, &rels));
            branches.extend(Self::def_closure_accessor_branches(obj, sel, &rels));
            branches.extend(self.def_object_accessor_branches(obj, sel, &rels));
        }
        let comp = self.def_composition_accessor_branches(obj, sel, &rels);
        let id_t = self.s.id_type();
        if comp.is_empty() {
            return vec![accessor_gen_fn(&obj.table, id_t, &branches)];
        }
        let direct = accessor_gen_fn_named(format!("{}_direct_accessors", obj.table), id_t, &branches);
        let mut full_branches = vec![format!(
            "SELECT d.source, d.principal_kind, d.principal_id, d.access FROM {}.{}_direct_accessors(p_id) d",
            self.s.definer_schema(),
            obj.table
        )];
        full_branches.extend(comp);
        vec![direct, accessor_gen_fn(&obj.table, id_t, &full_branches)]
    }

    fn accessor_definers(&self, obj: &Object, conditional: bool) -> Vec<GenFn> {
        let mut fns = self.pure_accessor_definers(obj);
        let above = fns.last().and_then(|f| self.readers_who_stand_above(obj, &f.body));
        for f in &mut fns {
            f.body = self.without_the_excluded(obj, &f.body);
        }
        if !conditional || fns.is_empty() {
            return fns;
        }
        let last = fns.len() - 1;
        let Some(name) = self.permission_accessors_name(obj) else {
            fns[last] = self.conditional_accessor_gen_fn(obj, &fns[last].body, above);
            return fns;
        };
        let base = format!("  SELECT p.source, p.principal_kind, p.principal_id, p.access FROM {}.{name}(p_id) p", self.s.definer_schema());
        fns[last].name = name;
        fns.push(self.conditional_accessor_gen_fn(obj, &base, above));
        fns
    }

    fn conditional_row(&self, obj: &Object, place: &str, a: &ConditionalAdmission) -> String {
        let mut where_ = format!("{} {place}", obj.pk());
        if !a.row_cond.is_empty() {
            write!(where_, " AND {}", a.row_cond).expect("fmt::Write for String never fails");
        }
        let (keys, values) = claim_arrays(&a.claims);
        format!(
            "SELECT {}::text, {}, NULL::{}, 'read'::text, {}, {}\n    FROM {} WHERE {}",
            quote_literal(&a.source),
            sql_text_or_null(&a.principal_kind),
            self.s.id_type(),
            keys,
            values,
            obj.table,
            where_
        )
    }

    fn composed_places(obj: &Object, place: &str) -> Vec<String> {
        let rels = rels_of(obj);
        let parents = Self::sel_leaves(object_select_perm(obj)).into_iter().filter_map(|t| match &rels.get(t.ident())?.repr {
            Repr::Composition(vc) => {
                let kind = vc.kind_col.as_ref().map(|k| format!(" AND {k} = {}", quote_literal(or(vc.kind_val.as_deref())))).unwrap_or_default();
                let place = match &vc.on {
                    Some(_) => format!("IN (SELECT {} FROM {} WHERE {} {place})", asked_by(&obj.table, vc, obj.pk()), obj.table, obj.pk()),
                    None => place.to_string(),
                };
                Some(format!("IN (SELECT {} FROM {} WHERE {} {place}{kind})", vc.parent_col, vc.table, vc.child_col))
            }
            _ => None,
        });
        std::iter::once(place.to_string()).chain(parents).collect()
    }

    fn lent_place(obj: &Object, place: &str, borrow: &ListedBorrow<'_>) -> String {
        let conds: Vec<String> = std::iter::once(format!("{} {place}", obj.pk())).chain(borrow.row_conds.iter().cloned()).collect();
        format!("IN (SELECT {} FROM {} WHERE {})", borrow.via.col, obj.table, conds.join(" AND "))
    }

    fn borrowed_rows(&self, obj: &Object) -> Vec<String> {
        let mut out = Vec::new();
        for chain in self.s.borrow_chains(obj) {
            let mut from = obj;
            let mut places = Self::composed_places(obj, OWN_ROW);
            for borrow in &chain {
                places = places.iter().flat_map(|place| Self::composed_places(borrow.object, &Self::lent_place(from, place, borrow))).collect();
                from = borrow.object;
            }
            let lent = self.s.permission_admissions(from);
            out.extend(places.iter().flat_map(|place| lent.iter().map(|a| self.conditional_row(from, place, a))));
        }
        let mut listed = BTreeSet::new();
        out.retain(|row| listed.insert(row.clone()));
        out
    }

    fn conditional_accessor_gen_fn(&self, obj: &Object, base: &str, above: Option<String>) -> GenFn {
        let id_t = self.s.id_type();
        let said = if self.names_are_sure(obj, &mut HashSet::new()) { "NULL" } else { "'{}'" };
        let mut branches = vec![format!(
            "SELECT b.source, b.principal_kind, b.principal_id, b.access, {said}::text[] AS via_claim_keys, {said}::text[] AS via_claim_values\n    FROM (\n{base}\n    ) b(source, principal_kind, principal_id, access)"
        )];
        let arms = self.s.admit_admissions(obj, &rels_of(obj));
        branches.extend(self.s.permission_admissions(obj).iter().chain(&arms).map(|a| self.conditional_row(obj, OWN_ROW, a)));
        branches.extend(self.borrowed_rows(obj));
        if object_select_perm(obj).is_some_and(|sel| self.leaves_some_unsaid(obj, &sel.tree, &rels_of(obj))) {
            branches.push(format!("SELECT 'unsaid'::text, NULL::text, NULL::{id_t}, 'read'::text, '{{}}'::text[], '{{}}'::text[]"));
        }
        branches.extend(above);
        GenFn {
            name: format!("{}_accessors_conditional", obj.table),
            params: vec![Param::id("p_id")],
            returns: format!("TABLE(source text, principal_kind text, principal_id {id_t}, access text, via_claim_keys text[], via_claim_values text[])"),
            raw_body: true,
            body: format!("  {}", branches.join("\n  UNION ALL\n  ")),
            execute: Execute::Grantable,
            ..Default::default()
        }
    }

    fn sel_leaves(sel: Option<&Perm>) -> Vec<&Term> {
        sel.map(|s| s.tree.leaves()).unwrap_or_default()
    }

    /// Whether the listing takes readers from the row a row is part of. It names nobody for a composition that only the brackets
    /// of a `some` ask.
    pub(crate) fn lists_through_a_composition(&self, obj: &Object) -> bool {
        !self.def_composition_accessor_branches(obj, object_select_perm(obj), &rels_of(obj)).is_empty()
    }

    fn def_composition_accessor_branches(&self, obj: &Object, sel: Option<&Perm>, rels: &Rels) -> Vec<String> {
        let mut out = Vec::new();
        for t in Self::sel_leaves(sel) {
            if t.ident().is_empty() {
                continue;
            }
            let Some(r) = rels.get(t.ident()) else { continue };
            if let Repr::Composition(vc) = &r.repr {
                out.push(composition_accessor_branch(obj, self.s.definer_schema(), vc));
            }
        }
        out
    }

    fn def_group_accessor_branches(&self, obj: &Object, sel: Option<&Perm>, rels: &Rels) -> Vec<String> {
        let mut out = Vec::new();
        for t in Self::sel_leaves(sel) {
            if t.ident().is_empty() {
                continue;
            }
            let Some(r) = rels.get(t.ident()) else { continue };
            if let Repr::Group(g) = &r.repr {
                let kind = r.types.first().map_or("", String::as_str);
                out.push(group_accessor_branch(&obj.table, obj.pk(), kind, g, &self.group_flat_name(obj, r, g)));
            }
        }
        out
    }

    fn def_closure_accessor_branches(obj: &Object, sel: Option<&Perm>, rels: &Rels) -> Vec<String> {
        let mut out = Vec::new();
        for t in Self::sel_leaves(sel) {
            if t.ident().is_empty() {
                continue;
            }
            let Some(r) = rels.get(t.ident()) else { continue };
            if let Repr::Closure(c) = &r.repr {
                let kind = r.types.first().map_or("", String::as_str);
                out.push(closure_accessor_branch(&obj.table, obj.pk(), kind, c));
            }
        }
        out
    }

    fn def_object_accessor_branches(&self, obj: &Object, sel: Option<&Perm>, rels: &Rels) -> Vec<String> {
        let mut out = Vec::new();
        for t in Self::sel_leaves(sel) {
            if t.ident().is_empty() {
                continue;
            }
            let Some(r) = rels.get(t.ident()) else { continue };
            if let Repr::Object(vo) = &r.repr
                && let Some(other) = self.s.object_by_name(&vo.object)
            {
                out.push(object_accessor_branch(&obj.table, obj.pk(), vo, &self.borrowed_accessors_fn(other), self.s.definer_schema()));
            }
        }
        out
    }

    fn def_owner_accessor_branches(&self, obj: &Object, sel: &Perm, rels: &Rels) -> Vec<String> {
        let mut out = Vec::new();
        let mut first = true;
        for t in sel.tree.leaves() {
            if t.ident().is_empty() {
                continue;
            }
            let Some(r) = rels.get(t.ident()).copied() else { continue };
            let Repr::Column(vc) = &r.repr else { continue };
            if self.s.transient_column(Some(r)).is_some() {
                continue;
            }
            let kind = r.types.first().map_or("", String::as_str);
            out.push(owner_accessor_branch(&obj.table, obj.pk(), kind, vc, first));
            first = false;
        }
        out
    }

    fn some_listing_sql(&self, obj: &Object, listing: &SomeListing<'_>, rels: &Rels, side: Side) -> R<String> {
        let scope = listing.scope;
        let named = self.accessor_tree_sql(obj, &listing.body, rels, side)?;
        Ok(format!(
            "SELECT a.* FROM ({named}) a(source, principal_kind, principal_id, access)\n    WHERE EXISTS (SELECT 1 FROM {} WHERE {} = p_id AND {})",
            obj.table,
            obj.pk(),
            some_row_sql(scope)
        ))
    }

    fn listed_some_branches(&self, obj: &Object, sel: Option<&Perm>, rels: &Rels) -> R<Vec<String>> {
        Self::sel_leaves(sel)
            .into_iter()
            .filter_map(|t| self.s.some_listing(t, rels))
            .map(|listing| self.some_listing_sql(obj, &listing, rels, Side::Listed))
            .collect()
    }

    fn accessor_branch_for_term(&self, obj: &Object, t: &Term, rels: &Rels, side: Side) -> R<String> {
        if let Some(listing) = self.s.some_listing(t, rels) {
            return self.some_listing_sql(obj, &listing, rels, side);
        }
        if t.builtin() == "claim" {
            return Err(format!(
                "term {} is a condition on the request, not a subject, so it cannot be a branch of an accessor union; a claim can only narrow a conjunction or widen a disjunct (which makes the object enumerate conditionally) — it cannot be negated or nested where neither applies",
                quote(&t.display())
            ));
        }
        if let Some(branch) = self.reach_accessor_branch(obj, t, rels) {
            return Ok(branch);
        }
        if t.ident().is_empty() {
            return Err(format!("term {} has no accessor branch (only owner/grant/group/closure/object relation leaves enumerate)", quote(&t.display())));
        }
        let name = grant_selector(t.ident(), rels).map_or(t.ident(), |(rn, _)| rn);
        let Some(r) = rels.get(name).copied() else {
            return Err(format!("term {} names no relation the accessor enumerator can reverse", quote(t.ident())));
        };
        let kind = r.types.first().map_or("", String::as_str);
        match &r.repr {
            Repr::Column(vc) => Ok(owner_accessor_branch(&obj.table, obj.pk(), kind, vc, false)),
            Repr::Grant(vg) => {
                let row =
                    t.asked_on().map(|_| format!("(SELECT {} FROM {table} WHERE {table}.{} = p_id)", grants_asked_of(obj, t), obj.pk(), table = obj.table));
                Ok(grant_accessor_branch(vg, row.as_deref().unwrap_or("p_id")))
            }
            Repr::Group(g) => Ok(group_accessor_branch(&obj.table, obj.pk(), kind, g, &self.group_flat_name(obj, r, g))),
            Repr::Closure(c) => {
                if let Some(other) = &c.from_column {
                    return Err(format!(
                        "relation {} compares the row's {} with its {} in the closure, which names no principal to enumerate",
                        quote(name),
                        quote(&c.col),
                        quote(other)
                    ));
                }
                if let Some(claim) = &c.claim {
                    return Err(format!("relation {} is confined by the caller's {} claim, which names no principal to enumerate", quote(name), quote(claim)));
                }
                Ok(closure_accessor_branch(&obj.table, obj.pk(), kind, c))
            }
            Repr::Object(vo) => {
                let (ok, reason) = self.via_object_covered(vo, &mut HashSet::new());
                if !ok {
                    return Err(format!("relation {} borrows {}, not soundly enumerable ({})", quote(name), vo.borrowed(), reason));
                }
                let Some(other) = self.s.object_by_name(&vo.object) else {
                    return Err(format!("relation {} borrows unknown object {}", quote(name), quote(&vo.object)));
                };
                if side == Side::Barred && self.permission_lists_conditionally(other) {
                    return Ok(self.lists_nobody());
                }
                Ok(object_accessor_branch(&obj.table, obj.pk(), vo, &self.borrowed_accessors_fn(other), self.s.definer_schema()))
            }
            other => {
                Err(format!("relation {} ({}) has no accessor branch (only owner/grant/group/closure/object leaves compose)", quote(name), go_type_name(other)))
            }
        }
    }

    fn lists_nobody(&self) -> String {
        format!("SELECT NULL::text AS source, NULL::text AS principal_kind, NULL::{} AS principal_id, NULL::text AS access WHERE false", self.s.id_type())
    }

    fn names_holders(&self, obj: &Object, n: &PermNode) -> bool {
        n.term().is_some_and(|t| t.builtin() == "holds" && self.holds_accessor_branch(obj, t.holds_perm()).is_some())
    }

    fn accessor_tree_sql(&self, obj: &Object, n: &PermNode, rels: &Rels, side: Side) -> R<String> {
        if n.is_nil() {
            return Err("empty permission tree".into());
        }
        match n {
            PermNode::Leaf(t) => self.accessor_branch_for_term(obj, t, rels, side),
            PermNode::Or(kids) => {
                let parts = kids
                    .iter()
                    .filter(|k| {
                        (side == Side::Listed && self.names_holders(obj, k))
                            || !(self.s.is_conditional_leaf(obj, k, rels)
                                || self.s.conditional_conjunction(obj, k, rels).is_some()
                                || is_composition_leaf(k, rels))
                    })
                    .map(|k| self.accessor_tree_sql(obj, k, rels, side).map(|sql| format!("({sql})")))
                    .collect::<R<Vec<String>>>()?;
                if parts.is_empty() {
                    return Ok(self.lists_nobody());
                }
                Ok(parts.join("\n  UNION ALL\n  "))
            }
            PermNode::And(_) => self.accessor_and_sql(obj, n, rels, side),
            PermNode::Not(_) => Err(format!("permission node {} is not enumerable", quote("not"))),
        }
    }

    fn accessor_and_sql(&self, obj: &Object, n: &PermNode, rels: &Rels, side: Side) -> R<String> {
        let PermNode::And(kids) = n else { unreachable!() };
        let mut positives: Vec<&PermNode> = Vec::new();
        let mut negatives: Vec<&PermNode> = Vec::new();
        let mut rows: Vec<String> = Vec::new();
        let mut holds: Vec<&str> = Vec::new();
        for k in kids {
            match classify_and_kid(k) {
                AndKid::Positive(p) => positives.push(p),
                AndKid::Negative(ng) => negatives.push(ng),
                AndKid::Row(cond) => rows.push(cond),
                AndKid::Holds(perm) => holds.push(perm),
                AndKid::Request => {}
            }
        }
        if side == Side::Barred && kids.iter().any(turns_on_a_claim) {
            return Ok(self.lists_nobody());
        }
        if positives.is_empty() {
            if kids.iter().any(|k| on_the_request(k) && k.leaves().len() > 1) {
                return Ok(self.lists_nobody());
            }
            let narrowing = narrowing_names(kids);
            if !narrowing.is_empty() {
                return Err(format!("a conjunction of only narrowing terms ({narrowing}) leaves no relational term to enumerate"));
            }
            return Err("a conjunction needs a positive relational term to enumerate".into());
        }
        let (open, sure): (Vec<&PermNode>, Vec<&PermNode>) = positives.into_iter().partition(|p| side == Side::Listed && self.met_by_the_request(obj, p, rels));
        let mut filters = Vec::new();
        if !rows.is_empty() {
            filters.push(on_the_row(obj, &rows.join(" AND ")));
        }
        filters.extend(holds.into_iter().filter_map(|perm| self.holds_filter(obj, perm, side)));
        let barred = negatives.iter().map(|ng| Ok(not_among(&self.accessor_tree_sql(obj, ng, rels, side.under_not())?))).collect::<R<Vec<String>>>()?;
        if sure.is_empty() {
            filters.extend(barred);
            return self.named_by_open_sides(obj, &open, rels, &filters);
        }
        let base = self.accessor_tree_sql(obj, sure[0], rels, side)?;
        for p in &sure[1..] {
            filters.push(among(&self.accessor_tree_sql(obj, p, rels, side)?));
        }
        filters.extend(barred);
        Ok(kept_where(&base, &filters))
    }

    /// Whom conjuncts name when each of them also lets in callers it names nobody for. Somebody one of them names passes
    /// another that names them too, or that lets in everybody on the row as it is.
    fn named_by_open_sides(&self, obj: &Object, sides: &[&PermNode], rels: &Rels, filters: &[String]) -> R<String> {
        let named = sides.iter().map(|p| self.accessor_tree_sql(obj, p, rels, Side::Listed)).collect::<R<Vec<String>>>()?;
        let opens: Vec<Option<String>> = sides.iter().map(|p| lets_in_everybody(p)).collect();
        let listed = |i: usize| {
            let passed = (0..sides.len()).filter(|j| *j != i).map(|j| {
                let too = among(&named[j]);
                opens[j].as_ref().map_or_else(|| too.clone(), |open| format!("({too} OR {})", on_the_row(obj, &format!("({open})"))))
            });
            kept_where(&named[i], &filters.iter().cloned().chain(passed).collect::<Vec<_>>())
        };
        let lent = (1..sides.len()).filter(|i| opens.iter().enumerate().any(|(j, open)| j != *i && open.is_some()));
        let lists: Vec<String> = std::iter::once(0).chain(lent).map(listed).collect();
        Ok(if lists.len() == 1 { lists.concat() } else { lists.iter().map(|sql| format!("({sql})")).collect::<Vec<_>>().join("\n  UNION ALL\n  ") })
    }

    /// Whether a union beside other conjuncts has a branch no principal is named by, so whom the others name passes it unnamed.
    fn met_by_the_request(&self, obj: &Object, n: &PermNode, rels: &Rels) -> bool {
        let PermNode::Or(kids) = n else { return false };
        self.names_nobody(obj, n, &mut HashSet::new())
            || kids.iter().any(|k| {
                self.names_nobody(obj, k, &mut HashSet::new())
                    || self.s.is_conditional_leaf(obj, k, rels)
                    || self.s.conditional_conjunction(obj, k, rels).is_some()
                    || is_composition_leaf(k, rels)
            })
    }

    /// Whether a conjunction whose every side lets in callers unnamed has a part that no name and no conditional row stands for.
    fn leaves_some_unsaid(&self, obj: &Object, n: &PermNode, rels: &Rels) -> bool {
        let kids = match n {
            PermNode::And(kids) => kids,
            PermNode::Or(kids) => return kids.iter().any(|k| self.leaves_some_unsaid(obj, k, rels)),
            PermNode::Leaf(_) | PermNode::Not(_) => return false,
        };
        let sides: Vec<&PermNode> = kids.iter().filter(|k| matches!(classify_and_kid(k), AndKid::Positive(_))).collect();
        let unsaid = |k: &PermNode| {
            !takes_a_borrows_rows(k, rels)
                && self.names_nobody(obj, k, &mut HashSet::new())
                && lets_in_everybody(k).is_none()
                && self.s.adding_conditional_terms(obj, k, rels).is_empty()
        };
        let all_open = sides.len() > 1 && sides.iter().all(|p| self.met_by_the_request(obj, p, rels));
        all_open && sides.iter().any(|p| matches!(p, PermNode::Or(arms) if arms.iter().any(unsaid)))
            || kids.iter().any(|k| self.leaves_some_unsaid(obj, k, rels))
    }

    /// Whether everybody the listing of `obj` names reads the row whatever else their request says. Where that turns on a
    /// claim, an exclusion or a rule the listing doesn't ask, a name in it is one to ask the rules about.
    fn names_are_sure<'t>(&'t self, obj: &'t Object, seen: &mut HashSet<&'t str>) -> bool {
        let Some(sel) = object_select_perm(obj) else { return true };
        if !seen.insert(obj.name.as_str()) || obj.require_for(&sel.verb).is_some() {
            return false;
        }
        let sure = self.sure_of_whom(obj, &sel.tree, false, seen);
        seen.remove(obj.name.as_str());
        sure
    }

    /// Whether whom `n` names is let in by being named. `beside` says that another conjunct stands with it, so a condition in
    /// it narrows whom that one names.
    fn sure_of_whom<'t>(&'t self, obj: &'t Object, n: &PermNode, beside: bool, seen: &mut HashSet<&'t str>) -> bool {
        if row_condition(n).is_some() {
            return true;
        }
        match n {
            PermNode::Or(kids) => kids.iter().all(|k| self.sure_of_whom(obj, k, beside, seen)),
            PermNode::And(kids) => kids.iter().all(|k| self.sure_of_whom(obj, k, true, seen)),
            PermNode::Not(k) => matches!(k.term(), Some(t) if t.builtin().is_empty()) && self.sure_of_whom(obj, k, true, seen),
            PermNode::Leaf(t) if t.builtin().is_empty() && t.walk_verb().is_empty() => {
                let rels = rels_of(obj);
                let name = grant_selector(t.ident(), &rels).map_or(t.ident(), |(relation, _)| relation);
                match rels.get(name).map(|r| &r.repr) {
                    Some(Repr::Column(_) | Repr::Grant(_) | Repr::Group(_) | Repr::Closure(_)) => true,
                    Some(Repr::Object(via)) => self.s.object_by_name(&via.object).is_some_and(|other| self.names_are_sure(other, seen)),
                    _ => false,
                }
            }
            PermNode::Leaf(t) if matches!(t.builtin(), "within" | "scoped") => true,
            PermNode::Leaf(t) => !beside && (matches!(t.builtin(), "claim" | "kind" | "public" | "app_scope") || t.mode_col().is_some()),
        }
    }

    /// Whether no part of a permission names a principal: each is a test of the request or of the row, or borrows a permission
    /// made of nothing else. It decides which rows a caller reads and never who the caller is, so it can't be listed.
    fn names_nobody<'t>(&'t self, obj: &'t Object, n: &PermNode, seen: &mut HashSet<(&'t str, &'t str)>) -> bool {
        match n {
            PermNode::Not(k) => self.names_nobody(obj, k, seen),
            PermNode::And(kids) | PermNode::Or(kids) => !kids.is_empty() && kids.iter().all(|k| self.names_nobody(obj, k, seen)),
            PermNode::Leaf(t) if on_the_request(n) || t.builtin() == "row" => true,
            PermNode::Leaf(t) => {
                let borrowed = rels_of(obj).get(t.ident()).filter(|_| t.walk_verb().is_empty()).and_then(|r| match &r.repr {
                    Repr::Object(vo) if vo.admits.is_none() => self.s.object_by_name(&vo.object).map(|other| (other, vo.verb.as_str())),
                    _ => None,
                });
                let Some((other, pm)) = borrowed.and_then(|(other, verb)| Some((other, other.perms.iter().find(|pm| pm.verb == verb && pm.has_layer("rls"))?)))
                else {
                    return false;
                };
                seen.insert((other.name.as_str(), pm.verb.as_str())) && {
                    let nobody = self.names_nobody(other, &pm.tree, seen);
                    seen.remove(&(other.name.as_str(), pm.verb.as_str()));
                    nobody
                }
            }
        }
    }

    fn holds_filter(&self, obj: &Object, perm: &str, side: Side) -> Option<String> {
        let rs = self.s.holds_role_store(perm).ok().filter(|rs| rs.held_claim.is_none() || side == Side::Barred)?;
        let kind = rs.kind_val.as_deref()?;
        self.s.subject_by_name(kind).filter(|sub| sub.identifies() == self.s.admin_identify())?;
        let held = self.holds_accessor_branch(obj, perm)?;
        Some(format!(
            "(a.principal_kind IS DISTINCT FROM {} OR (a.principal_kind, a.principal_id) IN (SELECT b.principal_kind, b.principal_id FROM ({held}) b(source, principal_kind, principal_id, access)))",
            quote_literal(kind)
        ))
    }

    fn reach_accessor_branch(&self, obj: &Object, t: &Term, rels: &Rels) -> Option<String> {
        match t.builtin() {
            "holds" => self.holds_accessor_branch(obj, t.holds_perm()),
            "session" => self.role_relation_branch(obj, rels.get(t.session_rel())?),
            "" if t.walk_verb().is_empty() => rels.get(t.ident()).filter(|r| matches!(r.repr, Repr::Role)).and_then(|r| self.role_relation_branch(obj, r)),
            _ => None,
        }
    }

    fn role_relation_branch(&self, obj: &Object, r: &Relation) -> Option<String> {
        let rs = self.s.default_role_store()?;
        let level = match r.types.first().and_then(|t| self.s.subject_by_name(t)) {
            Some(st) if self.s.is_platform_role_subject(st) => st.anchor(),
            _ => leaf(obj),
        };
        let preset_levels = self.s.preset_level_map();
        let presets = preset_levels.get(level).filter(|p| !p.is_empty())?;
        Some(self.role_enum_sql(obj, rs, level, Some(presets), "role", "read"))
    }

    fn holds_accessor_branch(&self, obj: &Object, perm: &str) -> Option<String> {
        let rs = self.s.holds_role_store(perm).ok()?;
        rs.perms_col.as_deref()?;
        let chain = topology::chain(self.s).unwrap_or_default();
        let plane_depth = self.s.rolestore_plane_depth(rs);
        let mut on = kind_cond(rs, "ra.");
        for (i, (l, col)) in chain.iter().filter(|l| !l.is_virtual).zip(&rs.scope_cols).enumerate() {
            if i < plane_depth && contains(&obj.scoped, &l.name) {
                on.push(format!("(ra.{col} IS NULL OR ra.{col} = e.{})", self.s.scope_col(obj, &l.name)));
            } else {
                on.push(format!("ra.{col} IS NULL"));
            }
        }
        on.extend(revoked_cond(rs, "ra."));
        let held = match self.s.rolestore_vocab(rs) {
            Ok(v) if !v.implications.is_empty() => {
                format!("{}::text[] && {}.{}({})", self.role_permissions(rs, "ro"), self.s.definer_schema(), self.s.perm_implied_by_fn(rs), quote_literal(perm))
            }
            _ => format!("{} = ANY({})", quote_literal(perm), self.role_permissions(rs, "ro")),
        };
        let held = role_in_force(rs, "ro").into_iter().chain([held]).collect::<Vec<_>>().join(" AND ");
        Some(format!(
            "SELECT 'holds'::text AS source, {}::text AS principal_kind, ra.{} AS principal_id, 'read'::text AS access\n    FROM {} e JOIN {} ra ON {}\n    JOIN {} ro ON ro.{} = ra.{}\n    WHERE e.{} = p_id AND {}",
            quote_literal(or(rs.kind_val.as_deref())),
            or(rs.subject_col.as_deref()),
            obj.table,
            or(rs.assignments.as_deref()),
            on.join(" AND "),
            or(rs.roles_table.as_deref()),
            or(rs.roles_id.as_deref()),
            or(rs.role_col.as_deref()),
            obj.pk(),
            held
        ))
    }

    fn role_accessor_branch(&self, obj: &Object, admin_excl: &str) -> Option<String> {
        let rs = self.s.default_role_store()?;
        if !self.s.select_uses_app_scope(obj) {
            return None;
        }
        let n = obj.scoped.len().min(rs.scope_cols.len());
        let mut scope_conds = Vec::new();
        for (i, lvl) in obj.scoped.iter().enumerate() {
            if i >= rs.scope_cols.len() {
                break;
            }
            let rs_col = &rs.scope_cols[i];
            let row_col = self.s.scope_col(obj, lvl);
            if i + 1 == n {
                scope_conds.push(format!("(ra.{rs_col} IS NULL OR ra.{rs_col} = r.{row_col})"));
            } else {
                scope_conds.push(format!("ra.{rs_col} = r.{row_col}"));
            }
        }
        let mut where_ = vec![format!("r.{} = p_id", obj.pk())];
        if !admin_excl.is_empty() {
            where_.push(admin_excl.to_string());
        }
        let mut on = kind_cond(rs, "ra.");
        on.extend(revoked_cond(rs, "ra."));
        on.extend(scope_conds);
        Some(format!(
            "SELECT 'role'::text, {}::text, ra.{}, 'read'::text\n    FROM {} r\n    JOIN {} ra ON {}\n    WHERE {}",
            quote_literal(or(rs.kind_val.as_deref())),
            or(rs.subject_col.as_deref()),
            obj.table,
            or(rs.assignments.as_deref()),
            on.join(" AND "),
            where_.join(" AND ")
        ))
    }

    fn structural_accessor_definer(&self, obj: &Object) -> R<Option<GenFn>> {
        let Some(rs) = self.s.default_role_store() else { return Ok(None) };
        let Some(sel) = object_select_perm(obj) else { return Ok(None) };
        let rels = rels_of(obj);
        let preset_levels = self.s.preset_level_map();
        let mut branches = Vec::new();
        for t in sel.tree.leaves() {
            branches.extend(self.structural_term_enum(obj, t, &rels, rs, &preset_levels)?);
        }
        for g in &self.s.grants {
            branches.extend(self.s.enumerated_grants(obj, g).into_iter().map(|e| self.grant_enum_sql(obj, e)));
        }
        if branches.is_empty() {
            return Ok(None);
        }
        let id_t = self.s.id_type();
        Ok(Some(GenFn {
            name: format!("{}_accessors", obj.table),
            params: vec![Param::id("p_id")],
            returns: format!("TABLE(source text, principal_kind text, principal_id {id_t}, access text)"),
            raw_body: true,
            body: format!("  {}", branches.join("\n  UNION\n  ")),
            execute: Execute::Grantable,
            ..Default::default()
        }))
    }

    fn structural_term_enum(&self, obj: &Object, t: &Term, rels: &Rels, rs: &RoleStore, preset_levels: &HashMap<String, Vec<String>>) -> R<Vec<String>> {
        if !t.walk_verb().is_empty() {
            let Some(parent) = rels.get(t.ident()) else {
                return Err(format!("structural accessors: walk references unknown relation {}", quote(t.ident())));
            };
            let lvl = &parent.types[0];
            return Ok(vec![self.role_enum_sql(obj, rs, lvl, preset_levels.get(lvl), "role", "read")]);
        }
        if !t.builtin().is_empty() {
            return Ok(Vec::new());
        }
        let Some(r) = rels.get(t.ident()) else { return Ok(Vec::new()) };
        match &r.repr {
            Repr::Role => {
                if let Some(first) = r.types.first()
                    && let Some(st) = self.s.subject_by_name(first)
                    && self.s.is_platform_role_subject(st)
                {
                    return Ok(vec![self.role_enum_sql(obj, rs, st.anchor(), preset_levels.get(st.anchor()), &st.name, "write")]);
                }
                let obj_level = leaf(obj);
                Ok(vec![self.role_enum_sql(obj, rs, obj_level, preset_levels.get(obj_level), "role", "read")])
            }
            Repr::MemberIn(mi) => Ok(vec![self.memberin_enum_sql(obj, rs, &mi.level)]),
            _ => Ok(Vec::new()),
        }
    }

    fn role_enum_sql(&self, obj: &Object, rs: &RoleStore, level: &str, presets: Option<&Vec<String>>, source: &str, access: &str) -> String {
        let chain = topology::chain(self.s).unwrap_or_default();
        let non_virtual: Vec<&str> = chain.iter().filter(|l| !l.is_virtual).map(|l| l.name.as_str()).collect();
        let on_path: HashSet<String> = topology::ancestor_path(self.s, level).map(|p| p.into_iter().map(|l| l.name.clone()).collect()).unwrap_or_default();
        let mut conds = Vec::new();
        for (i, lvl) in non_virtual.iter().enumerate() {
            if i >= rs.scope_cols.len() {
                break;
            }
            let ra_col = &rs.scope_cols[i];
            if on_path.contains(*lvl) {
                conds.push(format!("ra.{} = e.{}", ra_col, self.s.scope_col(obj, lvl)));
            } else {
                conds.push(format!("ra.{ra_col} IS NULL"));
            }
        }
        let mut join = String::new();
        let mut role = role_in_force(rs, "rr");
        if let Some(presets) = presets.filter(|p| !p.is_empty()) {
            let mut ks = presets.clone();
            ks.sort();
            let q: Vec<String> = ks.iter().map(|p| quote_literal(p)).collect();
            let name = if rs.forms.is_empty() { format!("rr.{}", or(rs.key_col.as_deref())) } else { self.role_name(rs, "rr") };
            role.push(format!("{name} IN ({})", q.join(", ")));
        }
        if !role.is_empty() {
            join = format!(
                " JOIN {} rr ON rr.{} = ra.{} AND {}",
                or(rs.roles_table.as_deref()),
                or(rs.roles_id.as_deref()),
                or(rs.role_col.as_deref()),
                role.join(" AND ")
            );
        }
        let mut on = kind_cond(rs, "ra.");
        on.extend(revoked_cond(rs, "ra."));
        on.extend(conds);
        format!(
            "SELECT {}::text AS source, {}::text AS principal_kind, ra.{} AS principal_id, {}::text AS access\n    FROM {} e JOIN {} ra ON {}{}\n    WHERE e.{} = p_id",
            quote_literal(source),
            quote_literal(or(rs.kind_val.as_deref())),
            or(rs.subject_col.as_deref()),
            quote_literal(access),
            obj.table,
            or(rs.assignments.as_deref()),
            on.join(" AND "),
            join,
            obj.pk()
        )
    }

    fn memberin_enum_sql(&self, obj: &Object, rs: &RoleStore, level: &str) -> String {
        let mut on = kind_cond(rs, "ra.");
        on.extend(revoked_cond(rs, "ra."));
        on.push(format!("ra.{} = e.{}", self.scope_col_for_level(rs, level), self.s.scope_col(obj, level)));
        format!(
            "SELECT 'role'::text, {}::text, ra.{}, 'read'::text\n    FROM {} e JOIN {} ra ON {}\n    WHERE e.{} = p_id",
            quote_literal(or(rs.kind_val.as_deref())),
            or(rs.subject_col.as_deref()),
            obj.table,
            or(rs.assignments.as_deref()),
            on.join(" AND "),
            obj.pk()
        )
    }

    fn grant_enum_sql(&self, obj: &Object, g: &Grant) -> String {
        let mut conds = vec![format!("ig.{} = e.{}", g.level_col(), self.s.scope_col(obj, &g.level))];
        if let Some(a) = &g.active_col {
            conds.push(format!("ig.{a} IS NULL"));
        }
        if let Some(e) = &g.expires_col {
            conds.push(format!("ig.{e} > now()"));
        }
        let kind = match self.s.default_role_store() {
            Some(rs) => or(rs.kind_val.as_deref()).to_string(),
            None => g.name.clone(),
        };
        format!(
            "SELECT {}::text, {}::text, ig.{}, {}::text\n    FROM {} e JOIN {} ig ON {}\n    WHERE e.{} = p_id",
            quote_literal(&g.name),
            quote_literal(&kind),
            g.grantee_col(),
            quote_literal(grant_access(g)),
            obj.table,
            g.table(),
            conds.join(" AND "),
            obj.pk()
        )
    }

    fn kernel_definer(&self, obj: &Object) -> R<GenFn> {
        let mut owner_vc: Option<&ViaColumn> = None;
        for r in &obj.relations {
            if r.name == "owner"
                && let Repr::Column(vc) = &r.repr
            {
                owner_vc = Some(vc);
            }
        }
        let Some(vc) = owner_vc else {
            return Err(format!("object {} has a @kernel perm but no owner column", quote(&obj.name)));
        };
        let principal = self.s.owner_principal_name(obj);
        let mut owner_match = format!("r.{} = p_{}_id", vc.column, principal);
        if let Some(d) = &vc.discrim_col {
            owner_match = format!("{owner_match} AND r.{d} = {}", quote_literal(or(vc.discrim_val.as_deref())));
        }
        let body = format!("EXISTS (SELECT 1 FROM {} r WHERE r.{} = p_{}_id AND {})", obj.table, obj.pk(), obj.name, owner_match);
        Ok(GenFn {
            name: format!("{}_can_access_{}", principal, obj.name),
            params: vec![Param::id(format!("p_{principal}_id")), Param::id(format!("p_{}_id", obj.name)), Param::typed("p_access", "text")],
            principal: Some(format!("p_{principal}_id")),
            principal_claims: self.identities_of(std::slice::from_ref(&principal)),
            body,
            ..Default::default()
        })
    }

    fn scope_col_for_level(&self, rs: &RoleStore, level: &str) -> String {
        let chain = topology::chain(self.s).unwrap_or_default();
        chain
            .iter()
            .filter(|l| !l.is_virtual)
            .position(|l| l.name == level)
            .and_then(|i| rs.scope_cols.get(i).cloned())
            .unwrap_or_else(|| format!("{level}_id"))
    }

    fn def_emit_probes(&self, out: &mut Vec<GenFn>) -> R<()> {
        let mut seen: HashSet<String> = out.iter().map(|f| f.name.clone()).collect();
        for (obj, probe) in self.s.objects.iter().flat_map(|o| o.probes.iter().map(move |p| (o, p))) {
            if !seen.insert(probe.name.clone()) {
                return Err(format!("probe {} collides with a generated function", quote(&probe.name)));
            }
            let contained = self.rls_containment_block(obj, leaf(obj), &BTreeMap::new(), "select")?;
            if contained.is_empty() {
                return Err(format!(
                    "probe {}: object {} has no containment, so the probe would answer for every row of {}",
                    quote(&probe.name),
                    quote(&obj.name),
                    obj.table
                ));
            }
            let mut conds = vec![format!("({contained})")];
            conds.extend(probe.params.iter().map(|p| format!("{} = {}.{}", p.column, probe.name, p.name())));
            let matching = format!("FROM {} WHERE {}", obj.table, conds.join(" AND "));
            let (returns, body) = match probe.answer {
                ProbeAnswer::Exists => (String::new(), format!("EXISTS (SELECT 1 {matching})")),
                ProbeAnswer::Count => ("bigint".to_string(), format!("count(*) {matching}")),
                ProbeAnswer::Key => (self.s.id_type().to_string(), format!("{pk} {matching} ORDER BY {pk} LIMIT 1", pk = obj.pk())),
            };
            out.push(GenFn {
                name: probe.name.clone(),
                params: probe.params.iter().map(|p| Param::typed(p.name(), p.ty.clone())).collect(),
                strict: !probe.params.is_empty(),
                returns,
                body,
                ..Default::default()
            });
        }
        Ok(())
    }

    fn def_emit_projections(&self, out: &mut Vec<GenFn>, virt: &Virtual) -> R<()> {
        let stops = Stops::new(self.s);
        let mut seen: HashSet<String> = out.iter().map(|f| f.name.clone()).collect();
        for (obj, p) in self.s.objects.iter().flat_map(|o| o.projections.iter().map(move |p| (o, p))) {
            if !seen.insert(p.name.clone()) {
                return Err(format!("projection {} collides with a generated function", quote(&p.name)));
            }
            let borrowed = p.through().and_then(|through| match (&obj.relations.iter().find(|r| r.name == through.relation)?.repr, &through.taken) {
                (Repr::Object(vo), Taken::Window { by }) => Some((through.backwards(&p.name), vo, by)),
                _ => None,
            });
            if let Some((back, vo, by)) = borrowed {
                let free = seen.insert(back.clone()).then_some(());
                free.ok_or_else(|| format!("projection {}: {} collides with a generated function", quote(&p.name), quote(&back)))?;
                self.def_emit_borrowed_window(out, (obj, p), (vo, by), virt)?;
                seen.extend(out.iter().map(|f| f.name.clone()));
                continue;
            }
            if let Some(through) = p.through() {
                let made = self.through_fns(obj, p, through, &self.matched_by_the_values(obj, p), virt)?;
                let taken = made.iter().skip(1).find(|f| !seen.insert(f.name.clone()));
                taken.map_or(Ok(()), |f| Err(format!("projection {}: {} collides with a generated function", quote(&p.name), quote(&f.name))))?;
                out.extend(made);
                continue;
            }
            let rules = RulesBeside::default();
            let judge = if p.one_plan { self.borrowing_beside_a_kept_plan(&rules) } else { self.borrowing_beside(&rules) };
            let pred = stops.before_calls(&judge, &judge.admit_arm_predicate(obj, &p.admit(), "select", self.s.owner_subject(leaf(obj)), virt)?);
            let pred = if p.one_plan {
                WalkedFromTheClaims::over(self.s, &rules).listed(&pred)
            } else if obj.pk_cols.is_empty() {
                OwnKey::of(obj).looked_up(&pred)
            } else {
                pred
            };
            let returned: Vec<String> = p.columns.iter().map(|c| format!("{} {}", c.name.as_deref().unwrap_or(&c.column), c.ty)).collect();
            let selected: Vec<String> = p.columns.iter().map(|c| format!("{}.{}::{}", obj.table, c.column, c.ty)).collect();
            let matched = self.matched_by_the_values(obj, p);
            let admitted = if matched.is_empty() { pred } else { format!("{} AND ({pred})", matched.join(" AND ")) };
            let query = rules.before(&format!("SELECT {} FROM {} WHERE {admitted}", selected.join(", "), obj.table));
            let (language, body) = match p.one_plan {
                true if one_plan::reads_a_claim_for_each_row(&query) => {
                    return Err(format!(
                        "projection {} keeps one plan, but its rule reads a claim for each row, so the plan kept would be the first caller's: leave the words out",
                        quote(&p.name)
                    ));
                }
                true => (Language::Plpgsql, format!("#variable_conflict use_column\nBEGIN\n  RETURN QUERY {query};\nEND")),
                false => (Language::Sql, format!("  {query};")),
            };
            out.push(GenFn {
                name: p.name.clone(),
                params: p.given.iter().map(|g| Param::typed(g.parameter(), g.ty.clone())).collect(),
                returns: format!("TABLE({})", returned.join(", ")),
                raw_body: true,
                body,
                language,
                ..Default::default()
            });
        }
        Ok(())
    }

    fn matched_by_the_values(&self, obj: &Object, p: &demesne_syntax::Projection) -> Vec<String> {
        p.matching.iter().filter_map(|m| self.matched_by(obj, p, m)).collect()
    }

    fn matched_by(&self, obj: &Object, p: &demesne_syntax::Projection, m: &Matching) -> Option<String> {
        let table = &obj.table;
        let value = |name: &str| p.given.iter().find(|g| g.name == name).map(demesne_syntax::GivenValue::parameter);
        match m {
            Matching::Equals { col, value: v } => value(v).map(|v| format!("{table}.{col} = {v}")),
            Matching::Compares { col, by, value: v } => value(v).map(|v| format!("{table}.{col} {} {v}", by.sign())),
            Matching::Holds { col, value: v } => value(v).map(|v| format!("{table}.{col} @> ARRAY[{v}]")),
            Matching::External { func, args } => {
                let args: Vec<String> = args.iter().map(|a| value(a).unwrap_or_else(|| format!("{table}.{a}"))).collect();
                Some(format!("{}.{func}({})", self.s.definer_schema(), args.join(", ")))
            }
            Matching::Starts { col, value: v, language } => {
                let language = match language {
                    TextLanguage::Given(name) => value(name)?,
                    TextLanguage::Named(name) => quote_literal(name),
                    _ => return None,
                };
                Some(format!("{table}.{col} @@ to_tsquery({language}::regconfig, {})", words_beginning(&value(v)?)))
            }
            Matching::Near { col, value: v } => {
                let trigrams = self.s.extensions.iter().find(|e| e.name == "pg_trgm")?.schema();
                Some(format!("{table}.{col} OPERATOR({trigrams}.%>) {}", value(v)?))
            }
            Matching::Any(tests) => {
                let tests: Vec<String> = tests.iter().filter_map(|t| self.matched_by(obj, p, t)).collect();
                Some(format!("({})", tests.join(" OR ")))
            }
            _ => None,
        }
    }

    fn def_emit_point_checks(&self, out: &mut Vec<GenFn>, virt: &Virtual) -> R<()> {
        let mut seen: HashSet<String> = out.iter().map(|f| f.name.clone()).collect();
        for (obj, c) in self.s.objects.iter().flat_map(|o| o.point_checks.iter().map(move |c| (o, c))) {
            if !seen.insert(c.name.clone()) {
                return Err(format!("check {} collides with a generated function", quote(&c.name)));
            }
            let [key] = c.params.as_slice() else {
                return Err(format!("check {} takes one argument, the key {}", quote(&c.name), quote(obj.pk())));
            };
            let call = self.per_call();
            let pred = call.object_verb_predicate_for(obj, &c.verb, c.op.as_deref().unwrap_or(""), virt)?;
            let conds = [format!("{}.{} = $1", obj.table, obj.pk()), format!("({pred})")];
            out.push(GenFn {
                name: c.name.clone(),
                params: vec![Param::typed(key.name(), key.ty.clone())],
                strict: true,
                body: call.call_body(&grant_edge_exists(&obj.table, &conds), None),
                ..Default::default()
            });
        }
        Ok(())
    }

    fn def_emit_markers(&self, out: &mut Vec<GenFn>) -> R<()> {
        let mut seen: HashSet<String> = out.iter().map(|f| f.name.clone()).collect();
        for (obj, m) in self.s.objects.iter().flat_map(|o| o.markers.iter().map(move |m| (o, m))) {
            let name = Self::marker_fn(obj, m);
            if !seen.insert(name.clone()) {
                return Err(format!("object {}: marker {} collides with the generated function {}", quote(&obj.name), quote(&m.col), quote(&name)));
            }
            let (t, pk, col) = (&obj.table, obj.pk(), &m.col);
            let hold = self.marker_hold(obj, m)?;
            let mut body = format!(
                "p_claim IS NOT DISTINCT FROM {} AND EXISTS (SELECT 1 FROM {t} m WHERE m.{pk} = p_container AND ({hold}) AND (m.{col} IS NULL OR m.{col}::text = p_claim))",
                self.claim(&m.claim)
            );
            if let Some(clause) = self.marker_closure_clause(obj, m)? {
                body.push_str(&clause);
            }
            out.push(GenFn { name, params: vec![Param::id("p_container"), Param::typed("p_claim", "text")], body, ..Default::default() });
        }
        Ok(())
    }

    fn marker_closure_clause(&self, obj: &Object, m: &demesne_syntax::Marker) -> R<Option<String>> {
        let Some((kind, c)) = m.closure.as_ref().and_then(|k| self.s.closure_by_table(k.table()).map(|c| (k, c))) else { return Ok(None) };
        let (t, pk, col) = (&obj.table, obj.pk(), &m.col);
        let (clo, anc, desc) = (&c.table, &c.ancestor_col, &c.descendant_col);
        Ok(Some(match kind {
            MarkerClosure::Every(_) => format!(
                " AND NOT EXISTS (SELECT 1 FROM {clo} c JOIN {t} m ON m.{pk} = c.{anc} WHERE c.{desc} = p_container AND m.{col} IS NOT NULL AND m.{col}::text IS DISTINCT FROM p_claim)"
            ),
            MarkerClosure::Nearest(_) => {
                let depth = c.depth_col.as_deref().ok_or_else(|| {
                    format!(
                        "object {}: marker {} reads closure {} through its nearest marked container, which declares no `depth`",
                        quote(&obj.name),
                        quote(col),
                        quote(clo)
                    )
                })?;
                let marked = obj
                    .markers
                    .iter()
                    .filter(|n| matches!(n.closure, Some(MarkerClosure::Nearest(_))))
                    .map(|n| format!("m.{} IS NOT NULL", n.col))
                    .collect::<Vec<_>>()
                    .join(" OR ");
                format!(
                    " AND NOT EXISTS (SELECT 1 FROM (SELECT m.{col} AS v FROM {clo} c JOIN {t} m ON m.{pk} = c.{anc} WHERE c.{desc} = p_container AND ({marked}) ORDER BY c.{depth} FETCH FIRST 1 ROW WITH TIES) n WHERE n.v IS NOT NULL AND n.v::text IS DISTINCT FROM p_claim)"
                )
            }
        }))
    }

    fn def_emit_nearests(&self, out: &mut Vec<GenFn>) -> R<()> {
        let mut seen: HashSet<String> = out.iter().map(|f| f.name.clone()).collect();
        for (obj, n) in self.s.objects.iter().flat_map(|o| o.nearests.iter().map(move |n| (o, n))) {
            if !seen.insert(n.name.clone()) {
                return Err(format!("nearest {} collides with a generated function", quote(&n.name)));
            }
            let declared = self.s.closure_by_table(&n.closure).and_then(|c| c.depth_col.as_deref().map(|d| (c, d)));
            let Some((c, depth)) = declared else {
                return Err(format!(
                    "nearest {}: closure {} must be declared with a `depth` column to say which row is nearest",
                    quote(&n.name),
                    quote(&n.closure)
                ));
            };
            let (t, val, node) = (&obj.table, &n.value_col, &n.node_col);
            let counted = n.filter.as_ref().map(|(col, value)| format!(" AND t.{col} = {}", quote_literal(value))).unwrap_or_default();
            let mut rows = format!(
                "SELECT t.{val} AS v, c.{depth} AS d FROM {} c JOIN {t} t ON t.{node} = c.{} WHERE c.{} = p_node AND t.{val} IS NOT NULL{counted}",
                c.table, c.ancestor_col, c.descendant_col
            );
            if let Some(scope) = c.scope_col.as_deref().filter(|scope| obj.scoped.iter().any(|l| self.s.scope_col(obj, l) == *scope)) {
                write!(
                    rows,
                    "\n    UNION ALL\n    SELECT t.{val}, NULL FROM {t} t WHERE t.{node} IS NULL AND t.{val} IS NOT NULL{counted} AND t.{scope} = (SELECT s.{scope} FROM {} s WHERE s.{} = p_node AND s.{} = p_node)",
                    c.table, c.ancestor_col, c.descendant_col
                )
                .expect("fmt::Write for String never fails");
            }
            out.push(GenFn {
                name: n.name.clone(),
                params: vec![Param::id("p_node")],
                strict: true,
                returns: n.ty.clone(),
                raw_body: true,
                body: format!("  SELECT x.v FROM (\n    {rows}\n  ) x ORDER BY x.d NULLS LAST, x.v::text LIMIT 1;"),
                execute: Execute::Grantable,
                ..Default::default()
            });
            let own = self.nearest_own_definer(n);
            if let Some(taken) = own.as_ref().filter(|own| !seen.insert(own.name.clone())) {
                return Err(format!("nearest {}: its claim-bound form {} collides with a generated function", quote(&n.name), quote(&taken.name)));
            }
            out.extend(own);
        }
        Ok(())
    }

    fn nearest_own_definer(&self, n: &Nearest) -> Option<GenFn> {
        let asked = self.s.objects.iter().flat_map(|o| &o.requires).flat_map(|rq| rq.tree.leaves_deep()).filter_map(Term::nearest);
        let callers = self.claims_once(asked.filter(|(lookup, _, _)| *lookup == n.name).map(|(_, _, claim)| claim));
        if callers.is_empty() {
            return None;
        }
        Some(GenFn {
            name: nearest_own_fn(&n.name),
            params: vec![Param::id("p_node")],
            strict: true,
            returns: n.ty.clone(),
            raw_body: true,
            body: format!("  SELECT {}.{}(p_node) WHERE {};", self.s.definer_schema(), n.name, is_the_callers("p_node", &callers)),
            ..Default::default()
        })
    }

    fn def_emit_permission_exports(&self, out: &mut Vec<GenFn>, virt: &Virtual) -> R<()> {
        let stops = Stops::new(self.s);
        let mut seen: HashSet<String> = out.iter().map(|f| f.name.clone()).collect();
        for (obj, export) in self.s.objects.iter().flat_map(|o| o.exports.iter().map(move |e| (o, e))) {
            if !seen.insert(export.name.clone()) {
                return Err(format!("permission export {} collides with a generated function", quote(&export.name)));
            }
            let Some(pm) = mapped_perm(obj, &export.verb) else {
                return Err(format!("permission export {}: object {} has no mapped permission {}", quote(&export.name), quote(&obj.name), quote(&export.verb)));
            };
            let call = self.per_call();
            let pred = stops.before_calls(&call, &call.admission_with_require(obj, pm, self.s.owner_subject(leaf(obj)), virt)?);
            let args: Vec<Param> = export.params.iter().map(|p| Param::typed(p.name(), p.ty.clone())).collect();
            let columns: Vec<String> = export.params.iter().map(|p| format!("{} AS {}", p.name(), p.column)).collect();
            out.push(GenFn {
                name: export.name.clone(),
                params: args,
                body: call.call_body(&pred, Some(&format!("(SELECT {}) AS {}", columns.join(", "), obj.table))),
                ..Default::default()
            });
        }
        Ok(())
    }
}

fn table_scopes(n: &PermNode) -> impl Iterator<Item = ((&str, &str), &DeclaredScope)> {
    n.leaves_deep().into_iter().filter_map(Term::declared_scope).filter_map(|scope| scope.table().map(|table| (table, scope)))
}

fn grant_relation_definer(name: String, obj: &Object, vg: &ViaGrant, (kind, param, id_t): (&str, &str, &str), principal_claims: Vec<String>) -> GenFn {
    let mut conjuncts = vec![format!("{} = p_{}_id", vg.record_col, obj.name)];
    if let Some(d) = &vg.discrim_col {
        conjuncts.push(format!("{d} = {}", quote_literal(or(vg.discrim_val.as_deref()))));
    }
    conjuncts.push(format!("{} = {}", vg.kind_col, quote_literal(kind)));
    conjuncts.push(format!("{} = p_{}_id", vg.principal_col, param));
    let mut matched = conjuncts.clone();
    matched.push(grant_access_match(vg, &vg.access_col));
    conjuncts.push(format!("{} = p_access", vg.access_col));
    let mut body = grant_edge_exists(&vg.table, &matched);
    let mut disjuncts: Vec<Vec<String>> = vec![conjuncts];
    if vg.group_closure.is_some() {
        write!(body, " OR {}", grant_group_exists(vg, obj, param)).expect("fmt::Write for String never fails");
        disjuncts.push(grant_group_conds(vg, obj, param));
    }
    let params = vec![Param::id(format!("p_{param}_id")), Param::id(format!("p_{}_id", obj.name)), Param::typed("p_access", "text")];
    let sig = render(&params, id_t);
    let refs: Vec<&[String]> = disjuncts.iter().map(Vec::as_slice).collect();
    GenFn { name, strict: binds_every(&sig, &refs), params, body, principal: Some(format!("p_{param}_id")), principal_claims, ..Default::default() }
}

fn grant_role_or_anyone_definer(obj: &Object, vg: &ViaGrant, held: Option<&str>, worded: Vec<String>, id_t: &str) -> Option<GenFn> {
    let mut arms = Vec::new();
    if let (Some(role), Some(held)) = (&vg.role, held) {
        arms.push(format!("({} = {} AND {} = ANY({held}))", vg.kind_col, quote_literal(&role.kind), vg.principal_col));
    }
    if let Some(anyone) = &vg.anyone {
        let mut arm = format!("({} = {} AND {} IS NULL", vg.kind_col, quote_literal(&anyone.kind), vg.principal_col);
        if !anyone.at.is_empty() {
            let at: Vec<String> = anyone.at.iter().map(|c| quote_literal(c)).collect();
            write!(arm, " AND p_access IN ({})", at.join(", ")).expect("fmt::Write for String never fails");
        }
        arm.push(')');
        arms.push(arm);
    }
    arms.extend(worded);
    if arms.is_empty() {
        return None;
    }
    let mut conjuncts = vec![format!("{} = p_{}_id", vg.record_col, obj.name)];
    if let Some(d) = &vg.discrim_col {
        conjuncts.push(format!("{d} = {}", quote_literal(or(vg.discrim_val.as_deref()))));
    }
    let mut matched = conjuncts.clone();
    matched.push(if arms.len() == 1 { arms.remove(0) } else { format!("({})", arms.join(" OR ")) });
    matched.push(grant_access_match(vg, &vg.access_col));
    conjuncts.push(format!("{} = p_access", vg.access_col));
    let params = vec![Param::id(format!("p_{}_id", obj.name)), Param::typed("p_access", "text")];
    let sig = render(&params, id_t);
    Some(GenFn {
        name: grant_role_or_anyone_definer_name(obj, vg),
        strict: binds_every(&sig, &[conjuncts.as_slice()]),
        params,
        body: grant_edge_exists(&vg.table, &matched),
        ..Default::default()
    })
}

fn grant_access_match(vg: &ViaGrant, col: &str) -> String {
    let exact = format!("{col} = p_access");
    if vg.admits.is_empty() {
        return exact;
    }
    let wider: Vec<String> = vg
        .admits
        .iter()
        .map(|rule| {
            let also: Vec<String> = rule.also.iter().map(|c| quote_literal(c)).collect();
            format!("(p_access = {} AND {col} IN ({}))", quote_literal(&rule.access), also.join(", "))
        })
        .collect();
    format!("({exact} OR {})", wider.join(" OR "))
}

fn grant_group_keys(vg: &ViaGrant, obj: &Object, param: &str) -> Vec<String> {
    let mut conds = vec![format!("g.{} = p_{}_id", vg.record_col, obj.name)];
    if let Some(d) = &vg.discrim_col {
        conds.push(format!("g.{d} = {}", quote_literal(or(vg.discrim_val.as_deref()))));
    }
    conds.push(format!("g.{} = {}", vg.kind_col, quote_literal(or(vg.group_kind_val.as_deref()))));
    conds.push(format!("gc.{} = p_{}_id", or(vg.group_member_col.as_deref()), param));
    conds
}

pub(crate) fn grant_group_conds(vg: &ViaGrant, obj: &Object, param: &str) -> Vec<String> {
    let mut conds = grant_group_keys(vg, obj, param);
    conds.push(format!("g.{} = p_access", vg.access_col));
    conds
}

pub(crate) fn grant_group_exists(vg: &ViaGrant, obj: &Object, param: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM {} g JOIN {} gc ON gc.{} = g.{} WHERE {})",
        vg.table,
        or(vg.group_closure.as_deref()),
        or(vg.group_group_col.as_deref()),
        vg.principal_col,
        grant_group_matched(vg, obj, param).join(" AND ")
    )
}

fn grant_group_matched(vg: &ViaGrant, obj: &Object, param: &str) -> Vec<String> {
    let mut conds = grant_group_keys(vg, obj, param);
    conds.push(grant_access_match(vg, &format!("g.{}", vg.access_col)));
    conds
}

fn only_what_is_used(fns: Vec<GenFn>, asked: &[(String, &str)], callable: &BTreeSet<String>) -> Vec<GenFn> {
    let texts: Vec<String> = fns.iter().map(GenFn::create_sql).collect();
    let calls = Calls::of(&fns);
    let from_outside = (0..fns.len()).filter(|&i| callable.contains(&fns[i].name) || fns[i].execute == Execute::Grantable);
    let kept = calls.reached(&texts, from_outside.chain(asked.iter().flat_map(|(_, text)| calls.within(text))));
    fns.into_iter().zip(kept).filter_map(|(f, keep)| keep.then_some(f)).collect()
}

fn who_may_run(fns: &mut [GenFn], asked: &[(String, &str)], callable: &BTreeSet<String>) -> R<()> {
    let calls = Calls::of(fns);
    let mut first_to_ask: Vec<Option<&str>> = vec![None; fns.len()];
    for (who, text) in asked {
        for i in calls.within(text) {
            first_to_ask[i].get_or_insert(who.as_str());
        }
    }
    // What a function that runs with its caller's rights calls, the caller has to be allowed to run too.
    let as_their_caller: Vec<(String, BTreeSet<usize>)> = fns
        .iter()
        .filter(|f| f.security == Security::Invoker && callable.contains(&f.name))
        .map(|f| (format!("{}.{}", f.schema(), f.name), calls.within(&f.body)))
        .collect();
    for (who, called) in &as_their_caller {
        for &i in called {
            first_to_ask[i].get_or_insert(who.as_str());
        }
    }
    for (f, asker) in fns.iter_mut().zip(first_to_ask).filter(|(f, _)| f.execute != Execute::Revoked && !callable.contains(&f.name)) {
        f.execute = match (asker, f.execute) {
            (Some(who), Execute::Grantable) => {
                return Err(format!(
                    "{who} calls {}.{}, which is for a role you grant: PUBLIC may not run it, so no policy or generated check may call it unless a spec line makes it callable",
                    f.schema(),
                    f.name
                ));
            }
            (Some(_), Execute::Policies) => Execute::Policies,
            (Some(_), _) => Execute::Public,
            (None, Execute::Public) => Execute::Revoked,
            (None, kept) => kept,
        };
    }
    Ok(())
}

fn words_beginning(value: &str) -> String {
    format!(r"'''' || replace(replace(NULLIF({value}, ''), E'\\', E'\\\\'), '''', '''''') || ''':*'")
}

#[cfg(test)]
mod tests {
    use super::{Execute, GenFn, Param, caller_parameter, who_may_run};
    use std::collections::BTreeSet;

    #[test]
    fn a_function_for_a_role_you_grant_that_a_policy_calls_is_refused_naming_both() {
        let made = |name: &str, execute: Execute| GenFn { name: name.into(), execute, ..Default::default() };
        let policy = "auth.listed(p_id) OR auth.used(p_id)";
        let asked = [("policy \"docs_select\" on \"public.docs\"".to_string(), policy)];
        let mut fns = [made("listed", Execute::Grantable)];
        let err = who_may_run(&mut fns, &asked, &BTreeSet::new()).expect_err("a policy may not call a grantable function");
        assert!(err.starts_with("policy \"docs_select\" on \"public.docs\" calls auth.listed,"), "{err}");
        let mut fns = [made("listed", Execute::Grantable), made("used", Execute::Public), made("unused", Execute::Public), made("spare", Execute::Grantable)];
        who_may_run(&mut fns, &asked, &BTreeSet::from(["listed".to_string()])).expect("a callable one may be called");
        let classes: Vec<Execute> = fns[1..].iter().map(|f| f.execute).collect();
        assert_eq!(classes, [Execute::Public, Execute::Revoked, Execute::Grantable]);
    }

    #[test]
    fn the_callers_parameter_is_the_principals_own_wherever_it_stands() {
        let params = vec![Param::id("p_group"), Param::id("p_member"), Param::typed("p_key", "text")];
        let f = GenFn { params, id_type: "uuid".into(), principal: Some("p_member".into()), ..Default::default() };
        assert_eq!(caller_parameter(&f), Some(("p_member".to_string(), "uuid".to_string())), "{f:?}");
    }
}
