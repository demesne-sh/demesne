use crate::Sql;
use crate::genfn::{Execute, GenFn, Language, Param};
use crate::rls::leaf;
use crate::stops::Stops;
use demesne_gocompat::quote;
use demesne_model::analysis::{grant_relation, object_select_policy_perm, reads_except_beneath};
use demesne_model::{ConditionalExt, SpecExt};
use demesne_runtime::quote_literal;
use demesne_syntax::{ExcludedBy, ExcludedScopes, ExcludedUse, Exclusion, Finding, Object, RoleStore, Term};

type R<T> = Result<T, String>;

/// Which of the exclusions that cover a row a check counts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Counted {
    Every,
    ExceptBeneath,
}

impl Counted {
    fn of(t: &Term) -> Self {
        if t.excluded_except_beneath() { Counted::ExceptBeneath } else { Counted::Every }
    }
}

struct Judged<'a> {
    object: &'a Object,
    exclusion: &'a Exclusion,
    used: &'a ExcludedUse,
}

impl Judged<'_> {
    fn scope_cols(&self, sql: &Sql<'_>) -> Vec<String> {
        self.exclusion.scoped.iter().map(|lvl| sql.s.level_by_name(lvl).map_or_else(|| format!("{lvl}_id"), demesne_syntax::Level::scope_column)).collect()
    }

    fn row_scope(&self, sql: &Sql<'_>) -> Vec<String> {
        if self.used.within_claims {
            return Vec::new();
        }
        self.exclusion.scoped.iter().map(|lvl| sql.s.scope_col(self.object, lvl)).collect()
    }

    fn scope_values(&self, sql: &Sql<'_>, row: &impl Fn(&str) -> String) -> Vec<String> {
        if self.used.within_claims {
            return self.exclusion.scoped.iter().map(|lvl| sql.session_claim(&sql.s.claim_key_for_level(lvl))).collect();
        }
        self.row_scope(sql).iter().map(|col| row(col)).collect()
    }

    fn scope_unknown(&self, sql: &Sql<'_>, row: &impl Fn(&str) -> String) -> Vec<String> {
        let of = |value: &String| if self.used.within_claims { format!("coalesce({value}::text, '') = ''") } else { format!("{value} IS NULL") };
        self.scope_values(sql, row).iter().map(of).collect()
    }

    fn or_unknown(&self, sql: &Sql<'_>, row: &impl Fn(&str) -> String, covered: String) -> String {
        let mut any = self.scope_unknown(sql, row);
        if any.is_empty() {
            return covered;
        }
        any.push(covered);
        format!("({})", any.join(" OR "))
    }

    fn row_cols(&self, sql: &Sql<'_>) -> Vec<String> {
        let mut cols: Vec<String> = Vec::new();
        let scope = self.row_scope(sql).into_iter();
        let covered = self.used.covers.iter().map(|c| c.col.clone());
        for col in scope.chain(covered).chain(self.used.spares.clone()).chain(self.used.narrowed.clone()) {
            if !cols.contains(&col) {
                cols.push(col);
            }
        }
        cols
    }

    fn covers_as(&self, other: &Judged<'_>) -> bool {
        let (ours, theirs) = (self.used, other.used);
        self.object.scoped == other.object.scoped
            && ours.covers == theirs.covers
            && ours.spares == theirs.spares
            && ours.narrowed == theirs.narrowed
            && ours.within_claims == theirs.within_claims
    }

    fn function(&self, sql: &Sql<'_>) -> String {
        let first = sql.s.objects.iter().filter(|o| o.table == self.object.table).find_map(|o| sql.excluded_by(o, &self.exclusion.name));
        if first.is_none_or(|first| self.covers_as(&first)) {
            return format!("{}_{}", self.object.table, self.exclusion.name);
        }
        format!("{}_{}_{}", self.object.table, self.object.name, self.exclusion.name)
    }

    fn counting(&self, sql: &Sql<'_>, counted: Counted) -> String {
        match counted {
            Counted::Every => self.function(sql),
            Counted::ExceptBeneath => format!("{}_except_beneath", self.function(sql)),
        }
    }

    fn covering(&self, sql: &Sql<'_>, access: &str, row: &impl Fn(&str) -> String) -> String {
        let x = self.exclusion;
        let mut conds: Vec<String> =
            self.scope_cols(sql).iter().zip(self.scope_values(sql, row)).map(|(theirs, ours)| format!("x.{theirs} = {ours}")).collect();
        conds.extend(still_stands(x));
        conds.push(access.to_string());
        conds.extend(self.narrowed_to(row));
        let (kind, id) = &x.scope_cols;
        let covers: Vec<String> = self
            .used
            .covers
            .iter()
            .map(|c| {
                let at = row(&c.col);
                let of = format!("x.{kind} = {}", quote_literal(&c.kind));
                match c.closure.as_deref().and_then(|table| sql.s.closure_by_table(table)) {
                    None => format!("({of} AND x.{id} = {at})"),
                    Some(clo) => format!(
                        "({of} AND (x.{id} = {at} OR EXISTS (SELECT 1 FROM {} c WHERE c.{} = {at} AND c.{} = x.{id})))",
                        clo.table, clo.descendant_col, clo.ancestor_col
                    ),
                }
            })
            .collect();
        conds.push(format!("({})", covers.join(" OR ")));
        conds.join(" AND ")
    }

    /// Counts an exclusion unless it is kept beneath where the caller stands. The closure holds each organisation with
    /// itself, so the caller's own is left out by name; a caller the claims don't place has every exclusion counted.
    fn not_kept_beneath(&self, sql: &Sql<'_>) -> Option<String> {
        let (above, value) = &self.exclusion.kept.as_ref()?.above;
        let mut whole = vec![format!("{} = {}", sql.session_claim_text(above), quote_literal(value))];
        let levels = self.exclusion.scoped.iter().map(|lvl| sql.session_claim_text(&sql.s.claim_key_for_level(lvl)));
        whole.extend(self.scope_cols(sql).iter().zip(levels).map(|(col, claim)| format!("x.{col}::text = {claim}")));
        self.not_beneath(sql, &sql.session_claim_text(&self.exclusion.kept.as_ref()?.claim), &whole)
    }

    /// Counts an exclusion unless it is kept beneath `here`, or `here` is empty and `whole` says the reader stands above all.
    fn not_beneath(&self, sql: &Sql<'_>, here: &str, whole: &[String]) -> Option<String> {
        let kept = self.exclusion.kept.as_ref()?;
        let tree = sql.s.closure_by_table(&kept.closure)?;
        let at = format!("x.{}", kept.col);
        let whole: Vec<String> = std::iter::once(format!("{at} IS NOT NULL")).chain(whole.iter().cloned()).collect();
        Some(format!(
            "(CASE WHEN COALESCE({here}, '') <> '' THEN {at}::text <> {here} AND EXISTS (SELECT 1 FROM {} b WHERE b.{} = {at} AND b.{}::text = {here}) ELSE {} END) IS NOT TRUE",
            tree.table,
            tree.descendant_col,
            tree.ancestor_col,
            whole.join(" AND ")
        ))
    }

    fn narrowed_to(&self, row: &impl Fn(&str) -> String) -> Option<String> {
        let narrowed = self.exclusion.narrowed.as_ref()?;
        Some(match &self.used.narrowed {
            Some(ours) => format!("(x.{narrowed} IS NULL OR x.{narrowed} = {})", row(ours)),
            None => format!("x.{narrowed} IS NULL"),
        })
    }

    fn taking(&self, access: &str) -> String {
        self.exclusion.access.iter().find(|(name, _)| name == access).map_or_else(|| "false".into(), |(_, col)| format!("x.{col}"))
    }

    fn accesses(&self) -> String {
        let each: Vec<String> = self.exclusion.access.iter().map(|(name, col)| format!("(p_access = {} AND x.{col})", quote_literal(name))).collect();
        format!("({})", each.join(" OR "))
    }

    fn membership(&self, sql: &Sql<'_>, by: &ExcludedBy, person: &str) -> Option<String> {
        let ExcludedBy::Member { table, person_col, group_col, filter, closure } = by else { return None };
        let id = &self.exclusion.principal_cols.1;
        let mut conds = vec![format!("m.{person_col} = {person}")];
        if let Some((col, val)) = filter {
            conds.push(format!("m.{col} = {}", quote_literal(val)));
        }
        conds.push(match closure.as_deref().and_then(|table| sql.s.closure_by_table(table)) {
            None => format!("m.{group_col} = x.{id}"),
            Some(clo) => format!(
                "(m.{group_col} = x.{id} OR EXISTS (SELECT 1 FROM {} c WHERE c.{} = m.{group_col} AND c.{} = x.{id}))",
                clo.table, clo.descendant_col, clo.ancestor_col
            ),
        });
        Some(format!("EXISTS (SELECT 1 FROM {table} m WHERE {})", conds.join(" AND ")))
    }

    fn names_the_caller(&self, sql: &Sql<'_>, person: &str) -> String {
        let (kind, id) = &self.exclusion.principal_cols;
        let arms: Vec<String> = self
            .exclusion
            .kinds
            .iter()
            .map(|k| {
                let named = match &k.by {
                    ExcludedBy::Named => format!("x.{id} = {person}"),
                    ExcludedBy::Held { claim, .. } => {
                        let held = sql.session_claim_object(claim);
                        format!("(jsonb_typeof({held}) IS DISTINCT FROM 'array' OR {held} ? x.{id}::text)")
                    }
                    ExcludedBy::Member { .. } => self.membership(sql, &k.by, person).expect("a member kind has its table"),
                };
                format!("(x.{kind} = {} AND {named})", quote_literal(&k.kind))
            })
            .collect();
        format!("({})", arms.join(" OR "))
    }

    fn within_the_claims_scope(&self, sql: &Sql<'_>) -> Vec<String> {
        let claims = self.exclusion.scoped.iter().map(|lvl| sql.id_claim(&sql.s.claim_key_for_level(lvl)));
        self.scope_cols(sql).into_iter().zip(claims).map(|(col, claim)| format!("x.{col} = {claim}")).collect()
    }

    fn stands_against(&self, sql: &Sql<'_>, person: &str) -> Vec<String> {
        self.within_the_claims_scope(sql).into_iter().chain(still_stands(self.exclusion)).chain([self.names_the_caller(sql, person)]).collect()
    }

    /// Whether an exclusion stands against the caller, asked of each kind of principal by itself, so that an index on the
    /// scope, the kind and the principal answers without a look at every exclusion. It answers as [`Self::stands_against`] does.
    fn stands_by_kind(&self, sql: &Sql<'_>, person: &str) -> String {
        let (kind, id) = &self.exclusion.principal_cols;
        let mut stands = self.within_the_claims_scope(sql);
        stands.extend(still_stands(self.exclusion));
        let table = &self.exclusion.table;
        let asked = |k: &str, named: Option<String>| {
            let conds: Vec<String> = stands.iter().cloned().chain([format!("x.{kind} = {}", quote_literal(k))]).chain(named).collect();
            format!("EXISTS (SELECT 1 FROM {table} x WHERE {})", conds.join(" AND "))
        };
        let arms: Vec<String> = self
            .exclusion
            .kinds
            .iter()
            .map(|k| match &k.by {
                ExcludedBy::Named => asked(&k.kind, Some(format!("x.{id} = {person}"))),
                ExcludedBy::Held { claim, .. } => {
                    let held = sql.session_claim_object(claim);
                    let list = format!("CASE WHEN jsonb_typeof({held}) = 'array' THEN {held} ELSE '[]'::jsonb END");
                    let strings = format!("SELECT e.v #>> '{{}}' FROM jsonb_array_elements({list}) AS e(v) WHERE jsonb_typeof(e.v) = 'string'");
                    format!(
                        "CASE WHEN jsonb_typeof({held}) IS DISTINCT FROM 'array' THEN {} ELSE {} END",
                        asked(&k.kind, None),
                        asked(&k.kind, Some(format!("x.{id}::text = ANY (ARRAY({strings}))")))
                    )
                }
                ExcludedBy::Member { .. } => {
                    let groups = groups_of_the_person(sql, &k.by, person).expect("a member kind has its table");
                    asked(&k.kind, Some(format!("x.{id} = ANY (ARRAY({groups}))")))
                }
            })
            .collect();
        arms.join("\n    OR ")
    }

    fn holds_everywhere(&self, sql: &Sql<'_>, rs: &RoleStore, person: &str) -> String {
        let id = &self.exclusion.principal_cols.1;
        let of = |col: &Option<String>| col.clone().expect("a role store the exclusion names is checked to have its columns");
        let mut conds = crate::definers::assignment_in_force(rs, "ra", "r");
        conds.push(format!("ra.{} = {person}", of(&rs.subject_col)));
        conds.push(format!("ra.{} = x.{id}", of(&rs.role_col)));
        let ours = self.scope_cols(sql);
        conds.extend(
            rs.scope_cols.iter().map(|col| if ours.contains(col) { format!("(ra.{col} IS NULL OR ra.{col} = x.{col})") } else { format!("ra.{col} IS NULL") }),
        );
        format!(
            "EXISTS (SELECT 1 FROM {} ra JOIN {} r ON r.{} = ra.{} WHERE {})",
            of(&rs.assignments),
            of(&rs.roles_table),
            of(&rs.roles_id),
            of(&rs.role_col),
            conds.join(" AND ")
        )
    }

    fn names_the_listed(&self, sql: &Sql<'_>, spared: Option<&str>) -> String {
        let (kind, id) = &self.exclusion.principal_cols;
        let person = "a.principal_id";
        let mut people: Vec<String> = Vec::new();
        for k in &self.exclusion.kinds {
            let of = format!("x.{kind} = {}", quote_literal(&k.kind));
            let by = match &k.by {
                ExcludedBy::Named => Some(format!("x.{id} = {person}")),
                ExcludedBy::Held { store, .. } => {
                    store.as_deref().and_then(|name| sql.s.role_stores.iter().find(|rs| rs.name == name)).map(|rs| self.holds_everywhere(sql, rs, person))
                }
                ExcludedBy::Member { .. } => self.membership(sql, &k.by, person),
            };
            people.extend(by.map(|by| format!("({of} AND {by})")));
        }
        if people.is_empty() {
            people.push("false".into());
        }
        format!("({} AND ({}))", self.a_person(sql, spared), people.join(" OR "))
    }

    fn a_person(&self, sql: &Sql<'_>, spared: Option<&str>) -> String {
        let kinds: Vec<String> = self.person_kinds(sql).iter().map(|k| quote_literal(k)).collect();
        if kinds.is_empty() {
            return "false".into();
        }
        let not_spared = spared.map(|col| format!(" AND {col} IS DISTINCT FROM a.principal_id")).unwrap_or_default();
        format!("a.principal_kind IN ({}){not_spared}", kinds.join(", "))
    }

    fn person_kinds(&self, sql: &Sql<'_>) -> Vec<String> {
        let claim = sql.s.subject_by_name(&self.exclusion.person).map_or("", demesne_syntax::Subject::identifies);
        let subjects = sql.s.subjects.iter().filter(|s| s.identifies() == claim && !s.transient).map(|s| s.name.clone());
        let named = self.exclusion.kinds.iter().filter(|k| matches!(k.by, ExcludedBy::Named)).map(|k| k.kind.clone());
        let mut kinds: Vec<String> = Vec::new();
        for kind in subjects.chain(named) {
            if !kinds.contains(&kind) {
                kinds.push(kind);
            }
        }
        kinds
    }
}

/// The query of the groups a person is a member of, and of those above them where the kind goes through a closure.
fn groups_of_the_person(sql: &Sql<'_>, by: &ExcludedBy, person: &str) -> Option<String> {
    let ExcludedBy::Member { table, person_col, group_col, filter, closure } = by else { return None };
    let filtered = filter.as_ref().map(|(col, val)| format!(" AND m.{col} = {}", quote_literal(val))).unwrap_or_default();
    let member = format!("m.{person_col} = {person}{filtered}");
    let own = format!("SELECT m.{group_col} FROM {table} m WHERE {member}");
    Some(match closure.as_deref().and_then(|table| sql.s.closure_by_table(table)) {
        None => own,
        Some(clo) => format!(
            "{own} UNION ALL SELECT c.{} FROM {table} m JOIN {} c ON c.{} = m.{group_col} WHERE {member}",
            clo.ancestor_col, clo.table, clo.descendant_col
        ),
    })
}

fn still_stands(x: &Exclusion) -> Option<String> {
    x.until.as_ref().map(|until| format!("(x.{until} IS NULL OR x.{until} > now())"))
}

fn asks_except_beneath(o: &Object, exclusion: &str) -> bool {
    let trees = o.requires.iter().map(|rq| &rq.tree).chain(o.projections.iter().map(|p| &p.tree));
    trees.flat_map(demesne_syntax::PermNode::leaves_deep).any(|t| t.excluded_except_beneath() && t.excluded().is_some_and(|(name, _)| name == exclusion))
}

/// Which exclusions of `used` a list of the scopes it keeps a caller out of `access` by must count: those the object's read
/// counts, and every one where the read asks of some rows by one count and of others by the other.
fn counted_by_the_read(o: &Object, used: &ExcludedUse, access: &str) -> Counted {
    let read = object_select_policy_perm(o).and_then(|pm| o.require_for(&pm.verb));
    let leaves = read.into_iter().flat_map(|rq| rq.tree.leaves_deep());
    let mut asked = leaves.filter(|t| t.excluded() == Some((used.exclusion.as_str(), access))).map(Counted::of).peekable();
    if asked.peek().is_some() && asked.all(|counted| counted == Counted::ExceptBeneath) { Counted::ExceptBeneath } else { Counted::Every }
}

fn asks_of_anyone(o: &Object, exclusion: &str) -> bool {
    let trees = o.requires.iter().map(|rq| &rq.tree).chain(o.projections.iter().map(|p| &p.tree));
    trees.flat_map(demesne_syntax::PermNode::leaves_deep).any(|t| t.excluded_for_anyone() && t.excluded().is_some_and(|(name, _)| name == exclusion))
}

impl Sql<'_> {
    fn excluded_by<'o>(&'o self, object: &'o Object, name: &str) -> Option<Judged<'o>> {
        let used = object.excluded.iter().find(|u| u.exclusion == name)?;
        let exclusion = self.s.exclusions.iter().find(|x| x.name == name)?;
        Some(Judged { object, exclusion, used })
    }

    pub(crate) fn excluded_sql(&self, obj: &Object, t: &Term) -> R<String> {
        let Some((name, access)) = t.excluded() else { return Err(format!("term {} names no exclusion", quote(&t.display()))) };
        let Some(judged) = self.excluded_by(obj, name) else {
            return Err(format!("object {} says no `excluded by {name}`, so {} covers none of its rows", quote(&obj.name), t.display()));
        };
        let schema = self.s.definer_schema();
        let args: Vec<String> = std::iter::once(quote_literal(access)).chain(judged.row_cols(self)).collect();
        let asked = if self.of_the_rows_named(obj) {
            format!("({})", self.keeps_out(&judged, &judged.taking(access), &|col| format!("{}.{col}", obj.table), Counted::of(t)))
        } else {
            format!("{schema}.{}({})", judged.counting(self, Counted::of(t)), args.join(", "))
        };
        if t.excluded_for_anyone() {
            let stands = judged.or_unknown(self, &str::to_string, format!("(SELECT {schema}.{name}_stands())"));
            return Ok(format!("({stands} AND {schema}.{}_anyone({}))", judged.function(self), args.join(", ")));
        }
        let mut binds = vec![format!("(SELECT {schema}.{name}_any())")];
        if judged.used.within_claims {
            binds.extend(judged.scope_unknown(self, &str::to_string));
        } else {
            binds.extend(
                judged
                    .exclusion
                    .scoped
                    .iter()
                    .map(|lvl| format!("({} = {}) IS NOT TRUE", self.s.scope_col(obj, lvl), self.id_claim(&self.s.claim_key_for_level(lvl)))),
            );
        }
        Ok(format!("(({}) AND {asked})", binds.join(" OR ")))
    }

    pub(crate) fn exclusion_definers(&self) -> R<Vec<GenFn>> {
        let stops = Stops::new(self.s);
        let mut out = Vec::new();
        for x in &self.s.exclusions {
            let uses: Vec<Judged<'_>> = self.s.objects.iter().filter_map(|o| self.excluded_by(o, &x.name)).collect();
            let Some(first) = uses.first() else { continue };
            let person = self.excluded_person(x);
            out.push(self.whether_any_stands(first, &person));
            let of_anyone: Vec<GenFn> = uses.iter().filter(|j| asks_of_anyone(j.object, &x.name)).map(|j| self.anyones_definer(j)).collect();
            if !of_anyone.is_empty() {
                out.push(GenFn { name: format!("{}_stands", x.name), body: format!("EXISTS (SELECT 1 FROM {} x)", x.table), ..Default::default() });
            }
            out.extend(of_anyone);
            for judged in uses {
                out.push(self.exclusion_definer(&judged, Counted::Every));
                out.extend(asks_except_beneath(judged.object, &x.name).then(|| self.exclusion_definer(&judged, Counted::ExceptBeneath)));
                out.extend(self.exclusion_listing(&stops, &judged)?);
            }
        }
        let mut kept: Vec<GenFn> = Vec::new();
        for f in out {
            match kept.iter().find(|k| k.name == f.name) {
                None => kept.push(f),
                Some(k) if k.sig() == f.sig() && k.body == f.body => {}
                Some(_) => return Err(format!("two exclusion checks are both named {}: rename the object or the exclusion", quote(&f.name))),
            }
        }
        Ok(kept)
    }

    /// The function that says whether any exclusion stands against the caller, which every rule asks before the row's own.
    ///
    /// Where the spec keeps its rules whole, each test runs by itself: one against somebody the claims don't name, or
    /// where nothing at all is excluded, answers before the caller's roles and memberships are looked at. The last asks each kind
    /// of principal apart: a function that judges a row above another calls this for each such row.
    fn whether_any_stands(&self, judged: &Judged<'_>, person: &str) -> GenFn {
        let (name, table) = (format!("{}_any", judged.exclusion.name), &judged.exclusion.table);
        if !self.s.outline.as_ref().is_some_and(|line| line.whole) {
            let against = judged.stands_against(self, person).join(" AND ");
            let body = format!("{person} IS NOT NULL AND EXISTS (SELECT 1 FROM {table} x WHERE {against})");
            return GenFn { name, body, ..Default::default() };
        }
        let here = judged.within_the_claims_scope(self);
        let nothing = if here.is_empty() {
            String::new()
        } else {
            format!("  IF NOT EXISTS (SELECT 1 FROM {table} x WHERE {}) THEN\n    RETURN false;\n  END IF;\n", here.join(" AND "))
        };
        GenFn {
            name,
            body: format!(
                "#variable_conflict use_column\nBEGIN\n  IF {person} IS NULL THEN\n    RETURN false;\n  END IF;\n{nothing}  RETURN {};\nEND",
                judged.stands_by_kind(self, person)
            ),
            raw_body: true,
            language: Language::Plpgsql,
            ..Default::default()
        }
    }

    fn excluded_person(&self, x: &Exclusion) -> String {
        self.session_claim(self.s.subject_by_name(&x.person).map_or("", demesne_syntax::Subject::identifies))
    }

    fn keeps_out(&self, judged: &Judged<'_>, access: &str, row: &impl Fn(&str) -> String, counted: Counted) -> String {
        let person = &self.excluded_person(judged.exclusion);
        let spared = judged.used.spares.as_deref().map(|col| format!(" AND {} IS DISTINCT FROM {person}", row(col))).unwrap_or_default();
        let beneath = match counted {
            Counted::Every => String::new(),
            Counted::ExceptBeneath => judged.not_kept_beneath(self).map(|counts| format!(" AND {counts}")).unwrap_or_default(),
        };
        let kept = format!(
            "EXISTS (SELECT 1 FROM {} x WHERE {}{beneath} AND {})",
            judged.exclusion.table,
            judged.covering(self, access, row),
            judged.names_the_caller(self, person)
        );
        format!("{person} IS NOT NULL{spared} AND {}", judged.or_unknown(self, row, kept))
    }

    fn exclusion_definer(&self, judged: &Judged<'_>, counted: Counted) -> GenFn {
        let row = |col: &str| format!("p_{col}");
        GenFn {
            name: judged.counting(self, counted),
            params: std::iter::once(Param::typed("p_access", "text")).chain(judged.row_cols(self).iter().map(|col| Param::id(row(col)))).collect(),
            body: self.keeps_out(judged, &judged.accesses(), &row, counted),
            ..Default::default()
        }
    }

    /// Adds what lists the scopes an exclusion keeps the caller out of, after every other function, so that no name is taken twice.
    pub(crate) fn def_emit_excluded_scopes(&self, out: &mut Vec<GenFn>) -> R<()> {
        for (obj, used) in self.s.objects.iter().flat_map(|o| o.excluded.iter().map(move |u| (o, u))) {
            let (Some(scopes), Some(judged)) = (&used.scopes, self.excluded_by(obj, &used.exclusion)) else { continue };
            if out.iter().any(|f| f.name == scopes.name) {
                return Err(format!(
                    "object {}: excluded by {} lists its scopes as {}, and another function of the spec has that name",
                    quote(&obj.name),
                    quote(&used.exclusion),
                    quote(&scopes.name)
                ));
            }
            out.push(self.scopes_definer(&judged, scopes));
        }
        Ok(())
    }

    fn scopes_definer(&self, judged: &Judged<'_>, scopes: &ExcludedScopes) -> GenFn {
        let person = self.excluded_person(judged.exclusion);
        let (x, id_t) = (judged.exclusion, self.s.id_type());
        let (kind, id) = &x.scope_cols;
        let taken = x.access.iter().filter(|(access, _)| *access == scopes.access).map(|(_, col)| format!("x.{col}"));
        let narrowed = judged.narrowed_to(&|col: &str| format!("p_{col}"));
        let standing = match counted_by_the_read(judged.object, judged.used, &scopes.access) {
            Counted::Every => None,
            Counted::ExceptBeneath => judged.not_kept_beneath(self),
        };
        let held = [format!("{person} IS NOT NULL")]
            .into_iter()
            .chain(judged.stands_against(self, &person))
            .chain(taken)
            .chain(narrowed)
            .chain(standing)
            .collect::<Vec<_>>()
            .join(" AND ");
        let mut kinds: Vec<String> = Vec::new();
        for c in &judged.used.covers {
            let of = quote_literal(&c.kind);
            if !kinds.contains(&of) {
                kinds.push(of);
            }
        }
        let mut arms = vec![format!("  SELECT x.{kind}::text, x.{id}::{id_t} FROM {} x WHERE {held} AND x.{kind} IN ({})", x.table, kinds.join(", "))];
        for c in &judged.used.covers {
            let Some(clo) = c.closure.as_deref().and_then(|table| self.s.closure_by_table(table)) else { continue };
            let arm = format!(
                "  SELECT x.{kind}::text, c.{}::{id_t} FROM {} x JOIN {} c ON c.{} = x.{id} WHERE {held} AND x.{kind} = {}",
                clo.descendant_col,
                x.table,
                clo.table,
                clo.ancestor_col,
                quote_literal(&c.kind)
            );
            if !arms.contains(&arm) {
                arms.push(arm);
            }
        }
        GenFn {
            name: scopes.name.clone(),
            params: judged.used.narrowed.iter().map(|col| Param::id(format!("p_{col}"))).collect(),
            returns: format!("TABLE(kind text, id {id_t})"),
            raw_body: true,
            body: arms.join("\n  UNION\n"),
            ..Default::default()
        }
    }

    fn anyones_definer(&self, judged: &Judged<'_>) -> GenFn {
        let row = |col: &str| format!("p_{col}");
        GenFn {
            name: format!("{}_anyone", judged.function(self)),
            params: std::iter::once(Param::typed("p_access", "text")).chain(judged.row_cols(self).iter().map(|col| Param::id(row(col)))).collect(),
            body: judged.or_unknown(
                self,
                &row,
                format!("EXISTS (SELECT 1 FROM {} x WHERE {})", judged.exclusion.table, judged.covering(self, &judged.accesses(), &row)),
            ),
            ..Default::default()
        }
    }

    fn exclusions_of_the_read<'o>(&'o self, obj: &'o Object) -> Vec<(Judged<'o>, String)> {
        let Some(rq) = object_select_policy_perm(obj).and_then(|pm| obj.require_for(&pm.verb)) else { return Vec::new() };
        let mut out: Vec<(Judged<'o>, String)> = Vec::new();
        for (name, access) in rq.tree.leaves_deep().into_iter().filter_map(Term::excluded) {
            let Some(judged) = self.excluded_by(obj, name) else { continue };
            let Some((_, col)) = judged.exclusion.access.iter().find(|(a, _)| a == access) else { continue };
            let access = format!("x.{col}");
            if !out.iter().any(|(j, a)| j.exclusion.name == name && *a == access) {
                out.push((judged, access));
            }
        }
        out
    }

    pub(crate) fn without_the_excluded(&self, obj: &Object, listing: &str) -> String {
        let mut out = listing.to_string();
        for (judged, access) in self.exclusions_of_the_read(obj) {
            out = format!(
                "  SELECT a.source, a.principal_kind, a.principal_id, a.access FROM (\n{out}\n  ) a(source, principal_kind, principal_id, access)\n  WHERE NOT {}",
                self.leaves_out(&judged, &access, None).join("\n    AND NOT ")
            );
        }
        out
    }

    /// The tests that take a listed `a` out of a listing, each true of whom it takes out. `counts` narrows the exclusions asked.
    fn leaves_out(&self, judged: &Judged<'_>, access: &str, counts: Option<&str>) -> Vec<String> {
        let row = |col: &str| format!("r.{col}");
        let (table, pk) = (&judged.object.table, judged.object.pk());
        let spared = judged.used.spares.as_deref().map(row);
        let counts = counts.map(|counts| format!(" AND {counts}")).unwrap_or_default();
        let named = format!(
            "EXISTS (SELECT 1 FROM {table} r JOIN {} x ON {}{counts} WHERE r.{pk} = p_id AND {})",
            judged.exclusion.table,
            judged.covering(self, access, &row),
            judged.names_the_listed(self, spared.as_deref())
        );
        let unknown = judged.scope_unknown(self, &row);
        let nowhere = (!unknown.is_empty()).then(|| {
            format!("EXISTS (SELECT 1 FROM {table} r WHERE r.{pk} = p_id AND ({}) AND {})", unknown.join(" OR "), judged.a_person(self, spared.as_deref()))
        });
        std::iter::once(named).chain(nowhere).collect()
    }

    /// Whom the exclusions of a read leave out of `listing`, though they read the row where they stand above every exclusion
    /// that names them: a row for each such place, with the claims that say a reader stands there.
    pub(crate) fn readers_who_stand_above(&self, obj: &Object, listing: &str) -> Option<String> {
        let read = object_select_policy_perm(obj).and_then(|pm| obj.require_for(&pm.verb))?;
        let leaves = read.tree.leaves_deep();
        let row = |col: &str| format!("r.{col}");
        let asked = self.exclusions_of_the_read(obj);
        let (mut out_everywhere, mut out_there, mut places, mut claims) = (Vec::new(), Vec::new(), Vec::new(), None);
        for (judged, access) in &asked {
            out_everywhere.extend(self.leaves_out(judged, access, None));
            let of_it = |t: &&Term| t.excluded_except_beneath() && t.excluded().is_some_and(|(name, _)| name == judged.exclusion.name);
            let Some(kept) = judged.exclusion.kept.as_ref().filter(|_| leaves.iter().any(of_it)) else {
                out_there.extend(self.leaves_out(judged, access, None));
                continue;
            };
            let tree = self.s.closure_by_table(&kept.closure)?;
            out_there.extend(self.leaves_out(judged, access, Some(&judged.not_beneath(self, "s.here", &[])?)));
            places.push(format!(
                "SELECT b.{above}::text FROM {} r JOIN {} x ON {} JOIN {} b ON b.{} = x.{at} AND b.{above} <> x.{at} WHERE r.{} = p_id",
                obj.table,
                judged.exclusion.table,
                judged.covering(self, access, &row),
                tree.table,
                tree.descendant_col,
                obj.pk(),
                above = tree.ancestor_col,
                at = kept.col,
            ));
            claims = Some(kept);
        }
        let kept = claims?;
        let (here, (above, value)) = (quote_literal(&kept.claim), &kept.above);
        Some(format!(
            "SELECT DISTINCT a.source, a.principal_kind, a.principal_id, a.access, s.keys, s.vals\n    FROM (\n{listing}\n    ) a(source, principal_kind, principal_id, access)\n    CROSS JOIN (SELECT p.here, ARRAY[{here}]::text[], ARRAY[p.here]::text[] FROM ({}) p(here)\n      UNION ALL SELECT NULL::text, ARRAY[{here}, {}]::text[], ARRAY['', {}]::text[]) s(here, keys, vals)\n    WHERE ({})\n      AND NOT ({})",
            places.join(" UNION "),
            quote_literal(above),
            quote_literal(value),
            out_everywhere.join("\n      OR "),
            out_there.join("\n      OR ")
        ))
    }

    /// Why a listing of `obj` would lose a reader who stands above, or none where it loses nobody.
    pub(crate) fn readers_above_lost(&self, obj: &Object) -> Option<String> {
        let read = object_select_policy_perm(obj)?;
        if let Some(lent) = self.s.listed_borrows(obj).into_iter().find(|b| reads_except_beneath(b.object)) {
            return Some(format!(
                "it takes readers from {}, whose read says `except beneath`, and a borrowed listing has no place for where a reader stands",
                quote(&lent.object.name)
            ));
        }
        if !reads_except_beneath(obj) {
            return None;
        }
        if self.lists_through_a_composition(obj) {
            return Some(
                "its read says `except beneath` and takes readers from the row it is part of, whose listing has no place for where a reader stands".into(),
            );
        }
        let rq = obj.require_for(&read.verb)?;
        let names: Vec<&str> =
            rq.tree.leaves_deep().into_iter().filter(|t| t.excluded_except_beneath()).filter_map(Term::excluded).map(|(name, _)| name).collect();
        let mut stands =
            self.s.exclusions.iter().filter(|x| names.contains(&x.name.as_str())).filter_map(|x| x.kept.as_ref()).map(|k| (&k.closure, &k.claim, &k.above));
        let first = stands.next()?;
        stands
            .any(|other| other != first)
            .then(|| "its read says `except beneath` of exclusions that place a reader by different claims or in different trees".into())
    }

    /// Each `held` kind with no rolestore whose exclusion a listed read asks: the listing cannot tell who holds it.
    pub(crate) fn unlisted_holders(&self) -> Vec<Finding> {
        let mut out = Vec::new();
        for x in &self.s.exclusions {
            let asks = |o: &&Object| grant_relation(o).is_some() && self.exclusions_of_the_read(o).iter().any(|(j, _)| j.exclusion.name == x.name);
            let asking: Vec<&str> = self.s.objects.iter().filter(asks).map(|o| o.table.as_str()).collect();
            let tables: Vec<&str> = asking.iter().enumerate().filter(|(i, table)| !asking[..*i].contains(table)).map(|(_, table)| *table).collect();
            if tables.is_empty() {
                continue;
            }
            let held = x.kinds.iter().filter_map(|k| match &k.by {
                ExcludedBy::Held { claim, store: None } => Some((k, claim)),
                _ => None,
            });
            for (k, claim) in held {
                out.push(Finding::at(
                    x.pos.line,
                    format!(
                        "exclusion {} kind {}: a listing of who may read {} keeps whom it names, though the policy refuses them, because only the claim {claim} says who holds one. Write `held {claim} by <rolestore>` if a rolestore says it too, or tell whoever reads the listing that it is not the last word",
                        quote(&x.name),
                        quote(&k.kind),
                        tables.join(", ")
                    ),
                ));
            }
        }
        out
    }

    /// Each read that leaves out the exclusions kept beneath the caller for some rows and counts every one for others, where a
    /// list of scopes is made too: the list knows no row, so it counts every exclusion.
    pub(crate) fn listed_as_if_every_one_counted(&self) -> Vec<Finding> {
        let reads = self.s.objects.iter().filter_map(|o| Some((o, object_select_policy_perm(o).and_then(|pm| o.require_for(&pm.verb))?)));
        let mut out = Vec::new();
        for (o, rq) in reads {
            let left_out = |u: &&ExcludedUse| {
                rq.tree.leaves_deep().into_iter().any(|t| t.excluded_except_beneath() && t.excluded().is_some_and(|(name, _)| name == u.exclusion))
            };
            let lists = o.excluded.iter().filter(left_out).filter_map(|u| Some((u, u.scopes.as_ref()?)));
            for (u, listed) in lists.filter(|(u, listed)| counted_by_the_read(o, u, &listed.access) == Counted::Every) {
                out.push(Finding::at(
                    rq.pos.line,
                    format!(
                        "{}.{} leaves out the exclusions of {} kept beneath the caller, but {} lists the scopes of every exclusion, wherever it is kept: it is narrower than the rule for a caller who stands above",
                        o.name, rq.verb, u.exclusion, listed.name
                    ),
                ));
            }
        }
        out
    }

    fn exclusion_listing(&self, stops: &Stops<'_>, judged: &Judged<'_>) -> R<Option<GenFn>> {
        let obj = judged.object;
        let Some(read) = object_select_policy_perm(obj).filter(|_| obj.point_checkable()) else { return Ok(None) };
        let policy = Sql { definer_body: false, ..self.statement_asking() };
        let virt = policy.virtual_levels()?;
        let reads = policy.admission_with_require(obj, read, self.s.owner_subject(leaf(obj)), &virt)?;
        let Ok(edits) = policy.object_admission_for(obj, "update", &virt) else { return Ok(None) };
        let (reads, edits) = (stops.before_calls(&policy, &reads), stops.before_calls(&policy, &edits));
        let (kind, id) = &judged.exclusion.principal_cols;
        let accesses: Vec<String> = judged.exclusion.access.iter().map(|(name, col)| format!("({}, x.{col})", quote_literal(name))).collect();
        let row = |col: &str| format!("r.{col}");
        Ok(Some(GenFn {
            name: format!("{}_excluded", judged.function(self)),
            params: vec![Param::id("p_id")],
            returns: format!("TABLE(principal_kind text, principal_id {}, access text)", self.s.id_type()),
            raw_body: true,
            language: Language::Plpgsql,
            execute: Execute::Grantable,
            body: format!(
                "#variable_conflict use_column\nBEGIN\n  IF NOT EXISTS (SELECT 1 FROM {table} WHERE {pk} = p_id AND ({reads}) AND ({edits})) THEN\n    RETURN;\n  END IF;\n  RETURN QUERY SELECT DISTINCT x.{kind}, x.{id}, v.access FROM {table} r JOIN {excluded} x ON {covering} CROSS JOIN LATERAL (VALUES {accesses}) v(access, excluded) WHERE r.{pk} = p_id AND v.excluded;\nEND",
                table = obj.table,
                pk = obj.pk(),
                excluded = judged.exclusion.table,
                covering = judged.covering(self, "true", &row),
                accesses = accesses.join(", "),
            ),
            ..Default::default()
        }))
    }
}
