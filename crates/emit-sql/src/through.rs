use crate::Sql;
use crate::chains::{asked_by, judged_as, kind_filter, path_col};
use crate::genfn::{Execute, GenFn, Language, Param};
use crate::hoist::Hoist;
use crate::rls::{Virtual, leaf};
use crate::rules_beside::RulesBeside;
use crate::stops::Stops;
use demesne_gocompat::quote;
use demesne_model::SpecExt;
use demesne_syntax::{Object, Projection, Relation, Repr, Taken, Through, ViaComposition, ViaObject, WindowColumn};

type R<T> = Result<T, String>;

const LOOKED: &str = "demesne_looked";
const ROUTES: &str = "demesne_routes";
const FAR: &str = "demesne_far";
const PATHS: &str = "demesne_paths";
const WALKED: &str = "demesne_walked";
const SHOWN: &str = "demesne_shown";
pub(crate) const LOOKED_AT: &str = "SELECT l.demesne_row FROM demesne_looked l";

pub(crate) struct Followed<'a> {
    obj: &'a Object,
    relation: &'a Relation,
    chain: &'a ViaComposition,
    by_slot: bool,
}

impl Sql<'_> {
    pub(crate) fn through_fns(&self, obj: &Object, p: &Projection, through: &Through, matched: &[String], virt: &Virtual) -> R<Vec<GenFn>> {
        let followed = obj.relations.iter().find(|r| r.name == through.relation).and_then(|relation| match &relation.repr {
            Repr::Composition(chain) => Some(Followed { obj, relation, chain, by_slot: false }),
            _ => None,
        });
        let Some(followed) = followed else {
            return Err(format!("projection {}: {} is no composition of object {}", quote(&p.name), quote(&through.relation), quote(&obj.name)));
        };
        let rules = RulesBeside::default();
        let judge = self.borrowing_beside(&rules);
        let pred = Stops::new(self.s).before_calls(&judge, &judge.admit_arm_predicate(obj, &p.admit(), "select", self.s.owner_subject(leaf(obj)), virt)?);
        let admitted: Vec<String> = matched.iter().cloned().chain([format!("({pred})")]).collect();
        let shown = self.shown_through(&followed, virt)?;
        let given = || p.given.iter().map(|g| Param::typed(g.parameter(), g.ty.clone()));
        match &through.taken {
            Taken::Sample { rows } => {
                let looked = rules.before(&format!(
                    "SELECT {t}.{pk} AS demesne_row, {child} AS demesne_child FROM {t} WHERE {} ORDER BY {t}.{pk} LIMIT {rows}",
                    admitted.join(" AND "),
                    t = obj.table,
                    pk = obj.pk(),
                    child = asked_by(&obj.table, followed.chain, obj.pk()),
                ));
                let body = format!(
                    "  WITH {LOOKED} AS MATERIALIZED ({looked}), {shown} SELECT CASE WHEN (SELECT count(*) FROM {LOOKED}) < {rows} THEN 'few' WHEN (SELECT count(*) FROM {LOOKED} l WHERE l.demesne_row IN (SELECT s.demesne_row FROM {SHOWN} s)) = (SELECT count(*) FROM {LOOKED}) THEN 'all' ELSE 'some' END;"
                );
                Ok(vec![GenFn { name: p.name.clone(), params: given().collect(), returns: "text".into(), raw_body: true, body, ..Default::default() }])
            }
            Taken::Window { by } => Ok([(p.name.clone(), false), (through.backwards(&p.name), true)]
                .into_iter()
                .map(|(name, reversed)| {
                    let looked = format!("{t}.{} AS demesne_row, {} AS demesne_child", obj.pk(), asked_by(&obj.table, followed.chain, obj.pk()), t = obj.table);
                    let window = Window { table: &obj.table, looked, far: true, admitted: &admitted, by, reversed };
                    window.function(name, p, &rules, &shown)
                })
                .collect()),
            _ => Err(format!("projection {}: its rows are taken in a way this version does not know", quote(&p.name))),
        }
    }

    /// The two functions of a window through a borrow: the rows looked at stand for those borrowed, which are judged together.
    pub(crate) fn borrowed_window(
        &self,
        (obj, p): (&Object, &Projection),
        (vo, by): (&ViaObject, &[WindowColumn]),
        matched: &[String],
        lent: &str,
        virt: &Virtual,
    ) -> R<Vec<GenFn>> {
        let rules = RulesBeside::default();
        let judge = self.borrowing_beside(&rules);
        let pred = Stops::new(self.s).before_calls(&judge, &judge.admit_arm_predicate(obj, &p.admit(), "select", self.s.owner_subject(leaf(obj)), virt)?);
        let admitted: Vec<String> = matched.iter().cloned().chain([format!("({pred})")]).collect();
        let shown = format!("{SHOWN}(demesne_row) AS MATERIALIZED ({lent})");
        let named = [(p.name.clone(), false), (format!("{}_back", p.name), true)];
        Ok(named
            .into_iter()
            .map(|(name, reversed)| {
                let looked = format!("{}.{} AS demesne_row", obj.table, vo.col);
                let window = Window { table: &obj.table, looked, far: false, admitted: &admitted, by, reversed };
                window.function(name, p, &rules, &shown)
            })
            .collect())
    }

    /// The function that says which rows of a set a chain lets in, and by which slot where it has one.
    pub(crate) fn chain_asked_of_a_set(&self, (obj, relation, chain): (&Object, &Relation, &ViaComposition), name: String, virt: &Virtual) -> R<GenFn> {
        let sql = Sql::new(self.s);
        let shown = sql.shown_through(&Followed { obj, relation, chain, by_slot: true }, virt)?;
        let (ids, ty) = (format!("p_{}_ids", obj.name), self.s.id_type());
        let (returns, columns) = match chain.slot {
            Some(_) => (format!("TABLE(demesne_row {ty}, demesne_slot text)"), "s.demesne_row, s.demesne_slot"),
            None => (format!("TABLE(demesne_row {ty})"), "s.demesne_row"),
        };
        Ok(GenFn {
            name,
            body: format!(
                "#variable_conflict use_column
BEGIN
  RETURN QUERY WITH {LOOKED} AS MATERIALIZED (SELECT DISTINCT asked.id AS demesne_row, asked.id AS demesne_child FROM unnest({ids}) AS asked(id)), {shown} SELECT {columns} FROM {SHOWN} s;
END"
            ),
            params: vec![Param::ids(ids)],
            returns,
            raw_body: true,
            language: Language::Plpgsql,
            strict: true,
            execute: Execute::Revoked,
            ..Default::default()
        })
    }

    fn shown_through(&self, Followed { obj, relation, chain, by_slot }: &Followed<'_>, virt: &Virtual) -> R<String> {
        let (table, pk, hoist, judged) = (&obj.table, obj.pk(), Hoist::default(), judged_as(obj, relation));
        let level = if chain.path.is_some() { obj.nested.unwrap_or(0) } else { 0 };
        let far = hoist.once_a_query(|| {
            let judge = self.judged(level.checked_sub(1), false).hoisting(&hoist);
            let admits = judge.far_row_admits((&judged, relation, chain), level, "select", virt)?;
            Ok::<_, String>(format!(
                "{table}.{pk} AS demesne_ancestor FROM {table} WHERE {table}.{pk} = ANY (ARRAY(SELECT r.demesne_ancestor FROM {ROUTES} r)) AND {admits}"
            ))
        })?;
        let far = match self.far_rows_asked(obj, chain, "select") {
            None => format!("{FAR} AS MATERIALIZED {far}"),
            Some(asked) => format!(
                "{WALKED} AS MATERIALIZED {far}, {FAR} AS MATERIALIZED (SELECT {asked}(ARRAY(SELECT w.demesne_ancestor FROM {WALKED} w)) AS demesne_ancestor)"
            ),
        };
        let kind = kind_filter(chain);
        let seen = format!("r.demesne_ancestor IN (SELECT f.demesne_ancestor FROM {FAR} f)");
        let (path, paths, passed) = match &chain.path {
            None => (String::new(), String::new(), String::new()),
            Some(path) => {
                let column = path_col((obj, relation), path, "select")?;
                let (said, asked, beside, all) = match &path.rows {
                    Some(rows) => (
                        format!(", e.{}::bigint AS demesne_said", rows.col),
                        ", r.demesne_said",
                        ", p.demesne_said",
                        format!(
                            "(r.demesne_path, r.demesne_said) IN (SELECT p.demesne_path, p.demesne_said FROM {PATHS} p WHERE p.demesne_path IS NOT NULL) OR (r.demesne_path IS NULL AND r.demesne_said IN (SELECT p.demesne_said FROM {PATHS} p WHERE p.demesne_path IS NULL))"
                        ),
                    ),
                    None => (
                        String::new(),
                        "",
                        "",
                        format!(
                            "r.demesne_path IN (SELECT p.demesne_path FROM {PATHS} p WHERE p.demesne_path IS NOT NULL) OR (r.demesne_path IS NULL AND EXISTS (SELECT 1 FROM {PATHS} p WHERE p.demesne_path IS NULL))"
                        ),
                    ),
                };
                let hops = hoist.once_a_query(|| {
                    let judge = self.judged(None, false).hoisting(&hoist);
                    let holds = judge.path_holds((&judged, relation), path, ("p.demesne_path", "p.demesne_said"), (level, "select"), virt)?;
                    Ok::<_, String>(format!(
                        "p.demesne_path{beside} FROM (SELECT DISTINCT r.demesne_path{asked} FROM {ROUTES} r WHERE {seen}) p WHERE ({holds})"
                    ))
                })?;
                (format!(", e.{column}::text AS demesne_path{said}"), format!(" {PATHS} AS MATERIALIZED {hops},"), format!(" AND ({all})"))
            }
        };
        let slot = chain.slot.as_ref().filter(|_| *by_slot).map(|(column, _)| format!(", e.{column}::text AS demesne_slot")).unwrap_or_default();
        let taken = match (by_slot, slot.is_empty()) {
            (false, _) => "r.demesne_row, r.demesne_ancestor",
            (true, false) => "r.demesne_row, r.demesne_slot",
            (true, true) => "r.demesne_row",
        };
        Ok(format!(
            "{ROUTES} AS MATERIALIZED (SELECT DISTINCT l.demesne_row, e.{} AS demesne_ancestor{path}{slot} FROM {LOOKED} l JOIN {} e ON e.{} = l.demesne_child{kind}), {far},{paths} {SHOWN} AS MATERIALIZED (SELECT DISTINCT {taken} FROM {ROUTES} r WHERE {seen}{passed})",
            chain.parent_col, chain.table, chain.child_col
        ))
    }
}

fn direction(falls: bool) -> &'static str {
    if falls { " DESC" } else { "" }
}

struct Window<'a> {
    table: &'a str,
    looked: String,
    far: bool,
    admitted: &'a [String],
    by: &'a [WindowColumn],
    reversed: bool,
}

impl Window<'_> {
    fn key_type(&self) -> &str {
        self.by.last().map_or("text", |c| &c.ty)
    }

    fn function(&self, name: String, p: &Projection, rules: &RulesBeside, shown: &str) -> GenFn {
        let given = p.given.iter().map(|g| Param::typed(g.parameter(), g.ty.clone()));
        let place = self.by.iter().map(|c| Param::typed(c.parameter(), c.ty.clone()));
        GenFn {
            name,
            params: given.chain(place).chain([Param::typed("p_most", "integer")]).collect(),
            returns: self.returned(),
            raw_body: true,
            language: Language::Plpgsql,
            body: self.body(rules, shown),
            ..Default::default()
        }
    }

    fn returned(&self) -> String {
        let (stopped, ty) = (self.by.iter().map(|c| format!(", stopped_{} {}", c.column, c.ty)).collect::<Vec<_>>().concat(), self.key_type());
        let far = if self.far { format!(" far_ids {ty}[],") } else { String::new() };
        format!("TABLE(ids {ty}[],{far} ended boolean{stopped})")
    }

    /// The ids answered, and what they are read from: each beside the far row it reaches, or in the window's own order.
    fn answered(&self) -> (&'static str, String) {
        let ty = self.key_type();
        if self.far {
            let of = |column: &str| format!("COALESCE(array_agg(s.{column}::{ty} ORDER BY s.demesne_row, s.demesne_ancestor), '{{}}')");
            return ("a.ids, a.far_ids", format!("SELECT {} AS ids, {} AS far_ids FROM {SHOWN} s", of("demesne_row"), of("demesne_ancestor")));
        }
        let order: Vec<String> = self.by.iter().enumerate().map(|(at, c)| format!("l.demesne_by_{at}{}", direction(self.falls(c)))).collect();
        let ids = format!("COALESCE(array_agg(l.demesne_row::{ty} ORDER BY {}), '{{}}')", order.join(", "));
        ("a.ids", format!("SELECT {ids} AS ids FROM {LOOKED} l WHERE l.demesne_row IN (SELECT s.demesne_row FROM {SHOWN} s)"))
    }

    fn falls(&self, c: &WindowColumn) -> bool {
        c.descending != self.reversed
    }

    fn past_the_place(&self) -> String {
        let table = self.table;
        let sign = |c: &WindowColumn| if self.falls(c) { "<" } else { ">" };
        let one_way = self.by.iter().all(|c| self.falls(c) == self.falls(&self.by[0]));
        if one_way {
            let columns: Vec<String> = self.by.iter().map(|c| format!("{table}.{}", c.column)).collect();
            let from: Vec<String> = self.by.iter().map(WindowColumn::parameter).collect();
            return format!("({}) {} ({})", columns.join(", "), sign(&self.by[0]), from.join(", "));
        }
        let past = self.by.iter().rev().fold(String::new(), |rest, c| {
            let (column, from) = (format!("{table}.{}", c.column), c.parameter());
            let beyond = format!("{column} {} {from}", sign(c));
            if rest.is_empty() { beyond } else { format!("{beyond} OR ({column} = {from} AND ({rest}))") }
        });
        let first = &self.by[0];
        format!("{table}.{} {}= {} AND ({past})", first.column, sign(first), first.parameter())
    }

    fn looked(&self, place: &str) -> String {
        let table = self.table;
        let mut taken = vec![self.looked.clone()];
        let mut order = Vec::new();
        for (at, c) in self.by.iter().enumerate() {
            taken.push(format!("{table}.{} AS demesne_by_{at}", c.column));
            order.push(format!("{table}.{}{}", c.column, direction(self.falls(c))));
        }
        format!("SELECT {} FROM {table} WHERE {place} AND {} ORDER BY {} LIMIT p_most", taken.join(", "), self.admitted.join(" AND "), order.join(", "))
    }

    fn body(&self, rules: &RulesBeside, shown: &str) -> String {
        let each = |render: &dyn Fn(usize, &WindowColumn) -> String| self.by.iter().enumerate().map(|(at, c)| render(at, c)).collect::<Vec<_>>().join(", ");
        let from = each(&|_, c| c.parameter());
        let start = rules.before(&self.looked(&format!("num_nulls({from}) = {}", self.by.len())));
        let onward = rules.before(&self.looked(&self.past_the_place()));
        let stopped = each(&|at, c| format!("z.demesne_by_{at}::{}", c.ty));
        let last = each(&|at, c| format!("l.demesne_by_{at}{}", direction(!self.falls(c))));
        let (columns, answered) = self.answered();
        format!(
            "#variable_conflict use_column
BEGIN
  IF p_most IS NULL OR p_most < 1 THEN
    RAISE EXCEPTION 'p_most must be at least 1' USING ERRCODE = 'invalid_parameter_value';
  END IF;
  IF num_nulls({from}) NOT IN (0, {count}) THEN
    RAISE EXCEPTION 'a window goes on from a whole place or from none' USING ERRCODE = 'invalid_parameter_value';
  END IF;
  RETURN QUERY WITH {LOOKED} AS MATERIALIZED (({start}) UNION ALL ({onward})), {shown}
  SELECT {columns}, z.demesne_row IS NULL, {stopped}
    FROM ({answered}) a
    LEFT JOIN (SELECT l.* FROM {LOOKED} l WHERE (SELECT count(*) FROM {LOOKED}) = p_most ORDER BY {last} LIMIT 1) z ON true;
END",
            count = self.by.len(),
        )
    }
}
