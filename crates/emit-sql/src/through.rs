use crate::Sql;
use crate::chains::{asked_by, kind_filter, path_col};
use crate::genfn::{GenFn, Language, Param};
use crate::hoist::Hoist;
use crate::rls::{Virtual, leaf};
use crate::rules_beside::RulesBeside;
use demesne_gocompat::quote;
use demesne_model::SpecExt;
use demesne_syntax::{Object, Projection, Relation, Repr, Taken, Through, ViaComposition, WindowColumn};

type R<T> = Result<T, String>;

const LOOKED: &str = "demesne_looked";
const ROUTES: &str = "demesne_routes";
const FAR: &str = "demesne_far";
const PATHS: &str = "demesne_paths";
const SHOWN: &str = "demesne_shown";

struct Followed<'a> {
    obj: &'a Object,
    relation: &'a Relation,
    chain: &'a ViaComposition,
}

impl Sql<'_> {
    pub(crate) fn through_fns(&self, obj: &Object, p: &Projection, through: &Through, matched: &[String], virt: &Virtual) -> R<Vec<GenFn>> {
        let followed = obj.relations.iter().find(|r| r.name == through.relation).and_then(|relation| match &relation.repr {
            Repr::Composition(chain) => Some(Followed { obj, relation, chain }),
            _ => None,
        });
        let Some(followed) = followed else {
            return Err(format!("projection {}: {} is no composition of object {}", quote(&p.name), quote(&through.relation), quote(&obj.name)));
        };
        let rules = RulesBeside::default();
        let pred = self.borrowing_beside(&rules).admit_arm_predicate(obj, &p.admit(), "select", self.s.owner_subject(leaf(obj)), virt)?;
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
                    "  WITH {LOOKED} AS MATERIALIZED ({looked}), {shown} SELECT CASE WHEN (SELECT count(*) FROM {LOOKED}) < {rows} THEN 'few' WHEN EXISTS (SELECT 1 FROM {LOOKED} l WHERE NOT EXISTS (SELECT 1 FROM {SHOWN} s WHERE s.demesne_row = l.demesne_row)) THEN 'some' ELSE 'all' END;"
                );
                Ok(vec![GenFn { name: p.name.clone(), params: given().collect(), returns: "text".into(), raw_body: true, body, ..Default::default() }])
            }
            Taken::Window { by } => Ok([(p.name.clone(), false), (through.backwards(&p.name), true)]
                .into_iter()
                .map(|(name, reversed)| {
                    let window = Window { followed: &followed, admitted: &admitted, by, reversed };
                    GenFn {
                        name,
                        params: given()
                            .chain(by.iter().map(|c| Param::typed(c.parameter(), c.ty.clone())))
                            .chain([Param::typed("p_most", "integer")])
                            .collect(),
                        returns: window.returned(),
                        raw_body: true,
                        language: Language::Plpgsql,
                        body: window.body(&rules, &shown),
                        ..Default::default()
                    }
                })
                .collect()),
            _ => Err(format!("projection {}: its rows are taken in a way this version does not know", quote(&p.name))),
        }
    }

    fn shown_through(&self, Followed { obj, relation, chain }: &Followed<'_>, virt: &Virtual) -> R<String> {
        let (table, pk, hoist) = (&obj.table, obj.pk(), Hoist::default());
        let level = if chain.path.is_some() { obj.nested.unwrap_or(0) } else { 0 };
        let far = hoist.once_a_query(|| {
            let judge = self.judged(level.checked_sub(1), false).hoisting(&hoist);
            let admits = judge.far_row_admits((obj, relation, chain), level, "select", virt)?;
            Ok::<_, String>(format!(
                "{table}.{pk} AS demesne_ancestor FROM {table} WHERE {table}.{pk} = ANY (ARRAY(SELECT r.demesne_ancestor FROM {ROUTES} r)) AND {admits}"
            ))
        })?;
        let kind = kind_filter(chain);
        let seen = format!("r.demesne_ancestor IN (SELECT f.demesne_ancestor FROM {FAR} f)");
        let (path, paths, passed) = match &chain.path {
            None => (String::new(), String::new(), String::new()),
            Some(path) => {
                let column = path_col((obj, relation), path, "select")?;
                let hops = hoist.once_a_query(|| {
                    let judge = self.judged(None, false).hoisting(&hoist);
                    let holds = judge.path_node((obj, relation), &path.along, "p.demesne_path", (level, "select"), virt)?;
                    Ok::<_, String>(format!("p.demesne_path FROM (SELECT DISTINCT r.demesne_path FROM {ROUTES} r WHERE {seen}) p WHERE ({holds})"))
                })?;
                (
                    format!(", e.{column}::text AS demesne_path"),
                    format!(" {PATHS} AS MATERIALIZED {hops},"),
                    format!(
                        " AND (r.demesne_path IN (SELECT p.demesne_path FROM {PATHS} p WHERE p.demesne_path IS NOT NULL) OR (r.demesne_path IS NULL AND EXISTS (SELECT 1 FROM {PATHS} p WHERE p.demesne_path IS NULL)))"
                    ),
                )
            }
        };
        Ok(format!(
            "{ROUTES} AS MATERIALIZED (SELECT DISTINCT l.demesne_row, e.{} AS demesne_ancestor{path} FROM {LOOKED} l JOIN {} e ON e.{} = l.demesne_child{kind}), {FAR} AS MATERIALIZED {far},{paths} {SHOWN} AS MATERIALIZED (SELECT DISTINCT r.demesne_row, r.demesne_ancestor FROM {ROUTES} r WHERE {seen}{passed})",
            chain.parent_col, chain.table, chain.child_col
        ))
    }
}

fn direction(falls: bool) -> &'static str {
    if falls { " DESC" } else { "" }
}

struct Window<'a> {
    followed: &'a Followed<'a>,
    admitted: &'a [String],
    by: &'a [WindowColumn],
    reversed: bool,
}

impl Window<'_> {
    fn key_type(&self) -> &str {
        self.by.last().map_or("text", |c| &c.ty)
    }

    fn returned(&self) -> String {
        let stopped: Vec<String> = self.by.iter().map(|c| format!(", stopped_{} {}", c.column, c.ty)).collect();
        format!("TABLE(ids {ty}[], far_ids {ty}[], ended boolean{})", stopped.concat(), ty = self.key_type())
    }

    fn falls(&self, c: &WindowColumn) -> bool {
        c.descending != self.reversed
    }

    fn past_the_place(&self) -> String {
        let table = &self.followed.obj.table;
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
        let obj = self.followed.obj;
        let table = &obj.table;
        let mut taken = vec![format!("{table}.{} AS demesne_row", obj.pk()), format!("{} AS demesne_child", asked_by(table, self.followed.chain, obj.pk()))];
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
        let ty = self.key_type();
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
  SELECT a.ids, a.far_ids, z.demesne_row IS NULL, {stopped}
    FROM (SELECT COALESCE(array_agg(s.demesne_row::{ty} ORDER BY s.demesne_row, s.demesne_ancestor), '{{}}') AS ids, COALESCE(array_agg(s.demesne_ancestor::{ty} ORDER BY s.demesne_row, s.demesne_ancestor), '{{}}') AS far_ids FROM {SHOWN} s) a
    LEFT JOIN (SELECT l.* FROM {LOOKED} l WHERE (SELECT count(*) FROM {LOOKED}) = p_most ORDER BY {last} LIMIT 1) z ON true;
END",
            count = self.by.len(),
        )
    }
}
