use crate::chains::STATEMENT;
use crate::genfn::{GenFn, Language, Param, Security};
use crate::rls::{Policy, RlsResult};
use crate::stops::{ClaimText, Needs, Settled, Shape, Stops, shape};
use crate::{CALL, Sql};
use demesne_runtime::quote_literal;
use demesne_syntax::{Finding, Outline};
use std::collections::{BTreeMap, BTreeSet};

const ROW: &str = "demesne_row";
const CLAIMS: &str = "demesne_claims";
const SYSTEM_COLUMNS: [&str; 6] = ["ctid", "tableoid", "xmin", "xmax", "cmin", "cmax"];
const NAME_BYTES: usize = 63;
// Postgres sets up every claim's sub-select of a policy each time a statement starts, about four microseconds each,
// and a call costs a few when it is reached.
const WORTH_A_CALL: usize = 5;

type Columns = BTreeMap<String, String>;

struct Apart<'t> {
    arm: &'t str,
    rest: String,
    values: BTreeSet<String>,
    held: Columns,
}

/// What a policy asks before it calls the function of its ways in.
struct Before<'s> {
    values: BTreeSet<String>,
    settled: &'s Settled,
    held: Columns,
}

struct Outliner<'o> {
    sql: &'o Sql<'o>,
    stops: &'o Stops<'o>,
    claims: ClaimText,
    line: &'o Outline,
    fns: Vec<GenFn>,
    unnamed: BTreeSet<String>,
}

impl Outliner<'_> {
    fn policy(&mut self, p: &mut Policy) {
        let same = p.using == p.check;
        p.using = self.rule(&p.using, p, &Columns::new());
        p.check = if same { p.using.clone() } else { self.rule(&p.check, p, &Columns::new()) };
    }

    fn rule(&mut self, rule: &str, p: &Policy, columns: &Columns) -> String {
        match shape(rule) {
            Shape::Atom(atom) => atom.to_owned(),
            Shape::Within(inner) => format!("({})", self.rule(inner, p, columns)),
            Shape::All(parts) => {
                let mut columns = columns.clone();
                self.stops.columns_of(self.sql, &parts, &mut columns);
                parts.into_iter().map(|part| self.rule(part, p, &columns)).collect::<Vec<_>>().join(" AND ")
            }
            Shape::Any(arms) => self.arms(arms, p, columns).join(" OR "),
        }
    }

    /// The ways in, those only the outlined values open first and through a call. What such a way asks of the claims
    /// alone stays in the policy, where Postgres asks it once a statement; the function would ask it of every row. So does
    /// each `column = claim` that every way of the function holds, which an index of the table can serve.
    fn arms(&mut self, arms: Vec<&str>, p: &Policy, columns: &Columns) -> Vec<String> {
        let mut apart: BTreeMap<Settled, Vec<Apart<'_>>> = BTreeMap::new();
        for arm in &arms {
            if let Some(values) = self.opened_by(arm) {
                let (settled, rest) = self.stops.settled(self.sql, arm, columns);
                let rest = match (settled.is_empty(), rest.is_empty()) {
                    (true, _) => (*arm).to_owned(),
                    (false, true) => "true".to_owned(),
                    (false, false) => rest.join(" AND "),
                };
                let mut held = Columns::new();
                self.stops.columns_of(self.sql, &[arm], &mut held);
                held.retain(|column, claim| columns.get(column) != Some(claim));
                apart.entry(settled).or_default().push(Apart { arm, rest, values, held });
            }
        }
        let (mut calls, mut moved) = (Vec::new(), BTreeSet::new());
        for (settled, ways) in apart {
            if ways.iter().map(|way| self.claims.reads(&way.rest)).sum::<usize>() < WORTH_A_CALL {
                continue;
            }
            let values = ways.iter().flat_map(|way| way.values.iter().cloned()).collect();
            let mut held = ways[0].held.clone();
            held.retain(|column, claim| ways.iter().all(|way| way.held.get(column) == Some(claim)));
            let before = Before { values, settled: &settled, held };
            let rest: Vec<String> = ways.iter().map(|way| if ways.len() > 1 { format!("({})", way.rest) } else { way.rest.clone() }).collect();
            if let Some(call) = self.call(&rest.join(" OR "), &before, p) {
                calls.push(call);
                moved.extend(ways.iter().map(|way| way.arm));
            }
        }
        calls.extend(arms.into_iter().filter(|arm| !moved.contains(arm)).map(|arm| self.rule(arm, p, columns)));
        calls
    }

    fn opened_by(&self, arm: &str) -> Option<BTreeSet<String>> {
        let needs = self.stops.needed_by(&self.claims, arm);
        needs.get(&self.line.claim).filter(|values| values.iter().all(|v| !self.line.except.contains(v)) && !self.bound_to_the_policy(arm)).cloned()
    }

    /// Whether the way in reads what a function of its own can't be handed: the token of a statement, a system column of
    /// the row, or the answer of a function that may be volatile, as the adopter's may and a `@kept` term's is.
    fn bound_to_the_policy(&self, arm: &str) -> bool {
        let named = |word: &str| arm.split(|c: char| !c.is_alphanumeric() && c != '_').any(|w| w == word);
        let external = |name: &str| arm.contains(&format!("{}.{name}(", self.sql.s.definer_schema()));
        let kept = self.sql.s.objects.iter().flat_map(|o| crate::rls::kept_terms(o).into_iter().map(move |t| crate::rls::kept_fn(o, t)));
        arm.contains(STATEMENT)
            || kept.into_iter().any(|name| external(&name))
            || SYSTEM_COLUMNS.iter().any(|c| named(c))
            || self.sql.s.externals.iter().any(|e| !e.stable && external(&e.name))
    }

    fn call(&mut self, ways: &str, before: &Before<'_>, p: &Policy) -> Option<String> {
        let ways = self.claims.read_as(&ClaimText::in_a_column(CALL, CLAIMS), &self.stops.before_calls(self.sql, ways));
        let setting = quote_literal(self.sql.claims_setting().0);
        let body = format!(
            "#variable_conflict use_column\nBEGIN\n  RETURN (SELECT ({ways}) FROM (SELECT ({ROW}::{rows}.{table}).*) AS {table}, (SELECT NULLIF(current_setting({setting}, true), '')::jsonb AS {CLAIMS} OFFSET 0) AS {CALL});\nEND",
            rows = self.sql.s.table_schema(),
            table = p.table,
        );
        let named = format!("{}_apart_", p.name);
        let name = if let Some(made) = self.fns.iter().find(|f| f.body == body && f.name.starts_with(&named)) {
            made.name.clone()
        } else {
            let name = format!("{named}{}", self.fns.iter().filter(|f| f.name.starts_with(&named)).count() + 1);
            if name.len() > NAME_BYTES {
                self.unnamed.insert(name);
                return None;
            }
            self.fns.push(GenFn {
                name: name.clone(),
                params: vec![Param::typed(ROW, "record")],
                body,
                raw_body: true,
                language: Language::Plpgsql,
                security: Security::Invoker,
                ..GenFn::default()
            });
            name
        };
        let listed: Vec<String> = before.values.iter().map(|v| quote_literal(v)).collect();
        let claim = self.sql.claim(&self.line.claim);
        let known = Needs::from([(self.line.claim.clone(), before.values.clone())]);
        let mut first: Vec<String> = before.held.iter().map(|(column, claim)| format!("{column} = {claim}")).collect();
        if !before.settled.is_empty() {
            first.push(self.stops.asked_after_their_needs(self.sql, before.settled, &known));
        }
        first.push(format!("{}.{name}({}.*)", self.sql.s.definer_schema(), p.table));
        Some(format!("(({claim} = ANY (ARRAY[{}])) IS TRUE AND {})", listed.join(", "), first.join(" AND ")))
    }
}

impl Sql<'_> {
    /// Moves the ways in that only the outlined claim's values open out of each policy, into functions of their own.
    /// The names are those of the functions Postgres would cut short, whose ways in stay.
    pub(crate) fn outlined(&self, res: &mut RlsResult) -> (Vec<GenFn>, BTreeSet<String>) {
        let Some(line) = self.s.outline.as_ref().filter(|line| !line.whole) else { return Default::default() };
        let stops = Stops::new(self.s);
        let mut outliner = Outliner { sql: self, stops: &stops, claims: ClaimText::of(self), line, fns: Vec::new(), unnamed: BTreeSet::new() };
        for policy in &mut res.policies {
            outliner.policy(policy);
        }
        (outliner.fns, outliner.unnamed)
    }

    pub(crate) fn unnamed_outlines(&self) -> Vec<Finding> {
        let Some(line) = &self.s.outline else { return Vec::new() };
        if line.whole {
            return self.large_rules_left(line);
        }
        let Ok(mut policies) = self.unoutlined_policies() else { return Vec::new() };
        let (_, unnamed) = self.of_a_policy().outlined(&mut policies);
        let finding = |name: String| {
            Finding::at(
                line.pos.line,
                format!(
                    "outline claim {}: the function {name} would have a name longer than the {NAME_BYTES} bytes Postgres keeps, so its ways in stay in the policy: shorten the table's name",
                    line.claim
                ),
            )
        };
        unnamed.into_iter().map(finding).collect()
    }

    /// The large rules `outline whole` leaves in their policies, the largest first, one finding for each reason.
    fn large_rules_left(&self, line: &Outline) -> Vec<Finding> {
        let Ok(mut policies) = self.whole_policies() else { return Vec::new() };
        let (_, left) = self.of_a_policy().kept_whole(&mut policies);
        left.into_iter()
            .map(|(why, mut rules)| {
                rules.sort_by(|(a, more), (b, less)| less.cmp(more).then(a.cmp(b)));
                let named = rules.iter().map(|(rule, reads)| format!("{rule} ({reads} claims)")).collect::<Vec<_>>().join(", ");
                Finding::at(line.pos.line, format!("outline whole claim {}: stays in its policy, as {}: {named}", line.claim, why.told()))
            })
            .collect()
    }

    pub(crate) fn idle_outline(&self) -> Option<Finding> {
        let line = self.s.outline.as_ref()?;
        let made = self.emit_definers().is_ok_and(|fns| fns.iter().any(|f| f.params.iter().any(|p| p.name == ROW)));
        (!made).then(|| {
            Finding::at(
                line.pos.line,
                format!(
                    "outline claim {}: no policy has {}, so the line does nothing",
                    line.claim,
                    if line.whole {
                        "a rule large enough to be worth a function"
                    } else {
                        "a way in that only its other values open and that is worth a function"
                    }
                ),
            )
        })
    }
}
