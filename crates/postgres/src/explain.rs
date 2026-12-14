use crate::{Error, query_error};
use demesne_emit_sql::ExplanationPlan;
use demesne_gocompat::json;
use demesne_runtime::{Session, SettingLifetime};
use postgres::{Client, IsolationLevel, Transaction};
use std::fmt::Write as _;

/// A governed table and the single key column identifying the row to explain.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReadTarget {
    schema: String,
    table: String,
    key: String,
}

impl ReadTarget {
    /// Names a table and its key column; identifiers are quoted when used in SQL.
    #[must_use]
    pub fn new(schema: &str, table: &str, key: &str) -> Self {
        Self { schema: schema.into(), table: table.into(), key: key.into() }
    }

    fn qualified(&self) -> String {
        format!("{}.{}", identifier(&self.schema), identifier(&self.table))
    }
}

/// An applicable live SELECT policy and its result on the visible row.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyEvidence {
    pub name: String,
    pub permissive: bool,
    pub expression: String,
    /// SQL NULL is preserved; it does not satisfy a policy.
    pub result: Option<bool>,
}

/// Evidence from one read-only, repeatable-read transaction under the caller's claims.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReadExplanation {
    /// False means absent or hidden; the explanation never distinguishes the two.
    pub visible: bool,
    /// Empty when the row is absent or hidden.
    pub policies: Vec<PolicyEvidence>,
    pub snapshot: String,
    pub branches: Vec<BranchEvidence>,
    pub relationships: Vec<RelationshipEvidence>,
    pub truncated: bool,
}

/// A standalone compiled branch observation, distinct from the live policy decision.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BranchEvidence {
    pub path: Vec<usize>,
    pub rule: String,
    pub expression: Option<String>,
    pub result: Option<bool>,
    pub unavailable: Option<String>,
}

/// Visible relationship records; hidden records and opaque function internals are never exposed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RelationshipEvidence {
    pub name: String,
    /// JSON objects containing only the relationship's declared columns.
    pub records: Vec<String>,
    pub truncated: bool,
    pub unavailable: Option<String>,
}

fn identifier(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// Explains live SELECT policies without bypassing row security or exposing a hidden row.
///
/// The supplied spec's correspondence to the deployed policies is not assumed. Evidence names
/// the live policies, including policies added outside Demesne. Function internals remain opaque.
///
/// # Errors
///
/// Claims are not a JSON object, the caller bypasses RLS, the key is not unique, or a database
/// operation fails. The transaction has a ten-second statement timeout and always rolls back.
pub fn explain_read(client: &mut Client, target: &ReadTarget, session: &Session, claims: &str, id: &str) -> Result<ReadExplanation, Error> {
    explain_read_with_plan(client, target, session, claims, id, None)
}

/// Adds compiled branch observations and bounded relationship records to a live RLS explanation.
///
/// All observations share the decision's read-only transaction, role, claims and snapshot. A failed
/// diagnostic is reported as unavailable and does not replace the live policy decision.
///
/// # Errors
///
/// The live read cannot be explained; see [`explain_read`].
pub fn explain_read_with_plan(
    client: &mut Client,
    target: &ReadTarget,
    session: &Session,
    claims: &str,
    id: &str,
    plan: Option<&ExplanationPlan>,
) -> Result<ReadExplanation, Error> {
    let parsed = json::parse(claims).map_err(|e| Error::query(format!("claims: {e}")))?;
    if parsed.as_object().is_none() {
        return Err(Error::query("claims must be a JSON object"));
    }
    let mut tx =
        client.build_transaction().isolation_level(IsolationLevel::RepeatableRead).read_only(true).start().map_err(|e| Error::query(query_error(&e)))?;
    let result = read(&mut tx, target, session, claims, id)
        .and_then(|mut result| {
            if result.visible
                && let Some(plan) = plan
            {
                diagnostics(&mut tx, target, id, plan, &mut result)?;
            }
            Ok(result)
        })
        .map_err(Error::query);
    tx.rollback().map_err(|e| Error::query(query_error(&e)))?;
    result
}

fn read(tx: &mut Transaction<'_>, target: &ReadTarget, session: &Session, claims: &str, id: &str) -> Result<ReadExplanation, String> {
    tx.batch_execute("SET LOCAL statement_timeout = '10s'; SET LOCAL lock_timeout = '3s'; SET LOCAL row_security = on").map_err(|e| query_error(&e))?;
    tx.batch_execute(&format!("SET LOCAL ROLE {}", identifier(&session.role))).map_err(|e| query_error(&e))?;
    tx.execute(&session.claims_set_sql(SettingLifetime::Transaction), &[&claims]).map_err(|e| query_error(&e))?;
    let path = format!("pg_catalog, {}, pg_temp", identifier(&target.schema));
    tx.execute("SELECT set_config('search_path', $1, true)", &[&path]).map_err(|e| query_error(&e))?;
    let table = target.qualified();
    tx.batch_execute(&format!("LOCK TABLE {table} IN ACCESS SHARE MODE")).map_err(|e| query_error(&e))?;
    let row = tx.query_one("SELECT row_security_active($1::text::regclass), pg_current_snapshot()::text", &[&table]).map_err(|e| query_error(&e))?;
    if !row.get::<_, bool>(0) {
        return Err("explain requires active RLS for the configured role; the role bypasses RLS or the table has RLS disabled".into());
    }
    let snapshot = row.get(1);
    let rows = tx
        .query(
            "SELECT polname::text, polpermissive, COALESCE(pg_get_expr(polqual, polrelid), 'true')
         FROM pg_policy WHERE polrelid = $1::text::regclass AND polcmd IN ('r', '*')
         AND EXISTS (SELECT 1 FROM unnest(polroles) r WHERE CASE WHEN r = 0 THEN true ELSE pg_has_role(current_user, r, 'USAGE') END)
         ORDER BY polname",
            &[&table],
        )
        .map_err(|e| query_error(&e))?;
    let mut policies: Vec<PolicyEvidence> =
        rows.iter().map(|r| PolicyEvidence { name: r.get(0), permissive: r.get(1), expression: r.get(2), result: None }).collect();
    let mut projections = String::new();
    for p in &policies {
        write!(projections, ", ({})", p.expression).expect("fmt::Write for String never fails");
    }
    let query = format!("SELECT true{projections} FROM {table} WHERE {}::text = $1 LIMIT 2", identifier(&target.key));
    let visible = tx.query(&query, &[&id]).map_err(|e| query_error(&e))?;
    if visible.len() > 1 {
        return Err("explain requires a key that identifies at most one row".into());
    }
    if let Some(row) = visible.first() {
        for (i, policy) in policies.iter_mut().enumerate() {
            policy.result = row.get(i + 1);
        }
    } else {
        policies.clear();
    }
    Ok(ReadExplanation { visible: !visible.is_empty(), policies, snapshot, branches: Vec::new(), relationships: Vec::new(), truncated: false })
}

fn diagnostic_query(tx: &mut Transaction<'_>, query: &str, id: &str) -> Result<Result<Vec<postgres::Row>, String>, String> {
    tx.batch_execute("SAVEPOINT demesne_diagnostic").map_err(|e| query_error(&e))?;
    let result = tx.query(query, &[&id]).map_err(|e| query_error(&e));
    if result.is_err() {
        tx.batch_execute("ROLLBACK TO SAVEPOINT demesne_diagnostic").map_err(|e| query_error(&e))?;
    }
    tx.batch_execute("RELEASE SAVEPOINT demesne_diagnostic").map_err(|e| query_error(&e))?;
    Ok(result)
}

fn diagnostics(tx: &mut Transaction<'_>, target: &ReadTarget, id: &str, plan: &ExplanationPlan, result: &mut ReadExplanation) -> Result<(), String> {
    tx.batch_execute("SET LOCAL statement_timeout = '1s'").map_err(|e| query_error(&e))?;
    result.truncated = plan.truncated;
    for branch in &plan.branches {
        let mut evidence = BranchEvidence { path: branch.path.clone(), rule: branch.rule.clone(), expression: None, result: None, unavailable: None };
        match &branch.predicate {
            Ok(predicate) => {
                evidence.expression = Some(predicate.clone());
                let query = format!("SELECT ({predicate}) FROM {} WHERE {}::text = $1 LIMIT 1", target.qualified(), identifier(&target.key));
                match diagnostic_query(tx, &query, id)? {
                    Ok(rows) => match rows.first() {
                        Some(row) => evidence.result = row.get(0),
                        None => evidence.unavailable = Some("row is no longer visible to this diagnostic".into()),
                    },
                    Err(error) => evidence.unavailable = Some(error),
                }
            }
            Err(error) => evidence.unavailable = Some(error.clone()),
        }
        result.branches.push(evidence);
    }
    for relationship in &plan.relationships {
        let mut evidence = RelationshipEvidence { name: relationship.name.clone(), records: Vec::new(), truncated: false, unavailable: None };
        match &relationship.query {
            Ok(query) => match diagnostic_query(tx, query, id)? {
                Ok(rows) => {
                    evidence.truncated = rows.len() > 25;
                    evidence.records = rows.iter().take(25).map(|r| r.get(0)).collect();
                }
                Err(error) => evidence.unavailable = Some(error),
            },
            Err(error) => evidence.unavailable = Some(error.clone()),
        }
        result.relationships.push(evidence);
    }
    Ok(())
}
