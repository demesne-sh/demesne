use postgres::{Client, NoTls, Transaction};
use std::collections::BTreeSet;

const ROWS: &str = "demesne_order_rows";
const AUTH: &str = "demesne_order_auth";
const CALLER: &str = "demesne_order_caller";
const EACH: i64 = 40;

const RULES: &str = r#"
topology { level estate level space parent estate }
vocabulary staff { permission docs:read permission docs:audit permission docs:keep }
rolestore staff {
  assignments role_grants
  subject     grantee_id
  scope       estate_id space_id
  rolejoin    role_id roles id key
  permissions permissions
  held claim held_verbs
}
subject staff { anchor estate; reach descendants; identifies sub; roles configurable staff; binds admin }
object doc {
  table docs
  scoped estate > space wildcard
  permission view = (@holds(docs:read) + @holds(docs:audit)) + (@holds(docs:keep) and @row(state, "kept")) @rls maps select
  projection docs_shown(id text) = (@holds(docs:read) + @holds(docs:audit)) + (@holds(docs:keep) and @row(state, "kept"))
  permission here = @within(estate) and @within(space) and (@holds(docs:read) + @holds(docs:audit)) @rls predicate
  projection docs_here(id text) = @within(estate) and @within(space) and (@holds(docs:read) + @holds(docs:audit))
}
object note {
  table notes
  scoped estate
  relation placed: staff via object doc->here on doc_id
  permission view = placed @rls maps select
  projection notes_beside(id text) = @within(estate) and placed
}
"#;

fn connect() -> Client {
    let url = std::env::var("DEMESNE_PG_URL").expect("DEMESNE_PG_URL names a scratch database");
    Client::connect(&url, NoTls).expect("connect")
}

fn install(db: &mut Client) {
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{RULES}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE roles (id text PRIMARY KEY, key text, permissions text[]);
         CREATE TABLE role_grants (grantee_id text, estate_id text, space_id text, role_id text);
         CREATE TABLE notes (id text PRIMARY KEY, estate_id text, doc_id text);
         CREATE TABLE docs (id text PRIMARY KEY, estate_id text, space_id text, state text);
         INSERT INTO roles VALUES ('reads', 'reads', '{{docs:read}}'), ('audits', 'audits', '{{docs:audit}}'), ('keeps', 'keeps', '{{docs:keep}}');
         INSERT INTO role_grants VALUES ('reader', 'e1', 's2', 'reads'), ('auditor', 'e1', NULL, 'audits'), ('keeper', 'e1', 's1', 'keeps');
         INSERT INTO docs SELECT e || coalesce(s, 'none') || state || n, e, s, state
             FROM unnest(ARRAY['e1', 'e2']) e, unnest(ARRAY['s1', 's2', NULL]) s, unnest(ARRAY['kept', 'loose']) state, generate_series(1, {EACH}) n;
         INSERT INTO notes SELECT id, estate_id, id FROM docs;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER};")).expect("grants");
}

fn asked_by<'c>(db: &'c mut Client, who: &str, space: Option<&str>, held: &str) -> Transaction<'c> {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL track_functions = 'all'; SET LOCAL ROLE {CALLER}")).expect("the caller");
    let space = space.map_or_else(String::new, |space| format!(r#","space_id":"{space}""#));
    let claims = format!(r#"{{"sub":"{who}","estate_id":"e1"{space},"held_verbs":{held}}}"#);
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("its claims");
    tx
}

fn shown(tx: &mut Transaction<'_>, from: &str) -> BTreeSet<String> {
    tx.query(&format!("SELECT id FROM {from}"), &[]).expect("the read").iter().map(|r| r.get(0)).collect()
}

fn asked_of_the_roles(tx: &mut Transaction<'_>) -> i64 {
    let calls = "SELECT coalesce(sum(calls), 0)::bigint FROM pg_stat_xact_user_functions WHERE schemaname = $1 AND funcname ~ '_has_perm'";
    tx.query_one(calls, &[&AUTH]).expect("the calls counted").get(0)
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_projection_asks_every_right_by_its_claim_before_any_by_the_rows_place_and_shows_what_the_policy_does() {
    let mut db = connect();
    install(&mut db);
    let projection = format!("{AUTH}.docs_shown()");
    let mut answers = BTreeSet::new();
    for who in ["reader", "auditor", "keeper", "nobody"] {
        for space in [None, Some("s1"), Some("s2")] {
            for held in ["[]", r#"["docs:read"]"#, r#"["docs:audit"]"#, r#"["docs:keep"]"#, r#"["docs:audit","docs:keep"]"#, r#""docs:read""#, "null"] {
                let mut tx = asked_by(&mut db, who, space, held);
                let by_policy = shown(&mut tx, "docs");
                assert_eq!(shown(&mut tx, &projection), by_policy, "{who} at {space:?} holding {held}");
                answers.insert(by_policy);
            }
        }
    }
    assert!(answers.len() > 4, "the callers are told apart: {}", answers.len());
    for (held, calls) in [(r#"["docs:read"]"#, 0), (r#"["docs:audit"]"#, 0), ("[]", 1)] {
        let mut tx = asked_by(&mut db, "nobody", None, held);
        let before = asked_of_the_roles(&mut tx);
        let rows = shown(&mut tx, &projection).len();
        assert_eq!(rows > 0, calls == 0, "{held}: {rows} rows");
        assert_eq!((asked_of_the_roles(&mut tx) - before).min(1), calls, "{held}: the roles are asked of a row only where no claim lets it in");
    }
    let mut tx = asked_by(&mut db, "nobody", Some("s1"), r#"["docs:read"]"#);
    let before = asked_of_the_roles(&mut tx);
    assert!(!shown(&mut tx, &projection).is_empty(), "the rows of the claim's own space are shown");
    assert!(asked_of_the_roles(&mut tx) - before >= 2 * EACH, "a row of no space is outside a claim held at one, and the roles are asked of each");
    tx.rollback().expect("rollback");
    for (who, space, held) in [("reader", "s2", "[]"), ("auditor", "s1", "[]"), ("auditor", "s2", "[]"), ("reader", "s1", "[]"), ("nobody", "s1", "[]")] {
        let mut tx = asked_by(&mut db, who, Some(space), held);
        let (own, seen) = (format!("e1{space}"), shown(&mut tx, &format!("docs WHERE estate_id = 'e1' AND space_id = '{space}'")));
        assert_eq!(seen.is_empty(), who == "nobody" || (who, space) == ("reader", "s1"), "{who} at {space}");
        tx.rollback().expect("rollback");
        let mut tx = asked_by(&mut db, who, Some(space), held);
        let before = asked_of_the_roles(&mut tx);
        let here = shown(&mut tx, &format!("{AUTH}.docs_here()"));
        assert_eq!(here, seen, "{who} at {space}, of the rows at the caller's own place");
        assert!(here.iter().all(|id| id.starts_with(&own)), "{who} at {space}: {here:?}");
        let calls = asked_of_the_roles(&mut tx) - before;
        let before = asked_of_the_roles(&mut tx);
        let beside = shown(&mut tx, &format!("{AUTH}.notes_beside()"));
        assert_eq!(beside, seen, "{who} at {space}, by a borrow of the same rule");
        let borrowed = asked_of_the_roles(&mut tx) - before;
        assert!((1..=4).contains(&borrowed), "{who} at {space}: a borrowed rule asks the roles once for each right, not for each row: {borrowed}");
        assert!((1..=4).contains(&calls), "{who} at {space}: the roles are asked once for each of the two rights, not for each row: {calls}");
    }
    db.batch_execute(&format!("DROP SCHEMA {ROWS} CASCADE; DROP SCHEMA {AUTH} CASCADE")).expect("cleaned up");
}
