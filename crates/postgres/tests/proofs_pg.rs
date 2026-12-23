use postgres::{Client, NoTls};

const ROWS: &str = "demesne_proofs_rows";
const AUTH: &str = "demesne_proofs_auth";
const CALLER: &str = "demesne_proofs_caller";

const RULES: &str = r#"topology { level estate level floor parent estate }
subject member { anchor estate; reach self; identifies sub; roles none }
grant wide at floor via claim span = "estate" confers select
prove claim span = "estate" by estates->spans at claim estate_id
object estates {
  table estates
  scoped estate
  relation keeper: member via keeper_id
  permission view = @scoped @rls maps select
  permission spans = keeper and @row(state, "open") @rls predicate
}
object shelf {
  table shelves
  scoped estate
  permission view = @scoped @rls maps select
  permission across = @claim("span", "estate") and @row(state, "open") @rls predicate
}
object by_a_term {
  table by_a_term
  scoped estate
  permission view = @within(estate) and @row(state, "open") and (@claim("span", "estate") + @claim("span", "beneath")) @rls maps select
}
object by_a_borrow {
  table by_a_borrow
  scoped estate
  relation shelf: shelf via object shelf->across on shelf_id
  permission view = @scoped and shelf @rls maps select
}
object by_a_grant {
  table by_a_grant
  scoped estate > floor
  permission view = @scoped @rls maps select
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
         CREATE TABLE estates (id text PRIMARY KEY, estate_id text, keeper_id text, state text);
         CREATE TABLE shelves (id text PRIMARY KEY, estate_id text, state text);
         CREATE TABLE by_a_term (id text PRIMARY KEY, estate_id text, state text);
         CREATE TABLE by_a_borrow (id text PRIMARY KEY, estate_id text, shelf_id text);
         CREATE TABLE by_a_grant (id text PRIMARY KEY, estate_id text, floor_id text);
         INSERT INTO estates VALUES ('e1', 'e1', 'ann', 'open'), ('e2', 'e2', 'bob', 'open'), ('e3', 'e3', 'ann', 'shut');
         INSERT INTO shelves SELECT 's' || n, 'e' || n, 'open' FROM generate_series(1, 4) n;
         INSERT INTO by_a_term SELECT 'r' || n, 'e' || n, 'open' FROM generate_series(1, 4) n;
         INSERT INTO by_a_borrow SELECT 'r' || n, 'e' || n, 's' || n FROM generate_series(1, 4) n;
         INSERT INTO by_a_grant SELECT 'r' || n, 'e' || n, 'f9' FROM generate_series(1, 4) n;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!("GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT ON ALL TABLES IN SCHEMA {ROWS} TO {CALLER};")).expect("grants");
}

fn read(db: &mut Client, claims: &str, table: &str) -> i64 {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER};")).expect("the caller");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("its claims");
    let rows = tx.query_one(&format!("SELECT count(*) FROM {ROWS}.{table}"), &[]).expect("the read").get(0);
    tx.rollback().expect("rollback");
    rows
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_claim_set_by_hand_opens_nothing_that_its_proof_does_not_hold_for() {
    let mut db = connect();
    install(&mut db);
    for (who, claims, proven) in [
        ("the keeper of an open estate", r#"{"sub":"ann","estate_id":"e1","span":"estate"}"#, 1),
        ("the keeper of another", r#"{"sub":"bob","estate_id":"e1","span":"estate"}"#, 0),
        ("the keeper of a shut one", r#"{"sub":"ann","estate_id":"e3","span":"estate"}"#, 0),
        ("the keeper without the claim", r#"{"sub":"ann","estate_id":"e1"}"#, 0),
        ("the keeper with another value", r#"{"sub":"ann","estate_id":"e1","span":"floor"}"#, 0),
        ("somebody at an estate with no row", r#"{"sub":"ann","estate_id":"e4","span":"estate"}"#, 0),
        ("somebody at no estate", r#"{"sub":"ann","span":"estate"}"#, 0),
        ("nobody", r#"{"estate_id":"e1","span":"estate"}"#, 0),
    ] {
        for table in ["by_a_term", "by_a_borrow", "by_a_grant"] {
            assert_eq!(read(&mut db, claims, table), proven, "{table} for {who}");
        }
    }
    assert_eq!(read(&mut db, r#"{"sub":"bob","estate_id":"e1","span":"beneath"}"#, "by_a_term"), 1, "a value without a proof is read as it was");
}
