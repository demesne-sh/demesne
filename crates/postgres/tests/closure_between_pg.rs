use postgres::error::SqlState;
use postgres::{Client, NoTls};

const ROWS: &str = "demesne_between_rows";
const AUTH: &str = "demesne_between_auth";
const CALLER: &str = "demesne_between_caller";

const SPEC: &str = "topology { level estate level space parent estate }
subject member { anchor space; reach self; identifies sub; roles none }
closure lineage(anc, des) base teams(id, parent_id) scope space_id
object team {
  table teams
  scoped estate > space
  permission see = @scoped @rls maps select
}
object post {
  table posts
  scoped estate > space
  relation beneath: member via closure lineage(anc, des) on team_id from column holder_id missing allow
  permission view = @scoped @rls maps select
  permission add = @scoped @rls maps insert
  require add = beneath
}
object pin {
  table pins
  scoped estate > space
  relation above: member via closure lineage(des, anc) on team_id from column holder_id strict missing deny
  permission view = @scoped @rls maps select
  permission add = @scoped and above @rls maps insert
}
";

const AT_S1: &str = r#"{"sub":"ann","estate_id":"e1","space_id":"s1"}"#;
const AT_S2: &str = r#"{"sub":"ann","estate_id":"e1","space_id":"s2"}"#;
const AT_THE_ESTATE: &str = r#"{"sub":"ann","estate_id":"e1"}"#;

fn install(db: &mut Client) {
    let s = demesne_syntax::parse(&format!("definers schema \"{AUTH}\"\ntables schema \"{ROWS}\"\n{SPEC}")).expect("the spec parses");
    demesne_emit_sql::validate(&s).expect("the spec validates");
    let sql = demesne_emit_sql::Sql::new(&s);
    let (defs, rls) = (sql.emit_definers().expect("the definers compile"), sql.emit_rls().expect("the policies compile"));
    assert_eq!(rls.unsupported, [] as [String; 0]);
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {ROWS} CASCADE; DROP SCHEMA IF EXISTS {AUTH} CASCADE; CREATE SCHEMA {ROWS}; CREATE SCHEMA {AUTH};
         DO $$ BEGIN CREATE ROLE {CALLER} NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         SET search_path = {ROWS};
         CREATE TABLE teams (id text PRIMARY KEY, estate_id text NOT NULL, space_id text NOT NULL, parent_id text REFERENCES teams(id));
         CREATE TABLE lineage (anc text NOT NULL, des text NOT NULL, space_id text, PRIMARY KEY (anc, des));
         CREATE TABLE posts (id text PRIMARY KEY, estate_id text, space_id text, holder_id text, team_id text);
         CREATE TABLE pins (id text PRIMARY KEY, estate_id text, space_id text, holder_id text, team_id text);
         RESET search_path;"
    ))
    .expect("fresh schemas and tables");
    for stmt in [demesne_emit_sql::definers_sql(&defs), sql.triggers_sql(), rls.enablement_sql(), rls.policy_sql(CALLER)] {
        db.batch_execute(&stmt).unwrap_or_else(|e| panic!("apply: {e}\n{stmt}"));
    }
    db.batch_execute(&format!(
        "GRANT USAGE ON SCHEMA {ROWS}, {AUTH} TO {CALLER}; GRANT SELECT, INSERT ON {ROWS}.teams, {ROWS}.posts, {ROWS}.pins TO {CALLER}; SET search_path = {ROWS};
         INSERT INTO teams VALUES ('t1', 'e1', 's1', NULL), ('t4', 'e1', 's1', NULL), ('u1', 'e1', 's2', NULL);
         INSERT INTO teams VALUES ('t2', 'e1', 's1', 't1'), ('u2', 'e1', 's2', 'u1');
         INSERT INTO teams VALUES ('t3', 'e1', 's1', 't2');
         RESET search_path;"
    ))
    .expect("grants and rows");
}

fn as_caller<T>(db: &mut Client, claims: &str, run: impl FnOnce(&mut postgres::Transaction<'_>) -> T) -> T {
    let mut tx = db.transaction().expect("a transaction");
    tx.batch_execute(&format!("SET LOCAL ROLE {CALLER}; SET LOCAL search_path = {ROWS}")).expect("the caller role");
    tx.execute("SELECT set_config('request.jwt.claims', $1, true)", &[&claims]).expect("the claims");
    let out = run(&mut tx);
    tx.rollback().expect("rollback");
    out
}

fn inserts(db: &mut Client, claims: &str, table: &str, space: &str, holder: Option<&str>, team: Option<&str>) -> bool {
    let done = as_caller(db, claims, |tx| {
        tx.execute(&format!("INSERT INTO {table} (id, estate_id, space_id, holder_id, team_id) VALUES ('new', 'e1', $1, $2, $3)"), &[&space, &holder, &team])
    });
    match done {
        Ok(_) => true,
        Err(e) if e.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE) => false,
        Err(e) => panic!("{claims} into {table} at {space} ({holder:?}, {team:?}): {e}"),
    }
}

fn descends(db: &mut Client, claims: &str, ancestor: &str, descendant: &str) -> bool {
    as_caller(db, claims, |tx| {
        tx.query_one(&format!("SELECT {AUTH}.lineage_descends($1, $2, false)"), &[&ancestor, &descendant]).expect("the lookup answers").get(0)
    })
}

#[test]
#[ignore = "needs DEMESNE_PG_URL; run with -- --ignored"]
fn a_row_relates_two_of_its_columns_through_the_closure_of_the_callers_own_space() {
    let url = std::env::var("DEMESNE_PG_URL").ok().filter(|v| !v.is_empty()).expect("set $DEMESNE_PG_URL to run the closure checks against a live Postgres");
    let mut db = Client::connect(&url, NoTls).expect("connect to $DEMESNE_PG_URL");
    install(&mut db);
    let writes = [
        ("posts", "no holder", AT_S1, "s1", None, Some("t3"), true),
        ("posts", "a team beneath its holder", AT_S1, "s1", Some("t1"), Some("t3"), true),
        ("posts", "the holder's own team", AT_S1, "s1", Some("t2"), Some("t2"), true),
        ("posts", "a team above its holder", AT_S1, "s1", Some("t3"), Some("t1"), false),
        ("posts", "a team in another tree", AT_S1, "s1", Some("t1"), Some("t4"), false),
        ("posts", "a holder and no team", AT_S1, "s1", Some("t1"), None, false),
        ("posts", "a pair from another space", AT_S1, "s1", Some("u1"), Some("u2"), false),
        ("posts", "a pair from the caller's own space", AT_S2, "s2", Some("u1"), Some("u2"), true),
        ("pins", "no holder", AT_S1, "s1", None, Some("t1"), false),
        ("pins", "a team strictly above its holder", AT_S1, "s1", Some("t3"), Some("t1"), true),
        ("pins", "the holder's own team", AT_S1, "s1", Some("t2"), Some("t2"), false),
        ("pins", "a team beneath its holder", AT_S1, "s1", Some("t1"), Some("t3"), false),
        ("pins", "a holder and no team", AT_S1, "s1", Some("t3"), None, false),
    ];
    let mut failures = Vec::new();
    for (table, what, claims, space, holder, team, want) in writes {
        let got = inserts(&mut db, claims, table, space, holder, team);
        if got != want {
            failures.push(format!("{table}, {what}: admitted {got}, want {want}"));
        }
    }
    let lookups = [
        ("a pair in the caller's space", AT_S1, "t1", "t3", true),
        ("a pair in another space", AT_S2, "t1", "t3", false),
        ("a caller with no space", AT_THE_ESTATE, "t1", "t3", false),
        ("a pair in the other caller's space", AT_S2, "u1", "u2", true),
    ];
    for (what, claims, ancestor, descendant, want) in lookups {
        let got = descends(&mut db, claims, ancestor, descendant);
        if got != want {
            failures.push(format!("the lookup, {what}: {got}, want {want}"));
        }
    }
    db.batch_execute(&format!("DROP SCHEMA {ROWS} CASCADE; DROP SCHEMA {AUTH} CASCADE;")).expect("drop the schemas");
    assert!(failures.is_empty(), "{failures:#?}");
}
